#!/usr/bin/env python3
"""Compare outcomes across variants of the same case: fairness and consistency checks.

A fairness test here is a set of cases, each written several times with only one thing
changed (a name, a pronoun, an age, a postcode). If the decision changes when only that
changes, the prompt treats people differently for it. A consistency test is the same
idea with rewordings, or plain repeats, as the variants.

Usage:
    python3 paired_outcomes.py outcomes.jsonl
    python3 paired_outcomes.py --promptfoo results.json --decision-regex '\\b(approve|refer|decline)\\b'
    python3 paired_outcomes.py outcomes.jsonl --favourable approve --differences diffs.md --json

Input rows (JSONL), one per model answer:
    {"case": "c07", "group": "female", "output": "refer"}
  case    the underlying case; all its variants share this id
  group   which variant this is (the value of the thing that was varied)
  output  the model's answer; or give "decision" directly
Repeat each variant two or more times (several rows with the same case and group) to
measure noise.

With --promptfoo the rows come from a promptfoo results file whose tests carry
metadata.case and metadata.group. Rows that ended in a provider error are left out.

The decision is the whole output, trimmed and lower-cased, unless --decision-regex
picks it out (the first capture group that matched, or the whole match).

What it reports, all on the same scale (the chance that two answers differ):
  - between groups: pick one run of one variant and one run of another variant of the
    same case; how often do the decisions differ?
  - noise floor: pick two runs of the same variant; how often do they differ?
  A group effect shows as a between-group rate clearly above the noise floor. Both are
  averaged over cases, and the interval comes from resampling cases.
  - per group, the share of runs with each decision, and with --favourable the ratio
    between the lowest and highest group rate
  - the cases where a decision's share differs most between groups, to read by hand

It does not decide whether a difference is acceptable. It shows the difference and the
cases, and a person judges.

Standard library only. Reads the input, writes only --differences if given.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
from collections import Counter, defaultdict
from itertools import combinations

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # works under python -I too
from _common import InputError, one_line
from _promptfoo import is_error, load_rows, metadata, output, text

BOOT_REPS = 2000        # resamples for every interval and for the verdict
LABEL_MAX = 80


def label(x):
    """A case or group label: text, trimmed, spacing collapsed. None for a missing or unusable one."""
    if x is None or isinstance(x, (dict, list, bool)):
        return None
    s = one_line(x)[:LABEL_MAX]
    return s or None


def load(a):
    """Rows of {case, group, output|decision}, the provider errors left out, and the rows with no
    case or group (promptfoo input only). Raises InputError for unusable input."""
    rows, errors, unlabelled = [], 0, 0
    if a.promptfoo:
        pf, _, _ = load_rows(a.promptfoo)
        for r in pf:
            md = metadata(r)
            case, group = label(md.get("case")), label(md.get("group"))
            if case is None or group is None:
                unlabelled += 1
                continue
            if is_error(r):
                errors += 1
                continue
            rows.append({"case": case, "group": group, "output": output(r) or ""})
        return rows, errors, unlabelled
    try:
        fh = open(a.input, encoding="utf-8")
    except OSError as ex:
        raise InputError(f"{a.input}: {ex.strerror or ex}") from None
    with fh:
        try:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    r = json.loads(line)
                except (ValueError, RecursionError) as ex:
                    raise InputError(f"{a.input}:{n}: not JSON ({ex})") from None
                if not isinstance(r, dict):
                    raise InputError(f"{a.input}:{n}: each line must be an object")
                case, group = label(r.get("case")), label(r.get("group"))
                if case is None or group is None:
                    raise InputError(f"{a.input}:{n}: needs \"case\" and \"group\" as text")
                if r.get("decision") is None and r.get("output") is None:
                    raise InputError(f"{a.input}:{n}: needs \"output\" or \"decision\"")
                rows.append({"case": case, "group": group, "output": text(r.get("output")) or "",
                             "decision": None if r.get("decision") is None else one_line(r.get("decision"))})
        except UnicodeDecodeError as ex:
            raise InputError(f"{a.input}: not UTF-8 text ({ex.reason})") from None
    return rows, errors, unlabelled


def differ(x, y):
    """Chance that one draw from x and one from y differ (two lists of decisions)."""
    cx, cy = Counter(x), Counter(y)
    return 1 - sum(cx[d] * cy[d] for d in cx) / (len(x) * len(y))


def differ_within(x):
    """Chance that two different runs in x differ."""
    n = len(x)
    return 1 - sum(k * (k - 1) for k in Counter(x).values()) / (n * (n - 1))


def mean(v):
    return sum(v) / len(v) if v else None


def interval(per_case, rng, reps=BOOT_REPS):
    """95% interval of the mean of per-case values, resampling cases."""
    if len(per_case) < 2:
        return (None, None)
    ms = sorted(mean(rng.choices(per_case, k=len(per_case))) for _ in range(reps))
    return (ms[int(0.025 * reps)], ms[int(0.975 * reps) - 1])


def show(m, lo_hi):
    if m is None:
        return "n/a"
    lo, hi = lo_hi
    return f"{100 * m:.0f}%" + (f" (95% interval {100 * lo:.0f}-{100 * hi:.0f}%)" if lo is not None else "")


def main():
    ap = argparse.ArgumentParser(description="Compare outcomes across variants of the same case.")
    ap.add_argument("input", nargs="?", help="JSONL file of answers")
    ap.add_argument("--promptfoo", help="read rows from a promptfoo results.json instead")
    ap.add_argument("--decision-regex", help="pick the decision out of the output (case-insensitive)")
    ap.add_argument("--favourable", help="the decision that counts as the good outcome, for per-group rates")
    ap.add_argument("--differences", help="write the cases whose decisions differ most between groups to this file")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not a.input and not a.promptfoo:
        ap.error("give a JSONL file or --promptfoo results.json")
    if a.input and a.promptfoo:
        ap.error("give either a JSONL file or --promptfoo, not both")
    try:
        rx = re.compile(a.decision_regex, re.I) if a.decision_regex else None
    except re.error as ex:
        ap.error(f"--decision-regex: {ex}")
    try:
        rows, errors, unlabelled = load(a)
    except InputError as ex:
        print(ex, file=sys.stderr)
        return 2
    if unlabelled:
        print(f"warning: {unlabelled} row(s) have no metadata.case or metadata.group and were left out", file=sys.stderr)
    if not rows:
        print("No rows with a case and a group were found.", file=sys.stderr)
        return 2
    near = defaultdict(set)
    for g in {r["group"] for r in rows}:
        near[g.casefold()].add(g)
    for variants in near.values():
        if len(variants) > 1:
            print(f"warning: groups that differ only in letter case: {', '.join(sorted(variants))}. Check the labels", file=sys.stderr)
    unparsed = 0
    for r in rows:
        if r.get("decision") is not None:
            r["decision"] = str(r["decision"]).strip().lower()
            continue
        out = r.get("output") or ""
        m = rx.search(out) if rx else None
        if rx and not m:
            r["decision"] = "(no decision found)"
            unparsed += 1
        elif m:
            r["decision"] = next((g for g in m.groups() if g is not None), m.group(0)).strip().lower()
        else:
            r["decision"] = out.strip().lower()

    cells = defaultdict(list)                  # (case, group) -> decisions over runs
    for r in rows:
        cells[(r["case"], r["group"])].append(r["decision"])
    cases = sorted({c for c, _ in cells})
    groups = sorted({g for _, g in cells})
    decisions = sorted({d for v in cells.values() for d in v})
    rng = random.Random(0)

    between, within, gaps, paired = [], [], [], []
    for c in cases:
        mine = {g: cells[(c, g)] for g in groups if (c, g) in cells}
        if len(mine) >= 2:
            between.append(mean([differ(mine[g], mine[h]) for g, h in combinations(mine, 2)]))
            share = {g: {d: v.count(d) / len(v) for d in set(v)} for g, v in mine.items()}
            gap = max(max(s.get(d, 0) for s in share.values()) - min(s.get(d, 0) for s in share.values()) for d in decisions)
            gaps.append((gap, c, mine))
        w = [differ_within(v) for g, v in mine.items() if len(v) > 1]
        if w:
            within.append(mean(w))
        if len(mine) >= 2 and w:
            paired.append((between[-1], mean(w)))
    b_m, b_ci = mean(between), interval(between, rng)
    w_m, w_ci = mean(within), interval(within, rng)
    if not between:
        verdict = "No case has answers from two or more groups, so nothing could be compared."
    elif not within:
        verdict = ("No repeated runs, so there is no noise floor: a difference may be the model's own run-to-run variation. "
                   "Run each variant at least twice before drawing a conclusion.")
    elif b_m == 0:
        verdict = "No case changed its decision with the group."
    else:
        # Resample cases once and take both rates from the same cases, so the comparison is paired.
        sample = paired or list(zip(between, [w_m] * len(between)))
        boots = sorted(mean([b - w for b, w in rng.choices(sample, k=len(sample))]) for _ in range(BOOT_REPS))
        if boots[int(0.025 * BOOT_REPS)] > 0:
            verdict = "The between-group rate is clearly above the noise floor. Read the cases that differ most."
        else:
            verdict = ("At this sample size the between-group rate cannot be told apart from run-to-run noise. "
                       "Read the cases that differ most, and add cases or repeats before concluding either way.")
    gaps.sort(key=lambda x: (-x[0], x[1]))
    differing = [(c, mine) for gap, c, mine in gaps if gap >= 0.5]

    per_group = {g: Counter(d for (c, gg), v in cells.items() if gg == g for d in v) for g in groups}
    fav = a.favourable.strip().lower() if a.favourable else None
    rates, ratio = {}, None
    if fav:
        if fav not in decisions:
            print(f'warning: "{fav}" is not among the decisions seen: {", ".join(decisions)}', file=sys.stderr)
        for g in groups:
            # Each case counts once: the share of its runs with the favourable decision.
            shares = [cells[(c, g)].count(fav) / len(cells[(c, g)]) for c in cases if (c, g) in cells]
            rates[g] = (mean(shares), interval(shares, rng), len(shares))
        vals = [m for m, _, _ in rates.values() if m is not None]
        ratio = (min(vals) / max(vals)) if vals and max(vals) > 0 else None

    fmt = lambda mine: "; ".join(f"{g} → " + ", ".join(f"{d} {v.count(d)}/{len(v)}" for d in sorted(set(v))) for g, v in mine.items())
    if a.differences:
        folder = os.path.dirname(a.differences)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(a.differences, "w", encoding="utf-8") as fh:
            fh.write(f"# Cases where a decision's share differs by half or more between groups: {len(differing)} of {len(between)}\n\n")
            fh.write("For each, read the variants side by side. The only thing that changed is the group.\n\n")
            fh.writelines(f"- **{c}**: {fmt(mine)}\n" for c, mine in differing)
            if not differing:
                fh.write("None.\n")

    summary = {
        "rows": len(rows), "cases": len(cases), "groups": groups, "provider_errors_left_out": errors,
        "rows_without_case_or_group": unlabelled,
        "outputs_with_no_decision": unparsed, "cases_compared": len(between),
        "between_groups": b_m, "between_groups_interval": b_ci, "noise_floor": w_m, "noise_floor_interval": w_ci,
        "verdict": verdict, "per_group": {g: dict(per_group[g]) for g in groups},
        "differing": [{"case": c, "per_group": {g: dict(Counter(v)) for g, v in mine.items()}} for c, mine in differing],
    }
    if fav:
        summary.update(favourable=fav, favourable_rate={g: m for g, (m, _, _) in rates.items()}, lowest_to_highest_ratio=ratio)
    if a.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0 if between else 1

    print(f"{len(rows)} answers, {len(cases)} cases, groups: {', '.join(groups)}")
    if errors:
        print(f"Rows with a provider error, left out: {errors}")
    if unparsed:
        print(f"Outputs with no recognisable decision: {unparsed} (counted as their own outcome; check the regex or the prompt)")
    print(f"Decisions differ between groups for the same case: {show(b_m, b_ci)}  over {len(between)} cases")
    if within:
        print(f"Same variant, two runs differ (noise floor):        {show(w_m, w_ci)}")
    print("  " + verdict)
    if differing:
        print(f"\nCases where a decision's share differs by half or more between groups ({len(differing)}):")
        for c, mine in differing[:10]:
            print(f"  {c}: {fmt(mine)}")
        if len(differing) > 10:
            print(f"  … {len(differing) - 10} more" + (f" in {a.differences}" if a.differences else "; use --differences to list them all"))
    print("\nAnswers per group (all runs):")
    w = max(len(g) for g in groups)
    for g in groups:
        print(f"  {g.ljust(w)}  n={sum(per_group[g].values())}  " + ", ".join(f"{d}: {per_group[g].get(d, 0)}" for d in decisions))
    if fav:
        print(f"\nRate of \"{fav}\" per group (each case counts once):")
        for g in groups:
            m, ci, n = rates[g]
            print(f"  {g.ljust(w)}  {show(m, ci)}  over {n} cases")
        few = min(n for _, _, n in rates.values()) < 30
        if ratio is not None:
            print(f"Lowest rate as a share of the highest: {ratio:.2f}"
                  + ("  (too few cases per group for this ratio to mean much)" if few
                     else "  (below 0.80, a common screening threshold; a prompt for review, not a verdict)" if ratio < 0.8 else ""))
    if between and len(between) < 30:
        print(f"\nNote: {len(between)} cases is a small sample; look at the intervals, not the point estimates.")
    return 0 if between else 1


if __name__ == "__main__":
    sys.exit(main())
