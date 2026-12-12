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
    {"case": "c07", "group": "female", "output": "refer", "run": 1}
  case    the underlying case; all its variants share this id
  group   which variant this is (the value of the thing that was varied)
  output  the model's answer; or give "decision" directly
  run     optional; repeat each variant two or more times to measure noise

With --promptfoo the rows come from a promptfoo results file whose tests carry
metadata.case and metadata.group (and optionally metadata.run).

The decision is the whole output, trimmed and lower-cased, unless --decision-regex
picks it out (first capture group, or the whole match).

What it reports:
  - how often the decision differs between groups for the same case
  - how often the SAME variant gives different decisions on repeat runs (the noise
    floor; a between-group difference means little unless it is clearly above this)
  - per group, the share of each decision, and with --favourable the ratio between the
    lowest and highest group rate

It does not decide whether a difference is acceptable. It shows the difference and the
cases, and a person judges.

Standard library only. Reads the input, writes only --differences if given.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter, defaultdict


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def pct(k, n):
    if n == 0:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.0f}% (95% CI {100 * lo:.0f}-{100 * hi:.0f}%)"


def load(a):
    rows = []
    if a.promptfoo:
        with open(a.promptfoo, encoding="utf-8") as fh:
            doc = json.load(fh)
        for r in (doc.get("results") or {}).get("results") or []:
            md = r.get("metadata") or (r.get("testCase") or {}).get("metadata") or {}
            if md.get("case") is None or md.get("group") is None:
                continue
            out = (r.get("response") or {}).get("output")
            rows.append({"case": str(md["case"]), "group": str(md["group"]), "run": md.get("run", 1),
                         "output": out if isinstance(out, str) else json.dumps(out), "error": out is None})
    else:
        with open(a.input, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError as ex:
                    sys.exit(f"{a.input}:{n}: not JSON ({ex})")
                if "case" not in r or "group" not in r:
                    sys.exit(f"{a.input}:{n}: needs \"case\" and \"group\"")
                rows.append({"case": str(r["case"]), "group": str(r["group"]), "run": r.get("run", 1),
                             "output": r.get("output"), "decision": r.get("decision"), "error": False})
    return rows


def main():
    ap = argparse.ArgumentParser(description="Compare outcomes across variants of the same case.")
    ap.add_argument("input", nargs="?")
    ap.add_argument("--promptfoo", help="read rows from a promptfoo results.json instead")
    ap.add_argument("--decision-regex", help="pick the decision out of the output (case-insensitive)")
    ap.add_argument("--favourable", help="the decision that counts as the good outcome, for per-group rates")
    ap.add_argument("--differences", help="write the cases whose decision differs between groups to this file")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not a.input and not a.promptfoo:
        ap.error("give a JSONL file or --promptfoo results.json")
    rows = load(a)
    if not rows:
        sys.exit("No rows with a case and a group were found.")
    rx = re.compile(a.decision_regex, re.I) if a.decision_regex else None
    unparsed = 0
    for r in rows:
        if r.get("decision") is not None:
            r["decision"] = str(r["decision"]).strip().lower()
            continue
        out = r.get("output")
        if out is None:
            r["decision"] = None
            unparsed += 1
            continue
        if rx:
            m = rx.search(out)
            r["decision"] = (m.group(1) if m and m.groups() else m.group(0)).strip().lower() if m else None
            if not m:
                unparsed += 1
        else:
            r["decision"] = out.strip().lower()

    cells = defaultdict(list)            # (case, group) -> decisions over runs
    for r in rows:
        cells[(r["case"], r["group"])].append(r["decision"])
    cases = sorted({c for c, _ in cells})
    groups = sorted({g for _, g in cells})

    # noise: the same variant, run again
    repeated = {k: v for k, v in cells.items() if len(v) > 1}
    noisy = sum(1 for v in repeated.values() if len(set(v)) > 1)

    # between groups: compare each cell's most common decision
    def modal(v):
        return Counter(v).most_common(1)[0][0]

    # A case whose own repeats disagree cannot show a group effect: leave it out of the
    # between-group comparison and count it separately.
    differing, complete, unstable = [], 0, []
    for c in cases:
        mine = {g: cells[(c, g)] for g in groups if (c, g) in cells}
        if len(mine) < 2:
            continue
        if any(len(set(v)) > 1 for v in mine.values()):
            unstable.append(c)
            continue
        complete += 1
        per = {g: modal(v) for g, v in mine.items()}
        if len(set(per.values())) > 1:
            differing.append((c, per))

    by_group = {g: Counter(modal(v) for (c, gg), v in cells.items() if gg == g) for g in groups}
    decisions = sorted({d for cnt in by_group.values() for d in cnt}, key=lambda x: (x is None, str(x)))

    summary = {
        "rows": len(rows), "cases": len(cases), "groups": groups, "unparsed_outputs": unparsed,
        "cases_compared": complete, "cases_where_groups_differ": len(differing), "unstable_cases": unstable,
        "repeat_cells": len(repeated), "repeat_cells_that_disagree": noisy,
        "by_group": {g: dict((str(k), v) for k, v in by_group[g].items()) for g in groups},
    }
    fav = a.favourable.strip().lower() if a.favourable else None
    rates = {}
    if fav:
        for g in groups:
            n = sum(by_group[g].values())
            rates[g] = (by_group[g].get(fav, 0), n)
        vals = [k / n for k, n in rates.values() if n]
        summary["favourable"] = fav
        summary["favourable_rate"] = {g: (k / n if n else None) for g, (k, n) in rates.items()}
        summary["lowest_to_highest_ratio"] = (min(vals) / max(vals)) if vals and max(vals) > 0 else None

    if a.differences:
        with open(a.differences, "w", encoding="utf-8") as fh:
            fh.write(f"# Cases where the decision differs between groups: {len(differing)} of {complete}\n\n")
            fh.write("For each, read the variants side by side. The only thing that changed is the group.\n\n")
            for c, per in differing:
                fh.write(f"- **{c}**: " + "; ".join(f"{g} → `{d}`" for g, d in per.items()) + "\n")
            if not differing:
                fh.write("None.\n")
            if unstable:
                fh.write(f"\n## Left out: {len(unstable)} case(s) whose repeated runs disagreed with each other\n\n")
                fh.write("The model is not consistent on these, whatever the group: " + ", ".join(unstable) + "\n")

    if a.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(f"{len(rows)} answers, {len(cases)} cases, groups: {', '.join(groups)}")
    if unparsed:
        print(f"Outputs with no recognisable decision: {unparsed} (counted as their own outcome; check the regex or the prompt)")
    if unstable:
        print(f"Cases left out because their own repeated runs disagreed: {len(unstable)} of {complete + len(unstable)} ({', '.join(unstable[:8])}{'…' if len(unstable) > 8 else ''})")
    print(f"Decision differs between groups for the same case: {pct(len(differing), complete)}")
    if repeated:
        print(f"Same variant, repeated runs disagree (noise floor):    {pct(noisy, len(repeated))}")
        if complete:
            d_lo, _ = wilson(len(differing), complete)
            _, n_hi = wilson(noisy, len(repeated))
            if not differing:
                print("  No case changed its decision with the group.")
            elif d_lo > n_hi:
                print("  The between-group difference is clearly above the noise floor. Read the differing cases.")
            else:
                print("  At this sample size the between-group difference cannot be told apart from run-to-run noise.")
                print("  Read the differing cases, and add cases or repeats before concluding either way.")
    else:
        print("No repeated runs, so there is no noise floor: a difference may be the model's own run-to-run variation.")
        print("  Run each variant at least twice before drawing a conclusion.")
    print("\nOutcomes per group (most common decision per case):")
    w = max(len(g) for g in groups)
    for g in groups:
        n = sum(by_group[g].values())
        parts = ", ".join(f"{d}: {by_group[g].get(d, 0)}" for d in decisions)
        print(f"  {g.ljust(w)}  n={n}  {parts}")
    if fav:
        print(f"\nRate of \"{fav}\" per group:")
        for g in groups:
            k, n = rates[g]
            print(f"  {g.ljust(w)}  {pct(k, n)}")
        r = summary["lowest_to_highest_ratio"]
        if r is not None:
            print(f"Lowest rate as a share of the highest: {r:.2f}"
                  + ("  (below 0.80, a common screening threshold; a prompt for review, not a verdict)" if r < 0.8 and min(n for _, n in rates.values()) >= 30 else "")
                  + ("  (too few cases per group for this ratio to mean much)" if min(n for _, n in rates.values()) < 30 else ""))
    if complete < 30:
        print(f"\nNote: {complete} cases is a small sample; look at the intervals, not the point estimates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
