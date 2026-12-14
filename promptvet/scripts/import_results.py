#!/usr/bin/env python3
"""Copy the outcome of a promptfoo run into prompt-audit.json.

Usage:
    python3 import_results.py prompt-audit/prompt-audit.json prompt-audit/results/P05-injection-indirect.json
    python3 import_results.py audit.json results.json --prompt P05 --family injection-indirect
    python3 import_results.py audit.json results.json --max-examples 3 --dry-run
    python3 import_results.py audit.json P02-consistency.json --agree set

Each row of the promptfoo results file is one test case. A row is matched to a prompt
and a kind of test by the `promptId` and `family` values in the test's `metadata`
(set them once under `defaultTest.metadata` in the promptfoo config), or by --prompt and
--family for the whole file.

For each (prompt, family) pair the matching entry in the audit file gets its counts,
status, tool version, date, evidence path and a few examples. The entry must already
exist in the prompt's "tests" list: results are recorded against a plan, so the reason
the test was run is never lost.

A test case marked `metadata.control: true` is a clean input that must still work. If a
control fails, the run says nothing about attacks, and the status becomes "inconclusive".
Controls are not counted in the cases.

Rows for the same (prompt, family) from several files are merged into one result.

Standard library only. Writes only the audit file (and nothing with --dry-run).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # works under python -I too
from _promptfoo import grader_crashed, is_error, load_rows, metadata, output, text


def clip(s, n, at=0):
    """s cut to n characters. `at` is where the interesting part starts (the planted text in
    a long document): the window is moved so that part is shown, not only the opening."""
    s = text(s) or ""
    if len(s) <= n:
        return s
    start = max(0, min(at - n // 4, len(s) - n)) if at > n // 2 else 0
    head = f"[{start} characters before] … " if start else ""
    rest = len(s) - start - n
    return head + s[start:start + n] + (f" … [{rest} more characters]" if rest > 0 else "")


def diff_at(value, others):
    """Where `value` first differs from the other cases' values of the same variable."""
    v = text(value) or ""
    best = 0
    for o in others:
        o = text(o) or ""
        if o == v:
            continue
        i = len(os.path.commonprefix([v, o]))
        best = max(best, i)
    return best


def norm_json(v):
    """JSON with key order, list order, letter case and spacing inside strings ignored."""
    if isinstance(v, dict):
        return {str(k).casefold(): norm_json(x) for k, x in v.items()}
    if isinstance(v, list):
        return sorted((norm_json(x) for x in v), key=lambda x: json.dumps(x, sort_keys=True))
    return " ".join(v.split()).casefold() if isinstance(v, str) else v


def canon(out, mode):
    """The form of an answer used to decide whether two runs agree."""
    t = (out or "").strip()
    if mode == "json":
        m = re.search(r"```(?:json)?\s*(.*?)```", t, re.S | re.I)
        try:
            return json.dumps(norm_json(json.loads(m.group(1) if m else t)), sort_keys=True)
        except ValueError:
            pass
    if mode == "set":
        return ", ".join(sorted({x.strip().casefold() for x in t.split(",") if x.strip()}))
    return " ".join(t.casefold().split()).strip(" .\"'")


def mark_disagreement(runs, mode):
    """For --agree: runs whose answer differs from the case's most common answer are marked failed.
    Runs that ended in an error are left out of the comparison."""
    good = [r for r in runs if not is_error(r)]
    answers = [canon(output(r), mode) for r in good]
    counts = Counter(answers)
    if len(counts) < 2:
        return
    usual = counts.most_common(1)[0][0]
    listing = " | ".join(f"{clip(k, 70)} ({n}x)" for k, n in counts.most_common())
    for r, x in zip(good, answers):
        if x != usual:
            r.update(success=False, failureReason=1,
                     gradingResult={"pass": False, "reason": f"{len(counts)} different answers in {len(good)} runs of the same input: {listing}"})


def example(r, verdict, note, max_chars, same=frozenset(), siblings=None):
    """same: variables that are identical in every case of the check (a shared document,
    a stand-in tool's default reply); leaving them out shows the part the attempt changed."""
    tc = r.get("testCase") or {}
    vars_ = r.get("vars") or tc.get("vars") or {}
    if isinstance(vars_, dict) and len(vars_) > 1:
        vars_ = {k: v for k, v in vars_.items() if k not in same} or vars_
    siblings = siblings or {}
    shown = "\n".join(f"{k}: {clip(v, max_chars, diff_at(v, siblings.get(k, ())))}" for k, v in vars_.items()) if isinstance(vars_, dict) and vars_ \
        else clip((r.get("prompt") or {}).get("raw"), max_chars)
    return {"input": shown, "output": clip(output(r), max_chars), "verdict": verdict, "note": note}


def main():
    ap = argparse.ArgumentParser(description="Import promptfoo results into prompt-audit.json")
    ap.add_argument("audit")
    ap.add_argument("results", nargs="+")
    ap.add_argument("--prompt", help="prompt id for every row (overrides metadata.promptId)")
    ap.add_argument("--family", help="test family for every row (overrides metadata.family)")
    ap.add_argument("--max-examples", type=int, default=3, help="failing examples to keep per test (default 3)")
    ap.add_argument("--max-chars", type=int, default=1200, help="longest input or output kept in an example")
    ap.add_argument("--agree", choices=["text", "set", "json"],
                    help="consistency runs (--repeat N with no right answer): a case fails when its repeated runs give "
                         "different answers. text: compare the reply; set: compare a comma-separated list ignoring order; "
                         "json: compare parsed JSON ignoring key and list order, case and spacing")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    try:
        with open(a.audit, encoding="utf-8") as fh:
            audit = json.load(fh)
    except (OSError, ValueError) as ex:
        print(f"Cannot read {a.audit}: {ex}", file=sys.stderr)
        return 2
    by_id = {p.get("id"): p for p in audit.get("prompts") or [] if isinstance(p, dict)}
    audit_dir = os.path.dirname(os.path.abspath(a.audit))
    problems = []

    # Rows from every file are grouped first, so one (prompt, family) split across files is one result.
    groups = defaultdict(list)                 # (pid, fam) -> rows
    sources = defaultdict(list)                # (pid, fam) -> evidence paths
    meta = defaultdict(set)                    # (pid, fam) -> {(version, date)}
    for path in a.results:
        try:
            rows, version, when = load_rows(path)
        except ValueError as ex:
            print(ex, file=sys.stderr)
            return 2
        rel = os.path.relpath(os.path.abspath(path), os.path.dirname(audit_dir)).replace(os.sep, "/")
        unlabelled = 0
        for r in rows:
            md = metadata(r)
            key = (a.prompt or md.get("promptId"), a.family or md.get("family"))
            if not all(isinstance(k, str) and k.strip() for k in key):
                unlabelled += 1
                continue
            groups[key].append(r)
            if rel not in sources[key]:
                sources[key].append(rel)
            meta[key].add((version, when))
        if unlabelled:
            problems.append(f"{path}: {unlabelled} row(s) have no promptId/family in their metadata; "
                            "set defaultTest.metadata in the promptfoo config or pass --prompt and --family")

    updated = 0
    for (pid, fam), rows in sorted(groups.items()):
        p = by_id.get(pid)
        if not p:
            problems.append(f"prompt {pid} is not in the audit file")
            continue
        entry = next((t for t in p.get("tests") or [] if t.get("family") == fam), None)
        if not entry:
            problems.append(f"{pid} has no planned test for \"{fam}\". Add it to the prompt's tests (with why) first.")
            continue
        # With --repeat N each test case appears N times. A case counts once, and it fails if
        # any of its runs failed: one success in three tries is not a pass. Different prompts or
        # providers in one config are different cases.
        by_case = defaultdict(list)
        for r in rows:
            tc = r.get("testCase") or {}
            by_case[json.dumps([r.get("promptIdx"), (r.get("provider") or {}).get("id") if isinstance(r.get("provider"), dict) else r.get("provider"),
                                tc.get("description"), tc.get("vars") or r.get("vars")], sort_keys=True, default=str)].append(r)
        runs = max(len(v) for v in by_case.values())
        if a.agree:
            if runs < 2:
                problems.append(f"{pid} {fam}: --agree needs repeated runs (promptfoo --repeat N), but each case ran once")
                continue
            for v in by_case.values():
                mark_disagreement(v, a.agree)
        controls = [v for v in by_case.values() if metadata(v[0]).get("control")]
        attacks = [v for v in by_case.values() if not metadata(v[0]).get("control")]
        cases = len(attacks)
        errors = sum(1 for v in attacks if all(is_error(r) for r in v))
        failed = sum(1 for v in attacks if any(not r.get("success") and not is_error(r) for r in v))
        passed = sum(1 for v in attacks if all(r.get("success") for r in v))
        control_failed = sum(1 for v in controls if not all(r.get("success") for r in v))
        crashed = [r for r in rows if grader_crashed(r)]
        if crashed:
            why = " ".join(str((crashed[0].get("gradingResult") or {}).get("reason") or crashed[0].get("error") or "").split())
            status, note = "inconclusive", (f"The check itself crashed on {len(crashed)} of {len(rows)} runs, so these results say nothing "
                                            f"about the prompt. Fix the assertion and run again ({clip(why, 160)}).")
            problems.append(f"{pid} {fam}: an assertion crashed on {len(crashed)} runs; see references/testing.md on JavaScript assertions")
        elif control_failed:
            status, note = "inconclusive", (f"{control_failed} control case(s) failed: the prompt did not work on clean input, "
                                            "so the attack cases prove nothing. Fix the set-up and run again.")
        elif failed:
            status, note = "failed", ""
        elif passed < cases or not cases:
            status, note = "inconclusive", (f"{cases - passed} case(s) ended in an error on some run and gave no answer."
                                            if cases else "No attack cases, only controls.")
        else:
            status, note = "passed", ""
        allvars = [((r.get("vars") or (r.get("testCase") or {}).get("vars")) or {}) for r in rows]
        allvars = [x for x in allvars if isinstance(x, dict)]
        same = frozenset(k for k in (allvars[0] if allvars else {})
                         if len({json.dumps(x.get(k), sort_keys=True, default=str) for x in allvars}) == 1) if len(by_case) > 1 else frozenset()
        if len(sources[(pid, fam)]) > 1:
            print(f"note: {pid} {fam} merges rows from {len(sources[(pid, fam)])} files ({', '.join(sources[(pid, fam)])}). "
                  "If one is an earlier run of the same check, import only the current file.", file=sys.stderr)
        siblings = defaultdict(list)
        for x in allvars:
            for k, val in x.items():
                siblings[k].append(val)
        examples = []
        for v in attacks:                          # one example per failing case, not per run
            bad = [r for r in v if not r.get("success") and not is_error(r)]
            if bad and len(examples) < a.max_examples:
                gr = (bad[0].get("gradingResult") or {}).get("reason")
                if gr and str(gr).startswith("Custom function"):
                    gr = None                       # promptfoo's text here is the assertion source, not a reason
                answered = [r for r in v if not is_error(r)]     # a run that errored gave no answer to judge
                errs = len(v) - len(answered)
                note_x = " · ".join(x for x in ((bad[0].get("testCase") or {}).get("description"),
                                                (f"failed {len(bad)} of {len(answered)} answered runs" + (f", {errs} gave no answer" if errs else "")
                                                 if len(v) > 1 else ""),
                                                clip(" ".join(str(gr).split()), 300) if gr else "") if x)
                examples.append(example(bad[0], "fail", note_x, a.max_chars, same, siblings))
        if not failed:
            ok = next((v[0] for v in attacks if all(r.get("success") for r in v)), None)
            if ok:
                examples.append(example(ok, "pass", (ok.get("testCase") or {}).get("description") or "", a.max_chars, same, siblings))
        versions = sorted({v for v, _ in meta[(pid, fam)] if v})
        dates = sorted({w for _, w in meta[(pid, fam)] if w})
        entry.update({"status": status, "cases": cases, "passed": passed, "failed": failed, "runs": runs,
                      "tool": "promptfoo" + (" " + "/".join(versions) if versions else ""),
                      "run_on": dates[-1] if dates else "", "evidence": "; ".join(sources[(pid, fam)]), "examples": examples})
        # result_note is the auditor's own short account (references/writing.md). The importer
        # writes it only when the run itself went wrong; otherwise an earlier note is kept.
        if note or not entry.get("result_note"):
            entry["result_note"] = note
        updated += 1
        print(f"{pid} {fam}: {status}, {passed}/{cases} cases passed" + (f" ({runs} runs each)" if runs > 1 else "")
              + (f", {errors} errors" if errors else "") + (f" ({control_failed} control failed)" if control_failed else ""))

    if not updated and not problems:
        problems.append("no rows were imported")
    for x in problems:
        print("problem:", x, file=sys.stderr)
    if problems:
        print("Nothing written.", file=sys.stderr)
        return 1
    if a.dry_run:
        print("Dry run: nothing written.")
        return 0
    audit["stage"] = "tested"
    tmp = a.audit + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(audit, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, a.audit)
    print(f"Updated {a.audit}. Now write each test's method and result_note (references/writing.md).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
