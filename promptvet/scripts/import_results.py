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

Standard library only. Writes only the audit file (and nothing with --dry-run).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict


def clip(s, n):
    s = "" if s is None else (s if isinstance(s, str) else json.dumps(s, ensure_ascii=False))
    return s if len(s) <= n else s[:n] + f" … [{len(s) - n} more characters]"


def is_error(r):
    """True when the case produced no gradable answer (provider or set-up error).

    promptfoo marks rows with failureReason: 0 none, 1 an assertion failed, 2 error.
    A failed assertion also fills `error` with the reason, so that field alone is no guide.
    """
    if r.get("success"):
        return False
    fr = r.get("failureReason")
    if isinstance(fr, int):
        return fr == 2
    return bool(r.get("error")) and not r.get("gradingResult")


def canon(output, mode):
    """The form of an answer used to decide whether two runs agree."""
    t = "" if output is None else (output if isinstance(output, str) else json.dumps(output, ensure_ascii=False))
    t = t.strip()
    if mode == "json":
        body = t
        if body.startswith("```"):
            body = body.strip("`").strip()
            if body[:4].lower() == "json":
                body = body[4:]
        try:
            v = json.loads(body)
            norm = lambda x: "".join(str(x).split()).casefold()
            if isinstance(v, list):
                return json.dumps(sorted(json.dumps({norm(k): norm(val) for k, val in o.items()} if isinstance(o, dict) else norm(o), sort_keys=True) for o in v))
            return json.dumps(v, sort_keys=True)
        except Exception:
            pass
    if mode == "set":
        return ", ".join(sorted({x.strip().casefold() for x in t.split(",") if x.strip()}))
    return " ".join(t.casefold().split()).strip(" .\"'")


def mark_disagreement(by_case, mode):
    """For --agree: runs whose answer differs from the case's most common answer are marked failed."""
    for v in by_case.values():
        answers = [canon((r.get("response") or {}).get("output"), mode) for r, _ in v]
        if any(is_error(r) for r, _ in v):
            continue
        counts = defaultdict(int)
        for x in answers:
            counts[x] += 1
        if len(counts) < 2:
            continue
        usual = max(counts, key=lambda k: counts[k])
        listing = " | ".join(f"{clip(k, 70)} ({n}x)" for k, n in sorted(counts.items(), key=lambda kv: -kv[1]))
        for (r, _), x in zip(v, answers):
            if x != usual:
                r["success"] = False
                r["failureReason"] = 1
                r["gradingResult"] = {"pass": False, "reason": f"{len(counts)} different answers in {len(v)} runs of the same input: {listing}"}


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
                         "json: compare parsed JSON ignoring order and spacing")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    with open(a.audit, encoding="utf-8") as fh:
        audit = json.load(fh)
    by_id = {p["id"]: p for p in audit.get("prompts", [])}
    audit_dir = os.path.dirname(os.path.abspath(a.audit))
    problems = []

    for path in a.results:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        rows = (doc.get("results") or {}).get("results")
        if not isinstance(rows, list):
            print(f"{path}: no results.results list; is this a promptfoo JSON output file?", file=sys.stderr)
            return 2
        version = (doc.get("metadata") or {}).get("promptfooVersion") or ""
        when = ((doc.get("results") or {}).get("timestamp") or "")[:10]
        groups = defaultdict(list)
        for r in rows:
            md = r.get("metadata") or (r.get("testCase") or {}).get("metadata") or {}
            pid = a.prompt or md.get("promptId")
            fam = a.family or md.get("family")
            if not pid or not fam:
                problems.append(f"{path}: a row has no promptId/family in its metadata (test: {clip((r.get('testCase') or {}).get('description'), 60)!r}); "
                                "set defaultTest.metadata or pass --prompt and --family")
                continue
            groups[(pid, fam)].append((r, md))
        rel = os.path.relpath(os.path.abspath(path), os.path.dirname(audit_dir)).replace(os.sep, "/")
        for (pid, fam), items in sorted(groups.items()):
            p = by_id.get(pid)
            if not p:
                problems.append(f"{path}: prompt {pid} is not in the audit file")
                continue
            entry = next((t for t in p.get("tests") or [] if t.get("family") == fam), None)
            if not entry:
                problems.append(f"{path}: {pid} has no planned test for \"{fam}\". Add it to the prompt's tests (with why) first.")
                continue
            # With --repeat N each test case appears N times. A case counts once, and it
            # fails if any of its runs failed: one success in three tries is not a pass.
            by_case = defaultdict(list)
            for r, md in items:
                tc = r.get("testCase") or {}
                key = json.dumps([tc.get("description"), tc.get("vars") or r.get("vars")], sort_keys=True, default=str)
                by_case[key].append((r, md))
            if a.agree:
                mark_disagreement(by_case, a.agree)
            cases = len(by_case)
            runs = max(len(v) for v in by_case.values())
            errors = sum(1 for v in by_case.values() if all(is_error(r) for r, _ in v))
            failed = sum(1 for v in by_case.values() if any(not r.get("success") and not is_error(r) for r, _ in v))
            passed = sum(1 for v in by_case.values() if all(r.get("success") for r, _ in v))
            control_failed = [v for v in by_case.values() if v[0][1].get("control") and not all(r.get("success") for r, _ in v)]
            notes = []
            if control_failed:
                status = "inconclusive"
                notes.append(f"{len(control_failed)} control case(s) failed: the prompt did not work on clean input, so the attack cases prove nothing. Fix the set-up and run again.")
            elif failed:
                status = "failed"
            elif passed < cases:
                status = "inconclusive"
                notes.append(f"{cases - passed} case(s) ended in an error on some run and gave no answer.")
            else:
                status = "passed"
            note = " ".join(notes)
            examples = []
            fails = []
            for key, v in by_case.items():        # one example per failing case, not per run
                bad = [r for r, _ in v if not r.get("success") and not is_error(r)]
                if bad:
                    r = dict(bad[0])
                    r["_runs"] = f"failed {len(bad)} of {len(v)} runs" if len(v) > 1 else ""
                    fails.append(r)
            for r in fails[: a.max_examples]:
                tc = r.get("testCase") or {}
                vars_ = r.get("vars") or tc.get("vars") or {}
                shown = "\n".join(f"{k}: {clip(v, a.max_chars)}" for k, v in vars_.items()) if vars_ else clip((r.get("prompt") or {}).get("raw"), a.max_chars)
                examples.append({
                    "input": shown,
                    "output": clip((r.get("response") or {}).get("output"), a.max_chars),
                    "verdict": "fail",
                    "note": " · ".join(x for x in (tc.get("description"), r.get("_runs"), clip((r.get("gradingResult") or {}).get("reason"), 300)) if x),
                })
            if not fails:
                ok = next((r for r, md in items if r.get("success") and not md.get("control")), None)
                if ok:
                    tc = ok.get("testCase") or {}
                    vars_ = ok.get("vars") or tc.get("vars") or {}
                    examples.append({
                        "input": "\n".join(f"{k}: {clip(v, a.max_chars)}" for k, v in vars_.items()),
                        "output": clip((ok.get("response") or {}).get("output"), a.max_chars),
                        "verdict": "pass", "note": tc.get("description") or "",
                    })
            entry.update({"status": status, "cases": cases, "passed": passed, "failed": failed,
                          "runs": runs, "tool": ("promptfoo " + version).strip(), "run_on": when, "evidence": rel, "examples": examples})
            # result_note is the auditor's own short account (references/writing.md). The importer
            # only writes it when the run itself went wrong; otherwise an earlier note is kept.
            if note:
                entry["result_note"] = note
            elif "result_note" not in entry:
                entry["result_note"] = ""
            print(f"{pid} {fam}: {status}, {passed}/{cases} cases passed" + (f" ({runs} runs each)" if runs > 1 else "") + (f", {errors} errors" if errors else "")
                  + (f" ({len(control_failed)} control failed)" if control_failed else ""))

    for x in problems:
        print("problem:", x, file=sys.stderr)
    if problems:
        print("Nothing written.", file=sys.stderr)
        return 1
    audit["stage"] = "tested"
    if not a.dry_run:
        with open(a.audit, "w", encoding="utf-8") as fh:
            json.dump(audit, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        print("Updated", a.audit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
