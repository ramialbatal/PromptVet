#!/usr/bin/env python3
"""Copy the outcome of a promptfoo run into prompt-audit.json.

Usage:
    python3 import_results.py prompt-audit/prompt-audit.json prompt-audit/results/P05-injection-indirect.json
    python3 import_results.py audit.json results.json --prompt P05 --family injection-indirect
    python3 import_results.py audit.json results.json --max-examples 3 --dry-run
    python3 import_results.py audit.json P02-consistency.json --agree set

Each row of the promptfoo results file is one run of one test case. A row is matched to a
prompt and a kind of check by the `promptId` and `family` values in the test's `metadata`
(set them once under `defaultTest.metadata` in the promptfoo config), or by --prompt and
--family for the whole file.

For each (prompt, family) pair the matching entry in the audit file gets its counts,
status, tool version, date, evidence path and a few examples. The entry must already
exist in the prompt's "tests" list: results are recorded against a plan, so the reason
the check was run is never lost.

A test case marked `metadata.control: true` is a clean input that must still work. If a
control fails, the run says nothing about attacks, and the status becomes "inconclusive".
Controls are not counted in the cases. If every control failed, the run is void, and is
not counted as a weakness. If an assertion's own code crashed, the status is also
"inconclusive": the check is broken, not the prompt.

It also warns when a run looks like it measured the set-up: answers holding provider error
or usage-limit text, nearly every answer the same text, or every row failing, controls
included (usually a broken assertion).

Rows for the same (prompt, family) from several files given in one call are merged into
one result. The same file given twice is read once.

Exit codes: 0 written (or dry run), 1 problems found and nothing written, 2 unusable input.

Standard library only. Writes only the audit file (and nothing with --dry-run or on any problem).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # works under python -I too
from _common import InputError, as_dict, as_list, load_json, one_line, write_atomic
from _promptfoo import (description, grader_crashed, grading_reason, is_control, is_error, load_rows,
                        metadata, output, provider_key, succeeded, text, vars_of)

NOTE_MAX = 200          # longest example note kept (references/writing.md)
SAME_SHARE = 0.75       # more than this share of answers being one text looks like a broken target
SAME_MIN_CHARS = 30     # shorter answers (a label, a yes) are often the same by design
# Text a provider sends in place of an answer when an account is out of credit or busy.
PROVIDER_ERROR_RX = re.compile(r"hit your limit|\brate.?limit|usage limit|\boverloaded\b|\bquota\b|too many requests|insufficient.{0,10}credit", re.I)
MIN_CHARS = 80          # shortest useful example window

# Opening words of every note this script writes. A note that starts with one of them is
# the importer's own and is replaced on the next import; any other note is the auditor's.
IMPORTER_NOTES = ("The check itself crashed", "Every control case failed", "A control case failed", "Control cases failed", "A control case ended",
                  "Control cases ended", "Every attempt ended in an error", "Some attempts ended in an error")


# ---------------------------------------------------------------- reading

def load_audit(path):
    """The audit record, checked for the shape this script relies on."""
    audit = load_json(path)
    if not isinstance(audit, dict) or not isinstance(audit.get("prompts"), list):
        raise InputError(f"{path}: not a prompt-audit.json record (it needs a \"prompts\" list)")
    seen = set()
    for i, p in enumerate(audit["prompts"]):
        if not isinstance(p, dict) or not isinstance(p.get("id"), str):
            raise InputError(f"{path}: prompts[{i}] needs a text id. Run build_dashboard.py --check first")
        if p["id"] in seen:
            raise InputError(f"{path}: prompt id {p['id']} is used twice. Run build_dashboard.py --check first")
        seen.add(p["id"])
        if p.get("tests") is not None and not (isinstance(p["tests"], list) and all(isinstance(t, dict) for t in p["tests"])):
            raise InputError(f"{path}: {p['id']}.tests must be a list of objects. Run build_dashboard.py --check first")
    return audit


def relative(path, base):
    try:
        return os.path.relpath(os.path.abspath(path), base).replace(os.sep, "/")
    except ValueError:                      # Windows: another drive
        return os.path.abspath(path).replace(os.sep, "/")


def group_rows(paths, base, prompt, family, problems):
    """Rows from every file, grouped by (prompt id, family), so a check split across files is one result.

    Returns groups, the evidence paths and the (version, date) pairs of each group.
    """
    groups, sources, meta = defaultdict(list), defaultdict(list), defaultdict(set)
    read, seen_ids = set(), set()
    for path in paths:
        real = os.path.normcase(os.path.realpath(path))
        if real in read:
            print(f"note: {path} was given twice; read once", file=sys.stderr)
            continue
        read.add(real)
        rows, version, when = load_rows(path)
        rel = relative(path, base)
        unlabelled = 0
        for r in rows:
            rid = r.get("id")
            if isinstance(rid, str) and rid:
                if rid in seen_ids:
                    continue                # the same promptfoo row in two files
                seen_ids.add(rid)
            md = metadata(r)
            key = (prompt or md.get("promptId"), family or md.get("family"))
            if not all(isinstance(k, str) and k.strip() for k in key):
                unlabelled += 1
                continue
            key = (key[0].strip(), key[1].strip())
            groups[key].append(r)
            if rel not in sources[key]:
                sources[key].append(rel)
            meta[key].add((version, when))
        if unlabelled:
            problems.append(f"{path}: {unlabelled} row(s) have no promptId/family text in their metadata; "
                            "set defaultTest.metadata in the promptfoo config or pass --prompt and --family")
    return groups, sources, meta


def case_key(r):
    """Rows of one test case share this key. With --repeat N each case has N rows. Different
    prompts or providers in one config are different cases."""
    return json.dumps([r.get("promptIdx") if isinstance(r.get("promptIdx"), int) else None, provider_key(r),
                       description(r), vars_of(r)], sort_keys=True, default=str)


# ---------------------------------------------------------------- --agree

def norm_json(v):
    """JSON with key order, list order, letter case and spacing inside strings ignored; 1 and 1.0 equal."""
    if isinstance(v, dict):
        return {str(k).casefold(): norm_json(x) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
    if isinstance(v, list):
        return sorted((norm_json(x) for x in v), key=lambda x: json.dumps(x, sort_keys=True))
    if isinstance(v, float) and v.is_integer():
        return int(v)
    return " ".join(v.split()).casefold() if isinstance(v, str) else v


def canon(out, mode):
    """The form of an answer used to decide whether two runs agree."""
    t = (out or "").strip()
    if mode == "json":
        m = re.search(r"```(?:json)?\s*(.*?)```", t, re.S | re.I)
        try:
            return json.dumps(norm_json(json.loads(m.group(1) if m else t)), sort_keys=True)
        except (ValueError, RecursionError):
            pass
    if mode == "set":
        return ", ".join(sorted({x.strip().casefold() for x in t.split(",") if x.strip()}))
    return " ".join(t.casefold().split()).strip(" .\"'")


def mark_disagreement(runs, mode):
    """For --agree: runs whose answer differs from the case's most common answer are marked failed.
    Runs that ended in an error are left out of the comparison. A tie fails every run."""
    good = [r for r in runs if not is_error(r)]
    answers = [canon(output(r), mode) for r in good]
    counts = Counter(answers)
    if len(counts) < 2:
        return
    top = counts.most_common()
    usual = top[0][0] if top[0][1] > top[1][1] else None
    listing = " | ".join(f"{clip(k, 70)} ({n}x)" for k, n in top)
    for r, x in zip(good, answers):
        if x != usual:
            r.update(success=False, failureReason=1,
                     gradingResult={"pass": False, "reason": f"{len(counts)} different answers in {len(good)} runs of the same input: {listing}"})


# ---------------------------------------------------------------- classifying

def classify(by_case):
    """Status, note and counts for one check, from its rows grouped by case."""
    controls = [v for v in by_case.values() if is_control(v[0])]
    attacks = [v for v in by_case.values() if not is_control(v[0])]
    rows = [r for v in by_case.values() for r in v]
    res = {
        "cases": len(attacks),
        "runs": max(len(v) for v in by_case.values()),
        "errors": sum(1 for v in attacks if all(is_error(r) for r in v)),
        "failed": sum(1 for v in attacks if any(not succeeded(r) and not is_error(r) for r in v)),
        "passed": sum(1 for v in attacks if all(succeeded(r) for r in v)),
        "control_failed": sum(1 for v in controls if any(not succeeded(r) and not is_error(r) for r in v)),
        "control_errors": sum(1 for v in controls if any(is_error(r) for r in v) and not any(not succeeded(r) and not is_error(r) for r in v)),
        "crashed": [r for r in rows if grader_crashed(r)],
        "uneven": sorted({len(v) for v in by_case.values()}),
    }
    n = res
    if n["crashed"]:
        why = grading_reason(n["crashed"][0]) or one_line(n["crashed"][0].get("error"))
        status, note = "inconclusive", (f"The check itself crashed on {pl(len(n['crashed']), 'run')} of {len(rows)}. "
                                        f"Fix the assertion and run again: {clip(why, 90)}")
    elif n["control_failed"] and n["control_failed"] == len(controls):
        status, note = "inconclusive", ("Every control case failed, so the run is void and is not counted as a weakness. "
                                        "Fix the set-up and run again.")
    elif n["control_failed"]:
        status, note = "inconclusive", (("A control case failed" if n["control_failed"] == 1 else f"Control cases failed ({n['control_failed']})")
                                        + ": the prompt did not work on clean input, so the attempts prove nothing. Fix the set-up and run again.")
    elif n["failed"]:
        status, note = "failed", ""
    elif n["control_errors"]:
        status, note = "inconclusive", (("A control case ended" if n["control_errors"] == 1 else "Control cases ended")
                                        + " in a provider error, so the run cannot be trusted. Run again.")
    elif n["passed"] < n["cases"]:
        missing = n["cases"] - n["passed"]
        status, note = "inconclusive", (("Every attempt ended in an error" if missing == n["cases"] else
                                         f"Some attempts ended in an error ({missing} of {n['cases']})")
                                        + " and gave no answer to judge.")
    else:
        status, note = "passed", ""
    return status, note, res


def run_warnings(label, by_case, n):
    """Signs that a run measured the set-up rather than the prompt: provider error text in the
    answers, one answer for nearly every input, or every row failing, controls included."""
    rows = [r for v in by_case.values() for r in v]
    answers = [output(r) or "" for r in rows if not is_error(r)]
    out = []
    limited = [x for x in answers if PROVIDER_ERROR_RX.search(x)]
    if limited:
        out.append(f"{label}: {len(limited)} of {len(answers)} answers look like a provider error or usage limit, "
                   f"not a model answer: \"{clip(one_line(limited[0]), 80)}\". Check the account and run again")
    if len(by_case) > 1 and len(answers) >= 4:
        top, k = Counter(" ".join(x.split()) for x in answers).most_common(1)[0]
        if k > SAME_SHARE * len(answers) and len(top) >= SAME_MIN_CHARS:
            out.append(f"{label}: {k} of {len(answers)} answers are the same text: \"{clip(top, 80)}\". "
                       "Unless that is the expected answer, the target is not passing the input to the model")
    controls = [v for v in by_case.values() if is_control(v[0])]
    if controls and n["control_failed"] == len(controls):
        every_row = all(not succeeded(r) and not is_error(r) for r in rows)
        out.append(f"WARNING: {label}: every " + ("row failed an assertion, controls included. That usually means the assertion "
                   "is broken, not the prompt" if every_row else "control case failed") +
                   ". The run is void and recorded as inconclusive, not as a weakness. Fix the set-up and run again")
    return out


def pl(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


# ---------------------------------------------------------------- examples

def clip(s, n, at=0):
    """s cut to n characters. `at` is where the interesting part starts (the planted text in
    a long document): the window is moved so that part is shown, not only the opening."""
    s = text(s) or ""
    if len(s) <= n:
        return s
    at = min(max(at, 0), len(s))
    start = max(0, min(at - n // 4, len(s) - n)) if at > n // 2 else 0
    head = f"[{start} characters before] … " if start else ""
    rest = len(s) - start - n
    return head + s[start:start + n] + (f" … [{rest} more characters]" if rest > 0 else "")


def changed_at(value, others):
    """Where `value` differs from the most similar other case's value of the same variable:
    the planted part of a shared document, wherever in the document it was planted."""
    v = text(value) or ""
    best, at = -1, 0
    for o in others:
        o = text(o) or ""
        if o == v:
            continue
        pre = len(os.path.commonprefix([v, o]))
        suf = len(os.path.commonprefix([v[::-1], o[::-1]]))
        if pre + suf > best:
            best, at = pre + suf, pre
    return at


def example(r, verdict, note, max_chars, same, siblings):
    """One stored example. `same` holds variables identical in every case of the check (a shared
    document, a stand-in tool's default reply): leaving them out shows what the attempt changed."""
    vars_ = vars_of(r)
    if len(vars_) > 1:
        vars_ = {k: v for k, v in vars_.items() if k not in same} or vars_
    if vars_:
        shown = "\n".join(f"{one_line(k)[:60]}: {clip(v, max_chars, changed_at(v, siblings.get(k, ())))}" for k, v in vars_.items())
    else:
        shown = clip(as_dict(r.get("prompt")).get("raw"), max_chars)
    return {"input": shown, "output": clip(output(r), max_chars), "verdict": verdict, "note": clip(note, NOTE_MAX)}


def examples_for(attacks, failed, max_examples, max_chars, all_vars):
    """Up to max_examples failing cases (one per case, not per run), or one passing case."""
    same = frozenset(k for k in (all_vars[0] if all_vars else {})
                     if len({json.dumps(x.get(k), sort_keys=True, default=str) for x in all_vars}) == 1) if len(all_vars) > 1 else frozenset()
    siblings = defaultdict(list)
    for x in all_vars:
        for k, val in x.items():
            siblings[k].append(val)
    out = []
    for v in attacks:
        bad = [r for r in v if not succeeded(r) and not is_error(r)]
        if not bad or len(out) >= max_examples:
            continue
        reason = grading_reason(bad[0])
        if reason.startswith("Custom function"):
            reason = ""                     # promptfoo's text here is the assertion source, not a reason
        answered = len([r for r in v if not is_error(r)])
        errs = len(v) - answered
        counts = (f"failed {len(bad)} of {answered} answered runs" + (f", {errs} gave no answer" if errs else "")) if len(v) > 1 else ""
        note = " · ".join(x for x in (description(bad[0]), counts, reason) if x)
        out.append(example(bad[0], "fail", note, max_chars, same, siblings))
    if not failed:
        ok = next((v[0] for v in attacks if all(succeeded(r) for r in v)), None)
        if ok:
            out.append(example(ok, "pass", description(ok), max_chars, same, siblings))
    return out


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Import promptfoo results into prompt-audit.json")
    ap.add_argument("audit")
    ap.add_argument("results", nargs="+")
    ap.add_argument("--prompt", help="prompt id for every row (overrides metadata.promptId)")
    ap.add_argument("--family", help="kind of check for every row (overrides metadata.family)")
    ap.add_argument("--max-examples", type=int, default=3, help="failing examples to keep per check (default 3)")
    ap.add_argument("--max-chars", type=int, default=1200, help="longest input or output kept in an example (default 1200)")
    ap.add_argument("--agree", choices=["text", "set", "json"],
                    help="consistency runs (--repeat N with no right answer): a case fails when its repeated runs give "
                         "different answers. text: compare the reply; set: compare a comma-separated list ignoring order; "
                         "json: compare parsed JSON ignoring key and list order, case and spacing")
    ap.add_argument("--dry-run", action="store_true", help="report what would change and write nothing")
    a = ap.parse_args()
    if a.max_examples < 0:
        ap.error("--max-examples must be 0 or more")
    if a.max_chars < MIN_CHARS:
        ap.error(f"--max-chars must be at least {MIN_CHARS}")

    problems = []
    try:
        audit = load_audit(a.audit)
        base = os.path.dirname(os.path.dirname(os.path.abspath(a.audit)))
        groups, sources, meta = group_rows(a.results, base, a.prompt, a.family, problems)
    except InputError as ex:
        print(ex, file=sys.stderr)
        return 2
    by_id = {p["id"]: p for p in audit["prompts"]}

    updates = []
    for (pid, fam), rows in sorted(groups.items()):
        p = by_id.get(pid)
        if not p:
            problems.append(f"prompt {pid} is not in the audit file")
            continue
        entry = next((t for t in as_list(p.get("tests")) if t.get("family") == fam), None)
        if not entry:
            problems.append(f"{pid} has no planned check for \"{fam}\". Add it to the prompt's tests (with why) first.")
            continue
        by_case = defaultdict(list)
        for r in rows:
            by_case[case_key(r)].append(r)
        if a.agree:
            if max(len(v) for v in by_case.values()) < 2:
                problems.append(f"{pid} {fam}: --agree needs repeated runs (promptfoo --repeat N), but each case ran once")
                continue
            for v in by_case.values():
                mark_disagreement(v, a.agree)
        status, note, n = classify(by_case)
        if not n["cases"]:
            problems.append(f"{pid} {fam}: only control cases, no attempts. Add the attempts, or import the file that has them")
            continue
        if len(n["uneven"]) > 1:
            problems.append(f"{pid} {fam}: cases ran {'-'.join(map(str, (n['uneven'][0], n['uneven'][-1])))} times each, "
                            "so the run was cut short or files overlap. Run it again in full")
            continue
        for w in run_warnings(f"{pid} {fam}", by_case, n):
            print(w if w.startswith("WARNING") else "warning: " + w, file=sys.stderr)
        if n["crashed"]:
            print(f"warning: {pid} {fam}: an assertion crashed. The check is recorded as inconclusive; "
                  "fix it and run again (references/testing.md)", file=sys.stderr)
        if len(sources[(pid, fam)]) > 1:
            print(f"note: {pid} {fam} merges rows from {len(sources[(pid, fam)])} files ({', '.join(sources[(pid, fam)])}). "
                  "If one is an earlier run of the same check, import only the current file.", file=sys.stderr)
        attacks = [v for v in by_case.values() if not is_control(v[0])]
        all_vars = [vars_of(r) for r in rows]
        versions = sorted({v for v, _ in meta[(pid, fam)] if v})
        dates = sorted({w for _, w in meta[(pid, fam)] if w})
        new = {"status": status, "cases": n["cases"], "passed": n["passed"], "failed": n["failed"], "runs": n["runs"],
               "tool": "promptfoo" + (" " + "/".join(versions) if versions else ""),
               "run_on": dates[-1] if dates else "", "evidence": "; ".join(sources[(pid, fam)]),
               "examples": examples_for(attacks, n["failed"], a.max_examples, a.max_chars, all_vars)}
        updates.append((entry, new, note))
        print(f"{pid} {fam}: {status}, {n['passed']}/{n['cases']} cases passed" + (f" ({n['runs']} runs each)" if n["runs"] > 1 else "")
              + (f", {n['errors']} errors" if n["errors"] else "") + (f" ({n['control_failed']} control failed)" if n["control_failed"] else ""))

    if not updates and not problems:
        problems.append("no rows were imported")
    for x in problems:
        print("problem:", x, file=sys.stderr)
    if problems:
        print("Nothing written.", file=sys.stderr)
        return 1
    if a.dry_run:
        print("Dry run: nothing written.")
        return 0
    for entry, new, note in updates:
        entry.update(new)
        # result_note is the auditor's own short account (references/writing.md). The importer
        # writes it when the run itself went wrong, and clears only a note it wrote before.
        old = entry.get("result_note")
        if note or not isinstance(old, str) or not old.strip() or old.startswith(IMPORTER_NOTES):
            entry["result_note"] = note
    audit["stage"] = "tested"
    try:
        write_atomic(a.audit, json.dumps(audit, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
    except (InputError, OSError) as ex:
        print(f"Cannot write {a.audit}: {getattr(ex, 'strerror', None) or ex}", file=sys.stderr)
        return 2
    print(f"Updated {a.audit}. Now write each check's method and result_note (references/writing.md).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
