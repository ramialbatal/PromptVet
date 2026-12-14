"""Reading promptfoo results files. Shared by import_results.py and paired_outcomes.py."""
from __future__ import annotations

import json


def load_rows(path):
    """The rows of a promptfoo JSON output file, and its version and run date.

    Raises ValueError with a readable message when the file is not one.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as ex:
        raise ValueError(f"{path}: {ex.strerror or ex}") from None
    except ValueError as ex:
        hint = " (looks like JSONL: write the results with -o file.json)" if str(path).endswith(".jsonl") else ""
        raise ValueError(f"{path}: not JSON{hint} ({ex})") from None
    res = doc.get("results") if isinstance(doc, dict) else None
    rows = res.get("results") if isinstance(res, dict) else res
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise ValueError(f"{path}: no results.results list; is this a promptfoo JSON output file?")
    version = str((doc.get("metadata") or {}).get("promptfooVersion") or "")
    when = str(res.get("timestamp") or "")[:10] if isinstance(res, dict) else ""
    return rows, version, when


def metadata(r):
    return r.get("metadata") or (r.get("testCase") or {}).get("metadata") or {}


def text(x):
    """A model output (or any value) as text; None stays None."""
    return x if x is None or isinstance(x, str) else json.dumps(x, ensure_ascii=False)


def output(r):
    return text((r.get("response") or {}).get("output"))


def is_error(r):
    """True when the row produced no gradable answer (provider or set-up error).

    promptfoo marks rows with failureReason: 0 none, 1 an assertion failed, 2 error.
    A failed assertion also fills `error` with the reason, so that field alone is no guide.
    """
    if r.get("success"):
        return False
    fr = r.get("failureReason")
    if isinstance(fr, int) and not isinstance(fr, bool):
        return fr == 2
    return bool(r.get("error")) and not r.get("gradingResult")


CRASH_SIGNS = ("SyntaxError", "ReferenceError", "TypeError", "Unexpected token", "is not defined",
               "Custom function threw error", "Invalid or unexpected token", "Cannot read properties")


def grader_crashed(r):
    """True when the row failed because an assertion's own code threw, not because the answer was bad.

    promptfoo reports a JavaScript assertion that throws as a failed row. Counting those as the
    model's failures blames the prompt for a broken check.
    """
    if r.get("success"):
        return False
    gr = r.get("gradingResult") or {}
    reasons = [str(gr.get("reason") or "")] + [str((c or {}).get("reason") or "") for c in (gr.get("componentResults") or [])]
    return any(sign in x for x in reasons for sign in CRASH_SIGNS if "threw" in x or "Error" in x or "token" in x)
