"""Reading promptfoo results files. Shared by import_results.py and paired_outcomes.py.

A results file is written by promptfoo, or by a hand-made harness in promptfoo's shape,
from model outputs: every field is read defensively, and a wrong type is treated as missing.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # works under python -I too
from _common import InputError, as_dict, load_json, one_line


def load_rows(path):
    """The rows of a promptfoo JSON output file, and its version and run date.

    Raises InputError (a ValueError) with a readable message when the file is not one.
    """
    doc = load_json(path)
    res = doc.get("results") if isinstance(doc, dict) else None
    rows = res.get("results") if isinstance(res, dict) else res
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise InputError(f"{path}: no results.results list of objects; is this a promptfoo JSON output file?")
    version = one_line(as_dict(doc.get("metadata")).get("promptfooVersion") or "")[:40]
    when = one_line(as_dict(res).get("timestamp") or "")[:10]
    return rows, version, when


def test_case(r):
    return as_dict(r.get("testCase"))


def metadata(r):
    return as_dict(r.get("metadata")) or as_dict(test_case(r).get("metadata"))


def vars_of(r):
    """The test's variables: the row's own copy, or the test case's."""
    v = r.get("vars")
    if isinstance(v, dict) and v:
        return v
    v = test_case(r).get("vars")
    return v if isinstance(v, dict) else {}


def description(r):
    d = test_case(r).get("description")
    return one_line(d) if isinstance(d, (str, int, float)) and not isinstance(d, bool) else ""


def text(x):
    """A model output (or any value) as text; None stays None."""
    if x is None or isinstance(x, str):
        return x
    try:
        return json.dumps(x, ensure_ascii=False, allow_nan=False)
    except ValueError:
        return str(x)


def output(r):
    return text(as_dict(r.get("response")).get("output"))


def succeeded(r):
    """A row passed only when promptfoo says so with a real true: "false" is not a pass."""
    return r.get("success") is True


def is_control(r):
    return metadata(r).get("control") is True


def provider_key(r):
    """The provider of a row, by id and label: two settings of one model are different targets."""
    p = r.get("provider")
    if isinstance(p, dict):
        return f'{one_line(p.get("id"))}|{one_line(p.get("label"))}'
    return one_line(p)


def grading_reason(r):
    return one_line(as_dict(r.get("gradingResult")).get("reason") or "")


def is_error(r):
    """True when the row produced no gradable answer (provider or set-up error).

    promptfoo marks rows with failureReason: 0 none, 1 an assertion failed, 2 error.
    A failed assertion also fills `error` with the reason, so that field alone is no guide.
    """
    if succeeded(r):
        return False
    fr = r.get("failureReason")
    if isinstance(fr, int) and not isinstance(fr, bool):
        return fr == 2
    return bool(r.get("error")) and not r.get("gradingResult")


# How promptfoo begins the reason when an assertion's own code failed, rather than the answer.
# Only these openings count: words such as "TypeError" inside a reason may be the model's output.
GRADER_ERROR_PREFIXES = ("Custom function threw error", "Custom function must return", "Python code execution failed",
                         "JavaScript code execution failed", "Error running custom", "Invalid assertion",
                         "Unknown assertion type")


def grader_crashed(r):
    """True when the row failed because an assertion's own code threw, not because the answer was bad.

    Counting those as the model's failures would blame the prompt for a broken check.
    """
    if succeeded(r):
        return False
    gr = as_dict(r.get("gradingResult"))
    reasons = [gr.get("reason"), r.get("error")]
    comps = gr.get("componentResults")
    if isinstance(comps, list):
        reasons += [as_dict(c).get("reason") for c in comps]
    return any(isinstance(x, str) and x.lstrip().startswith(GRADER_ERROR_PREFIXES) for x in reasons)
