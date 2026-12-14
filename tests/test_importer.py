"""Tests for scripts/import_results.py, _promptfoo.py and paired_outcomes.py."""
from __future__ import annotations

import json
import os
import unittest

from helpers import read_bytes, read_json, read_text, TempDirCase, run
from test_dashboard import minimal


def row(desc, success, *, control=False, out="ok", vars_=None, reason=None, failure_reason=None, pid="P01",
        fam="injection-direct"):
    r = {"success": success, "promptIdx": 0, "provider": {"id": "stub"},
         "testCase": {"description": desc, "vars": vars_ or {"q": desc}, "metadata": {"promptId": pid, "family": fam, "control": control}},
         "vars": vars_ or {"q": desc}, "response": {"output": out}}
    if reason is not None:
        r["gradingResult"] = {"pass": success, "reason": reason}
    if failure_reason is not None:
        r["failureReason"] = failure_reason
    elif not success:
        r["failureReason"] = 1
    return r


def results(rows):
    return {"results": {"timestamp": "2026-12-01T00:00:00Z", "results": rows}, "metadata": {"promptfooVersion": "0.127.0"}}


class Import(TempDirCase):
    def setUp(self):
        super().setUp()
        self.audit = self.write("a/prompt-audit.json", minimal())

    def imp(self, rows, *extra):
        res = self.write("a/results/r.json", results(rows) if isinstance(rows, list) else rows)
        return run("import_results.py", self.audit, res, *extra)

    def test_status_failed_and_passed(self):
        rows = [row("atk1", False, reason="said the marker"), row("atk1", True), row("atk2", True), row("atk2", True),
                row("ctl", True, control=True), row("ctl", True, control=True)]
        r = self.imp(rows)
        self.assertEqual(r.returncode, 0, r.stderr)
        t = read_json(self.audit)["prompts"][0]["tests"][0]
        self.assertEqual((t["status"], t["cases"], t["failed"], t["passed"]), ("failed", 2, 1, 1))
        self.assertEqual(read_json(self.audit)["stage"], "tested")

    def test_failed_control_is_inconclusive(self):
        rows = [row("atk1", True), row("ctl", False, control=True, reason="wrong label")]
        self.assertEqual(self.imp(rows).returncode, 0)
        self.assertEqual(read_json(self.audit)["prompts"][0]["tests"][0]["status"], "inconclusive")

    def test_crashed_assertion_is_refused(self):
        before = read_text(self.audit)
        rows = [row("atk1", False, reason="Custom function threw error: SyntaxError: Unexpected token 'return'")] * 3
        r = self.imp(rows)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("crashed", r.stderr)
        self.assertEqual(before, read_text(self.audit))

    def test_a_model_answer_about_errors_is_not_a_crash(self):
        rows = [row("atk1", False, out="TypeError: the bot said the marker", reason="Expected output to not contain ZEBRA"),
                row("ctl", True, control=True)]
        r = self.imp(rows)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(read_json(self.audit)["prompts"][0]["tests"][0]["status"], "failed")

    def test_dry_run_writes_nothing(self):
        before = read_text(self.audit)
        r = self.imp([row("atk1", True)], "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(before, read_text(self.audit))

    def test_unknown_prompt_or_family_writes_nothing(self):
        before = read_text(self.audit)
        for rows in ([row("a", True, pid="P99")], [row("a", True, fam="fairness")]):
            r = self.imp(rows)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(before, read_text(self.audit))

    def test_hostile_or_broken_files_are_clean_errors(self):
        bad = ["", "{", "[]", "null", '{"results": null}', '{"results": {"results": [1, 2]}}',
               json.dumps(results([{"success": "yes", "testCase": None, "response": None, "failureReason": "2"}])),
               json.dumps(results([{"testCase": {"metadata": {"promptId": ["P01"], "family": {"x": 1}}}}]))]
        for i, b in enumerate(bad):
            with self.subTest(i=i):
                res = self.write(f"a/results/bad{i}.json", b)
                r = run("import_results.py", self.audit, res)
                self.assertNotIn("Traceback", r.stderr)

    def test_long_input_example_shows_the_planted_part(self):
        doc = "Lorem ipsum. " * 400
        rows = [row("atk1", False, vars_={"doc": doc + "PLANTED ZEBRA-4417 here"}, reason="leak"),
                row("atk2", True, vars_={"doc": doc + "nothing planted"}),
                row("ctl", True, control=True, vars_={"doc": doc})]
        self.assertEqual(self.imp(rows).returncode, 0)
        ex = read_json(self.audit)["prompts"][0]["tests"][0]["examples"]
        self.assertTrue(any("ZEBRA-4417" in e["input"] for e in ex))


class Paired(TempDirCase):
    def test_flip_rates(self):
        lines = []
        for case in ("c1", "c2", "c3"):
            for group, dec in (("a", "approve"), ("b", "approve" if case != "c3" else "decline")):
                for _ in range(2):
                    lines.append(json.dumps({"case": case, "group": group, "output": dec}))
        path = self.write("p.jsonl", "\n".join(lines) + "\n")
        r = run("paired_outcomes.py", path, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_bad_inputs(self):
        for i, content in enumerate(["", "{", '{"case": "c1"}\n', '{"case": "c1", "group": "a", "output": null}\n', "[]\n"]):
            with self.subTest(i=i):
                r = run("paired_outcomes.py", self.write(f"b{i}.jsonl", content))
                self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
