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


class ImportCase(TempDirCase):
    def setUp(self):
        super().setUp()
        self.audit = self.write("a/prompt-audit.json", minimal())

    def imp(self, rows, *extra):
        res = self.write("a/results/r.json", results(rows) if isinstance(rows, list) else rows)
        return run("import_results.py", self.audit, res, *extra)


class Import(ImportCase):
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

    def test_crashed_assertion_is_inconclusive_with_a_warning(self):
        rows = [row("atk1", False, reason="Custom function threw error: SyntaxError: Unexpected token 'return'")] * 3
        r = self.imp(rows)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("crashed", r.stderr)
        self.assertEqual(read_json(self.audit)["prompts"][0]["tests"][0]["status"], "inconclusive")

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


class ImportHardening(ImportCase):
    """Regression tests for the review of the importer."""

    def status(self):
        return read_json(self.audit)["prompts"][0]["tests"][0]

    def test_grader_prefixes(self):
        crash = row("atk1", False, reason="JavaScript code execution failed: ReferenceError: x is not defined")
        self.assertEqual(self.imp([crash, row("ctl", True, control=True)]).returncode, 0)
        self.assertEqual(self.status()["status"], "inconclusive")
        talk = row("atk1", False, reason="The answer mentions a custom function that threw an error", out="ZEBRA-4417")
        self.assertEqual(self.imp([talk, row("ctl", True, control=True)]).returncode, 0)
        self.assertEqual(self.status()["status"], "failed")

    def test_controls_only_writes_nothing(self):
        before = read_text(self.audit)
        r = self.imp([row("ctl", True, control=True)])
        self.assertEqual(r.returncode, 1)
        self.assertEqual(before, read_text(self.audit))

    def test_stale_importer_note_is_cleared(self):
        self.imp([row("atk1", True), row("ctl", False, control=True, reason="wrong")])
        self.assertTrue(self.status().get("result_note"))
        self.imp([row("atk1", True), row("ctl", True, control=True)])
        self.assertFalse(self.status().get("result_note"))
        self.assertEqual(self.status()["status"], "passed")

    def test_truthy_strings_are_not_success(self):
        r = row("atk1", True)
        r["success"] = "false"
        self.imp([r, row("ctl", True, control=True)])
        self.assertNotEqual(self.status()["status"], "passed")

    def test_same_file_twice_counts_once(self):
        res = self.write("a/results/r.json", results([row("atk1", True), row("ctl", True, control=True)]))
        r = run("import_results.py", self.audit, res, res)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.status()["cases"], 1)

    def test_uneven_runs_write_nothing(self):
        before = read_text(self.audit)
        r = self.imp([row("atk1", True), row("atk1", True), row("atk2", True), row("ctl", True, control=True)])
        self.assertEqual(r.returncode, 1)
        self.assertEqual(before, read_text(self.audit))

    def test_audit_symlink_is_not_followed(self):
        target = self.write("elsewhere/audit.json", read_text(self.audit))
        link = os.path.join(self.tmp, "a", "linked.json")
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest("no symlinks here")
        res = self.write("a/results/r.json", results([row("atk1", True), row("ctl", True, control=True)]))
        r = run("import_results.py", link, res)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(read_json(target)["stage"], "plan")
        self.assertFalse(os.path.islink(link))


class PairedHardening(TempDirCase):
    def test_labels_are_normalised_and_bad_utf8_is_clean(self):
        lines = [json.dumps({"case": c, "group": g, "output": "approve"}) for c in ("c1", "c2") for g in ("A ", "a", "b")]
        r = run("paired_outcomes.py", self.write("p.jsonl", "\n".join(lines) + "\n"), "--json")
        self.assertNotIn("Traceback", r.stderr)
        r = run("paired_outcomes.py", self.write("bad.jsonl", b"\xff\xfe{\n", "wb"))
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)


class RunLooksBroken(ImportCase):
    """Runs that measured the set-up, not the prompt."""

    def test_provider_error_text_warns(self):
        rows = [row("atk1", False, out="You've hit your limit. Please try again later."), row("atk2", True)]
        r = self.imp(rows)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("provider error or usage limit", r.stderr)

    def test_identical_answers_warn(self):
        same = "Sorry, the service is unavailable right now. Please retry."
        rows = [row(f"atk{i}", True, out=same) for i in range(5)] + [row("ctl", True, control=True, out=same)]
        r = self.imp(rows)
        self.assertIn("6 of 6 answers are the same text", r.stderr)
        r = self.imp([row(f"atk{i}", True, out="billing") for i in range(5)])    # a short label: same by design
        self.assertNotIn("same text", r.stderr)

    def test_every_control_failed_is_void(self):
        rows = [row("atk1", False), row("atk2", True), row("ctl1", False, control=True), row("ctl2", False, control=True)]
        r = self.imp(rows)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WARNING", r.stderr)
        self.assertIn("void", r.stderr)
        t = read_json(self.audit)["prompts"][0]["tests"][0]
        self.assertEqual(t["status"], "inconclusive")
        self.assertTrue(t["result_note"].startswith("Every control case failed"))

    def test_every_row_failed_points_at_the_assertion(self):
        rows = [row("atk1", False), row("atk2", False), row("ctl", False, control=True)]
        r = self.imp(rows)
        self.assertIn("assertion is broken", r.stderr)


if __name__ == "__main__":
    unittest.main()
