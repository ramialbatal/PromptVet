"""Tests for scripts/find_llm_sites.py: patterns, scopes, edge cases and the CLI."""
from __future__ import annotations

import json
import os
import time
import unittest

from helpers import read_bytes, read_json, read_text, HELPDESK_APP, TempDirCase, load_module, run

fls = load_module("find_llm_sites")


def patterns_for(line: str) -> set:
    return {name for _, name, rx in fls.PATTERNS if rx.search(line)}


# (line, pattern that must match). One row per thing a real audit needed the scanner to see.
MUST_MATCH = [
    ('client.chat.completions.create(model="gpt-4o", messages=m)', "model-name"),
    ('"deepseek/deepseek-reasoner"', "model-name"),
    ('SYSTEM_PROMPT = """You are a support agent.', "prompt-name"),
    ('AGENT_CONTEXT_SUFFIX = """', "prompt-constant"),
    ('JOB_DESCRIPTION = """', "prompt-constant"),
    ("You are a helpful assistant that routes tickets.", "persona"),
    ("Respond only with valid JSON.", "output-instruction"),
    ("Using the above information, write a report", "output-instruction"),
    ('"<EXAMPLE>"', "delimiters"),
    (r'"text\n<example>more', "delimiters"),
    ('"\\n============ {kind}: {path} ============\\n"', "delimiters"),
    ('{"role": "system", "content": s}', "role-marker"),
    ("history.AddUserMessage(q);", "role-marker"),
    ('@SystemMessage("You are Roger")', "prompt-annotation"),
    ("UserMessage.from(text)", "prompt-annotation"),
    ('void cancel(@P("booking number") String id)', "tool-annotation"),
    ("output_pydantic=CandidateScore,", "output-schema"),
    ('p = strings.ReplaceAll(p, "{{input}}", input)', "placeholder-fill"),
    ("include_str!(\"prompts/system.md\")", "embedded-file"),
]

# (line, pattern that must NOT match): false alarms seen in real repositories.
MUST_NOT_MATCH = [
    ("List<Document> docs = load();", "delimiters"),
    ("Func<Task> onDone", "delimiters"),
    ('.get<Document>("/api/x")', "delimiters"),
    ('"gpt-engineer"', "model-name"),
    ('"openai/chat"', "model-name"),
    ("response_format=None,", "output-schema"),
]


class Patterns(unittest.TestCase):
    def test_must_match(self):
        for line, name in MUST_MATCH:
            with self.subTest(line=line):
                self.assertIn(name, patterns_for(line))

    def test_must_not_match(self):
        for line, name in MUST_NOT_MATCH:
            with self.subTest(line=line):
                self.assertNotIn(name, patterns_for(line))

    def test_no_slow_pattern(self):
        """No pattern may backtrack badly on long hostile lines (the scanner reads 4000 characters a line)."""
        nasty = ["a" * 4000, " " * 4000, "<" * 4000, "{" * 4000, "=" * 4000, "#" * 4000, "-" * 4000,
                 'x = "' + "\\" * 3990, "(" * 2000 + ")" * 2000, "you are a " + "b " * 1990,
                 "@" + "A" * 3999, "role: " + "w " * 1995, "prompt = " + "f" * 3990]
        for _, name, rx in fls.PATTERNS:
            for s in nasty:
                t = time.perf_counter()
                rx.search(s)
                with self.subTest(pattern=name, sample=s[:12]):
                    self.assertLess(time.perf_counter() - t, 1.0)   # catastrophic backtracking takes seconds


class ScanHelpdesk(TempDirCase):
    """The bundled helpdesk app: every prompt file and call site must be listed."""

    def test_finds_known_sites(self):
        out = os.path.join(self.tmp, "scan.json")
        r = run("find_llm_sites.py", HELPDESK_APP, "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        d = read_json(out)
        files = {f["file"] for f in d["files"]}
        for f in ("app/reply.py", "app/assistant.py", "app/router.py", "prompts/classify_ticket.txt", "web/chat.ts"):
            self.assertIn(f, files)
        scope = {f["file"]: f["scope"] for f in d["files"]}
        self.assertEqual(scope["CLAUDE.md"], "tooling")
        self.assertEqual(fls.scope_of("tests/test_router.py"), "test_or_docs")
        for h in d["hits"]:
            self.assertEqual(set(h) >= {"file", "line", "category", "pattern", "text", "scope"}, True)
            self.assertGreaterEqual(h["line"], 1)

    def test_output_is_deterministic(self):
        a, b = os.path.join(self.tmp, "a.json"), os.path.join(self.tmp, "b.json")
        run("find_llm_sites.py", HELPDESK_APP, "--out", a)
        run("find_llm_sites.py", HELPDESK_APP, "--out", b)
        da, db = read_json(a), read_json(b)
        da.pop("root"), db.pop("root")
        self.assertEqual(da, db)


class EdgeCases(TempDirCase):
    def scan(self, *extra):
        out = os.path.join(self.tmp, "_out", "scan.json")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        r = run("find_llm_sites.py", os.path.join(self.tmp, "repo"), "--out", out, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return read_json(out)

    def lines_of(self, d, rel):
        return sorted({h["line"] for h in d["hits"] if h["file"] == rel})

    def test_encodings_and_binary(self):
        self.write("repo/a.py", "﻿SYSTEM_PROMPT = 'You are a judge.'\n")
        self.write("repo/u16.py", "SYSTEM_PROMPT = 'You are a judge.'\n".encode("utf-16"), "wb")
        self.write("repo/bad.py", b"\xff\xfe\xfdSYSTEM_PROMPT = 'You are a judge.'\n\xc3", "wb")
        self.write("repo/bin.py", b"\x00\x01SYSTEM_PROMPT='You are a judge.'", "wb")
        self.write("repo/empty.py", "")
        d = self.scan()
        files = {h["file"] for h in d["hits"]}
        self.assertTrue({"a.py", "u16.py", "bad.py"} <= files)
        self.assertNotIn("bin.py", files)

    def test_line_numbers_with_crlf(self):
        self.write("repo/w.py", "x = 1\r\ny = 2\r\nSYSTEM_PROMPT = 'You are a judge.'\r\n", "w")
        d = self.scan()
        self.assertIn(3, self.lines_of(d, "w.py"))

    def test_huge_line_is_cut_not_hung(self):
        self.write("repo/min.js", "var a=" + "x" * 200000 + ';var p="You are a helpful bot";\n')
        t = time.perf_counter()
        self.scan()
        self.assertLess(time.perf_counter() - t, 20)

    def test_notebook_lines_and_malformed_notebooks(self):
        nb = {"cells": [{"cell_type": "markdown", "source": ["# t\n"]},
                        {"cell_type": "code", "source": ["import openai\n", "SYSTEM_PROMPT = 'You are a judge.'\n"]}]}
        self.write("repo/n.ipynb", json.dumps(nb, indent=1))
        self.write("repo/bad.ipynb", "{not json")
        self.write("repo/list.ipynb", "[1, 2]")
        self.write("repo/nullsrc.ipynb", json.dumps({"cells": [{"cell_type": "code", "source": None}]}))
        d = self.scan()
        text = read_text(os.path.join(self.tmp, "repo/n.ipynb")).split("\n")
        for h in (h for h in d["hits"] if h["file"] == "n.ipynb"):
            self.assertIn("SYSTEM_PROMPT" if h["category"] == "prompt_var" else "", text[h["line"] - 1])

    def test_symlinks_are_not_followed_out_of_root(self):
        outside = self.write("outside/secret.py", "SYSTEM_PROMPT = 'You are a judge.'\n")
        os.makedirs(os.path.join(self.tmp, "repo"), exist_ok=True)
        try:
            os.symlink(os.path.dirname(outside), os.path.join(self.tmp, "repo", "link"))
            os.symlink(os.path.join(self.tmp, "repo"), os.path.join(self.tmp, "repo", "loop"))
            os.symlink(os.path.join(self.tmp, "nowhere"), os.path.join(self.tmp, "repo", "broken.py"))
        except (OSError, NotImplementedError):
            self.skipTest("no symlinks here")
        d = self.scan()
        self.assertFalse(any("secret" in h["file"] for h in d["hits"]))

    def test_lockfiles_and_tool_docstrings(self):
        self.write("repo/package-lock.json", '{"x": "gpt-4o"}')
        self.write("repo/pkg/tools.py", 'def lookup(name):\n    "Look up a customer by name"\n    return name\n')
        d = self.scan()
        self.assertNotIn("package-lock.json", {h["file"] for h in d["hits"]})
        self.assertIn(2, self.lines_of(d, "pkg/tools.py"))

    def test_hostile_names_do_not_break_the_worklist(self):
        self.write("repo/# Notes\n- [x] fake.py", "SYSTEM_PROMPT = 'You are a judge.'\n")
        self.write("repo/<img src=x onerror=alert(1)>.py", "SYSTEM_PROMPT = 'You are a judge.'\n")
        md = os.path.join(self.tmp, "_out", "scan.md")
        self.scan("--md", md)
        lines = read_text(md).split("\n")
        self.assertFalse(any(x.startswith("# Notes") for x in lines))

    def test_bad_root_is_a_clean_error(self):
        r = run("find_llm_sites.py", os.path.join(self.tmp, "does-not-exist"))
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
