"""Shared helpers for the PromptVet tests. Standard library only."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "promptvet")
SCRIPTS = os.path.join(SKILL, "scripts")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
HELPDESK_APP = os.path.join(SKILL, "evals", "audit-helpdesk-app", "files", "helpdesk")
HELPDESK_AUDIT = os.path.join(FIXTURES, "helpdesk-audit.json")


def uopen(path, mode="r"):
    """open() that reads and writes text as UTF-8 on every platform (Windows defaults differ)."""
    return open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"}))


def read_text(path) -> str:
    with uopen(path) as fh:
        return fh.read()


def read_bytes(path) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def read_json(path):
    with uopen(path) as fh:
        return json.load(fh)


def run(script: str, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    """Run a skill script the way the skill does: isolated mode, no site or cwd imports."""
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, "-I", os.path.join(SCRIPTS, script), *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=env)


def load_module(name: str):
    """Import a skill script as a module, for unit tests of its functions."""
    import importlib.util
    if SCRIPTS not in sys.path:
        sys.path.insert(0, SCRIPTS)
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TempDirCase(unittest.TestCase):
    """A test case with a fresh temporary folder in self.tmp."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def write(self, rel: str, content, mode: str = "w") -> str:
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(content, (dict, list)):
            content = json.dumps(content)
        with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8", "newline": ""})) as fh:
            fh.write(content)
        return path
