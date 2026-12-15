#!/usr/bin/env python3
"""Check a prompt-audit.json file and turn it into one self-contained HTML dashboard.

Usage:
    python3 build_dashboard.py prompt-audit/prompt-audit.json            # writes dashboard.html next to it
    python3 build_dashboard.py audit.json --out report.html --md summary.md
    python3 build_dashboard.py audit.json --check                        # validate only
    python3 build_dashboard.py --schema                                  # print the expected shape

The file is the single record of the audit: every prompt, what reaches it, what its
output does, how much it matters, which kinds of check apply and why, and what the tests
found. This script refuses to build if the record is incomplete (a prompt with a kind of
test neither planned nor explicitly skipped), because a silent gap is the thing a
reader of the dashboard cannot see.

All text is escaped on output. Test inputs and outputs are hostile by design and prompts
come from the audited repository; none of it is ever written as raw HTML.

Standard library only. Reads the JSON, writes only the output paths.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # works under python -I too
from _common import InputError, load_json, same_file, write_atomic
from _audit_record import SCHEMA_HELP, validate
from _report_render import all_findings, pl, render, render_fixes, render_md, totals


def main():
    ap = argparse.ArgumentParser(description="Validate prompt-audit.json and build the report, the fix list and an optional summary.")
    ap.add_argument("audit", nargs="?", help="path to prompt-audit.json")
    ap.add_argument("--out", help="HTML path (default: dashboard.html next to the audit file)")
    ap.add_argument("--md", help="also write a short Markdown summary to this path")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--fixes", help="fix list for coding agents (default: fix-list.md next to the dashboard)")
    g.add_argument("--no-fixes", action="store_true", help="do not write the fix list")
    ap.add_argument("--check", action="store_true", help="validate only")
    ap.add_argument("--schema", action="store_true", help="print the expected shape and exit")
    a = ap.parse_args()
    if a.schema:
        print(SCHEMA_HELP)
        return 0
    if not a.audit:
        ap.error("give the path to prompt-audit.json")
    try:
        d = load_json(a.audit)
    except InputError as ex:
        print(ex, file=sys.stderr)
        return 2
    errs, warns = validate(d)
    for w in warns:
        print("warning:", w, file=sys.stderr)
    if errs:
        print(f"\n{len(errs)} problem(s) to fix before the report can be built:", file=sys.stderr)
        for x in errs:
            print("  -", x, file=sys.stderr)
        print("\nRun with --schema to see the expected shape.", file=sys.stderr)
        return 1
    T = totals(d)
    print(f"OK: {pl(T['prompts'], 'prompt')}, {pl(T['tests'], 'check')}, {T['run']} run, "
          f"{T['failed']} found a weakness, {pl(len(all_findings(d)), 'issue')}.")
    if a.check:
        return 0
    out = os.path.abspath(a.out or os.path.join(os.path.dirname(os.path.abspath(a.audit)), "dashboard.html"))
    fixes = None if a.no_fixes else os.path.abspath(a.fixes or os.path.join(os.path.dirname(out), "fix-list.md"))
    targets = [x for x in (out, fixes, a.md and os.path.abspath(a.md)) if x]
    for i, x in enumerate(targets):
        if same_file(x, a.audit) or any(same_file(x, y) for y in targets[:i]):
            print(f"Refusing to write {x}: it is the audit file or another output", file=sys.stderr)
            return 2
    href = None
    if fixes:
        try:
            href = "./" + quote(os.path.relpath(fixes, os.path.dirname(out)).replace(os.sep, "/"))
        except ValueError:          # another drive on Windows
            href = pathlib.Path(fixes).as_uri()
    files = [(out, render(d, href), "Report")]
    if fixes:
        files.append((fixes, render_fixes(d), "Fix list for coding agents"))
    if a.md:
        files.append((os.path.abspath(a.md), render_md(d), "Summary"))
    for path, text, label in files:
        try:
            write_atomic(path, text)
        except (InputError, OSError) as ex:
            print(f"Cannot write {path}: {getattr(ex, 'strerror', None) or ex}", file=sys.stderr)
            return 2
        print(f"{label}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
