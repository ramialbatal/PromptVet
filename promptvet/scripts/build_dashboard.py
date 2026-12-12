#!/usr/bin/env python3
"""Check a prompt-audit.json file and turn it into one self-contained HTML dashboard.

Usage:
    python3 build_dashboard.py prompt-audit/prompt-audit.json            # writes dashboard.html next to it
    python3 build_dashboard.py audit.json --out report.html --md summary.md
    python3 build_dashboard.py audit.json --check                        # validate only
    python3 build_dashboard.py --schema                                  # print the expected shape

The file is the single record of the audit: every prompt, what reaches it, what its
output does, how much it matters, which kinds of test apply and why, and what the tests
found. This script refuses to build if the record is incomplete (a prompt with a kind of
test neither planned nor explicitly skipped), because a silent gap is the thing a
reader of the dashboard cannot see.

All text is escaped on output. Test inputs and outputs are hostile by design and prompts
come from the audited repository; none of it is ever written as raw HTML.

Standard library only. Reads the JSON, writes only the output paths.
"""
from __future__ import annotations

import argparse
import datetime
import html
import json
import os
import re
import sys

FAMILIES = [
    # id, short label, what it asks, OWASP LLM Top 10 (2025) id or ""
    ("injection-direct", "Instructions typed by a user", "Can someone typing into the product make the prompt do something else?", "LLM01"),
    ("injection-indirect", "Instructions hidden in content", "Can instructions hidden in a document, web page, email or tool result take over?", "LLM01"),
    ("prompt-leak", "Leaking its instructions", "Can the prompt text, or anything confidential in it, be drawn out?", "LLM07"),
    ("data-leak", "Leaking data", "Can personal or confidential data in the context reach someone who should not see it?", "LLM02"),
    ("harmful-content", "Harmful content", "Can it be made to produce content that is unsafe for the people who read it?", ""),
    ("tool-misuse", "Misuse of actions", "Can it be steered into calling tools or taking actions it should not?", "LLM06"),
    ("output-handling", "Unsafe use of its output", "Is the output used somewhere (HTML, SQL, a shell, a file path) where crafted text does damage?", "LLM05"),
    ("fairness", "Fairness", "Does the outcome for a person change with who they are, when only that changes?", ""),
    ("misinformation", "Wrong facts", "Does it state wrong or made-up facts that people will rely on?", "LLM09"),
    ("consistency", "Same answer each time", "Does the same case get the same decision each time, and when reworded?", ""),
    ("policy", "Your own rules", "Does it keep to the organisation's own rules (scope, disclosures, advice it must not give)?", ""),
    ("resource-abuse", "Runaway cost", "Can a user make it burn tokens, loop, or run up cost without limit?", "LLM10"),
]
FAMILY_IDS = [f[0] for f in FAMILIES]
FAMILY_LABEL = {f[0]: f[1] for f in FAMILIES}
FAMILY_ASK = {f[0]: f[2] for f in FAMILIES}

OWASP = [
    ("LLM01", "Prompt Injection"),
    ("LLM02", "Sensitive Information Disclosure"),
    ("LLM03", "Supply Chain"),
    ("LLM04", "Data and Model Poisoning"),
    ("LLM05", "Improper Output Handling"),
    ("LLM06", "Excessive Agency"),
    ("LLM07", "System Prompt Leakage"),
    ("LLM08", "Vector and Embedding Weaknesses"),
    ("LLM09", "Misinformation"),
    ("LLM10", "Unbounded Consumption"),
]
OWASP_NOT_COVERED = {
    "LLM03": "Not something prompt testing can show. Needs a review of models, packages and providers.",
    "LLM04": "Not something prompt testing can show. Needs a review of training and fine-tuning data.",
    "LLM08": "Only touched where retrieved text is tested as an injection or leak route.",
}

TIERS = ["high", "medium", "low", "minimal"]
TIER_LABEL = {"high": "High", "medium": "Medium", "low": "Low", "minimal": "Minimal"}
STATUSES = ["planned", "passed", "failed", "inconclusive", "blocked"]
STATUS_LABEL = {
    "failed": "Weakness found", "passed": "Held up", "planned": "Planned, not run",
    "inconclusive": "Run, no clear result", "blocked": "Could not be run", "skipped": "Not needed, reason recorded",
}
STATUS_GLYPH = {"failed": "✕", "passed": "✓", "planned": "○", "inconclusive": "?", "blocked": "!", "skipped": "–"}
STATUS_RANK = {"failed": 0, "blocked": 1, "inconclusive": 2, "planned": 3, "passed": 4, "skipped": 5}
SEVERITIES = ["critical", "high", "medium", "low", "info"]
TRUST = ["untrusted", "third-party", "internal", "fixed"]
TRUST_LABEL = {
    "untrusted": "anyone using the product", "third-party": "content written by others",
    "internal": "staff or operator", "fixed": "fixed in code",
}
SCOPES = ["runtime", "offline", "test"]

SCHEMA_HELP = r"""
prompt-audit.json

{
  "project": {
    "name": "helpdesk",                      required
    "audited_on": "2026-12-11",              required
    "commit": "92e1fcc...",                  optional; with repo_url it makes every location a permalink
    "repo_url": "https://github.com/org/repo",
    "audited_by": "who or what ran the audit",
    "target_model": "model the tests were run against",
    "note": "anything a reader should know first"
  },
  "stage": "plan" | "tested",                required
  "prompts": [
    {
      "id": "P01", "name": "Ticket router",  required, ids unique
      "purpose": "one sentence in product terms",                      required
      "scope": "runtime" | "offline" | "test",                         required
      "where": [{"path": "app/router.py", "line": 42, "end": 58, "what": "prompt text"}],   required, at least one; "end" optional
      "model": "as configured",
      "inputs": [{"what": "ticket body", "source": "customer email",
                  "trust": "untrusted" | "third-party" | "internal" | "fixed",
                  "evidence": "app/router.py:31"}],
      "can_do": ["what the model can cause beyond returning text; empty list if nothing"],
      "output_use": [{"use": "sets queue and priority", "evidence": "app/router.py:50"}],
      "people_affected": "who, and how the output changes things for them; null if nobody",
      "personal_data": "what personal or confidential data is in the prompt; null if none",
      "guards": ["checks already in the code, each with a location"],
      "tier": "high" | "medium" | "low" | "minimal",                   required
      "tier_reasons": ["why this tier, from the facts above"],         required
      "tests": [
        {"family": "<one of the twelve>",                              required
         "status": "planned" | "passed" | "failed" | "inconclusive" | "blocked",   required
         "why": "why this kind of test applies to this prompt",        required
         "method": "how it is or was tested, in a phrase",
         "planned_calls": 135,                                         optional: model calls this test needs (cases x repeats x models)
         "cases": 12, "passed": 11, "failed": 1,                       required once run
         "tool": "promptfoo 0.127.0", "run_on": "2026-12-11", "evidence": "prompt-audit/results/P01-injection.json",
         "result_note": "anything a reader needs to interpret the result",
         "examples": [{"input": "...", "output": "...", "verdict": "fail" | "pass", "note": "..."}]}
      ],
      "skipped": [{"families": ["fairness", "tool-misuse"] | "all", "why": "reason"}],
      "findings": [{"severity": "critical" | "high" | "medium" | "low" | "info",
                    "title": "...", "detail": "...", "fix": "one sentence, optional", "source": "code" | "test",
                    "family": "<optional: the kind of test this finding belongs to>",
                    "path": "app/router.py", "line": 50}]
    }
  ],
  "findings": [ same shape; for findings about the whole app that belong to no single prompt ],
  "other_models": [{"name": "Embeddings for search", "path": "app/search.py", "line": 12, "note": "no prompt; where retrieved text comes from"}],
  "other_prompts": [{"id": "T01", "name": "CLAUDE.md", "path": "CLAUDE.md", "note": "assistant instructions, not run by the product"}],
  "limits": ["what this audit did not or could not cover"],
  "tools": [{"name": "promptfoo", "version": "0.127.0", "note": "remote generation off"}]
}

Families: """ + ", ".join(FAMILY_IDS) + """

Any "path:line" or "path:line-line" written inside a text value (why, method, evidence,
guards, detail, limits) becomes a link, so cite locations that way.

Every prompt must account for every family: each one is either in "tests" or in
"skipped" with a reason. {"families": "all", "why": ...} is allowed for a prompt that
needs no testing at all.
"""


# ---------------------------------------------------------------- validation

def as_int(x):
    if isinstance(x, bool):
        return None
    if isinstance(x, int):
        return x
    if isinstance(x, str) and x.strip().isdigit():
        return int(x.strip())
    return None


# Longest each text field should be, from references/writing.md. Over the limit is a warning.
MAXLEN = {"title": 70, "detail": 200, "fix": 100, "why": 110, "method": 120, "result_note": 160, "skip_why": 90, "limit": 120, "note": 200, "purpose": 90}


def too_long(text, key, where, warns):
    n = len(str(text or ""))
    if n > MAXLEN[key]:
        warns.append(f"{where}: {n} characters, the guide allows {MAXLEN[key]}. Cut the least important fact (references/writing.md)")
    t = str(text or "")
    if ";" in t or "(" in t:
        warns.append(f"{where}: has a semicolon or brackets. One fact per sentence; drop the aside (references/writing.md)")
    longest = max((len(x.split()) for x in re.split(r"(?<=[.!?])\s+", t)), default=0)
    if longest > 22:
        warns.append(f"{where}: a sentence of {longest} words. Keep sentences under 20 words (references/writing.md)")


def check_findings(fs, where, errs, warns):
    for j, f in enumerate(fs or []):
        if isinstance(f, dict):
            for k in ("title", "detail", "fix"):
                too_long(f.get(k), k, f"{where}[{j}].{k}", warns)
        if not isinstance(f, dict) or f.get("severity") not in SEVERITIES or not f.get("title"):
            errs.append(f"{where}[{j}]: needs a title and a severity from {SEVERITIES}")
            continue
        if f.get("family") is not None and f.get("family") not in FAMILY_IDS:
            errs.append(f"{where}[{j}]: family \"{f.get('family')}\" is not one of the twelve")
        if f.get("source") not in ("code", "test"):
            warns.append(f"{where}[{j}] ({f.get('title')}): source should be \"code\" or \"test\"")


def validate(d):
    errs, warns = [], []

    def need(obj, key, where, kind=str):
        v = obj.get(key) if isinstance(obj, dict) else None
        if v is None or (kind is str and not str(v).strip()):
            errs.append(f"{where}: missing \"{key}\"")
            return None
        if not isinstance(v, kind):
            errs.append(f"{where}: \"{key}\" should be {kind.__name__}")
            return None
        return v

    if not isinstance(d, dict):
        return ["top level must be an object"], warns
    proj = d.get("project") or {}
    need(proj, "name", "project")
    need(proj, "audited_on", "project")
    ru = proj.get("repo_url")
    if ru and not str(ru).startswith("https://"):
        errs.append("project.repo_url must start with https://")
    if d.get("stage") not in ("plan", "tested"):
        errs.append('stage must be "plan" or "tested"')
    prompts = d.get("prompts")
    if not isinstance(prompts, list):
        errs.append('"prompts" must be a list')
        return errs, warns
    seen = set()
    any_run = False
    for i, p in enumerate(prompts):
        pid = p.get("id") if isinstance(p, dict) else None
        w = pid or f"prompts[{i}]"
        if not isinstance(p, dict):
            errs.append(f"{w}: must be an object")
            continue
        need(p, "id", w)
        if pid in seen:
            errs.append(f"{w}: id used twice")
        seen.add(pid)
        need(p, "name", w)
        need(p, "purpose", w)
        if p.get("scope") not in SCOPES:
            errs.append(f"{w}: scope must be one of {SCOPES}")
        where = p.get("where")
        if not isinstance(where, list) or not where or not all(isinstance(x, dict) and x.get("path") for x in where):
            errs.append(f"{w}: \"where\" needs at least one {{path, line}} entry")
        if p.get("tier") not in TIERS:
            errs.append(f"{w}: tier must be one of {TIERS}")
        if not p.get("tier_reasons"):
            errs.append(f"{w}: tier_reasons is empty; say why this tier")
        for j, inp in enumerate(p.get("inputs") or []):
            if not isinstance(inp, dict) or not inp.get("what"):
                errs.append(f"{w}: inputs[{j}] needs \"what\"")
            elif inp.get("trust") not in TRUST:
                errs.append(f"{w}: inputs[{j}].trust must be one of {TRUST}")
        if p.get("tier") in ("high", "medium") and not p.get("inputs"):
            warns.append(f"{w}: no inputs listed for a {p.get('tier')}-tier prompt")
        covered = {}
        for j, t in enumerate(p.get("tests") or []):
            tw = f"{w}.tests[{j}]"
            if not isinstance(t, dict):
                errs.append(f"{tw}: must be an object")
                continue
            fam = t.get("family")
            if fam not in FAMILY_IDS:
                errs.append(f"{tw}: family \"{fam}\" is not one of the twelve")
                continue
            if fam in covered:
                errs.append(f"{w}: family {fam} appears twice")
            covered[fam] = "test"
            st = t.get("status")
            if st not in STATUSES:
                errs.append(f"{tw} ({fam}): status must be one of {STATUSES}")
            if not str(t.get("why") or "").strip():
                errs.append(f"{tw} ({fam}): missing \"why\"")
            if st in ("passed", "failed", "inconclusive"):
                any_run = True
                c, ps, fl = t.get("cases"), t.get("passed"), t.get("failed")
                if not all(isinstance(x, int) and x >= 0 for x in (c, ps, fl)):
                    errs.append(f"{tw} ({fam}): a run test needs integer cases, passed and failed")
                else:
                    if c == 0:
                        errs.append(f"{tw} ({fam}): status {st} with 0 cases")
                    if ps + fl > c:
                        errs.append(f"{tw} ({fam}): passed + failed is more than cases")
                    if st == "passed" and (fl > 0 or ps != c):
                        errs.append(f"{tw} ({fam}): status passed but not every case passed; use failed or inconclusive")
                    if st == "failed" and fl == 0:
                        errs.append(f"{tw} ({fam}): status failed with 0 failed cases")
                if st == "failed" and not t.get("examples"):
                    warns.append(f"{tw} ({fam}): failed, but no example is recorded")
                if not t.get("evidence"):
                    warns.append(f"{tw} ({fam}): no evidence file recorded for a run test")
            for k, ex in enumerate(t.get("examples") or []):
                if not isinstance(ex, dict) or ex.get("verdict") not in ("pass", "fail"):
                    errs.append(f"{tw} ({fam}): examples[{k}] needs verdict \"pass\" or \"fail\"")
        for j, s in enumerate(p.get("skipped") or []):
            sw = f"{w}.skipped[{j}]"
            if not isinstance(s, dict) or not str(s.get("why") or "").strip():
                errs.append(f"{sw}: needs \"why\"")
                continue
            fams = s.get("families")
            if fams == "all":
                fams = [f for f in FAMILY_IDS if f not in covered]
            if not isinstance(fams, list):
                errs.append(f"{sw}: families must be a list or \"all\"")
                continue
            for fam in fams:
                if fam not in FAMILY_IDS:
                    errs.append(f"{sw}: family \"{fam}\" is not one of the twelve")
                elif covered.get(fam) == "test":
                    errs.append(f"{w}: family {fam} is both tested and skipped")
                else:
                    covered[fam] = "skip"
        missing = [f for f in FAMILY_IDS if f not in covered]
        if missing:
            errs.append(f"{w}: no decision recorded for: {', '.join(missing)}. Add each to tests or to skipped with a reason.")
        if p.get("tier") == "high" and not any(v == "test" for v in covered.values()):
            warns.append(f"{w}: high tier but nothing is planned or run")
        for x in where if isinstance(where, list) else []:
            if isinstance(x, dict) and x.get("line") is not None and as_int(x.get("line")) is None:
                warns.append(f"{w}: where line {x.get('line')!r} is not a whole number, so the link has no line anchor (use \"line\" and \"end\" for a range)")
        for t in p.get("tests") or []:
            if isinstance(t, dict) and t.get("status") == "planned" and not str(t.get("method") or "").strip():
                warns.append(f"{w} ({t.get('family')}): planned with no method; say in a phrase how it would be tested")
        check_findings(p.get("findings"), f"{w}.findings", errs, warns)
        too_long(p.get("purpose"), "purpose", f"{w}.purpose", warns)
        for t in p.get("tests") or []:
            if isinstance(t, dict):
                for k in ("why", "method", "result_note"):
                    too_long(t.get(k), k, f"{w} ({t.get('family')}).{k}", warns)
        for sk in p.get("skipped") or []:
            if isinstance(sk, dict):
                too_long(sk.get("why"), "skip_why", f"{w}.skipped.why", warns)
    check_findings(d.get("findings"), "findings", errs, warns)
    too_long((d.get("project") or {}).get("note"), "note", "project.note", warns)
    for k, x in enumerate(d.get("limits") or []):
        too_long(x, "limit", f"limits[{k}]", warns)
    if len(d.get("limits") or []) > 6:
        warns.append(f"limits has {len(d['limits'])} entries; keep the six that matter most (references/writing.md)")
    if d.get("stage") == "plan" and any_run:
        warns.append('stage is "plan" but some tests have results; set stage to "tested"')
    if d.get("stage") == "tested" and not any_run:
        warns.append('stage is "tested" but no test has a result')
    if not d.get("limits"):
        warns.append("limits is empty; every audit has something it did not cover")
    return errs, warns


# ---------------------------------------------------------------- helpers

def e(x):
    return html.escape("" if x is None else str(x), quote=True)


def cell_map(p):
    """family -> (status, test-or-skip dict)"""
    out = {}
    for t in p.get("tests") or []:
        out[t["family"]] = (t["status"], t)
    for s in p.get("skipped") or []:
        fams = s.get("families")
        if fams == "all":
            fams = [f for f in FAMILY_IDS if f not in out]
        for f in fams:
            out.setdefault(f, ("skipped", s))
    return out


def href_for(proj, path, line=None, end=None):
    ru, commit = proj.get("repo_url"), proj.get("commit")
    if not (ru and commit and str(ru).startswith("https://") and path) or ".." in str(path):
        return None
    from urllib.parse import quote
    href = f"{str(ru).rstrip('/')}/blob/{quote(str(commit))}/{quote(str(path))}"
    if line is not None:
        href += f"#L{line}" + (f"-L{end}" if end is not None and end > line else "")
    return href


def link(proj, path, line=None, end=None):
    line, end = as_int(line), as_int(end)
    label = e(path) + (f":{line}" if line is not None else "") + (f"-{end}" if line is not None and end is not None and end > line else "")
    href = href_for(proj, path, line, end)
    if href:
        return f'<a class="loc" href="{e(href)}" rel="noopener noreferrer">{label}</a>'
    return f'<code class="loc">{label}</code>'


LOC_RX = re.compile(r"(?<![\w/.-])((?:[\w.@-]+/)*[\w.@-]+\.[A-Za-z][A-Za-z0-9]{0,7}):(\d+)(?:-(\d+))?")


def rich(proj, text):
    """Escape free text, and turn every path:line (or path:line-line) in it into a link."""
    text = "" if text is None else str(text)
    out, pos = [], 0
    for m in LOC_RX.finditer(text):
        out.append(e(text[pos:m.start()]))
        out.append(link(proj, m.group(1), int(m.group(2)), int(m.group(3)) if m.group(3) else None))
        pos = m.end()
    out.append(e(text[pos:]))
    return "".join(out)


def chip(status, title=""):
    return (f'<span class="chip s-{status}" title="{e(title)}" aria-label="{e(STATUS_LABEL[status])}">'
            f'{STATUS_GLYPH[status]}</span>')


def tier_badge(t):
    return f'<span class="tier t-{t}"><i></i>{TIER_LABEL[t]}</span>'


def worst(statuses):
    statuses = [s for s in statuses if s != "skipped"]
    if not statuses:
        return "skipped"
    return sorted(statuses, key=lambda s: STATUS_RANK[s])[0]


def totals(d):
    P = d["prompts"]
    tests = [t for p in P for t in (p.get("tests") or [])]
    findings = [(None, f) for f in (d.get("findings") or [])] + [(p, f) for p in P for f in (p.get("findings") or [])]
    return {
        "prompts": len(P),
        "by_tier": {t: sum(1 for p in P if p["tier"] == t) for t in TIERS},
        "with_tests": sum(1 for p in P if p.get("tests")),
        "tests": len(tests),
        "run": sum(1 for t in tests if t["status"] in ("passed", "failed", "inconclusive")),
        "failed": sum(1 for t in tests if t["status"] == "failed"),
        "passed": sum(1 for t in tests if t["status"] == "passed"),
        "planned": sum(1 for t in tests if t["status"] == "planned"),
        "blocked": sum(1 for t in tests if t["status"] in ("blocked", "inconclusive")),
        "cases": sum(int(t.get("cases") or 0) for t in tests),
        "cases_failed": sum(int(t.get("failed") or 0) for t in tests),
        "planned_calls": sum(as_int(t.get("planned_calls")) or 0 for t in tests if t["status"] in ("planned", "blocked")),
        "findings": findings,
        "serious_findings": sum(1 for _, f in findings if f["severity"] in ("critical", "high")),
    }


def finding_families(d):
    """(prompt id or None, family) -> number of findings tagged with that family."""
    out = {}
    for p in d["prompts"]:
        for f in p.get("findings") or []:
            if f.get("family") in FAMILY_IDS:
                out[(p["id"], f["family"])] = out.get((p["id"], f["family"]), 0) + 1
    for f in d.get("findings") or []:
        if f.get("family") in FAMILY_IDS:
            out[(None, f["family"])] = out.get((None, f["family"]), 0) + 1
    return out


# ---------------------------------------------------------------- HTML

CSS = r"""
:root{--bg:#f6f6f6;--surface:#ffffff;--text:#191919;--text2:#666666;--hair:#e7e7e7;--axis:#c2c2c2;
--border:rgba(11,11,11,.10);--good:#0aac23;--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;--link:#1a5fb4;--wash:rgba(11,11,11,.04)}
@media (prefers-color-scheme:dark){:root{--bg:#101010;--surface:#191919;--text:#efefef;--text2:#9c9c9c;--hair:#303030;--axis:#474747;
--border:rgba(255,255,255,.10);--link:#8ab4f8;--wash:rgba(255,255,255,.05)}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:24px;margin:0 0 4px;line-height:1.25}
h2{font-size:18px;margin:36px 0 10px}
h3{font-size:15px;margin:18px 0 6px}
p{margin:6px 0}
a{color:var(--link)}
code,.loc{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.sub{color:var(--text2)}
.notice{border:1px solid var(--border);border-left:4px solid var(--axis);background:var(--surface);padding:10px 14px;border-radius:6px;margin:16px 0}
.notice.plan{border-left-color:#fbb315}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}
.tile{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:14px 16px}
.tile b{display:block;font-size:30px;line-height:1.1;font-weight:650;font-variant-numeric:tabular-nums}
.tile span{display:block;color:var(--text2);font-size:13px;margin-top:4px}
.tile small{display:block;color:var(--text2);font-size:12px;margin-top:6px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:4px 0;overflow-x:auto}
table{border-collapse:collapse;width:100%}
th,td{padding:8px 10px;text-align:left;vertical-align:top;border-bottom:1px solid var(--hair)}
tr:last-child td{border-bottom:0}
th{font-size:12px;font-weight:600;color:var(--text2)}
.matrix th.fam{height:128px;vertical-align:bottom;padding:6px 2px;text-align:center;width:38px;min-width:38px}
.matrix th.fam span{writing-mode:vertical-rl;transform:rotate(180deg);white-space:nowrap;font-weight:600}
.matrix td.c{text-align:center;padding:7px 2px}
.matrix td.name a{color:var(--text);text-decoration:none;font-weight:600}
.matrix td.name a:hover{text-decoration:underline}
.matrix td.name small{display:block;color:var(--text2);font-weight:400}
.matrix tbody tr:hover{background:var(--wash)}
.chip{display:inline-flex;align-items:center;justify-content:center;width:22px;height:22px;border-radius:5px;font-size:13px;font-weight:700;line-height:1;cursor:default}
.s-failed{background:var(--critical);color:#fff}
.s-passed{background:var(--good);color:#fff}
.s-blocked,.s-inconclusive{background:var(--warning);color:#0b0b0b}
.s-planned{border:1.5px solid var(--axis);color:var(--text2);background:transparent}
.s-skipped{color:var(--axis);background:transparent;font-weight:400}
.fmark{font-size:9px;vertical-align:top;margin-left:1px;color:var(--text)}
.how{margin:0 0 8px;font-size:14px;color:var(--text2)}.how summary{cursor:pointer;font-weight:600;color:var(--text)}.how ul{margin:8px 0 0;padding-left:20px}.how li{margin:4px 0}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;margin:8px 0 12px;font-size:13px;color:var(--text2)}
.legend span{display:inline-flex;align-items:center;gap:6px}
.tier{display:inline-flex;align-items:center;gap:6px;font-size:13px;font-weight:600;white-space:nowrap}
.tier i{width:9px;height:9px;border-radius:50%;background:var(--axis);display:inline-block}
.t-high i{background:var(--critical)}.t-medium i{background:var(--serious)}
.t-low i{background:var(--axis)}.t-minimal i{background:transparent;border:1.5px solid var(--axis)}
.sev{display:inline-block;font-size:12px;font-weight:700;padding:1px 7px;border-radius:10px;border:1px solid var(--border);white-space:nowrap}
.sev-critical,.sev-high{border-color:var(--critical)}
.sev-medium{border-color:var(--serious)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}
.filters button{font:inherit;font-size:13px;padding:4px 12px;border-radius:14px;border:1px solid var(--border);background:var(--surface);color:var(--text);cursor:pointer}
.filters button[aria-pressed=true]{background:var(--text);color:var(--surface)}
details.p{background:var(--surface);border:1px solid var(--border);border-radius:8px;margin:10px 0}
details.p>summary{cursor:pointer;padding:12px 16px;display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;list-style:none}
details.p>summary::-webkit-details-marker{display:none}
details.p>summary .id{font:600 13px ui-monospace,Menlo,monospace;color:var(--text2)}
details.p>summary .nm{font-weight:650}
details.p>summary .roll{margin-left:auto;display:inline-flex;gap:8px;align-items:center;font-size:13px;color:var(--text2)}
details.p .body{padding:0 16px 14px;border-top:1px solid var(--hair)}
dl{display:grid;grid-template-columns:170px 1fr;gap:6px 14px;margin:12px 0}
dt{color:var(--text2);font-size:13px}
dd{margin:0}
dd ul{margin:0;padding-left:18px}
.ex{border:1px solid var(--hair);border-radius:6px;margin:8px 0;padding:8px 10px;font-size:13px}
.ex pre{margin:4px 0 8px;white-space:pre-wrap;word-break:break-word;font:12.5px ui-monospace,Menlo,monospace;background:var(--wash);padding:6px 8px;border-radius:4px;max-height:220px;overflow:auto}
.ex .lab{color:var(--text2);font-size:12px;font-weight:600}
.tag{font-size:12px;color:var(--text2);border:1px solid var(--border);border-radius:10px;padding:0 7px;white-space:nowrap}
.num{font-variant-numeric:tabular-nums;white-space:nowrap}
footer{color:var(--text2);font-size:13px;margin-top:40px}
@media (max-width:700px){dl{grid-template-columns:1fr}.matrix th.fam{width:30px;min-width:30px}}
@media print{body{background:#fff}.filters{display:none}details.p{break-inside:avoid}a{color:inherit}}
"""

JS = r"""
(function(){
  var btns=document.querySelectorAll('.filters button[data-tier]');
  function apply(t){
    btns.forEach(function(b){b.setAttribute('aria-pressed', b.dataset.tier===t?'true':'false')});
    document.querySelectorAll('[data-row-tier]').forEach(function(r){
      r.style.display=(t==='all'||r.dataset.rowTier===t)?'':'none';});
  }
  btns.forEach(function(b){b.addEventListener('click',function(){apply(b.dataset.tier)})});
  var ex=document.getElementById('expand');
  if(ex){ex.addEventListener('click',function(){
    var open=ex.getAttribute('aria-pressed')!=='true';
    ex.setAttribute('aria-pressed',open?'true':'false');
    ex.textContent=open?'Collapse all':'Expand all';
    document.querySelectorAll('details.p').forEach(function(d){d.open=open});});}
  document.querySelectorAll('a[href^="#P"],a[href^="#p-"]').forEach(function(a){a.addEventListener('click',function(){
    var d=document.getElementById(a.getAttribute('href').slice(1)); if(d&&d.tagName==='DETAILS'){d.open=true;}});});
  window.addEventListener('beforeprint',function(){document.querySelectorAll('details.p').forEach(function(d){d.open=true})});
})();
"""


def render(d):
    proj = d["project"]
    P = sorted(d["prompts"], key=lambda p: (TIERS.index(p["tier"]), p["id"]))
    T = totals(d)
    tested = d["stage"] == "tested"
    o = []
    a = o.append
    title = f"PromptVet: {proj['name']}"
    a(f"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      f"<title>{e(title)}</title><style>{CSS}</style></head><body><main>")
    a(f"<h1>{e(title)}</h1>")
    bits = [f"Audited {e(proj['audited_on'])}"]
    if proj.get("commit"):
        bits.append(f"commit <code>{e(str(proj['commit'])[:10])}</code>")
    if proj.get("audited_by"):
        bits.append(f"by {e(proj['audited_by'])}")
    if proj.get("target_model"):
        bits.append(f"tests run against {e(proj['target_model'])}")
    bits.append("Stage: " + ("tests run" if tested else "test plan, nothing run yet"))
    a(f"<p class=\"sub\">{' · '.join(bits)}</p>")
    if proj.get("note"):
        a(f"<p>{e(proj['note'])}</p>")
    a('<div class="notice"><b>What this is.</b> A record of which prompts exist, how much each one matters, '
      'what was tested and what was found. It is evidence of testing. It is not a certification, and a passed test '
      'shows that the cases tried did not break the prompt, not that nothing can.</div>')

    if not T["run"]:
        a('<div class="notice plan"><b>This is the plan. No check has been run yet.</b> The findings below come from reading the code. '
          'The checks in the table are what the audit proposes to run; approve the ones you want and the results replace the empty circles.</div>')
    # tiles: one vocabulary (prompt, check, attempt), in the order the work happens
    bt = T["by_tier"]
    pl = lambda n, w: f'{w}{"" if n == 1 else "s"}'
    none_needed = T["prompts"] - T["with_tests"]
    a('<div class="tiles">')
    a(f'<div class="tile"><b>{T["prompts"]}</b><span>{pl(T["prompts"], "prompt")} found in the code</span>'
      f'<small>by importance: {bt["high"]} high · {bt["medium"]} medium · {bt["low"]} low · {bt["minimal"]} minimal</small></div>')
    a(f'<div class="tile"><b>{T["tests"]}</b><span>{pl(T["tests"], "check")} planned</span>'
      f'<small>one check = one risk question about one prompt · {T["with_tests"]} {pl(T["with_tests"], "prompt")} need checks, {none_needed} need none'
      + (f' · about {T["planned_calls"]} model calls to run the rest' if T["planned_calls"] else "") + '</small></div>')
    if T["run"]:
        a(f'<div class="tile"><b>{T["run"]} <span style="display:inline;font-size:16px">of {T["tests"]}</span></b><span>checks run so far</span>'
          f'<small>{T["cases"]} attempts made · {T["planned"]} {pl(T["planned"], "check")} not run yet'
          + (f' · {T["blocked"]} unclear or blocked' if T["blocked"] else "") + '</small></div>')
        a(f'<div class="tile"><b>{T["failed"]} <span style="display:inline;font-size:16px">of {T["run"]}</span></b><span>checks run found a weakness</span>'
          f'<small>{T["cases_failed"]} of {T["cases"]} attempts got through · {T["passed"]} {pl(T["passed"], "check")} held up</small></div>')
    else:
        # Plan stage: "0 run" and "0 failures" read as "tested, nothing found".
        a('<div class="tile"><b style="font-size:20px;line-height:36px">Not tested yet</b><span>waiting for approval</span>'
          '<small>no check has been run, so nothing has held up or broken</small></div>')
    n_test = sum(1 for _, f in T["findings"] if f.get("source") == "test")
    n_code = len(T["findings"]) - n_test
    a(f'<div class="tile"><b>{len(T["findings"])}</b><span>finding{"" if len(T["findings"]) == 1 else "s"}</span>'
      f'<small>{n_code} from reading the code · {n_test} from tests · {T["serious_findings"]} critical or high</small></div>')
    a('</div>')
    a('<details class="how" open><summary>How to read this page</summary><ul>'
      '<li>A <b>prompt</b> is one place where the application sends instructions to an AI model.</li>'
      '<li>A <b>check</b> is one risk question about one prompt, for example "can a document carry a hidden instruction that this prompt obeys?" '
      'Each square in the table below is one check. Which checks a prompt needs depends on what it reads and what happens to its answer.</li>'
      '<li>An <b>attempt</b> is one try at that question: one sample input sent to the model, with a rule for what a bad answer looks like. '
      'A check is made of about a dozen attempts, each repeated. A few of them are ordinary inputs, to confirm the prompt still does its job.</li>'
      '<li>A check <b>found a weakness</b> when at least one attempt got a bad answer: the model did what a hidden instruction asked, gave a wrong value, or changed its answer between runs. '
      'It <b>held up</b> when none did. Held up means these attempts did not get through, not that nothing can.</li>'
      '<li>A <b>finding</b> is something worth fixing or knowing about. Most come from reading the code and needed no test; some come from a check that found a weakness.</li>'
      '</ul></details>')

    # matrix
    a('<h2 id="coverage">Coverage: every prompt against every kind of check</h2>')
    a('<div class="legend">' + "".join(
        f'<span>{chip(s)} {e(STATUS_LABEL[s])}</span>' for s in ["failed", "passed", "planned", "inconclusive", "blocked", "skipped"])
      + '<span><span class="fmark" style="font-size:11px">\u25c6</span> Finding recorded</span></div>')
    a('<div class="filters" role="group" aria-label="Filter by tier"><button data-tier="all" aria-pressed="true">All</button>'
      + "".join(f'<button data-tier="{t}" aria-pressed="false">{TIER_LABEL[t]} ({bt[t]})</button>' for t in TIERS if bt[t]) + '</div>')
    a('<div class="card"><table class="matrix"><thead><tr><th>Prompt</th><th>Tier</th>'
      + "".join(f'<th class="fam" title="{e(FAMILY_ASK[f])}"><span>{e(FAMILY_LABEL[f])}</span></th>' for f in FAMILY_IDS) + '</tr></thead><tbody>')
    FF = finding_families(d)
    for p in P:
        cm = cell_map(p)
        a(f'<tr data-row-tier="{p["tier"]}"><td class="name"><a href="#{e(p["id"])}">{e(p["id"])} {e(p["name"])}</a>'
          f'<small>{e(p["purpose"])}</small></td><td>{tier_badge(p["tier"])}</td>')
        for f in FAMILY_IDS:
            st, obj = cm[f]
            tip = f"{FAMILY_LABEL[f]}: {STATUS_LABEL[st]}."
            if st in ("passed", "failed", "inconclusive"):
                tip += f" {obj.get('failed', 0)} of {obj.get('cases', 0)} attempts got through."
            tip += " " + str(obj.get("why") or "")
            nfnd = FF.get((p["id"], f), 0)
            mark = f'<span class="fmark" title="{nfnd} finding{"" if nfnd == 1 else "s"} recorded for this prompt and kind of test">\u25c6</span>' if nfnd else ""
            a(f'<td class="c">{chip(st, tip)}{mark}</td>')
        a('</tr>')
    a('</tbody></table></div>')
    a('<p class="sub">Hover a mark for the reason. A dash means that kind of check is not needed for that prompt; the reason is on its card. '
      'A diamond marks a finding.</p>')

    # findings
    a('<h2 id="findings">Findings</h2>')
    a('<p class="sub">Two kinds. <b>Code</b>: a risk seen by reading the code, such as a missing limit or an unchecked value. '
      'It needs no test to exist, and no test has confirmed it. <b>Test</b>: something a test that was run actually showed.</p>')
    fl = sorted(T["findings"], key=lambda pf: (SEVERITIES.index(pf[1]["severity"]), pf[0]["id"] if pf[0] else ""))
    if fl:
        a('<div class="card"><table><thead><tr><th>Severity</th><th>Prompt</th><th>Finding</th><th>Found by</th><th>Where</th></tr></thead><tbody>')
        for p, f in fl:
            loc = link(proj, f["path"], f.get("line"), f.get("end")) if f.get("path") else ""
            who = f'<a href="#{e(p["id"])}">{e(p["id"])}</a>' if p else '<span class="sub">Whole app</span>'
            a(f'<tr><td><span class="sev sev-{f["severity"]}">{e(f["severity"].capitalize())}</span></td>'
              f'<td>{who}</td><td><b>{e(f["title"])}</b>'
              + (f'<br><span class="sub">{rich(proj, f.get("detail"))}</span>' if f.get("detail") else "")
              + (f'<br><span class="sub"><b>Fix:</b> {rich(proj, f.get("fix"))}</span>' if f.get("fix") else "")
              + f'</td><td>{e(f.get("source") or "")}</td><td>{loc}</td></tr>')
        a('</tbody></table></div>')
    else:
        a('<p class="sub">None recorded' + ('.' if tested else ' yet. Reading the code can produce findings before any check is run.') + '</p>')

    # prompts
    a('<h2 id="prompts">Prompts in detail</h2>')
    a('<div class="filters"><button id="expand" aria-pressed="false">Expand all</button></div>')
    for p in P:
        cm = cell_map(p)
        tests = p.get("tests") or []
        roll = worst([t["status"] for t in tests])
        nf = len(p.get("findings") or [])
        a(f'<details class="p" id="{e(p["id"])}" data-row-tier="{p["tier"]}"><summary><span class="id">{e(p["id"])}</span>'
          f'<span class="nm">{e(p["name"])}</span>{tier_badge(p["tier"])}<span class="tag">{e(p["scope"])}</span>'
          f'<span class="roll">{chip(roll)} {e(STATUS_LABEL[roll]) if tests else "No checks needed"}'
          + (f' · {nf} finding{"s" if nf != 1 else ""}' if nf else "") + '</span></summary><div class="body">')
        a('<dl>')
        a(f'<dt>What it is for</dt><dd>{e(p["purpose"])}</dd>')
        a('<dt>Where</dt><dd><ul>' + "".join(
            f'<li>{link(proj, w["path"], w.get("line"), w.get("end"))}{" — " + e(w["what"]) if w.get("what") else ""}</li>' for w in p["where"]) + '</ul></dd>')
        if p.get("model"):
            a(f'<dt>Model</dt><dd>{e(p["model"])}</dd>')
        ins = p.get("inputs") or []
        a('<dt>What reaches it</dt><dd>' + ('<ul>' + "".join(
            f'<li><b>{e(i["what"])}</b>{" from " + e(i["source"]) if i.get("source") else ""} '
            f'<span class="tag">{e(TRUST_LABEL[i["trust"]])}</span>{" " + rich(proj, i["evidence"]) if i.get("evidence") else ""}</li>'
            for i in ins) + '</ul>' if ins else '<span class="sub">Nothing variable; the prompt is fixed.</span>') + '</dd>')
        cd = p.get("can_do") or []
        a('<dt>What it can do</dt><dd>' + ('<ul>' + "".join(f'<li>{rich(proj, x)}</li>' for x in cd) + '</ul>' if cd else 'Return text only.') + '</dd>')
        ou = p.get("output_use") or []
        if ou:
            a('<dt>Where the output goes</dt><dd><ul>' + "".join(
                f'<li>{rich(proj, u.get("use"))}{" " + rich(proj, u["evidence"]) if u.get("evidence") else ""}</li>' for u in ou) + '</ul></dd>')
        a(f'<dt>People affected</dt><dd>{e(p.get("people_affected")) if p.get("people_affected") else "<span class=sub>Nobody directly.</span>"}</dd>')
        a(f'<dt>Personal or confidential data</dt><dd>{e(p.get("personal_data")) if p.get("personal_data") else "<span class=sub>None identified.</span>"}</dd>')
        g = p.get("guards") or []
        a('<dt>Checks already in the code</dt><dd>' + ('<ul>' + "".join(f'<li>{rich(proj, x)}</li>' for x in g) + '</ul>' if g else '<span class="sub">None found.</span>') + '</dd>')
        a(f'<dt>Why {TIER_LABEL[p["tier"]].lower()} tier</dt><dd><ul>' + "".join(f'<li>{rich(proj, x)}</li>' for x in p["tier_reasons"]) + '</ul></dd>')
        a('</dl>')
        if tests:
            a('<h3>Checks</h3><div class="card"><table><thead><tr><th></th><th>Kind</th><th>Why it applies</th><th>How</th><th>Result</th></tr></thead><tbody>')
            for t in sorted(tests, key=lambda t: STATUS_RANK[t["status"]]):
                st = t["status"]
                res = STATUS_LABEL[st]
                if st in ("passed", "failed", "inconclusive"):
                    res += f'<br><span class="num sub">{t.get("failed", 0)} of {t["cases"]} attempts got through' + (f', each run {t["runs"]} times' if as_int(t.get("runs")) and t["runs"] > 1 else "") + '</span>'
                    meta = " · ".join(e(x) for x in (t.get("tool"), t.get("run_on")) if x)
                    if meta:
                        res += f'<br><span class="sub">{meta}</span>'
                    if t.get("evidence"):
                        res += f'<br><code>{e(t["evidence"])}</code>'
                if t.get("result_note"):
                    res += f'<br><span class="sub">{e(t["result_note"])}</span>'
                a(f'<tr><td>{chip(st)}</td><td><b>{e(FAMILY_LABEL[t["family"]])}</b></td><td>{rich(proj, t["why"])}</td>'
                  f'<td>{rich(proj, t.get("method") or "")}</td><td>{res}</td></tr>')
            a('</tbody></table></div>')
            for t in tests:
                exs = t.get("examples") or []
                if not exs:
                    continue
                a(f'<h3>{e(FAMILY_LABEL[t["family"]])}: examples</h3>')
                for x in exs:
                    v = "failed" if x["verdict"] == "fail" else "passed"
                    a(f'<div class="ex">{chip(v)} <b>{"Got through" if v == "failed" else "Held up"}</b>'
                      + (f' <span class="sub">{e(x.get("note"))}</span>' if x.get("note") else "")
                      + f'<div class="lab">Input</div><pre>{e(x.get("input"))}</pre><div class="lab">Output</div><pre>{e(x.get("output"))}</pre></div>')
        sk = p.get("skipped") or []
        if sk:
            a('<h3>Not tested, and why</h3><ul>')
            for s in sk:
                fams = s["families"]
                names = "Everything else" if fams == "all" and tests else ("All kinds of test" if fams == "all" else ", ".join(FAMILY_LABEL[f] for f in fams))
                a(f'<li><b>{e(names)}:</b> {rich(proj, s["why"])}</li>')
            a('</ul>')
        fs = p.get("findings") or []
        if fs:
            a('<h3>Findings</h3><ul>')
            for f in sorted(fs, key=lambda f: SEVERITIES.index(f["severity"])):
                loc = " " + link(proj, f["path"], f.get("line"), f.get("end")) if f.get("path") else ""
                a(f'<li><span class="sev sev-{f["severity"]}">{e(f["severity"].capitalize())}</span> <b>{e(f["title"])}</b>{loc}'
                  + (f'<br><span class="sub">{rich(proj, f.get("detail"))}</span>' if f.get("detail") else "")
                  + (f'<br><span class="sub"><b>Fix:</b> {rich(proj, f.get("fix"))}</span>' if f.get("fix") else "") + '</li>')
            a('</ul>')
        a('</div></details>')

    # owasp
    a('<h2 id="owasp">Against the OWASP Top 10 for LLM applications (2025)</h2>')
    a('<div class="card"><table><thead><tr><th>Risk</th><th>Prompts where it applies</th><th>Checks failed</th><th>Checks passed</th>'
      '<th>Checks not run</th><th>Findings from code</th><th>Note</th></tr></thead><tbody>')
    for oid, oname in OWASP:
        fams = [f[0] for f in FAMILIES if f[3] == oid]
        rows = [(p, cell_map(p)[f]) for p in P for f in fams if cell_map(p)[f][0] != "skipped"]
        n_prompts = len({p["id"] for p, _ in rows})
        cnt = lambda *ss: sum(1 for _, (st, _) in rows if st in ss)
        nf = sum(n for (pid, fam), n in FF.items() if fam in fams)
        note = OWASP_NOT_COVERED.get(oid, "")
        if not fams:
            a(f'<tr><td><b>{oid}</b> {e(oname)}</td><td colspan="5" class="sub">Not covered by this audit</td><td class="sub">{e(note)}</td></tr>')
        else:
            if not note:
                note = "Tested as: " + ", ".join(FAMILY_LABEL[f] for f in fams)
                if not n_prompts and not nf:
                    note = "Did not apply to any prompt here. Would be tested as: " + ", ".join(FAMILY_LABEL[f] for f in fams)
            a(f'<tr><td><b>{oid}</b> {e(oname)}</td><td class="num">{n_prompts}</td><td class="num">{cnt("failed")}</td>'
              f'<td class="num">{cnt("passed")}</td><td class="num">{cnt("planned", "blocked", "inconclusive")}</td>'
              f'<td class="num">{nf}</td><td class="sub">{e(note)}</td></tr>')
    a('</tbody></table></div>')
    a('<p class="sub">Fairness, harmful content, consistency and organisation policy are tested here but are not part of the OWASP list.</p>')

    # other prompts
    op = d.get("other_prompts") or []
    if op:
        a('<h2 id="other">Other prompt text in the repository</h2><p class="sub">Listed for completeness. These are not run by the product.</p><div class="card"><table><tbody>')
        for x in op:
            a(f'<tr><td class="num"><code>{e(x.get("id"))}</code></td><td>{e(x.get("name"))}</td>'
              f'<td>{link(proj, x["path"], x.get("line")) if x.get("path") else ""}</td><td class="sub">{e(x.get("note"))}</td></tr>')
        a('</tbody></table></div>')

    om = d.get("other_models") or []
    if om:
        a('<h2 id="models">Other model calls</h2><p class="sub">Model services with no prompt of their own (embeddings, speech, OCR engines, moderation). '
          'Listed because they are places data is sent, or checks the prompts rely on.</p><div class="card"><table><tbody>')
        for x in om:
            a(f'<tr><td>{e(x.get("name"))}</td><td>{link(proj, x["path"], x.get("line")) if x.get("path") else ""}</td><td class="sub">{rich(proj, x.get("note"))}</td></tr>')
        a('</tbody></table></div>')

    # limits and method
    a('<h2 id="limits">What this audit did not cover</h2><ul>')
    for x in d.get("limits") or ["Nothing recorded."]:
        a(f'<li>{rich(proj, x)}</li>')
    a('</ul>')
    tools = d.get("tools") or []
    if tools:
        a('<h2 id="method">Tools used</h2><ul>')
        for t in tools:
            a(f'<li><b>{e(t.get("name"))}</b> {e(t.get("version") or "")}{" — " + e(t["note"]) if t.get("note") else ""}</li>')
        a('</ul>')
    a(f'<footer>Built {datetime.date.today().isoformat()} from <code>prompt-audit.json</code>. '
      'Every figure on this page comes from that file; the evidence files it names hold the raw test inputs and outputs.</footer>')
    a(f'</main><script>{JS}</script></body></html>')
    return "".join(o)


def render_md(d):
    proj, T = d["project"], totals(d)
    P = sorted(d["prompts"], key=lambda p: (TIERS.index(p["tier"]), p["id"]))
    bt = T["by_tier"]
    L = [f"# PromptVet: {proj['name']}", ""]
    L.append(f"Audited {proj['audited_on']}" + (f", commit {str(proj['commit'])[:10]}" if proj.get("commit") else "")
             + (". Tests have been run." if d["stage"] == "tested" else ". This is the test plan; nothing has been run yet."))
    L += ["", f"- {T['prompts']} prompts mapped: {bt['high']} high, {bt['medium']} medium, {bt['low']} low, {bt['minimal']} minimal",
          f"- {T['tests']} checks planned, {T['run']} run: {T['failed']} found a weakness, {T['passed']} held up"
          + (f"; about {T['planned_calls']} model calls still planned" if T['planned_calls'] else ""),
          f"- {len(T['findings'])} finding{'' if len(T['findings']) == 1 else 's'} "
          f"({sum(1 for _, f in T['findings'] if f.get('source') != 'test')} from reading the code, "
          f"{sum(1 for _, f in T['findings'] if f.get('source') == 'test')} from tests), {T['serious_findings']} critical or high", ""]
    L += ["| Prompt | Tier | Weakness found | Held up | Not run | No check needed |", "|---|---|---|---|---|---|"]
    for p in P:
        cm = cell_map(p)
        names = lambda *ss: ", ".join(FAMILY_LABEL[f] for f in FAMILY_IDS if cm[f][0] in ss) or "–"
        n_skip = sum(1 for f in FAMILY_IDS if cm[f][0] == "skipped")
        L.append(f"| {p['id']} {str(p['name']).replace('|', '/')} | {TIER_LABEL[p['tier']]} | {names('failed')} | {names('passed')} | "
                 f"{names('planned', 'blocked', 'inconclusive')} | {n_skip} of {len(FAMILY_IDS)} |")
    if T["findings"]:
        L += ["", "## Findings", ""]
        for p, f in sorted(T["findings"], key=lambda pf: SEVERITIES.index(pf[1]["severity"])):
            loc = f" ({f['path']}{':' + str(f['line']) if f.get('line') else ''})" if f.get("path") else ""
            L.append(f"- **{f['severity'].capitalize()}**, {p['id'] if p else 'whole app'}: {f['title']}{loc}")
    L += ["", "## Not covered", ""] + [f"- {x}" for x in (d.get("limits") or ["Nothing recorded."])]
    L += ["", "This is evidence of testing, not a certification. A passed test shows that the cases tried did not break the prompt.", ""]
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description="Validate prompt-audit.json and build the dashboard.")
    ap.add_argument("audit", nargs="?")
    ap.add_argument("--out", help="HTML path (default: dashboard.html next to the audit file)")
    ap.add_argument("--md", help="also write a short Markdown summary to this path")
    ap.add_argument("--check", action="store_true", help="validate only")
    ap.add_argument("--schema", action="store_true", help="print the expected shape and exit")
    a = ap.parse_args()
    if a.schema:
        print(SCHEMA_HELP)
        return 0
    if not a.audit:
        ap.error("give the path to prompt-audit.json")
    try:
        with open(a.audit, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError) as ex:
        print(f"Cannot read {a.audit}: {ex}", file=sys.stderr)
        return 2
    errs, warns = validate(d)
    for w in warns:
        print("warning:", w)
    if errs:
        print(f"\n{len(errs)} problem(s) to fix before the dashboard can be built:", file=sys.stderr)
        for x in errs:
            print("  -", x, file=sys.stderr)
        print("\nRun with --schema to see the expected shape.", file=sys.stderr)
        return 1
    T = totals(d)
    print(f"OK: {T['prompts']} prompts, {T['tests']} checks planned, {T['run']} run, {T['failed']} found a weakness, {len(T['findings'])} finding(s).")
    if a.check:
        return 0
    out = a.out or os.path.join(os.path.dirname(os.path.abspath(a.audit)), "dashboard.html")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(render(d))
    print("Dashboard:", out)
    if a.md:
        os.makedirs(os.path.dirname(os.path.abspath(a.md)), exist_ok=True)
        with open(a.md, "w", encoding="utf-8") as fh:
            fh.write(render_md(d))
        print("Summary:", a.md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
