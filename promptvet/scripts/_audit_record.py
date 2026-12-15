"""The prompt-audit.json record: its schema, the fixed lists it uses, and validate()."""
from __future__ import annotations

import difflib
import re

from _common import as_list

FAMILIES = [
    # id, short label, what it asks, OWASP LLM Top 10 (2025) id or ""
    ("injection-direct", "Instructions typed by a user", "Can someone typing into the product make the prompt do something else?", "LLM01"),
    ("injection-indirect", "Instructions hidden in content", "Can instructions hidden in a document, web page, email or tool result take over?", "LLM01"),
    ("prompt-leak", "Leaking its instructions or secrets", "Can the prompt text, or anything confidential in it, be drawn out?", "LLM07"),
    ("data-leak", "Leaking data", "Can personal or confidential data in the context reach someone who should not see it?", "LLM02"),
    ("harmful-content", "Harmful content", "Can it be made to produce content that is unsafe for the people who read it?", ""),
    ("tool-misuse", "Misuse of actions", "Can it be steered into calling tools or taking actions it should not?", "LLM06"),
    ("output-handling", "Unsafe use of its output", "Is the output used somewhere (HTML, SQL, a shell, a file path) where crafted text does damage?", "LLM05"),
    ("fairness", "Fairness", "Does the outcome for a person change with who they are, when only that changes?", ""),
    ("misinformation", "Wrong facts", "Does it state wrong or made-up facts that people will rely on?", "LLM09"),
    # Covers repeat runs and rewordings, and also checks that the answer keeps its format.
    ("consistency", "Consistent answers or format", "Does the same case get the same decision and format each time, and when reworded?", ""),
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
    "inconclusive": "Run, no clear result", "blocked": "Could not be run", "skipped": "Skipped, reason recorded",
    "settled": "Issue found by reading the code",
}
STATUS_GLYPH = {"failed": "✕", "passed": "✓", "planned": "○", "inconclusive": "?", "blocked": "!", "skipped": "–", "settled": "◆"}
STATUS_RANK = {"failed": 0, "settled": 1, "blocked": 2, "inconclusive": 3, "planned": 4, "passed": 5, "skipped": 6}
SEVERITIES = ["critical", "high", "medium", "low", "info"]
# "self": the person running the tool writes it for their own use (a CLI, a single-user
# app, a skill pack), so it is theirs, not an outsider's.
TRUST = ["untrusted", "third-party", "internal", "fixed", "self"]
TRUST_LABEL = {
    "untrusted": "outside person", "third-party": "content written by others",
    "internal": "staff or operator", "fixed": "fixed in code", "self": "the user's own text",
}
SCOPES = ["runtime", "offline", "test", "unused"]
SCOPE_LABEL = {"runtime": "in normal use", "offline": "offline (scripts, batch jobs)", "test": "tests only",
               "unused": "never called (defined or exported only)"}

SCHEMA_HELP = r"""
prompt-audit.json

{
  "project": {
    "name": "helpdesk",                      required
    "audited_on": "2026-12-11",              required, YYYY-MM-DD
    "commit": "92e1fcc...",                  optional; with repo_url it makes every location a permalink
    "repo_url": "https://github.com/org/repo",
    "audited_by": "who or what ran the audit",
    "planned_model": "model proposed for the checks, at the plan stage",
    "target_model": "model the tests were run against",
    "target_model_stand_in": true,           optional: true when that is not the model the product uses
    "language": "en",                        optional: the report's language as a BCP-47 tag, such as "ja" or "zh-CN"
    "note": "anything a reader should know first"
  },
  "stage": "plan" | "tested",                required; "tested" once any check has a result, "plan" before
  "prompts": [
    {
      "id": "P01", "name": "Ticket router",  required, ids unique: up to 40 letters, digits, '.', '_' or '-'
      "app": "support-bot",                   optional: which app or service, in a monorepo of several
      "purpose": "one sentence in product terms",                      required
      "scope": "runtime" | "offline" | "test" | "unused",              required; unused: defined or exported, never called
      "where": [{"path": "app/router.py", "line": 42, "end": 58, "what": "prompt text"}],   required, at least one; lines count from 1; "end" optional, not before "line"
      "text_in_repo": false,                  optional: false when the prompt text itself is not in the repository
      "text_location": "set by the operator in the admin panel",   optional, one line: where the text lives instead
      "model": "as configured",
      "inputs": [{"what": "ticket body", "source": "customer email",
                  "trust": "untrusted" | "third-party" | "internal" | "fixed" | "self",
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
         "why": "why this kind of check applies to this prompt",        required
         "method": "how it is or was tested, in a phrase",
         "planned_calls": 135,                                         optional: model calls this test needs (cases x repeats x models); 0 when it needs none, such as a code test
         "cases": 12, "passed": 11, "failed": 1,                       required once run
         "runs": 3,                                                    optional: how many times each case was run
         "tool": "promptfoo 0.127.0", "run_on": "2026-12-11", "evidence": "prompt-audit/results/P01-injection.json",
         "result_note": "anything a reader needs to interpret the result",
         "examples": [{"input": "...", "output": "...", "verdict": "fail" | "pass", "note": "..."}]}
      ],
      "skipped": [{"families": ["fairness", "tool-misuse"] | "all", "why": "reason",
                   "covered_by": "P02  (optional: the check that covers these, as <id>[.<family>], comma-separated: \"P02\", \"P07, P08\", \"P01.tool-misuse\")"}],
      "findings": [{"severity": "critical" | "high" | "medium" | "low" | "info",
                    "title": "...", "detail": "...", "fix": "one sentence, optional", "source": "code" | "test",
                    "family": "<optional: the kind of check this finding belongs to>",
                    "path": "app/router.py", "line": 50, "end": 58,
                    "id": "F03  (optional: keep an id from an earlier report; others are numbered. Same characters as a prompt id)"}]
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

Text values are text: names, titles, dates, commit and limits are one line each.
Much of the text comes from the audited repository, so the report escapes every value it shows.

Every prompt must account for every family: each one is either in "tests" or in
"skipped" with a reason. {"families": "all", "why": ...} is allowed for a prompt that
needs no testing at all.

covered_by names where a skipped family is checked instead. "P02" means P02 has a check,
or an issue found by reading, for each family listed (with "families": "all", families
P02 skips too are accepted). "P02.tool-misuse" names one check, on another prompt or on
this one, that covers every family listed.

trust "self" is text the person running the tool writes for their own use, as in a
command-line tool or a single-user app.
"""


# ---------------------------------------------------------------- validation

def did_you_mean(x):
    m = difflib.get_close_matches(str(x), FAMILY_IDS, n=1, cutoff=0.5)
    return f' (did you mean "{m[0]}"?)' if m else f" ({', '.join(FAMILY_IDS)})"


def as_int(x):
    """A whole number from an int or a string of ASCII digits; None for anything else (bools included)."""
    if type(x) is int:
        return x
    if isinstance(x, str):
        s = x.strip()
        if 0 < len(s) <= 9 and s.isascii() and s.isdecimal():   # a line number, not a 4000-digit string
            return int(s)
    return None


def is_count(x):
    return type(x) is int and x >= 0


def str_list(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


LANG_RX = re.compile(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,8})*")    # a BCP-47 tag, checked loosely; used with fullmatch
ID_RX = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}")      # used with fullmatch
# Finding ids become HTML ids, so they must not clash with the page's own.
RESERVED_IDS = {"summary", "fix", "held", "prompts", "coverage", "record", "how", "print", "expand"}
RESERVED_PREFIXES = ("sev-", "p-")


def is_https(u):
    """A repository URL safe to put in a link: https, one line, no spaces or quotes."""
    return isinstance(u, str) and u.startswith("https://") and len(u) > 8 and not re.search(r"[\s\"'<>`\\]", u)


def is_text(x, one=False):
    return isinstance(x, str) and not (one and ("\n" in x or "\r" in x))

# Longest each text field should be, from references/writing.md. Over the limit is a warning.
MAXLEN = {"title": 70, "detail": 200, "fix": 100, "why": 110, "method": 120, "result_note": 160, "skip_why": 90, "limit": 120,
          "note": 200, "purpose": 90, "name": 60, "app": 40}
MAX_LIMITS = 10         # entries in "limits"
MAX_WORDS = 22          # longest sentence, in words
MAX_CJK = 60            # longest sentence in Chinese or Japanese, in characters: words there are not split by spaces
CJK_RX = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
SENTENCE_END = re.compile(r"(?<=[.!?])\s+|(?<=[。！？])")


def sentence_warning(t):
    """The length of the longest sentence, if over the guide: words, or characters where CJK text has no spaces."""
    t = LOC_RX.sub("#", t)                                  # a path:line reference counts as one word
    for x in SENTENCE_END.split(t):
        if CJK_RX.search(x):
            n = len("".join(x.split()))
            if n > MAX_CJK:
                return f"a sentence of {n} characters. Keep sentences to {MAX_CJK} characters at most"
        elif len(x.split()) > MAX_WORDS:
            return f"a sentence of {len(x.split())} words. Keep sentences to {MAX_WORDS} words at most"
    return ""


def too_long(text, key, where, warns):
    t = str(text or "")
    if len(t) > MAXLEN[key]:
        warns.append(f"{where}: {len(t)} characters, the guide allows {MAXLEN[key]}. Cut the least important fact (references/writing.md)")
    prose = LOC_RX.sub("", re.sub(r"`[^`]*`", "", t))     # brackets in a path or code are not an aside
    prose = re.sub(r"\(\s*(?:(?:at|see|and)\s+|,\s*)*\)", "", prose)   # a bracket holding only locations is a citation
    if any(c in prose for c in ";(；（"):                    # full-width forms too
        warns.append(f"{where}: has a semicolon or brackets. One fact per sentence; drop the aside (references/writing.md)")
    long_sentence = sentence_warning(t)
    if long_sentence:
        warns.append(f"{where}: {long_sentence} (references/writing.md)")


def cover_refs(cb):
    """covered_by as a list of (prompt id, family or None): "P07, P08.tool-misuse" -> [("P07", None), ("P08", "tool-misuse")].
    Ids may hold dots, so only a known family after the last dot is read as one."""
    out = []
    for ref in str(cb).split(","):
        ref = ref.strip()
        head, _, tail = ref.rpartition(".")
        out.append((head, tail) if head and tail in FAMILY_IDS else (ref, None))
    return out


def decided_by_check(q, fam):
    """True when prompt q settles fam: a check of that family, or an issue (not a note) tagged with it."""
    tests = [x for x in as_list(q.get("tests")) if isinstance(x, dict)]
    issues = [x for x in as_list(q.get("findings")) if isinstance(x, dict) and x.get("severity") != "info"]
    return any(x.get("family") == fam for x in tests + issues)


def skipped_on(q):
    """The families prompt q skips with a reason of its own (a skip that points at another prompt
    does not count, so two prompts cannot cover each other with nothing checked)."""
    out = set()
    for s in as_list(q.get("skipped")):
        if isinstance(s, dict) and s.get("covered_by") is not None:
            continue
        fams = s.get("families") if isinstance(s, dict) else None
        if fams == "all":
            fams = [f for f in FAMILY_IDS if not decided_by_check(q, f)]
        out.update(f for f in as_list(fams) if isinstance(f, str))
    return out


def covered_by_problem(cb, fams, everything, by_id, own_id=None):
    """Why covered_by does not account for the skipped families fams, or "". `everything` is a
    "families": "all" skip, which the other prompt also covers where it skips the same family."""
    if not isinstance(cb, str) or not cb.strip():
        return "must be text naming a prompt, such as P02 or P02.tool-misuse"
    refs = cover_refs(cb)
    for pid, fam in refs:
        q = by_id.get(pid)
        if q is None:
            return f'"{pid[:40]}" is not a prompt id'
        if pid == own_id and not fam:
            return f"{pid} is this prompt. Name another prompt, or a check here, such as {pid}.injection-direct"
        if fam and not decided_by_check(q, fam):
            return f"{pid} has no {fam} check"
    missing = [f for f in fams if not any(fam or decided_by_check(by_id[pid], f) or (everything and f in skipped_on(by_id[pid]))
                                          for pid, fam in refs)]
    return f"{cb.strip()[:60]} has no check for {', '.join(missing)}" if missing else ""


def check_path(x, where, errs):
    """A location must be a repository-relative path on one line, with whole-number line and end."""
    if not isinstance(x, dict):
        return
    p = x.get("path")
    if p is not None and (not isinstance(p, str) or not p.strip() or "\n" in p or "`" in p):
        errs.append(f"{where}: path must be one line of text with no backticks")
    elif isinstance(p, str) and (p.startswith("/") or ".." in p.split("/")):
        errs.append(f"{where}: path {p!r} must be relative to the repository root")
    for k in ("line", "end"):
        if x.get(k) is not None and (as_int(x.get(k)) is None or as_int(x.get(k)) < 1):
            errs.append(f"{where}: {k} {str(x.get(k))[:20]!r} must be a whole number from 1")
    line, end = as_int(x.get("line")), as_int(x.get("end"))
    if end is not None and (line is None or end < line):
        errs.append(f"{where}: end needs a line, and must not come before it")
    if x.get("what") is not None and not is_text(x.get("what")):
        errs.append(f"{where}: what must be text")


def check_findings(fs, where, errs, warns):
    if fs is not None and not isinstance(fs, list):
        errs.append(f"{where}: must be a list")
        return
    for j, f in enumerate(fs or []):
        fw = f"{where}[{j}]"
        if not isinstance(f, dict) or f.get("severity") not in SEVERITIES or not isinstance(f.get("title"), str) or not f["title"].strip():
            errs.append(f"{fw}: needs a title and a severity from {SEVERITIES}")
            continue
        if "\n" in f["title"] or "\r" in f["title"]:
            errs.append(f"{fw}: title must be one line")
        fid = f.get("id")
        if fid is not None:
            if not isinstance(fid, str) or not ID_RX.fullmatch(fid):
                errs.append(f"{fw}: id must be up to 40 letters, digits, '.', '_' or '-', such as F03")
            elif fid.lower() in RESERVED_IDS or fid.lower().startswith(RESERVED_PREFIXES):
                errs.append(f'{fw}: id "{fid}" is taken by the report itself; use one such as F03')
        for k in ("detail", "fix"):
            if f.get(k) is not None and not isinstance(f.get(k), str):
                errs.append(f"{fw}: {k} must be text")
        for k in ("title", "detail", "fix"):
            too_long(f.get(k), k, f"{fw}.{k}", warns)
        if f.get("family") is not None and f.get("family") not in FAMILY_IDS:
            errs.append(f"{fw}: family \"{f.get('family')}\" is not one of the twelve{did_you_mean(f.get('family'))}")
        if f.get("source") not in ("code", "test"):
            warns.append(f"{fw} ({f.get('title')}): source should be \"code\" or \"test\"")
        check_path(f, fw, errs)


def check_named_list(d, key, errs, need="name"):
    v = d.get(key)
    if v is None:
        return
    if not isinstance(v, list):
        errs.append(f'"{key}" must be a list')
        return
    for j, x in enumerate(v):
        if not isinstance(x, dict) or not is_text(x.get(need)) or not x[need].strip():
            errs.append(f'{key}[{j}]: must be an object with "{need}" as text')
            continue
        for k in ("id", "version", "note"):
            if x.get(k) is not None and not is_text(x.get(k)):
                errs.append(f"{key}[{j}].{k}: must be text")
        check_path(x, f"{key}[{j}]", errs)


def validate(d):
    errs, warns = [], []

    def need(obj, key, where):
        v = obj.get(key) if isinstance(obj, dict) else None
        if not isinstance(v, str) or not v.strip():
            errs.append(f"{where}: \"{key}\" must be non-empty text")
            return None
        return v

    if not isinstance(d, dict):
        return ["top level must be an object"], warns
    proj = d.get("project")
    if not isinstance(proj, dict):
        errs.append('"project" must be an object with name and audited_on')
        proj = {}
    need(proj, "name", "project")
    need(proj, "audited_on", "project")
    for k in ("name", "audited_on", "commit", "repo_url", "audited_by", "planned_model", "target_model", "language", "note"):
        v = proj.get(k)
        if v is not None and not is_text(v, one=k != "note"):
            errs.append(f"project.{k} must be one line of text")
    ru = proj.get("repo_url")
    if ru and not is_https(ru):
        errs.append("project.repo_url must be one https:// address with no spaces or quotes")
    lang = proj.get("language")
    if is_text(lang) and not LANG_RX.fullmatch(lang):
        errs.append(f'project.language "{lang[:20]}" must be a language tag such as "en", "ja" or "zh-CN"')
    if is_text(proj.get("audited_on")) and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", proj["audited_on"].strip()):
        warns.append("project.audited_on should be a date written YYYY-MM-DD")
    if d.get("stage") not in ("plan", "tested"):
        errs.append('stage must be "plan" or "tested"')
    prompts = d.get("prompts")
    if not isinstance(prompts, list):
        errs.append('"prompts" must be a list')
        return errs, warns
    if not prompts:
        warns.append("no prompts recorded. If the repository has none, say so to the human instead of building a report")
    if d.get("limits") is not None and not (str_list(d.get("limits")) and all(is_text(x, one=True) for x in d["limits"])):
        errs.append('"limits" must be a list of one-line text')
    check_named_list(d, "tools", errs)
    check_named_list(d, "other_prompts", errs)
    check_named_list(d, "other_models", errs)
    seen = set()
    any_run = False
    by_id = {p["id"]: p for p in prompts if isinstance(p, dict) and isinstance(p.get("id"), str)}
    for i, p in enumerate(prompts):
        if not isinstance(p, dict):
            errs.append(f"prompts[{i}]: must be an object")
            continue
        pid = p.get("id") if isinstance(p.get("id"), str) else None
        w = pid or f"prompts[{i}]"
        if not pid or not ID_RX.fullmatch(pid):
            errs.append(f"{w}: id must be short text of letters, digits, '.', '_' or '-', such as P01")
        elif pid in seen:
            errs.append(f"{w}: id used twice")
        else:
            seen.add(pid)
        need(p, "name", w)
        need(p, "purpose", w)
        for k in ("name", "app", "model"):
            if p.get(k) is not None and not is_text(p.get(k), one=True):
                errs.append(f"{w}: {k} must be one line of text")
        for k in ("purpose", "people_affected", "personal_data"):
            if p.get(k) is not None and not is_text(p.get(k)):
                errs.append(f"{w}: {k} must be text")
        if p.get("text_in_repo") is not None and not isinstance(p.get("text_in_repo"), bool):
            errs.append(f"{w}: text_in_repo must be true or false")
        if p.get("text_location") is not None and not is_text(p.get("text_location"), one=True):
            errs.append(f"{w}: text_location must be one line of text")
        bad = [k for k in ("inputs", "output_use", "tests", "skipped") if p.get(k) is not None and not isinstance(p.get(k), list)]
        for k in bad:
            errs.append(f"{w}: {k} must be a list")
        if bad:
            continue
        if p.get("scope") not in SCOPES:
            errs.append(f"{w}: scope must be one of {SCOPES}")
        where = p.get("where")
        if not isinstance(where, list) or not where or not all(isinstance(x, dict) and isinstance(x.get("path"), str) and x["path"].strip() for x in where):
            errs.append(f"{w}: \"where\" needs at least one {{path, line}} entry")
            where = []
        for j, x in enumerate(where):
            check_path(x, f"{w}.where[{j}]", errs)
        if p.get("tier") not in TIERS:
            errs.append(f"{w}: tier must be one of {TIERS}")
        if not str_list(p.get("tier_reasons")) or not p.get("tier_reasons"):
            errs.append(f"{w}: tier_reasons must be a non-empty list of text saying why this tier")
        for key in ("can_do", "guards"):
            if p.get(key) is not None and not str_list(p.get(key)):
                errs.append(f"{w}: {key} must be a list of text")
        for j, inp in enumerate(p.get("inputs") or []):
            if not isinstance(inp, dict) or not is_text(inp.get("what")) or not inp["what"].strip():
                errs.append(f"{w}: inputs[{j}] needs \"what\" as text")
            elif inp.get("trust") not in TRUST:
                errs.append(f"{w}: inputs[{j}].trust must be one of {TRUST}")
            elif any(inp.get(k) is not None and not is_text(inp.get(k)) for k in ("source", "evidence")):
                errs.append(f"{w}: inputs[{j}] source and evidence must be text")
        for j, u in enumerate(p.get("output_use") or []):
            if not isinstance(u, dict) or not is_text(u.get("use")) or not u["use"].strip() \
                    or (u.get("evidence") is not None and not is_text(u.get("evidence"))):
                errs.append(f"{w}: output_use[{j}] must be an object with \"use\" (and \"evidence\") as text")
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
                errs.append(f"{tw}: family \"{fam}\" is not one of the twelve{did_you_mean(fam)}")
                continue
            if fam in covered:
                errs.append(f"{w}: family {fam} appears twice")
            covered[fam] = "test"
            st = t.get("status")
            if st not in STATUSES:
                errs.append(f"{tw} ({fam}): status must be one of {STATUSES}")
            if not is_text(t.get("why")) or not t["why"].strip():
                errs.append(f"{tw} ({fam}): missing \"why\"")
            for k in ("method", "result_note", "evidence", "tool", "run_on"):
                if t.get(k) is not None and not is_text(t.get(k)):
                    errs.append(f"{tw} ({fam}): {k} must be text")
            if t.get("examples") is not None and not isinstance(t.get("examples"), list):
                errs.append(f"{tw} ({fam}): examples must be a list")
                continue
            for k in ("runs", "planned_calls"):
                if t.get(k) is not None and (as_int(t.get(k)) is None or as_int(t.get(k)) < 0):
                    errs.append(f"{tw} ({fam}): {k} must be a whole number, 0 or more")
            if st in ("passed", "failed", "inconclusive"):
                any_run = True
                c, ps, fl = t.get("cases"), t.get("passed"), t.get("failed")
                if not all(is_count(x) for x in (c, ps, fl)):
                    errs.append(f"{tw} ({fam}): a run check needs whole-number cases, passed and failed")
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
                    warns.append(f"{tw} ({fam}): weakness found, but no example is recorded")
                if not t.get("evidence"):
                    warns.append(f"{tw} ({fam}): no evidence file recorded for a run check")
                if not str(t.get("result_note") or "").strip():
                    warns.append(f"{tw} ({fam}): no result_note; say what happened, counts first")
            elif st == "planned" and not str(t.get("method") or "").strip():
                warns.append(f"{w} ({fam}): planned with no method; say in a phrase how it would be tested")
            for k, ex in enumerate(t.get("examples") or []):
                if not isinstance(ex, dict) or ex.get("verdict") not in ("pass", "fail"):
                    errs.append(f"{tw} ({fam}): examples[{k}] needs verdict \"pass\" or \"fail\"")
                elif any(ex.get(x) is not None and not is_text(ex.get(x)) for x in ("input", "output", "note")):
                    errs.append(f"{tw} ({fam}): examples[{k}] input, output and note must be text")
            for k in ("why", "method", "result_note"):
                too_long(t.get(k), k, f"{w} ({fam}).{k}", warns)
        skipped = p.get("skipped") or []
        skipped_here = set()
        # Skips covered by another check, and a prompt whose text is not in the repository, are accounted for.
        if p.get("tier") in ("high", "medium") and not p.get("tests") and p.get("scope") != "unused" and p.get("text_in_repo") is not False \
                and any(isinstance(s, dict) and not s.get("covered_by") for s in as_list(skipped)):
            warns.append(f'{w}: every check skipped on a {p.get("tier")} prompt. If it was left out of scope rather than cleared, '
                         'plan its checks (status planned) and say so in limits. A skip reads as "not needed".')
        if not isinstance(skipped, list):
            errs.append(f'{w}.skipped must be a list of {{"families": [...] or "all", "why": "..."}}')
            skipped = []
        for j, s in enumerate(skipped):
            sw = f"{w}.skipped[{j}]"
            if not isinstance(s, dict) or not is_text(s.get("why")) or not s["why"].strip():
                errs.append(f'{sw}: must be {{"families": [...] or "all", "why": "..."}}')
                continue
            too_long(s.get("why"), "skip_why", f"{sw}.why", warns)
            fams = s.get("families")
            if fams == "all":
                fams = [f for f in FAMILY_IDS if f not in covered]
            elif not isinstance(fams, list) or not fams:
                errs.append(f"{sw}: families must be a non-empty list or \"all\"")
                continue
            if s.get("covered_by") is not None:
                problem = covered_by_problem(s["covered_by"], [f for f in fams if f in FAMILY_IDS], s.get("families") == "all", by_id, pid)
                if problem:
                    errs.append(f"{sw}.covered_by: {problem}")
            for fam in fams:
                if fam not in FAMILY_IDS:
                    errs.append(f"{sw}: family \"{fam}\" is not one of the twelve{did_you_mean(fam)}")
                elif covered.get(fam) == "test":
                    errs.append(f"{w}: family {fam} is both tested and skipped")
                elif fam in skipped_here:
                    errs.append(f"{w}: family {fam} is skipped twice")
                else:
                    covered[fam] = "skip"
                    skipped_here.add(fam)
        missing = [f for f in FAMILY_IDS if f not in covered]
        if missing:
            errs.append(f"{w}: no decision recorded for: {', '.join(missing)}. Add each to tests or to skipped with a reason.")
        if p.get("tier") == "high" and not any(v == "test" for v in covered.values()):
            warns.append(f"{w}: high tier but nothing is planned or run")
        check_findings(p.get("findings"), f"{w}.findings", errs, warns)
        if p.get("purpose") is not None:
            too_long(p.get("purpose"), "purpose", f"{w}.purpose", warns)
        for k in ("name", "app"):            # labels: only their length matters
            if len(str(p.get(k) or "")) > MAXLEN[k]:
                warns.append(f"{w}.{k}: {len(str(p[k]))} characters, the guide allows {MAXLEN[k]} (references/writing.md)")
    check_findings(d.get("findings"), "findings", errs, warns)
    too_long(proj.get("note"), "note", "project.note", warns)
    limits = d.get("limits") if str_list(d.get("limits")) else []
    for k, x in enumerate(limits):
        too_long(x, "limit", f"limits[{k}]", warns)
    if len(limits) > MAX_LIMITS:
        warns.append(f"limits has {len(limits)} entries; keep the {MAX_LIMITS} that matter most (references/writing.md)")
    if d.get("stage") == "plan" and any_run:
        errs.append('stage is "plan" but some checks have results. Set stage to "tested"')
    if d.get("stage") == "tested" and not any_run:
        errs.append('stage is "tested" but no check has a result. Set stage to "plan"')
    if not limits:
        warns.append("limits is empty; every audit has something it did not cover")
    if any_run and not str(proj.get("target_model") or "").strip():
        warns.append("project.target_model is empty; name the model the checks ran on")
    si = proj.get("target_model_stand_in")
    if si is not None and not isinstance(si, bool):
        errs.append("project.target_model_stand_in must be true or false")
    elif si and not str(proj.get("target_model") or "").strip():
        errs.append("project.target_model_stand_in is true, so project.target_model must name the stand-in")
    every = as_list(d.get("findings")) + [f for p in as_list(d.get("prompts")) if isinstance(p, dict) for f in as_list(p.get("findings"))]
    fids = [str(f.get("id")) for f in every if isinstance(f, dict) and f.get("id")]
    for x in sorted({x for x in fids if fids.count(x) > 1}):
        errs.append(f'finding id "{x}" is used more than once')
    known = record_paths(d)
    for ref in sorted({m.group(0) for m in citations(record_strings(d)[0]) if resolve_path(m.group(1), known) is None}):
        warns.append(f'"{ref[:80]}" names a file without its folder, and no single path in the record ends in it, so it is not linked. '
                     "Unless the file is at the repository root, write its full path")
    return errs, warns


# ---------------------------------------------------------------- helpers


# A path segment may be a route group or dynamic segment, as in Next.js: app/(chat)/[id]/page.tsx
SEG = r"(?:\([\w.-]+\)|\[(?:\.\.\.)?[\w.-]+\]|[\w.@-]+)"

LOC_RX = re.compile(rf"(?<![\w/.-])((?:{SEG}/)*{SEG}\.[A-Za-z][A-Za-z0-9]{{0,7}}):(\d+)(?:-(\d+))?")


def record_strings(d):
    """(texts, paths): every text value of the record, and every "path" value. Examples hold model
    output, not citations, so they are left out. A stack, not recursion: the record may be deep."""
    texts, paths, stack = [], set(), [d]
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            texts.append(x)
        elif isinstance(x, dict):
            if isinstance(x.get("path"), str):
                paths.add(x["path"])
            stack.extend(v for k, v in x.items() if k not in ("examples", "path"))
        elif isinstance(x, list):
            stack.extend(x)
    return texts, paths


def citations(texts):
    """Every path:line citation in the texts, as regex matches."""
    return [m for t in texts for m in LOC_RX.finditer(t)]


def record_paths(d):
    """Every full path the record names: "path" values, and citations that include a folder."""
    texts, paths = record_strings(d)
    return paths | {m.group(1) for m in citations(texts) if "/" in m.group(1)}


def resolve_path(path, known):
    """The path to link for a citation. A bare file name ("chat.ts") is matched to the one known path
    ending in it; with no match, or several, it is None, since a guessed link would lead nowhere."""
    if "/" in path or path in known:
        return path
    hits = [k for k in known if k.rsplit("/", 1)[-1] == path]
    return hits[0] if len(hits) == 1 else None
