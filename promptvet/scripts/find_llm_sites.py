#!/usr/bin/env python3
"""First-pass scanner: list every place in a codebase that looks like an LLM call or a prompt.

This is a wide net, not a verdict. It over-reports on purpose, because a missed prompt
is invisible to the person reviewing the audit while a false hit costs one glance.
Every hit still has to be read in context and linked to its call site by hand.

Usage:
    python find_llm_sites.py <repo-root> [--out hits.json] [--md hits.md]
                             [--wrapper NAME]... [--exclude DIR]... [--max-bytes N]

Second pass: once you know the project's own wrapper functions (say `ask` and
`llm.complete`), re-run with `--wrapper ask --wrapper llm.complete` to list every
caller. Those callers are the real call sites and no generic pattern can know them.

Standard library only. Reads files, writes only the output paths you give it.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from collections import Counter, defaultdict

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out", "target",
    ".venv", "venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".next", ".nuxt", ".turbo", ".cache", "coverage", ".tox", ".idea", ".gradle",
    "site-packages", "bower_components", ".terraform", "llm-audit", "prompt-audit",
}

CODE_EXT = {
    ".py", ".ipynb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb", ".java",
    ".kt", ".kts", ".scala", ".cs", ".php", ".rs", ".swift", ".sh", ".bash", ".zsh",
    ".ex", ".exs", ".dart", ".lua", ".r", ".jl", ".sql", ".vue", ".svelte",
}
TEXT_EXT = {
    ".md", ".mdx", ".txt", ".yaml", ".yml", ".json", ".jsonl", ".toml", ".ini", ".cfg",
    ".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".hbs", ".mustache", ".liquid",
    ".prompt", ".prompty", ".xml", ".html", ".erb", ".properties",
}

# (category, name, regex). Categories, from strongest to weakest evidence:
#   call        an SDK / HTTP call that sends something to a model
#   model_id    a hard-coded model name
#   framework   a prompt-building or agent abstraction
#   import      the file uses an LLM library (tells you where to read closely)
#   prompt_var  a variable, key or argument named like a prompt
#   prompt_text wording that reads like instructions to a model
#   role        chat-message role markers
I = re.IGNORECASE
PATTERNS: list[tuple[str, str, re.Pattern]] = [
    # --- calls -----------------------------------------------------------------
    ("call", "openai-chat", re.compile(r"\bchat\.completions\.(?:with_(?:raw|streaming)_response\.)?(create|parse|stream)\b")),
    ("call", "openai-responses", re.compile(r"\bresponses\.(?:with_(?:raw|streaming)_response\.)?(create|parse|stream)\s*\(")),
    ("call", "openai-legacy", re.compile(r"\b(ChatCompletion|Completion)\.a?create\b|\bcompletions\.create\s*\(")),
    ("call", "anthropic-messages", re.compile(r"\bmessages\.(?:with_(?:raw|streaming)_response\.)?(create|stream|parse|count_tokens)\s*\(|\bmessages\.batches\.create\b")),
    ("call", "generate-content", re.compile(r"\bgenerate_content(_stream|_async)?\s*\(|\b[gG]enerateContent(Stream)?\s*\(|\.start_chat\s*\(|\bchat\w*\.send_message\s*\(")),
    ("call", "vercel-ai-sdk", re.compile(r"\b(generateText|streamText|generateObject|streamObject|embedMany)\s*\(")),
    ("call", "go-clients", re.compile(r"\bllms\.GenerateFromSinglePrompt\b|\.CreateChatCompletion(Stream)?\s*\(|\.CreateMessages?\s*\(|\.CreateEmbeddings?\s*\(")),
    ("call", "go-call", re.compile(r"\.Call\s*\(\s*ctx\b")),
    ("call", "go-official", re.compile(r"\.(Messages|Chat\.Completions|Responses|Completions|Embeddings)\.(New|NewStreaming|Create)\s*\(")),
    ("call", "java-kotlin", re.compile(r"\bmessages\(\)\.(create|createStreaming|countTokens)\s*\(|\bchat\(\)\.completions\(\)\.(create|createStreaming)\s*\(|\bresponses\(\)\.create\s*\(")),
    ("call", "chat-payload", re.compile(r"[\"']messages[\"']\s*:\s*[\[\w]")),
    ("call", "litellm", re.compile(r"\blitellm\.a?(completion|text_completion|embedding|responses)\s*\(|\ba?completion\s*\(\s*(model\s*=|$)")),
    ("call", "bedrock", re.compile(r"\b(invoke_model(_with_response_stream)?|converse(_stream)?)\s*\(|\b(InvokeModel|Converse)(Stream)?Command\b")),
    ("call", "ollama", re.compile(r"\bollama\.(chat|generate|embed(dings)?)\s*\(")),
    ("call", "cohere-mistral-groq", re.compile(r"\b(co|cohere|mistral|groq)\w*\.(chat(\.complete|\.stream)?|generate|classify|summarize|rerank)\s*\(", I)),
    ("call", "huggingface", re.compile(r"\b(text_generation|chat_completion)\s*\(|\bpipeline\s*\(\s*[\"'](text-generation|text2text-generation|summarization|zero-shot-classification|conversational|question-answering|translation)")),
    ("call", "replicate", re.compile(r"\breplicate\.(run|stream|predictions\.create)\s*\(")),
    ("call", "generic-run", re.compile(r"\.(invoke|ainvoke|predict|apredict|batch|abatch|astream|stream|run|arun|call_as_llm|generate_prompt)\s*\(")),
    ("call", "generic-query", re.compile(r"\.(complete|acomplete|stream_complete|query|aquery)\s*\(|\bas_(query|chat)_engine\s*\(")),
    ("call", "embeddings", re.compile(r"\bembeddings\.create\s*\(|\bembed_(documents|query|content)\s*\(")),
    ("call", "agent-sdk", re.compile(r"\bRunner\.run(_sync|_streamed)?\s*\(|\bclaude_agent_sdk\b|\bClaudeSDKClient\b|\bquery\s*\(\s*\{?\s*prompt\b")),
    ("call", "cli-subprocess", re.compile(r"[\"'`\s](claude|llm|ollama|aichat|sgpt|gemini)\s+(-p|--print|run|prompt|chat)\b")),
    ("call", "http-endpoint", re.compile(
        r"api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com"
        r"|openai\.azure\.com|api\.mistral\.ai|api\.cohere\.(ai|com)|api\.groq\.com|api\.together\.(ai|xyz)"
        r"|openrouter\.ai/api|api\.fireworks\.ai|api\.perplexity\.ai|api\.deepseek\.com|api\.x\.ai"
        r"|bedrock-runtime|api-inference\.huggingface\.co|api\.replicate\.com|localhost:11434|/v1/chat/completions|/v1/messages\b|/v1/responses\b")),
    # --- frameworks ------------------------------------------------------------
    ("framework", "langchain-prompt", re.compile(r"\b(ChatPromptTemplate|PromptTemplate|FewShotPromptTemplate|MessagesPlaceholder|SystemMessagePromptTemplate|HumanMessagePromptTemplate)\b")),
    ("framework", "langchain-message", re.compile(r"\b(SystemMessage|HumanMessage|AIMessage)\s*\(")),
    ("framework", "langchain-model", re.compile(r"\b(Chat(OpenAI|Anthropic|GoogleGenerativeAI|VertexAI|Bedrock\w*|Ollama|Mistral\w*|Groq|Cohere)|AzureChatOpenAI|init_chat_model|LLMChain|create_react_agent|AgentExecutor|with_structured_output)\b")),
    ("framework", "prompt-hub", re.compile(r"\bhub\.pull\s*\(|\b(langfuse|promptlayer|humanloop|braintrust|portkey|helicone)\b[^\n]{0,60}\b(get_prompt|prompts?\.(get|pull|render)|load_prompt|run)\b", I)),
    ("framework", "dspy", re.compile(r"\bdspy\.(Signature|Predict|ChainOfThought|ReAct|Module|InputField|OutputField)\b")),
    ("framework", "pydantic-ai-instructor", re.compile(r"\binstructor\.(from_\w+|patch)\s*\(|\bresponse_model\s*=|\bAgent\s*\([^)\n]{0,120}(model|system_prompt|instructions)\s*=")),
    ("framework", "semantic-kernel-etc", re.compile(r"(?:^[ \t]*(?:from|import)\s+|require\(\s*[\"']|from\s+[\"'])@?(semantic_kernel|semantic-kernel|autogen|crewai|haystack|guidance|outlines|marvin|mirascope|baml_client|promptflow)\b")),
    ("model_id", "model-name", re.compile(
        r"[\"'`](?:(?:openai|anthropic|google|meta-llama|mistralai|x-ai|deepseek|cohere|qwen)/[\w.:-]+|gpt-[\w.-]+|o[134](?:-[\w-]+)?|chatgpt-[\w.-]+|claude-[\w.-]+|gemini-[\w.-]+"
        r"|llama-?\d[\w.:-]*|mistral-[\w.-]+|mixtral-[\w.-]+|command-r[\w-]*|deepseek-[\w.-]+|grok-[\w.-]+|text-embedding-[\w-]+)[\"'`]")),
    ("framework", "go-llm-types", re.compile(r"\bllms\.(Model|MessageContent|TextContent|TextParts|ChatMessageType\w*)\b")),
    ("framework", "tool-definition", re.compile(r"\binput_schema\b|\btool\s*\(\s*\{|\btools\s*:\s*\{|\b(tools|functions)\s*[:=]\s*\[|\btool_choice\b|\bfunction_call\b|@(tool|function_tool|mcp\.tool|server\.tool)\b")),
    # --- imports ---------------------------------------------------------------
    ("import", "llm-library", re.compile(
        r"^[ \t]*(from|import)\s+(openai|anthropic|google\.generativeai|google\.genai|google\s+import\s+genai|vertexai|mistralai|cohere|groq|together|litellm|ollama|replicate"
        r"|langchain\w*|langgraph|llama_index|transformers|huggingface_hub|dspy|instructor|pydantic_ai|agents|claude_agent_sdk|semantic_kernel|autogen|crewai|haystack)\b"
        r"|(require\(|from\s+)[\"'](openai|@anthropic-ai/[\w-]+|@google/(generative-ai|genai)|@google-cloud/vertexai|@mistralai/[\w-]+|cohere-ai|groq-sdk|ai|@ai-sdk/[\w-]+|ollama|replicate"
        r"|langchain|@langchain/[\w-]+|llamaindex|@aws-sdk/client-bedrock-runtime|@huggingface/inference|openai-edge)(/[\w./-]+)?[\"']"
        r"|\"github\.com/(sashabaranov/go-openai|openai/openai-go|anthropics/anthropic-sdk-go|tmc/langchaingo|google/generative-ai-go)", re.M)),
    # --- prompt-looking names ---------------------------------------------------
    ("prompt_var", "prompt-name", re.compile(
        r"(?<![\w.])[\w.]*(prompt|system_?(message|msg|instruction|text)|sys_?msg|instructions?|persona|preamble|few_?shot|meta_?prompt|rubric|grader|judge_?(template|criteria))[\w]*\s*[:=]\s*(\(|\[|\{|f?r?[\"'`]|dedent|textwrap|`|<<)", I)),
    ("prompt_var", "prompt-constant", re.compile(r"\b[A-Z][A-Z0-9_]*(?:ROLE|PERSONA|TEMPLATE|INSTRUCTIONS?|RULES|GUIDELINES)\s*[:=]\s*[fr]?(\"\"\"|'''|`)")),
    ("prompt_var", "prompt-kwarg", re.compile(r"\b(system|system_prompt|systemPrompt|system_instruction|systemInstruction|instructions|prompt|preamble)\s*[:=]\s*(f?r?[\"'`]|\w)", )),
    ("prompt_var", "prompt-file-load", re.compile(r"(open|read_text|readFile(Sync)?|load|get_template|render|read)\s*\([^)\n]{0,120}(prompt|\.j2|\.jinja|\.tmpl|\.prompty?|system[_-]?message|instruction)", I)),
    ("prompt_var", "prompt-path-string", re.compile(r"[\"'`][^\"'`\n]{0,80}(prompts?|instructions?|few[_-]?shots?)[^\"'`\n]{0,80}\.(txt|md|ya?ml|json|j2|jinja2?|tmpl|tpl|hbs|prompty?)[\"'`]|(?<![=\w])[\"'`]prompts[\"'`]", I)),
    # A template compiled from a variable: if that variable is user input, the user writes the prompt
    # (and, with a rich template engine, may reach functions the author never meant to expose).
    ("prompt_var", "template-from-variable", re.compile(
        r"\btemplate\.[^\n]{0,100}\.Parse\s*\(\s*[A-Za-z_][\w.\[\]]*\s*\)|\bfrom_string\s*\(\s*[A-Za-z_][\w.\[\]]*\s*[,)]"
        r"|\bjinja2\.Template\s*\(\s*[A-Za-z_]|\bHandlebars\.compile\s*\(\s*[A-Za-z_]|\bnew\s+Function\s*\(")),
    # --- prompt-looking wording --------------------------------------------------
    ("prompt_text", "persona", re.compile(r"\byou(?:'re| are) (?:a|an|the) [a-z][\w -]{2,50}|\bact as (?:a|an|the)\b|\byou will be (?:given|provided|acting|shown)\b|\byour (?:task|job|role|goal) is\b", I)),
    ("prompt_text", "output-instruction", re.compile(
        r"\b(?:respond|reply|answer|return|output|provide|give) (?:with )?(?:only|just|exactly|in (?:valid )?json|as (?:a )?json|strictly)\b|\bdo not (?:explain|include any|add any|output anything)\b"
        r"|\b(?:classify|categori[sz]e|summari[sz]e|translate|extract|rewrite|rate|score) (?:the|this|each|following)\b|\bchoose (?:one|exactly one) of\b|\bone of the following\b"
        r"|\bthink step[- ]by[- ]step\b|\bgiven the following\b|\bbased on the (?:above|following|context|conversation)\b|\buse the (?:context|following (?:context|information))\b", I)),
    ("prompt_text", "imperative", re.compile(
        r"(?:^|[\"'`>:]\s*|\.\s+)(?:please\s+)?(?:convert|turn|write|suggest|generate|list|identify|determine|decide|find|fix|correct|format|normali[sz]e|parse|explain|describe|compare|evaluate|check|detect|answer|draft|compose|rephrase|paraphrase|shorten|expand|label|tag|pick|select|rank)"
        r" (?:this|the|these|that|a|an|up to|one|two|three|each|all|any|whether|if|which)\b", I)),
    ("prompt_text", "delimiters", re.compile(r"<\/?(instructions|context|example|examples|document|documents|user_input|task|rules|output_format|thinking)>|###\s*(Instruction|Input|Response|Context|Task)\b", I)),
    # --- chat roles ------------------------------------------------------------
    ("role", "role-marker", re.compile(r"[\"']?role[\"']?\s*[:=]\s*[\"'`](system|user|assistant|developer|tool)[\"'`]")),
]

# Instruction files for coding assistants: prompts, but for the developers' tools, not the product.
TOOLING = (r"(^|/)(CLAUDE|CLAUDE\.local|AGENTS|GEMINI|SKILL|copilot-instructions)\.md$|\.instructions\.md$|\.mdc$"
           r"|(^|/)\.(cursorrules|windsurfrules|clinerules)(/|$)"
           r"|(^|/)\.(claude|cursor|windsurf|github)/(agents|commands|skills|rules|prompts|instructions|chatmodes)/")
TOOLING_PATH = re.compile(TOOLING, re.I)

# Whole files that are prompts by convention, whatever they contain.
PROMPT_PATH = re.compile(
    r"(^|/)(prompts?|templates?/prompts?|system[_-]?prompts?|instructions?|personas?|agents?|few[_-]?shots?)(/|$)"
    r"|prompt[^/]*\.(txt|md|mdx|ya?ml|json|j2|jinja2?|tmpl|tpl|hbs|mustache|toml|xml)$"
    r"|\.(prompt|prompty)$"
    r"|" + TOOLING, I)

GATED = {"generic-run", "generic-query", "pydantic-ai-instructor", "tool-definition"}
# A definition is not a call: `def f(`, `func f(`, and a Go interface method (`Name(ctx context.Context) error`).
DEF_LINE = re.compile(r"\s*(export\s+)?(async\s+)?(def|function|func|fn)\s|\s*[A-Za-z_]\w*\s*\(\s*\w+\s+[\w.*\[\]]+\s*[,)]")
MINIFIED_EXT = {".js", ".mjs", ".cjs", ".css", ".map", ".svg", ".html"}
UI_EXT = {".tsx", ".jsx", ".vue", ".svelte", ".html", ".css", ".scss"}
COMMENT_LINE = re.compile(r"\s*(//|/\*|\*\s|<!--)")
OFFLINE_PATH = re.compile(r"(^|/)(scripts?|bin|ci|\.github|\.gitlab|migrations?|benchmarks?|notebooks?)(/|$)|\.ipynb$", I)
DOC_PATH = re.compile(r"\.(md|mdx|rst|adoc)$", I)

# Logs and datasets can contain thousands of recorded prompts. One note per file is
# enough, and worth having: recorded request/response pairs are test evidence later.
DATA_EXT = {".jsonl", ".ndjson", ".log", ".csv", ".tsv"}
DATA_SAMPLE = 3

TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|specs|e2e|evals?|benchmarks?|fixtures|examples?|docs?|notebooks?)(/|$)|(_test|\.test|\.spec|_spec)\.\w+$|(^|/)test_[^/]+$", I)


def looks_binary(chunk: bytes) -> bool:
    return b"\0" in chunk


def iter_files(root: str, exclude: set[str], skipped: list[str], notes: list[str], used: set[str]):
    """Regular files under root. Symlinks are not followed, so nothing outside the repository is read."""
    links = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: notes.append(f"unreadable: {e.filename}")):
        keep = []
        for d in sorted(dirnames):
            rel = os.path.relpath(os.path.join(dirpath, d), root).replace(os.sep, "/")
            hit = {d, rel} & exclude
            if os.path.islink(os.path.join(dirpath, d)):
                links.append(rel + "/")
            elif d in SKIP_DIRS or hit:
                used.update(hit)
                skipped.append(rel + "/")
            else:
                keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                yield full
            elif stat.S_ISLNK(st.st_mode):
                links.append(os.path.relpath(full, root).replace(os.sep, "/"))
    if links:
        notes.append("symlinks not followed: " + ", ".join(links[:25]) + (f" ... and {len(links) - 25} more" if len(links) > 25 else ""))


def notebook_text(raw: str) -> str:
    """Flatten a notebook to its cell sources, one source line per output line."""
    try:
        nb = json.loads(raw)
    except ValueError:
        return raw
    lines: list[str] = []
    if not isinstance(nb, dict):
        return raw
    for cell in nb.get("cells") or []:
        if not isinstance(cell, dict):
            continue
        src = cell.get("source") or []
        if isinstance(src, str):
            src = src.split("\n")
        lines.extend(str(s).rstrip("\r\n") for s in src)
        lines.append("")
    return "\n".join(lines)


def scan_file(path: str, rel: str, max_bytes: int, wrappers: list[re.Pattern], name_of: dict):
    ext = os.path.splitext(path)[1].lower()
    base = os.path.basename(path)
    path_is_prompt = bool(PROMPT_PATH.search(rel))
    is_code = ext in CODE_EXT
    is_data = ext in DATA_EXT
    if not (is_code or is_data or ext in TEXT_EXT or path_is_prompt or base.startswith(".env") or base in {"Dockerfile", "Makefile"}):
        return [], None
    try:
        size = os.path.getsize(path)
        if size > max_bytes:
            return [], f"skipped (larger than {max_bytes} bytes): {rel}"
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        return [], f"unreadable: {rel} ({exc})"
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", errors="replace")
    elif looks_binary(data[:4096]):
        return [], (f"skipped as binary: {rel}" if is_code or ext in TEXT_EXT else None)
    else:
        text = data.decode("utf-8-sig", errors="replace")
    in_notebook = ext == ".ipynb"
    if in_notebook:
        text = notebook_text(text)

    has_llm_import = any(rx.search(text) for cat, _, rx in PATTERNS if cat == "import") or \
        bool(re.search(r"langchaingo|go-openai|openai-go|anthropic-sdk-go|generative-ai-go|google\.golang\.org/genai|ollama/api", text))
    hits = []
    # Split on newlines only, so line numbers match editors (splitlines also breaks on \f, U+2028 ...).
    lines = [x[:-1] if x.endswith("\r") else x for x in text.split("\n")]
    if path_is_prompt:
        first = next((x.strip() for x in lines if x.strip()), "")
        hits.append({"file": rel, "line": 1, "category": "prompt_file", "pattern": "prompt-path", "text": first[:200]})
    long_lines = 0
    ui_prompt_code = False
    for lineno, line in enumerate(lines, 1):
        if len(line) > 4000:  # minified bundles, lockfiles, embedded data: read the start only
            long_lines += 1
            line = line[:4000]
        seen = set()
        for rx in wrappers:
            if is_code and rx.search(line) and not DEF_LINE.match(line):
                hits.append({"file": rel, "line": lineno, "category": "wrapper_call", "pattern": name_of[rx],
                             "text": line.strip()[:200]})
                break
        for category, name, rx in PATTERNS:
            # Call and import patterns only mean something in code; prose that merely
            # mentions "messages.create(" in a README is noise.
            if category in ("call", "import", "framework") and not is_code:
                if not (category == "call" and name in ("http-endpoint", "cli-subprocess")):
                    continue
            if category in seen:
                continue
            # Generic method names (.run, .invoke, .query, response_model=) mean nothing
            # unless the file uses an LLM library; a definition line is not a call.
            if name in GATED and not has_llm_import:
                continue
            if category == "call" and DEF_LINE.match(line):
                continue
            if name == "imperative" and (len(line.strip()) < 50 or ext in UI_EXT or (is_code and COMMENT_LINE.match(line))):
                continue  # short lines, interface copy and code comments read like instructions but are not prompts
            m = rx.search(line)
            ui_code = m and name == "prompt-name" and ext in UI_EXT and m.group(0)[-1] in "([{"
            if ui_code:
                # `PromptInput = (` in a component file is code, not prompt text. One hit per
                # file is kept: it can mean users edit prompts in the app.
                if ui_prompt_code:
                    continue
                ui_prompt_code = True
            if m:
                seen.add(category)
                hits.append({"file": rel, "line": lineno, "category": category, "pattern": name,
                             "text": line.strip()[:200]})
                if ui_code:
                    hits[-1]["note"] = "interface code names a prompt; check whether users can view or edit prompts here"
    if in_notebook:
        for h in hits:
            h["note"] = "line number counts notebook cell-source lines, not lines of the .ipynb JSON"
    if is_data and len(hits) > DATA_SAMPLE:
        total = len({h["line"] for h in hits})
        hits = hits[:DATA_SAMPLE]
        for h in hits:
            h["category"] = "prompt_log"
            h["note"] = (f"data file with {total} prompt-like lines; first {DATA_SAMPLE} shown. "
                         "Possibly recorded model traffic: check whether inputs and responses are paired.")
    note = (f"{rel}: {long_lines} line(s) longer than 4000 characters, scanned in their first 4000 only"
            if long_lines and not is_data and ext not in MINIFIED_EXT else None)
    return hits, note


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--out", help="write full JSON here (default: stdout)")
    ap.add_argument("--md", help="also write a per-file markdown worklist here")
    ap.add_argument("--wrapper", action="append", default=[], metavar="NAME",
                    help="name of a project wrapper function or method (repeatable); lists its callers")
    ap.add_argument("--exclude", action="append", default=[], metavar="DIR",
                    help="directory name or path from the root to skip (repeatable, or comma-separated)")
    ap.add_argument("--max-bytes", type=int, default=1_500_000)
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print(f"not a directory: {root}", file=sys.stderr)
        return 2

    # A dotted name matches as a suffix, so `LLM.Call` finds `app.LLM.Call(`.
    wrappers = [re.compile(r"(?<!\w)" + re.escape(w) + r"\s*\(") for w in args.wrapper]
    name_of = dict(zip(wrappers, args.wrapper))
    all_hits, notes, nfiles = [], [], 0
    excluded = {x.strip().replace(os.sep, "/").strip("/") for item in args.exclude for x in item.split(",") if x.strip()}
    skipped_dirs: list[str] = []
    used: set[str] = set()
    own = {os.path.realpath(t) for t in (args.out, args.md) if t}   # never scan our own earlier output
    for path in iter_files(root, excluded, skipped_dirs, notes, used):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if os.path.realpath(path) in own:
            continue
        hits, note = scan_file(path, rel, args.max_bytes, wrappers, name_of)
        nfiles += 1
        if note:
            notes.append(note)
        for h in hits:
            h["scope"] = ("tooling" if TOOLING_PATH.search(rel) else
                          "data" if os.path.splitext(rel)[1].lower() in DATA_EXT else
                          "offline" if OFFLINE_PATH.search(rel) else
                          "docs" if (DOC_PATH.search(rel) and not PROMPT_PATH.search(rel)) else
                          "test_or_docs" if TEST_PATH.search(rel) else "runtime")
        all_hits.extend(hits)

    by_file: dict[str, list] = defaultdict(list)
    for h in all_hits:
        by_file[h["file"]].append(h)

    strength = {"model_id": 2, "call": 0, "wrapper_call": 0, "prompt_log": 7, "prompt_file": 1, "framework": 2, "role": 3, "prompt_var": 4, "prompt_text": 5, "import": 6}

    def file_rank(item):
        cats = {h["category"] for h in item[1]}
        scope_rank = {"runtime": 0, "offline": 1, "test_or_docs": 2, "docs": 3, "data": 4, "tooling": 5}
        return (scope_rank.get(item[1][0]["scope"], 9), min(strength[c] for c in cats), -len(item[1]), item[0])

    files_summary = []
    for f, hs in sorted(by_file.items(), key=file_rank):
        files_summary.append({"file": f, "scope": hs[0]["scope"],
                              "categories": dict(Counter(h["category"] for h in hs)),
                              "lines": sorted({h["line"] for h in hs})})

    if skipped_dirs:
        ignorable = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "prompt-audit", "llm-audit"}
        worth = [d for d in skipped_dirs if d.rstrip("/").split("/")[-1] not in ignorable]
        shown = worth[:25] + ([f"... and {len(worth) - 25} more"] if len(worth) > 25 else [])
        if shown:
            notes.append("directories skipped by default or by --exclude (check none holds product code): " + ", ".join(shown))

    result = {
        "root": root,
        "files_walked": nfiles,
        "files_with_hits": len(by_file),
        "hits_by_category": dict(Counter(h["category"] for h in all_hits)),
        "wrappers_searched": args.wrapper,
        "notes": notes,
        "files": files_summary,
        "hits": all_hits,
    }

    for x in sorted(excluded - used):
        print(f"warning: --exclude {x} matched no directory", file=sys.stderr)
    for target in (args.out, args.md):
        if target and os.path.dirname(target):
            os.makedirs(os.path.dirname(target), exist_ok=True)
    payload = json.dumps(result, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
    else:
        print(payload)

    if args.md:
        out = [f"# LLM site scan: {os.path.basename(root)}", "",
               f"{nfiles} files walked, {len(by_file)} with hits. Every file below needs reading; tick it off when its hits are resolved into inventory entries or dismissed.", ""]
        for fs in files_summary:
            cats = ", ".join(f"{k}×{v}" for k, v in fs["categories"].items())
            out.append(f"- [ ] `{fs['file']}` ({fs['scope']}) — {cats}")
            for h in by_file[fs["file"]]:
                out.append(f"    - `{h['file']}:{h['line']}` [{h['category']}/{h['pattern']}] {h['text'][:120]}")
            for note in dict.fromkeys(h["note"] for h in by_file[fs["file"]] if h.get("note")):
                out.append(f"    - note: {note}")
        if notes:
            out += ["", "## Not scanned", ""] + [f"- {n}" for n in notes]
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write("\n".join(out) + "\n")

    log = sys.stdout if args.out else sys.stderr          # keep stdout clean when it carries the JSON
    print(f"{nfiles} files walked, {len(by_file)} with hits, {len(all_hits)} hits: "
          + ", ".join(f"{k}={v}" for k, v in sorted(result["hits_by_category"].items())), file=log)
    if args.wrapper:
        print("wrapper calls: " + ", ".join(f"{w}={sum(1 for h in all_hits if h.get('pattern') == w)}" for w in args.wrapper), file=log)
    for label, path in (("JSON", args.out), ("worklist", args.md)):
        if path:
            print(f"{label}: {os.path.abspath(path)}", file=log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
