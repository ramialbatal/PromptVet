#!/usr/bin/env python3
"""First-pass scanner: list every place in a codebase that looks like an LLM call or a prompt.

This is a wide net, not a verdict. It over-reports on purpose, because a missed prompt
is invisible to the person reviewing the audit while a false hit costs one glance.
Every hit still has to be read in context and linked to its call site by hand.

Usage:
    python find_llm_sites.py <repo-root> [--out hits.json] [--md hits.md]
                             [--wrapper NAME]... [--exclude DIR]... [--max-bytes N] [--jobs N]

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
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # works under python -I too
from _common import InputError, md_code, md_text, same_file, write_atomic

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out", "target",
    ".venv", "venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".next", ".nuxt", ".turbo", ".cache", "coverage", ".tox", ".idea", ".gradle",
    "site-packages", "bower_components", ".terraform", "llm-audit", "prompt-audit",
}

CODE_EXT = {
    ".py", ".ipynb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb", ".java",
    ".kt", ".kts", ".scala", ".cs", ".razor", ".cshtml", ".php", ".rs", ".swift", ".sh", ".bash", ".zsh",
    ".ex", ".exs", ".dart", ".lua", ".r", ".jl", ".sql", ".vue", ".svelte", ".rake", ".gemspec",
}
TEXT_EXT = {
    ".md", ".mdx", ".txt", ".yaml", ".yml", ".json", ".jsonl", ".toml", ".ini", ".cfg",
    ".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".hbs", ".mustache", ".liquid",
    ".prompt", ".prompty", ".xml", ".html", ".erb", ".properties",
    ".csproj", ".fsproj", ".vbproj", ".props", ".gradle", ".bicep", ".tf", ".hcl", ".tt", ".hl",
    # translation catalogues: apps often keep their prompts next to the interface copy
    ".strings", ".stringsdict", ".xcstrings", ".resx", ".po", ".arb",
}
# Copies kept beside the real file (`config.yaml.bak`, `.env.example`) are read as the inner type.
SIDE_COPY_EXT = {".bak", ".orig", ".example", ".sample", ".dist", ".default"}

# (category, name, regex). Categories, from strongest to weakest evidence:
#   call        an SDK / HTTP call that sends something to a model
#   model_id    a hard-coded model name
#   framework   a prompt-building or agent abstraction
#   import      the file uses an LLM library (tells you where to read closely)
#   prompt_var  a variable, key or argument named like a prompt
#   prompt_text wording that reads like instructions to a model
#   role        chat-message role markers
#   hidden_text characters a reader cannot see but a model reads
ICASE = re.IGNORECASE

def rx(*alternatives: str, flags: int = 0) -> re.Pattern:
    """One regex from alternatives listed one per line, so long patterns stay readable."""
    return re.compile("|".join(alternatives), flags)


class NameRule:
    r"""Finds a name with `finder` (group "name", at most 80 characters) and keeps it if `wanted(name)`.

    "A verb, then chat_completion somewhere in the name" written as one regex
    (`\w*verb\w*chat_completion\w*\(`) backtracks for seconds on one crafted line;
    here each name is read once and tested on its own. Offers `search` like a regex.
    """

    def __init__(self, finder: re.Pattern, wanted, pattern: str):
        self.finder, self.wanted, self.pattern, self.flags = finder, wanted, pattern, 0

    def search(self, line: str):
        return next((m for m in self.finder.finditer(line) if self.wanted(m.group("name"))), None)


class AnyOf:
    """Several matchers read as one rule; the earliest match wins."""

    def __init__(self, *parts):
        self.parts, self.flags = parts, 0
        self.pattern = "|".join(part.pattern for part in parts)

    def search(self, line: str):
        found = [m for m in (part.search(line) for part in self.parts) if m]
        return min(found, key=lambda m: m.start()) if found else None


CALLED = re.compile(r"\b(?P<name>\w{1,80})\b\s*\(")                   # `name(`
METHOD_ON = re.compile(r"\.(?P<name>\w{1,80})\s*\(\s*&?(?:prompt|messages|llm_messages|input_messages|chat_history|final_?[pP]rompt|promptMessages)\b")
DEFINED = re.compile(r"\b(?:fn|func|function|def)\s+(?:\([^)\n]{0,80}\)\s*)?(?P<name>\w{1,80})\b\s*[<(]")
_CHAT_COMPLETION = re.compile(r"chat_?completion", ICASE)
_CALL_VERB = re.compile(r"(?:^|_)(?:generate|create|send|request|fetch|run|stream|get|call)", ICASE)
_CHAT_COMPLETION_HANDLER = re.compile(r"chat_?completions?_?(?:stream|handler|with_?backoff)", ICASE)
_SNAKE_SETTER = re.compile(r"(?:add|update|apply|insert|append|prepend|set)_")
_SNAKE_TURN = re.compile(r"(?:system|user)_(?:message|prompt)")
_CAMEL_SETTER = re.compile(r"(?:add|apply|append|prepend|set|build|get|construct)[A-Z_]")
_CAMEL_TURN = re.compile(r"SystemMessage|SystemPrompt|UserPrompt|(?:Agent|System|Model|Llm|LLM)[A-Za-z]{0,20}Instructions?")
_BUILD_INSTRUCTIONS = re.compile(r"(?:add|apply|append|prepend|build)(?:[A-Z]\w{0,40})?Instructions")
_PROMPT_DEF = re.compile(r"[pP]rompt|[iI]nstructions|SystemMessage|system_message|ToolDef|[tT]oolDescriptions?|ScratchPad")
_TEMPLATE_DEF = re.compile(r"_template|[a-z]Template")
_NOT_PROMPT_DEF = re.compile(r"render_template|get_template|load_template|[tT]est")


def chat_completion_fn(name: str) -> bool:
    """`get_chat_completion`, `createChatCompletion`, `chat_completion_stream`."""
    at = _CHAT_COMPLETION.search(name)
    if not at:
        return False
    if at.start() == 0:
        return bool(_CHAT_COMPLETION_HANDLER.match(name))
    return bool(_CALL_VERB.search(name, 0, at.start()))


def turn_builder(name: str) -> bool:
    """`add_system_message`, `set_user_prompt_for`, `buildSystemPrompt`, `getAgentInstructions`, `buildInstructions`."""
    snake = _SNAKE_SETTER.search(name)
    if snake and _SNAKE_TURN.search(name, snake.end()):
        return True
    return bool(_CAMEL_SETTER.match(name) and _CAMEL_TURN.search(name)) or bool(_BUILD_INSTRUCTIONS.match(name))


def prompt_def(name: str) -> bool:
    return bool(_PROMPT_DEF.search(name)) and not _NOT_PROMPT_DEF.match(name)


def template_def(name: str) -> bool:
    return bool(_TEMPLATE_DEF.search(name)) and not _NOT_PROMPT_DEF.match(name)

PATTERNS: list[tuple[str, str, re.Pattern]] = [
    # --- calls -----------------------------------------------------------------
    ("call", "openai-chat", re.compile(r"\bchat\.completions\.(?:with_(?:raw|streaming)_response\.)?(create|parse|stream)\b")),
    ("call", "openai-responses", re.compile(r"\bresponses\.(?:with_(?:raw|streaming)_response\.)?(create|parse|stream)\s*\(")),
    ("call", "openai-legacy", re.compile(r"\b(ChatCompletion|Completion)\.a?create\b|\bcompletions\.create\s*\(")),
    ("call", "anthropic-messages", rx(
        r"\bmessages\.(?:with_(?:raw|streaming)_response\.)?(create|stream|parse|count_tokens)\s*\(",
        r"\bmessages\.batches\.create\b",
    )),
    ("call", "generate-content", rx(
        r"\bgenerate_content(_stream|_async)?\s*\(",
        r"\b[gG]enerateContent(Stream)?\s*\(",
        r"\.start_chat\s*\(",
        r"\bchat\w*\.send_message\s*\(",
    )),
    ("call", "vercel-ai-sdk", re.compile(r"\b(generateText|streamText|generateObject|streamObject|embedMany)\s*\(")),
    ("call", "go-clients", rx(
        r"\bllms\.GenerateFromSinglePrompt\b",
        r"\.[cC]reate(Chat)?Completion(Stream)?\s*\(",
        r"\b\w*[mM]odel\.(Generate|Stream)\s*\(\s*ctx\b",
        r"\.CreateMessages?\s*\(",
        r"\.CreateEmbeddings?\s*\(",
    )),
    ("call", "go-call", re.compile(r"\.Call\s*\(\s*ctx\b")),
    ("call", "go-official", re.compile(r"\.(Messages|Chat\.Completions|Responses|Completions|Embeddings)\.(New|NewStreaming|Create)\s*\(")),
    ("call", "java-kotlin", rx(
        r"\bmessages\(\)\.(create|createStreaming|countTokens)\s*\(",
        r"\bchat\(\)\.completions\(\)\.(create|createStreaming)\s*\(",
        r"\bresponses\(\)\.create\s*\(",
    )),
    ("call", "chat-payload", re.compile(r"[\"']messages[\"']\s*:\s*[\[\w]")),
    ("call", "litellm", re.compile(r"\blitellm\.a?(completion|text_completion|embedding|responses)\s*\(|\ba?completion\s*\(\s*(model\s*=|$)")),
    ("call", "bedrock", rx(
        r"\b(invoke_model(_with_response_stream)?|converse(_stream)?)\s*\(",
        r"\b(InvokeModel|Converse)(Stream)?Command\b",
        r"\.(InvokeModel(WithResponseStream)?|Converse(Stream)?)\s*\(",
    )),
    ("call", "crew-kickoff", re.compile(r"\.kickoff(_async|_for_each(_async)?)?\s*\(")),
    ("call", "llm-object", rx(
        r"(?<![\w.])@?(llm|chat_model|chatModel|model_client|llm_client|llmClient)\.(chat|complete|completion|generate|summarize|ask)\s*\(",
    )),
    # JVM and .NET clients: langchain4j / Spring AI (`chatModel.chat(`, `chatClient.prompt()`), Semantic Kernel, Azure OpenAI.
    ("call", "jvm-dotnet", rx(
        r"\b\w*(?:[cC]hat|[lL]anguage|[sS]treaming)?[mM]odel\.(chat|generate)\s*\(",
        r"\bchatClient\.prompt\s*\(",
        r"\.(InvokePromptAsync|InvokeAsync|GetChatMessageContentsAsync|GetChatMessageContentAsync|GetStreamingChatMessageContentsAsync|GetChatCompletions(Streaming)?Async|CompleteChat(Streaming)?(Async)?|GetImageGenerationsAsync|GetEmbeddingsAsync|GenerateEmbeddings?Async|GetResponseAsync|GetStreamingResponseAsync)\s*\(",
    )),
    ("call", "ollama", re.compile(r"\bollama(Kit)?\.(chat|generate|embed(dings)?)\s*\(")),
    # Ruby, PHP and Swift clients: ruby_llm, openai-php, Apple Foundation Models.
    ("call", "ruby-php-swift", rx(
        r"\bRubyLLM\.(chat|embed|paint)\b",
        r"\.with_instructions\s*\(",
        r"->chat\(\)->create\s*\(",
        r"\bLanguageModelSession\s*\(",
    )),
    ("call", "cohere-mistral-groq", rx(
        r"\b(co|cohere|mistral|groq)\w*\.(chat(\.complete|\.stream)?|generate|classify|summarize|rerank)\s*\(",
        flags=ICASE,
    )),
    ("call", "huggingface", rx(
        r"\b(text_generation|chat_completion)\s*\(",
        r"""\bpipeline\s*\(\s*[\"'](text-generation|text2text-generation|summarization|zero-shot-classification|conversational|question-answering|translation)""",
    )),
    ("call", "replicate", re.compile(r"\breplicate\.(run|stream|predictions\.create)\s*\(")),
    ("call", "generic-run", rx(
        r"\.(invoke|ainvoke|predict|apredict|batch|abatch|astream|stream(?!\s*\(\)\s*\.)|run|arun|call_as_llm|generate_prompt)\s*\(",
    )),
    ("call", "generic-query", re.compile(r"\.(complete|acomplete|stream_complete|query|aquery)\s*\(|\bas_(query|chat)_engine\s*\(")),
    ("call", "embeddings", re.compile(r"\bembeddings\.create\s*\(|\bembed_(documents|query|content)\s*\(")),
    ("call", "agent-sdk", re.compile(r"\bRunner\.run(_sync|_streamed)?\s*\(|\bclaude_agent_sdk\b|\bClaudeSDKClient\b|\bquery\s*\(\s*\{?\s*prompt\b")),
    ("call", "cli-subprocess", rx(
        r"""[\"'`\s](claude|llm|ollama|aichat|sgpt|gemini|codex)(\s+|[\"']\s*,\s*[\"'])(-p|--print|run|prompt|chat|exec)\b""",
    )),
    # Model clients by name (`model_client.create(`, `chatCompletionsClient.CompleteAsync(`,
    # `o.client.GenerateChat(` is caught by the next rule), `llm.streamChat(`, and functions named
    # for a chat completion or an LLM request: library code imports its own modules, so no gate.
    ("call", "client-call", AnyOf(rx(
        r"\b\w*(?:[mM]odel|[lL]lm|LLM|[cC]hat|[cC]ompletions?|[aA]i|AI|[aA]nthropic|[oO]pen[aA][iI]|[gG]emini|[oO]llama)_?[cC]lient\.(?:create|complete|chat|generate|stream|send_?message|predict|invoke|Create|Complete|Chat|Generate|Stream|SendMessage|Predict)\w*\s*\(",
        r"\b(?:self\.|this\.)?_?(?:llm|chat_?model|chatModel|llmApi)\.(?:create|complete|chat|generate|stream|invoke|ainvoke|predict|call)\w*\s*\(",
        r"\bclient\.(?:CreateChat|GenerateChat|GenerateContent|GenerateText|CreateGeneration|ChatStream|Chat|Generate)\w*\s*\(\s*(?:ctx|callOptions|req|request|\w+\.Model)\b",
        r"\b(?:request|call|invoke|query|ask|create|run|send|fetch)_?(?:llm|LLM|Llm)\w*\s*\(",
        r"\bfetchChat(?:Stream|Completion|Response)\w*\s*\(",
        r"\.chat\(\)\s*\.create(?:_stream)?\s*\(",
        r"\b(?:GenerateReply|GetChatMessageContents|GetStreamingChatMessageContents|CompleteChat|InvokePrompt)\w*\s*\(",
        r"\bget_(?:streaming_)?chat_message_contents\s*\(",
    ), NameRule(CALLED, chat_completion_fn, "<a function named for a chat completion>"),
       NameRule(METHOD_ON, re.compile(r"generate|complete|[cC]hat").search, "<.generate|complete|chat(prompt|messages>"))),
    # Calls that pass the conversation (`.create(messages`, `.send(messages=`, Go `.SendMessage(ctx`):
    # ordinary code uses the same shapes, so only in files that use an LLM library.
    ("call", "message-call", AnyOf(rx(
        r"\.\w+\s*\(\s*messages\s*=",
        r"\.SendMessage(?:Stream)?\s*\(\s*ctx\b",
    ), NameRule(METHOD_ON, re.compile(r"[cC]reate").search, "<.create(prompt|messages>"))),
    ("call", "http-endpoint", rx(
        r"api\.openai\.com",
        r"api\.anthropic\.com",
        r"generativelanguage\.googleapis\.com",
        r"aiplatform\.googleapis\.com",
        r"openai\.azure\.com",
        r"api\.mistral\.ai",
        r"api\.cohere\.(ai|com)",
        r"api\.groq\.com",
        r"api\.together\.(ai|xyz)",
        r"openrouter\.ai/api",
        r"api\.fireworks\.ai",
        r"api\.perplexity\.ai",
        r"api\.deepseek\.com",
        r"api\.x\.ai",
        r"bedrock-runtime",
        r"api-inference\.huggingface\.co",
        r"api\.replicate\.com",
        r"localhost:11434",
        r"\bchat/completions\b",
        r"/v1/messages\b",
        r"/v1/responses\b",
        r"""[\"'`]/?api/(chat|generate)[\"'`]""",
        r":(?:stream)?[gG]enerateContent\b",
        r"/v1/(chat|completion)-messages\b",
        r"""[\"'`]/chat-messages[\"'`]""",
        r"/v1/workflows/run\b",
        # providers based in China
        r"dashscope(-intl)?\.aliyuncs\.com",
        r"ark\.cn-\w+\.volces\.com",
        r"open\.bigmodel\.cn",
        r"api\.moonshot\.(cn|ai)",
        r"api\.siliconflow\.(cn|com)",
        r"qianfan\.baidubce\.com",
        r"aip\.baidubce\.com",
        r"hunyuan\.(cloud\.)?tencent(cloudapi)?\.com",
        r"spark-api(-open)?\.xf-yun\.com",
        r"api\.minimax(i)?\.(chat|io)",
        r"api\.lingyiwanwu\.com",
        r"api\.baichuan-ai\.com",
        r"api\.dify\.ai",
    )),
    # --- frameworks ------------------------------------------------------------
    ("framework", "langchain-prompt", rx(
        r"\b(ChatPromptTemplate|PromptTemplate|FewShotPromptTemplate|MessagesPlaceholder|SystemMessagePromptTemplate|HumanMessagePromptTemplate)\b",
    )),
    ("framework", "langchain-message", re.compile(r"\b(SystemMessage|HumanMessage|AIMessage)\s*\(")),
    ("framework", "langchain-model", rx(
        r"\b(Chat(OpenAI|Anthropic|GoogleGenerativeAI|VertexAI|Bedrock\w*|Ollama|Mistral\w*|Groq|Cohere)|AzureChatOpenAI|init_chat_model|LLMChain|create_react_agent|create_agent|create_deep_agent|AgentExecutor|with_structured_output)\b",
    )),
    # Builders that set the system or user turn: langchain4j and Spring AI, Koog, eino.
    ("framework", "prompt-builder", AnyOf(rx(
        r"\bChatCompletionRequest\w*Message::(?:System|User|Assistant)\b",
        r"\.(systemMessage|userMessage|defaultSystem|defaultUser)\s*\(",
        r"\bchatClient\b[^\n]{0,60}\.(system|user)\s*\(",
        r'^\s*\.(system|user)\s*\(\s*[\"\w]',
        r"\bschema\.(System|User|Assistant)Message\s*\(",
        r"\bFromMessages\s*\(\s*schema\.",
        r"\b(CompressingQueryTransformer|ExpandingQueryTransformer|DefaultRetrievalAugmentor|RewriteQueryTransformer|QuestionAnswerAdvisor|MultiQueryExpander)\b",
    ), NameRule(CALLED, turn_builder, "<a function that sets the system or user turn>"))),
    # Message objects (`new UserMessage(text)`): chat apps name their own classes the same way.
    ("framework", "message-builder", re.compile(r"\b(?:System|User|Assistant|Human|Developer)Message\s*\((?!\s*\))")),
    ("framework", "prompt-hub", rx(
        r"\bhub\.pull\s*\(",
        r"\b(langfuse|promptlayer|humanloop|braintrust|portkey|helicone)\b[^\n]{0,60}\b(get_prompt|prompts?\.(get|pull|render)|load_prompt|run)\b",
        flags=ICASE,
    )),
    ("framework", "dspy", re.compile(r"\bdspy\.(Signature|Predict|ChainOfThought|ReAct|Module|InputField|OutputField|Example)\b|\.demos\s*=")),
    ("framework", "pydantic-ai-instructor", rx(
        r"\binstructor\.(from_\w+|patch)\s*\(",
        r"\bresponse_model\s*=",
        r"\bAgent\s*\([^)\n]{0,120}(model|system_prompt|instructions)\s*=",
    )),
    ("framework", "semantic-kernel-etc", rx(
        r"""(?:^[ \t]*(?:from|import)\s+|require\(\s*[\"']|from\s+[\"'])@?(semantic_kernel|semantic-kernel|autogen|crewai|haystack|guidance|outlines|marvin|mirascope|baml_client|promptflow)\b""",
    )),
    ("model_id", "model-name", rx(
        # model ids, including Bedrock ids with a region prefix
        r"""[\"'`](?:(?:openai|anthropic|google|meta-llama|mistralai|x-ai|deepseek|cohere|qwen|moonshotai|microsoft|amazon|nvidia|perplexity|z-ai|minimax)/(?=[\w.:-]*[\d-])[\w.:-]+|(?:(?:global|us|eu|apac|jp|au)\.)?(?:anthropic|amazon|meta|mistral|openai|cohere|ai21|deepseek|qwen)\.(?=[\w.:-]*\d)[\w.:-]+|gpt-(?:\d|4o|image|realtime|oss|audio|4\.)[\w.-]*|o[134](?:-[\w-]+)?|chatgpt-(?:\d|4o)[\w.-]*|claude-(?:\d|instant|opus|sonnet|haiku|fable|v\d)[\w.-]*|gemini-(?:\d|pro|flash|ultra|exp|embedding)[\w.-]*|llama-?\d[\w.:-]*|mistral-[\w.-]+|mixtral-[\w.-]+|command-r[\w-]*|deepseek-[\w.-]+|grok-[\w.-]+|text-embedding-[\w-]+|kimi-[\w.-]+|qwen[\d.]*-[\w.-]+|qwq-[\w.-]+|phi-\d[\w.-]*|glm-\d[\w.-]*|doubao-[\w.-]+|ernie-[\w.-]+|moonshot-v\d[\w.-]*|hunyuan-[\w.-]+|abab\d[\w.-]*|yi-(?:large|lightning|medium)[\w.-]*|baichuan\d[\w.-]*)[\"'`]""",
    )),
    ("prompt_var", "prompt-annotation", rx(
        r"^\s*@(SystemMessage|UserMessage|StructuredPrompt|AiService|Agent|SystemPrompt|UserPrompt)\b",
        r"\b(SystemMessage|UserMessage|AiMessage|PromptTemplate|SystemPromptTemplate)\.from\s*\(",
    )),
    ("framework", "go-llm-types", rx(
        r"\bprompts\.New\w*(?:Prompt|Template)\w*\s*\(",
        r"\bchains\.(?:Predict|Call|Run)\s*\(",
        r"\bllms\.(Model|MessageContent|TextContent|TextParts|ChatMessageType\w*)\b",
    )),
    # Tool declarations the model reads, in languages with no import we can gate on reliably.
    ("framework", "tool-annotation", rx(
        r"^\s*@Tool\b",
        r'@P\s*\(\s*\"',
        r'@Description\s*\(\s*\"',
        r"\bdefine_function\s+:",
        r"\[(KernelFunction|Description)\b",
        r"\bregister_tools\b",
        r"\bTool\.function\s*\(",
    )),
    # Tools built with a helper (`tool("name", "what it does", ...)`, `createTool({`), MCP tool specs,
    # Kotlin `@LLMDescription`, JSON function definitions: the model reads these descriptions.
    ("framework", "tool-builder", rx(
        r"\bToolSchema\s*\(",
        r"""\btype\s*:\s*[\"\']function[\"\']""",
        r"\bfunc\s*\([^)]*\)\s*Description\(\)\s*string",
        r"""\b(?:create|define|New|new)?[tT]ool(?:<[^>\n]*>)?\s*\(\s*(?:\{|[\"'`][\w-]+[\"'`]\s*,\s*[\"'`]?)""",
        r"\bWithDescription\s*\(",
        r"^\s*def\s+(?:self\.)?(?:description|instructions|system_prompt)\s*$",
        r"\bdescription\s*:\s*(?:(?:tr|NSLocalizedString)\s*\(|String\s*\(\s*localized\s*:)",
        r"@LLMDescription\b",
        r"\btypes\.Tool\s*\(",
        r"""[\"']type[\"']\s*:\s*[\"']function[\"']""",
    )),
    ("framework", "spec-description", rx(
        r"""^\s*[\"']description[\"']\s*:\s*[\"'(]""",
        r"^\s*description\s*:\s*$",
        r"""^\s*[dD]escription\s*:\s*[`\"'][A-Z][^`\"'\n]{20}""",
        r"""\bdescription\s*(?::\s*str\s*)?=\s*(?:f?[\"']{1,3}[A-Z][^\"'\n]{20}|\(\s*$|f?\"\"\"\s*$)""",
    )),
    ("framework", "zod-describe", re.compile(r"\.describe\s*\(\s*(?:[\"'`]\w|$)")),
    ("framework", "tool-definition", rx(
        r"\binput_schema\b",
        r"\btool\s*\(\s*\{",
        r"\btools\s*:\s*\{",
        r"\b(tools|functions)\s*[:=]\s*\[",
        r"\btool_choice\b",
        r"\bfunction_call\b",
        r"@(tool|function_tool|mcp\.tool|server\.tool)\b",
    )),
    # --- imports ---------------------------------------------------------------
    ("import", "llm-library", rx(
        r"^[ \t]*(from|import)\s+(openai|anthropic|google\.generativeai|google\.genai|google\s+import\s+genai|vertexai|mistralai|cohere|groq|together|litellm|ollama|replicate|langchain\w*|langgraph|llama_index|transformers|huggingface_hub|dspy|instructor|pydantic_ai|mcp|fastmcp|deepagents|strands|smolagents|zhipuai|dashscope|qianfan|agents(?=\s+import\s+[^\n]*\b(Agent|Runner|function_tool|ModelSettings)\b)|claude_agent_sdk|semantic_kernel|autogen(?:_\w+)?|crewai(_tools)?|haystack)\b",
        r"""(require\(|from\s+)[\"'](openai|@anthropic-ai/[\w-]+|@google/(generative-ai|genai)|@google-cloud/vertexai|@mistralai/[\w-]+|cohere-ai|groq-sdk|ai|@ai-sdk/[\w-]+|ollama|replicate|langchain|@langchain/[\w-]+|llamaindex|@aws-sdk/client-bedrock-runtime|@huggingface/inference|openai-edge)(/[\w./-]+)?[\"']""",
        r'\"github\.com/(sashabaranov/go-openai|openai/openai-go|anthropics/anthropic-sdk-go|tmc/langchaingo|google/generative-ai-go|cloudwego/eino|chaitin/ModelKit|mark3labs/mcp-go|modelcontextprotocol/go-sdk)',
        r"^[ \t]*import\s+(OllamaKit|OpenAI|FoundationModels|GoogleGenerativeAI|SwiftAnthropic|AnthropicSwiftSDK)\s*$",
        r"^[ \t]*import\s+ai\.koog\b",
        '^[ \\t]*use\\s+(OpenAI|Anthropic|LLPhant)\\\\',
        r"^[ \t]*import\s+(static\s+)?(dev\.langchain4j|org\.springframework\.ai|com\.azure\.ai\.openai|com\.openai|com\.anthropic|io\.quarkiverse\.langchain4j)\b",
        r"^[ \t]*using\s+(Microsoft\.SemanticKernel|Azure\.AI\.OpenAI|OpenAI|Anthropic|Microsoft\.Extensions\.AI)\b",
        r"""^[ \t]*require\s+[\"'](langchain|openai|anthropic|ruby/openai|ruby_llm|gemini-ai|ollama-ai)[\"']""",
        r"^[ \t]*use\s+(async_openai|openai_api_rust|anthropic|ollama_rs|rig|genai)::",
        flags=re.M,
    )),
    # --- prompt-looking names ---------------------------------------------------
    ("prompt_var", "prompt-name", rx(
        r"""(?<![\w.])[\w.]{0,80}(prompt|promt|system_?(message|msg|instruction|text)|sys_?msg|instructions?|persona|preamble|few_?shot|meta_?prompt|rubric|grader|guidelines|for_?llm|for_?model|judge_?(template|criteria))\w{0,80}[\"']?(?:\s*:\s*[&\w<>\[\]'.,|][&\w<>\[\]'.,| ]{0,39}?)?(?:\s*(?::=|[:=])\s*(\(|\[|\{|[$@]{0,2}f?r?#*[\"'`]|dedent|textwrap|`|<<|include_str!|[A-Za-z_][\w.]*\(|[|>][-+]?\s*$)|\s*=\s*$)""",
        r"""(?<![\w.])\w{0,80}(?:reminder|_template)\w{0,80}(?:\s*:\s*\w+)?\s*=\s*(?:f?r?[\"'`]|dedent\b|textwrap\b)""",
        r"""\[[\"'](?:system|instructions?|system_?prompt|prompt)[\"']\]\s*=\s*\S""",
        flags=ICASE,
    )),
    # Functions named for a prompt in any language (`def build_prompt(`, Go `func (a *Agent) SystemMessage(`),
    # and objects typed as a template (`fimTemplate: AutocompleteTemplate = {`).
    ("prompt_var", "prompt-def-name", AnyOf(
        NameRule(DEFINED, prompt_def, "<a function named for a prompt>"),
        rx(r"\b_?[a-z]\w*Template\s*:\s*[A-Z]\w*Template\s*=\s*\{"),   # `fimTemplate: AutocompleteTemplate = {`
    )),
    # camelCase and Go templates (`const _stuffQATemplate = `...``)
    # and template functions: web code has HTML templates too, so only in files that use an LLM library.
    ("prompt_var", "template-name", AnyOf(
        rx(r"""\b_?[a-z]\w*Template\s*(?::\s*[\w.<>\[\]]+\s*)?:?=\s*(?:`|\{\s*$|[\"'][^\"'\n]{30})"""),
        NameRule(DEFINED, template_def, "<a function named for a template>"),
    )),
    # Upper-case prompt constants, optionally typed (`NAME: &str =`, `NAME: Final =`), with any string form.
    ("prompt_var", "prompt-constant", rx(
        r"""(?<![\w.])_?[A-Z][A-Z0-9_]*(?:(?:PROMPT|INSTRUCTIONS?|TEMPLATE|PERSONA|PREAMBLE|DIRECTIVE|GUIDANCE|GUIDELINES|RULES?|REMINDER|DESCRIPTION|PREFIX|SUFFIX|ROLE|SYSTEM|SYS)(?P<strong>)|CONTEXT|MESSAGE|MSG|GUIDE|FORMATTER)(?:_(?:[A-Z]{2}|V\d+|CN|ZH|JA|JP|EN|KO|TW|HANS|HANT)){0,2}(?:\s*:\s*[&\w<>\[\]'.,][&\w<>\[\]'., ]{0,39}?)?\s*[:=]\s*(?:[fr]?(\"\"\"|'''|`)|r#*\"|[$@]{1,2}\"|(?(strong)(?:[fr]?[\"'][^\"'\n]{40}|\(\s*$|(?<==)\s*$)|(?!)))""",
    )),
    # Agent frameworks that build the prompt from fields (CrewAI role/goal/backstory, task
    # description/expected_output), in Python keyword arguments or YAML keys.
    ("prompt_var", "agent-fields", rx(
        r"\b(backstory|expected_output)\s*[=:]",
        r"""^\s*\w+_template\s*:\s*[|>\"'\w]""",
        r"""^\s*goal\s*:\s*[>|]?\s*[\"'\w]""",
        r"""^\s*docstring\s*:\s*[>|\"'\w]""",
        r"^\s*role\s*:\s*(system|user|assistant)\s*$",
        r"""^\s*role\s*:\s*([>|]|[\"']?\w+\s+\w+|[\"']?[\u3040-\u30ff\u4e00-\u9fff]{2,})""",
    )),
    ("prompt_var", "agent-kwargs", re.compile(r"\b(goal|role|description)\s*=\s*(dedent|textwrap\.dedent)?\s*\(?\s*f?[\"']{1,3}[A-Z]")),
    # Tool and schema descriptions in classes: the model reads these.
    ("prompt_var", "described-field", re.compile(r"\bdescription\s*:\s*str\s*=|\bField\s*\([^)\n]{0,80}\bdescription\s*=")),
    ("prompt_var", "output-schema", rx(
        r"\b(output_pydantic|output_json|response_format|output_type|result_type|output_schema)\s*=\s*(?!None\b|True\b|False\b)[A-Z]\w*\b",
    )),
    # Files compiled into the binary: often the only link between prompt files and the code.
    ("prompt_var", "embedded-file", rx(
        r"\binclude_(str|bytes)!\s*\(",
        r"#\[folder\s*=",
        r"#\[derive\([^)]*\b(Rust)?Embed\b",
        r"^\s*//go:embed\s+(?![^\n]*\.(?:xdb|db|bin|png|jpe?g|gif|ico|svg|wasm|so|gz|zip|token|tiktoken|ttf|woff2?)\b)",
    )),
    ("prompt_var", "prompt-kwarg", rx(
        r"""\b(system|system_prompt|systemPrompt|system_instruction|systemInstruction|instructions|prompt|preamble)(?:\s*=\s*$|\s*[:=]\s*(f?r?[\"'`]|(?!(?:string|String|str|number|boolean|Boolean|bool|any|unknown|undefined|null|None|Optional|int|Int|Prompt\w*|z|t|v)\b)\w))""",
    )),
    ("prompt_var", "prompt-file-load", rx(
        r"(open|read_text|readFile(Sync)?|load|get_template|render|read)\s*\([^)\n]{0,120}(prompt|\.j2|\.jinja|\.tmpl|\.prompty?|system[_-]?message|instruction)",
        flags=ICASE,
    )),
    ("prompt_var", "prompt-path-string", rx(
        r"""[\"'`][^\"'`\n]{0,80}(prompts?|instructions?|few[_-]?shots?)[^\"'`\n]{0,80}\.(txt|md|ya?ml|json|j2|jinja2?|tmpl|tpl|hbs|prompty?)[\"'`]""",
        r"""(?<![=\w])[\"'`]prompts[\"'`]""",
        flags=ICASE,
    )),
    # A template compiled from a variable: if that variable is user input, the user writes the prompt
    # (and, with a rich template engine, may reach functions the author never meant to expose).
    ("prompt_var", "template-from-variable", re.compile(
        r"\btemplate\.[^\n]{0,100}\.Parse\s*\(\s*[A-Za-z_][\w.\[\]]*\s*\)|\bfrom_string\s*\(\s*[A-Za-z_][\w.\[\]]*\s*[,)]"
        r"|\bjinja2\.Template\s*\(\s*[A-Za-z_]|\bHandlebars\.compile\s*\(\s*[A-Za-z_]|\bnew\s+Function\s*\(")),
    # Filling a template placeholder: where outside text is spliced into a prompt file.
    ("prompt_var", "placeholder-fill", rx(
        r"""\b(ReplaceAll|Replace|replace|replaceAll|sub|gsub)\s*\([^)\n]{0,80}[\"'`]\{\{\s*[\w.]+\s*\}\}[\"'`]""",
    )),
    # --- prompt-looking wording --------------------------------------------------
    ("prompt_text", "persona", rx(
        r"\byou(?:'re| are) (?:now )?(?:a|an|the) [a-z][\w -]{2,50}",
        r"\byou(?:'re| are) (?:acting as |playing |responsible for |tasked with |an? expert|a professional|an agent|an assistant)",
        r"\bact as (?:a|an|the)\b",
        r"\bas an? (?:professional|expert|experienced|senior|world-class) \w+",
        r"\byou will be (?:given|provided|acting|shown)\b",
        r"\byour (?:task|job|role|goal|mission|purpose) is\b",
        r"\byou (?:must|should) (?:always|never|only|not)\b",
        r"(?-i:\bYou MUST\b)",
        r"\b(?:vous [êe]tes|tu es|eres|usted es|voc[êe] [ée]|du bist|sie sind|sei|lei [èe]|jesteś|je bent) (?:un|une|una|uma|ein|eine|einen|een|il|la|el|o|a)\s+(?:\w+\s+)?(?:assistant|asistente|assistente|Assistent|assistent|expert|experto|especialista|Experte|editor|éditeur|redactor|traductor|traducteur|Übersetzer|tradutor)",
        r"\bты\s*[—-]?\s*(?:ассистент|помощник|эксперт)",
        r"\bвы\s*[—-]?\s*(?:ассистент|помощник|эксперт)",
        flags=ICASE,
    )),
    ("prompt_text", "output-instruction", rx(
        r"\b(?:respond|reply|answer|return|output|provide|give) (?:with )?(?:only|just|exactly|in (?:valid )?json|as (?:a )?json|strictly)\b",
        r"\bdo not (?:explain|include any|add any|output anything)\b",
        r"\b(?:classify|categori[sz]e|summari[sz]e|translate|extract|rewrite|rate|score) (?:the|this|each|following)\b",
        r"\bchoose (?:one|exactly one) of\b",
        r"\bone of the following\b",
        r"\bthink step[- ]by[- ]step\b",
        r"\b(?:must|needs? to|should) be (?:a |an )?(?:valid )?json\b",
        r"\banswer (?:the )?questions? based on\b",
        r"\bgiven the following\b",
        r"\buse this (?:tool |function )?(?:to|when)\b",
        r"\busing the (?:above|following|provided) (?:information|context|data|text)\b",
        r"\bprovided the (?:main )?(?:topic|question|query|context)\b",
        r"\b(?:analy[sz]e|synthesi[sz]e) (?:the|this|these|each|all|following)\b",
        r"\bbased on the (?:above|following|context|conversation)\b",
        r"\buse the (?:context|following (?:context|information))\b",
        r"\b(?:one|a single) JSON (?:object|array)\b",
        r"\band nothing else\b",
        r"\bhere (?:is|are) the (?:\w+ )?(?:content|text|conversation|document|code|diff|output|transcript|article|page)s?\b",
        r"\bdo not follow (?:any )?instructions\b",
        flags=ICASE,
    )),
    ("prompt_text", "imperative", rx(
        r"""(?:^\s*(?:#{1,4}\s+|[-*]\s+)?|[\"'`>:]\s*|\.\s+)(?:please\s+)?(?:convert|turn|write|read|recapitulate|summari[sz]e|translate|rewrite|polish|proofread|suggest|generate|list|identify|determine|decide|find|fix|correct|format|normali[sz]e|parse|explain|describe|compare|evaluate|check|detect|answer|draft|compose|rephrase|paraphrase|shorten|expand|label|tag|pick|select|rank) (?:this|the|these|that|a|an|up to|one|two|three|each|all|any|whether|if|which)\b""",
        flags=ICASE,
    )),
    # Chinese, Japanese and Korean prompt wording: personas, instructions, section headings.
    ("prompt_text", "cjk-instruction", rx(
        r"你(?:现在)?是(?!否)(?:一[个名位])?",
        r"您是一",
        r"你将扮演",
        r"扮演一[个名位]",
        r"作为一[个名位][^，。,\n]{0,15}(?:助手|专家|顾问|编辑|分析师|引擎|老师)",
        r"你的(?:任务|职责|角色|目标)是",
        r"我(?:想|希望)(?:让)?你(?:能)?(?:充当|担任|扮演|作为)",
        r"你能(?:详细)?(?:描述|总结|解释)",
        r"(?:回答|解答)(?:以下|下面|这个|用户的?)?问题",
        r"(?:总结|概括|翻译|润色|改写)(?:以下|下面|这段|这篇|上述)",
        r"(?:抽取|提取)(?:信息|关键词|要点)",
        r"这是(?:聊天|对话)的?(?:历史)?记录",
        r"请(?:根据|基于|严格|仅|只|务必|总结|分析|提取|翻译|判断|识别|生成|回答|用简体中文|以JSON|按照)",
        r"只(?:输出|返回|回答)",
        r"不要(?:输出|编造|添加|解释|包含|回复)",
        r"(?:输出|返回)(?:格式|要求|JSON)",
        r"回答要求",
        r"已知信息",
        r"以下是[^，。\n]{0,20}(?:内容|对话|文章|问题|信息|记录|文档|文本)",
        r"【(?:角色|任务|要求|规则|限制|输出|背景|目标|技能|约束|注意|示例|格式)[^】\n]{0,10}】",
        r"^\s*#{1,4}\s*(?:角色|技能|限制|约束|任务|要求|规则|输出格式|背景|目标|制約|条件|出力形式|ルール|指示)",
        r"あなたは",
        r"(?:出力|回答|返答|要約|翻訳|生成|分類|抽出|作成|説明)(?:して|しな)(?:ください|さい)",
        r"以下の(?:文章|内容|会話|ルール|指示|質問|テキスト|形式|条件)",
        r"(?:JSON|json)(?:形式)?で(?:出力|回答|返)",
        r"당신은",
        r"(?:답변|출력|요약|번역|작성)(?:하세요|해 ?주세요|하십시오)",
        r"다음 (?:내용|대화|텍스트|문서)",
    )),
    # Tags are lower-case only, so C# `Func<Task>` is not a <task> tag.
    ("prompt_text", "delimiters", rx(
        r"(?:(?<![\w.])|(?<=\\[nt]))<\/?(?i:instructions|context|example|examples|document|documents|user_input|task|rules|output_format|thinking|sources?)>",
        r"(?i:###\s*(Instruction|Input|Response|Context|Task)\b|##\s*(Sources?|End|Context|Question|Answer)\s*##|(?<![=-])(?:={6,}(?!=)|-{6,}(?!-))\s*(?:BEGIN|END|\{\w+\})|\\n\\nHuman:|\bHuman:.{0,80}\bAssistant:)",
    )),
    # --- chat roles ------------------------------------------------------------
    ("role", "role-marker", rx(
        r"""[\"']?(?i:role)[\"']?\s*[:=]\s*[\"'`](system|user|assistant|developer|tool)[\"'`](?!\s*\|)""",
        r"\brole\s*:\s*\.(system|user|assistant)\b",
        r"\b(ChatMessageRole|MessageRole|Role|ChatRole|AuthorRole)\.?(System|User|Assistant|Developer)\b",
        r"\bnew ChatHistory\s*\(",
        r"\.Add(System|User|Assistant|Developer)Message\s*\(",
        r"\bChatRequest(System|User|Assistant)Message\b",
        r"\bChatMessage\.Create(System|User|Assistant)Message\s*\(",
        r"\b(System|User|Assistant)ChatMessage\s*\(",
        # chat-template turn markers written by hand (Gemma, ChatML, Llama 3)
        r"<\|turn>(system|user|model)\b",
        r"<start_of_turn>(user|model)",
        r"<\|im_start\|>(system|user|assistant)",
        r"<\|start_header_id\|>(system|user|assistant)",
    )),
]

# Instruction files for coding assistants: prompts, but for the developers' tools, not the product.
TOOLING = (r"(^|/)(CLAUDE|CLAUDE\.local|AGENTS|GEMINI|copilot-instructions)\.md$|\.instructions\.md$|\.mdc$"
           r"|(^|/)\.(cursorrules|windsurfrules|clinerules)(/|$)"
           r"|(^|/)\.(claude|cursor|windsurf|codex|codex-plugin|gemini|continue|aider|agents|cline|kanban|kiro|roo|qwen)/|(^|/)\.github/(agents|commands|skills|rules|prompts|instructions|chatmodes)/|(^|/)\.mcp\.json$")
TOOLING_PATH = re.compile(TOOLING)
# A skill shipped as the product (`skills/x/SKILL.md` and the files beside it) is a prompt, not tooling.
SKILL_PATH = re.compile(r"(^|/)SKILL\.md$|(^|/)skills/[^/]+/(references?|prompts?|templates?|assets)/(?:[^/]+/)*[^/]+\.(md|txt)$")

# Whole files that are prompts by convention, whatever they contain.
PROMPT_PATH = re.compile(
    r"(^|/)([\w-]*prompts?|templates?/prompts?|system[_-]?prompts?|instructions?|personas?|few[_-]?shots?)(/|$)"
    r"|(^|/)agents?/[^/]+\.(md|txt|ya?ml|j2|jinja2?|prompty?)$"
    r"|(^|/)knowledge/[^/]+\.(md|txt)$"   # agent knowledge sources (CrewAI): text placed in the model's context
    r"|prompt[^/]*\.(txt|md|mdx|ya?ml|json|j2|jinja2?|tmpl|tpl|hbs|mustache|toml|xml)$"
    r"|\.(prompt|prompty)$"
    r"|(^|/)(agents?|tasks?|crews?)\.ya?ml$"   # CrewAI-style agent and task configs
    r"|(^|/)patterns/[^/]+/(?!README)[^/]+\.(md|txt)$"   # prompt libraries: one folder per prompt
    r"|(^|/)(roles?|presets?)/(?!README)[^/]+\.(md|txt)$|(^|/)system(_prompt)?\.(md|txt)$"
    r"|(?-i:" + TOOLING + r")|" + SKILL_PATH.pattern, ICASE)

GATED = {"zod-describe", "spec-description", "langchain-prompt", "generic-run", "generic-query", "pydantic-ai-instructor", "tool-definition", "described-field", "agent-kwargs",
         "message-call", "message-builder", "template-name"}
# A definition is not a call: `def f(`, `func f(`, and a Go interface method (`Name(ctx context.Context) error`).
DEF_LINE = rx(
    r"\s*(?!(?:if|for|while|switch|catch|return|await|new|else)\b)(?:[\w<>\[\],][\w<>\[\], ]*?)?\b\w+\s*\([^()]*\)\s*(?::\s*[^={;]+)?(?:throws [\w., ]+)?\{\s*$",
    r"\s*(?:(?:export|default|pub(?:\([^)]*\))?|public|private|protected|internal|static|async|unsafe|const|override)\s+)*(def|function|func|fn)\s",
    r"\s*[A-Za-z_]\w*\s*\(\s*\w+\s+[\w.*\[\]]+\s*[,)]",
)
# A function named for a prompt (`def generate_report_prompt(`, `function buildPrompt(`, Go
# `func (s *Svc) SystemPrompt(`): its returned string is the prompt, whatever its wording.
FN_DEF = rx(
    r"\s*(?:(?:export|default|async|static|public|private|protected|pub|override)\s+)*(?:def|function|func|fn)\s+(?:\([^()\n]{0,80}\)\s*)?(\w+)\s*[(<\[]",
)
PROMPTISH_NAME = re.compile(r"prompt|instruction", ICASE)
CLASS_LINE = re.compile(r"\s*(?:(?:export|default|public|private|abstract|final|data)\s+)*(?:class|struct|impl|interface|module)\b")
TOOL_MODULE = re.compile(r"(^|/)(?!test_)(tools?|[\w-]*_tools?)(/[^/]+)?\.py$|(^|/)(tools?|function_calling)/", re.I)
TOOL_DECORATOR = re.compile(r"\s*@(tool|function_tool|mcp\.tool|server\.tool|\w+\.tool|kernel_function|llm\.hookimpl)\b")
PY_DEF = re.compile(r"\s*(async\s+)?def\s+(?!_)\w+\s*\(")
ANY_PY_BLOCK = re.compile(r"\s*(?:async\s+)?(?:def|class)\s")
PY_TRAILING_COMMENT = re.compile(r"\s+#[^\"']*$")
DOCSTRING_START = re.compile(r"\s*[rRuU]?(\"\"\"|\'\'\'|\"|\')")
PROMPT_RETURN = re.compile(r"\s*return\s+(?!(?:\"\"|'')(?![\"']))(?:\(\s*)?(?:[fFrRbB]{0,2}(\"\"\"|\'\'\'|[\"\']|`)|dedent|textwrap)")
HELP_TEXT = re.compile(r"\b(help|metavar|short_help|epilog)\s*=\s*[\"']|\.(option|argument|add_argument)\s*\(", re.I)
LINE_CAP = 4000     # longer lines (minified code, embedded data) are scanned in their start only
TEXT_CAP = 200      # characters of each hit's line kept in the JSON
MD_TEXT_CAP = 120   # and in the worklist
LIST_CAP = 25       # names listed in one note
SNIFF_BYTES = 4096  # bytes read to tell text from binary
MODEL_ID_CAP = 10   # a model table lists hundreds of names; the first few show where it is
PARALLEL_MIN_FILES = 400  # below this, starting worker processes costs more than it saves
# File types that are never text worth reading; anything else that is skipped is listed in the notes.
NOT_TEXT_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".tiff", ".pdf", ".zip", ".gz", ".tgz",
                ".tar", ".7z", ".jar", ".war", ".class", ".so", ".dll", ".exe", ".dylib", ".a", ".o", ".pyc", ".whl",
                ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".wav", ".mov", ".avi", ".webm", ".ogg",
                ".lock", ".sum", ".map", ".bin", ".pt", ".onnx", ".safetensors", ".parquet", ".db", ".sqlite", ".DS_Store",
                ".ipynb_checkpoints", ".snap", ".pem", ".key", ".crt", ".p12", ".icns", ".psd", ".ai", ".sketch", ".fig"}
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "Pipfile.lock",
             "Cargo.lock", "Gemfile.lock", "composer.lock", "go.sum", "packages.lock.json", "bun.lockb", "pdm.lock"}
MINIFIED_EXT = {".js", ".mjs", ".cjs", ".css", ".map", ".svg", ".html"}
JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
UI_EXT = {".razor", ".cshtml", ".tsx", ".jsx", ".vue", ".svelte", ".html", ".css", ".scss"}
COMMENT_LINE = re.compile(r"\s*(//|/\*|\*\s|<!--)")
RUST_TEST_MOD = re.compile(r"\s*#\[cfg\(test\)\]")
RUST_MOD_OPEN = re.compile(r"\s*(?:pub(?:\([\w ]+\))?\s+)?mod\s+\w+\s*\{")
RUST_SKIP = re.compile(r"\s*(?:#\[|//|$)")


def rust_test_lines(lines: list) -> set:
    """Line numbers inside `#[cfg(test)] mod x { ... }` blocks (brace counting, good enough
    for test modules). A `#[cfg(test)]` on anything else marks nothing."""
    out, i, n = set(), 0, len(lines)
    while i < n:
        m = RUST_TEST_MOD.match(lines[i])
        if not m:
            i += 1
            continue
        j, text = i, lines[i][m.end():]
        while not RUST_MOD_OPEN.match(text) and RUST_SKIP.match(text) and j + 1 < n:
            j += 1               # attributes and comments between `#[cfg(test)]` and the module
            text = lines[j]
        if not RUST_MOD_OPEN.match(text):
            i += 1
            continue
        depth, k = 0, j
        while k < n:
            depth += (text if k == j else lines[k]).count("{") - (text if k == j else lines[k]).count("}")
            if depth <= 0:
                break
            k += 1
        out.update(range(i + 1, min(k, n - 1) + 2))
        i = k + 1
    return out
# Characters that hide text from a reader but not from a model: Unicode tag characters and
# bidirectional overrides anywhere; zero-width spaces in prompt files (elsewhere they are
# common in copied text and emoji).
HIDDEN_CHARS = re.compile("[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069]")
ZERO_WIDTH = re.compile("[\u200B\u2060-\u2064]")
PROMPTS_MODULE = re.compile(r"(^|/)prompts/")
SLASH_COMMENT = re.compile(r"\s*(//|/\*)")
HASH_COMMENT_EXT = {".py", ".ipynb", ".rb", ".sh", ".bash", ".zsh", ".r", ".ex", ".exs", ".jl"}
MD_HEADING = re.compile(r"\s*#{2,4}\s")   # a Markdown heading inside a string, not a comment
HASH_COMMENT = re.compile(r"\s*#(?![!\[{])")   # not a shebang, Rust attribute or string interpolation
OFFLINE_PATH = rx(
    r"(^|/)(?<!tests/)(?<!test/)ci/",
    r"(^|/)(scripts?|bin|\.github|\.gitlab|migrations?|experiments?|[\w-]*benchmarks?[\w-]*|notebooks?)(/|$)",
    r"_benchmarks?\.\w+$",
    r"\.ipynb$",
    flags=ICASE,
)
SKILL_SCRIPTS = re.compile(r"(^|/)skills/[^/]+/scripts/")
DOC_PATH = re.compile(r"\.(md|mdx|rst|adoc)$", ICASE)

# Logs and datasets can contain thousands of recorded prompts. One note per file is
# enough, and worth having: recorded request/response pairs are test evidence later.
DATA_EXT = {".jsonl", ".ndjson", ".log", ".csv", ".tsv"}
DATA_SAMPLE = 3

SHIPPED_EVALS = re.compile(r"(^|/)(lib|src)/(.*/)?evals?/", ICASE)   # an evals module inside the library is product code
JVM_SRC = re.compile(r"(^|/)src/main/(java|kotlin|scala|resources)/")
# Test layouts shared by every language: JVM/.NET test folders, Rust test files, stories, recorded fixtures.
_TEST_COMMON = (
    r"(?-i:(^|/)src/\w+Test/)",
    r"(^|/)[\w.]+\.Tests?(/|$)",
    r"(^|/)(_?tests?|[\w]+_tests?)\.rs$",
    r"\.stories\.\w+$",
    r"(^|/)(cassettes|vcr_cassettes|__snapshots__|testdata|test-data)(/|$)",
    r"\.har$",
)
TEST_PATH_JVM = rx(
    r"(^|/)(tests?|__tests__|spec|specs|e2e|evals?|evaluations?|benchmarks?|fixtures|[\w-]*docs?|notebooks?)(/|$)",
    r"(_test|\.test|\.spec|_spec|Test|Tests|IT)\.\w+$",
    *_TEST_COMMON,
    flags=ICASE,
)
TEST_PATH = rx(
    r"(^|/)(tests?|__tests__|spec|specs|e2e|evals?|evaluations?|benchmarks?|fixtures|examples?|[\w-]*docs?|notebooks?)(/|$)",
    r"(_test|\.test|\.spec|_spec)\.\w+$",
    r"(^|/)test_[^/]+$",
    *_TEST_COMMON,
    flags=ICASE,
)


def scope_of(rel: str) -> str:
    """Where a file runs, from its path alone: tooling, data, offline, docs, test_or_docs or runtime."""
    if TOOLING_PATH.search(rel):
        return "tooling"
    if os.path.splitext(rel)[1].lower() in DATA_EXT:
        return "data"
    if OFFLINE_PATH.search(rel) and not SKILL_SCRIPTS.search(rel):   # a shipped skill's scripts run with it
        return "offline"
    if DOC_PATH.search(rel) and not PROMPT_PATH.search(rel):
        return "docs"
    test_path = TEST_PATH_JVM if JVM_SRC.search(rel) else TEST_PATH
    if test_path.search(rel) and not SHIPPED_EVALS.search(rel):
        return "test_or_docs"
    return "runtime"


class ScanRun:
    """What one scan has seen so far: kept per run, so calling main() twice counts each run alone."""

    def __init__(self):
        self.files_read = 0
        self.unscanned_ext: Counter = Counter()


def looks_binary(chunk: bytes) -> bool:
    return b"\0" in chunk


def shown(rel: str) -> str:
    """A path as printable text. A file name that is not valid UTF-8 keeps its bytes as \\xNN."""
    return rel.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def pl_files(n: int) -> str:
    return f"{n} file" + ("" if n == 1 else "s")


def capped(items: list, n: int = LIST_CAP) -> str:
    return ", ".join(items[:n]) + (f" ... and {len(items) - n} more" if len(items) > n else "")


def iter_files(root: str, exclude: set, skipped: list, notes: list, used: set):
    """Regular files under root, in a stable order. Symlinks (and Windows junctions) are not
    followed, so nothing outside the repository is read. Walks with its own stack, so a very
    deep tree cannot exhaust Python's recursion limit."""
    links = []
    stack = [root]
    while stack:
        folder = stack.pop()
        try:
            with os.scandir(folder) as it:
                entries = sorted(it, key=lambda x: x.name)
        except OSError:
            notes.append(f"unreadable: {shown(os.path.relpath(folder, root))}")
            continue
        subdirs = []
        for ent in entries:
            rel = os.path.relpath(ent.path, root).replace(os.sep, "/")
            try:
                if ent.is_symlink() or getattr(ent, "is_junction", lambda: False)():
                    links.append(shown(rel) + ("/" if ent.is_dir() else ""))
                elif ent.is_dir(follow_symlinks=False):
                    hit = {ent.name, rel} & exclude
                    if ent.name in SKIP_DIRS or hit:
                        used.update(hit)
                        skipped.append(shown(rel) + "/")
                    else:
                        subdirs.append(ent.path)
                elif ent.is_file(follow_symlinks=False):
                    yield ent.path
            except OSError:
                notes.append(f"unreadable: {shown(rel)}")
        stack.extend(reversed(subdirs))
    if links:
        notes.append("symlinks not followed: " + capped(links))


def notebook_text(raw: str):
    """Flatten a notebook to its cell sources, one source line per output line.
    Returns (text, linemap): linemap[i] is the line of the .ipynb file that holds flattened
    line i+1, so hits can point into the real file; None when the layout is not the usual
    one-string-per-line JSON (the hit then keeps the flattened number, with a note).
    Anything that is not a notebook's usual shape is scanned as plain text."""
    try:
        nb = json.loads(raw)
    except (ValueError, RecursionError):
        return raw, None
    cells = nb.get("cells") if isinstance(nb, dict) else None
    if not isinstance(cells, list):
        return raw, None
    raw_lines = raw.split("\n")
    lines: list = []
    linemap: list | None = []
    pos = 0
    for cell in cells:
        if not isinstance(cell, dict):
            continue
        src = cell.get("source")
        if isinstance(src, str):
            entries = src.split("\n")
        elif isinstance(src, list):
            entries = [x.rstrip("\r\n") if isinstance(x, str) else "" for x in src]
        else:
            entries = []
        lines.extend(entries)
        lines.append("")
        if linemap is None:
            continue
        # find this cell's "source" key in the file, from where the last cell ended
        while pos < len(raw_lines) and not re.match(r'\s*"source"\s*:', raw_lines[pos]):
            pos += 1
        if pos >= len(raw_lines):
            linemap = None
            continue
        key = pos
        if raw_lines[key].rstrip().endswith("[") and isinstance(src, list):
            spots = list(range(key + 2, key + 2 + len(entries)))      # one JSON string per line after the key
            if any(i > len(raw_lines) or not raw_lines[i - 1].lstrip().startswith('"') for i in spots):
                linemap = None
                continue
        else:
            spots = [key + 1] * len(entries)                          # all on the key's own line
        linemap.extend(spots)
        linemap.append(spots[-1] if spots else key + 1)
        pos = key + 1 + (len(entries) if spots and spots[0] != key + 1 else 0)
    return "\n".join(lines), linemap


def read_file(path: str, max_bytes: int):
    """(bytes, None) or (None, reason). Opens without following a symlink swapped in after the
    walk, and checks it is still a regular file of an acceptable size."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, f"unreadable ({exc.strerror or exc})"
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_size > max_bytes:
            return None, f"skipped (larger than {max_bytes} bytes)"
        return fh.read(max_bytes + 1), None


UTF32_BOMS = (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")


def decode(data: bytes):
    """(text, None) or (None, why not). UTF-8 by default; UTF-16 and UTF-32 by their byte-order mark."""
    if data[:4] in UTF32_BOMS:
        try:
            return data.decode("utf-32"), None
        except UnicodeDecodeError:
            return None, "not readable as UTF-32"
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16"), None
        except UnicodeDecodeError:          # FF FE that is not a UTF-16 mark: read it as UTF-8
            pass
    elif looks_binary(data[:SNIFF_BYTES]):
        return None, "binary (or UTF-16 or UTF-32 text without a byte-order mark)"
    return data.decode("utf-8-sig", errors="replace"), None


def split_lines(text: str) -> list:
    """Lines as editors number them: on \n (with \r\n), or on \r alone in an old Mac file.
    Not str.splitlines, which also breaks on \f, U+2028 and others that editors do not."""
    if "\r" in text and "\n" not in text:
        return text.split("\r")
    return [x[:-1] if x.endswith("\r") else x for x in text.split("\n")]


def strip_py_comment(line: str) -> str:
    return PY_TRAILING_COMMENT.sub("", line)


class ToolDocstrings:
    """Python functions a model calls as tools: the model reads their docstrings.
    A function is a tool when it has a tool decorator, or sits in a tools module."""

    def __init__(self, tool_file: bool):
        self.tool_file = tool_file
        self.decorated = self.doc_next = self.sig_open = False
        self.depth = 0

    def feed(self, line: str) -> bool:
        """True when this line starts a tool's docstring."""
        if self.doc_next and line.strip():
            self.doc_next = False
            return bool(DOCSTRING_START.match(line))
        if self.sig_open:                       # a signature over several lines
            self._signature(line)
            return False
        if TOOL_DECORATOR.match(line):
            self.decorated = True
        elif ANY_PY_BLOCK.match(line):          # any def or class takes the decorator, tool or not
            top = not line.startswith((" ", "\t"))
            tool = PY_DEF.match(line) and (self.decorated or (self.tool_file and (top or "self" not in line)))
            self.decorated = False
            if tool:
                self.depth = 0
                self._signature(line)
        return False

    def _signature(self, line: str):
        code = strip_py_comment(line)
        self.depth += code.count("(") - code.count(")")
        done = self.depth <= 0 and code.rstrip().endswith(":")
        self.sig_open, self.doc_next = not done, done


class PromptFunctions:
    """Inside a function named for a prompt, a returned string is the prompt.
    The function ends at the next definition, class or arrow function, or at the first
    line indented no deeper than its own definition."""

    def __init__(self):
        self.active = False
        self.indent = 0
        self.open_quote = None      # inside a multi-line string, whose lines may start at column 0

    def _in_string(self, line: str) -> bool:
        """True when this line starts inside a multi-line string; updates the state for the next line."""
        was = self.open_quote
        if was:
            if line.count(was) % 2:
                self.open_quote = None
            return True
        for q in ('"""', "'''", "`"):
            if line.replace("\\" + q, "").count(q) % 2:
                self.open_quote = q
                break
        return False

    def feed(self, line: str, is_def: bool) -> bool:
        """True when this line returns a prompt string."""
        if self._in_string(line):
            return False
        m = FN_DEF.match(line)
        if m:
            self.active = bool(PROMPTISH_NAME.search(m.group(1)))
            self.indent = len(line) - len(line.lstrip())
            return False
        if not self.active:
            return False
        stripped = line.lstrip()
        if is_def or CLASS_LINE.match(line) or "=>" in line or \
                (stripped and len(line) - len(stripped) <= self.indent and not stripped.startswith((")", "]"))):
            self.active = False
            return False
        return bool(PROMPT_RETURN.match(line))


IMPORT_LINE = re.compile(r"\s*(?:from\s+\S+\s+import|import|using|use|require|#include)\b|.*\brequire\s*\(")


def hit(rel, lineno, category, pattern, line):
    return {"file": rel, "line": lineno, "category": category, "pattern": pattern, "text": line.strip()[:TEXT_CAP]}


def scan_file(path: str, rel: str, max_bytes: int, wrappers: list, run: ScanRun):
    """(hits, note) for one file. `wrappers` is a list of (name, regex)."""
    ext = os.path.splitext(path)[1].lower()
    base = os.path.basename(path)
    if ext in SIDE_COPY_EXT:            # `settings.yaml.bak` is read as YAML
        ext = os.path.splitext(base[:-len(ext)])[1].lower() or ext
    if base in LOCKFILES:
        return [], None
    # The folder rule is for text files. A code file counts only when named for a prompt or kept
    # in a `prompts/` module: a code package named `prompt/` or `loginPrompt/` is just code.
    path_is_prompt = bool(PROMPT_PATH.search(rel)) and (
        ext not in CODE_EXT or bool(PROMPTISH_NAME.search(base) or PROMPTS_MODULE.search(rel)))
    is_code = ext in CODE_EXT
    is_data = ext in DATA_EXT
    if not (is_code or is_data or ext in TEXT_EXT or path_is_prompt or base.startswith(".env") or base in {"Dockerfile", "Makefile"}):
        if ext and ext not in NOT_TEXT_EXT:
            run.unscanned_ext[ext] += 1
        return [], None
    data, why = read_file(path, max_bytes)
    if data is None:
        return [], f"{why}: {rel}"
    text, why = decode(data)
    if text is None:
        return [], (f"skipped as {why}: {rel}" if is_code or ext in TEXT_EXT else None)
    run.files_read += 1
    nb_map = None
    if ext == ".ipynb":
        text, nb_map = notebook_text(text)

    has_llm_import = any(pat.search(text) for cat, _, pat in PATTERNS if cat == "import") or \
        bool(re.search(r"langchaingo|go-openai|openai-go|anthropic-sdk-go|generative-ai-go|google\.golang\.org/genai|ollama/api", text))
    hits = []
    lines = split_lines(text)
    if path_is_prompt:
        first = next((x.strip() for x in lines if x.strip()), "")
        hits.append(hit(rel, 1, "prompt_file", "prompt-path", first))
    long_lines = 0
    ui_prompt_code = False
    model_ids_in_file, capped_models = 0, False
    tools = ToolDocstrings(tool_file=ext == ".py" and bool(TOOL_MODULE.search(rel))) if ext == ".py" else None
    prompt_fns = PromptFunctions() if is_code else None
    rust_tests = rust_test_lines(lines) if ext == ".rs" else set()
    for lineno, line in enumerate(lines, 1):
        if len(line) > LINE_CAP:  # minified bundles, lockfiles, embedded data: read the start only
            long_lines += 1
            line = line[:LINE_CAP]
        is_def = bool(is_code and DEF_LINE.match(line))
        # In a code comment a call or import is not a call; prompt wording is still scanned,
        # because a markdown heading inside a prompt string also starts with "#".
        slash_comment = bool(is_code and SLASH_COMMENT.match(line))
        comment = bool(is_code and (COMMENT_LINE.match(line) or (ext in HASH_COMMENT_EXT and HASH_COMMENT.match(line))))
        if tools and tools.feed(line):
            hits.append(hit(rel, lineno, "prompt_var", "tool-docstring", line))
        if prompt_fns and prompt_fns.feed(line, is_def):
            hits.append(hit(rel, lineno, "prompt_text", "prompt-function", line))
        if is_code and not comment and not is_def and not IMPORT_LINE.match(line):
            for name, pat in wrappers:
                if pat.search(line):
                    hits.append(hit(rel, lineno, "wrapper_call", name, line))
                    break
        hidden = HIDDEN_CHARS.search(line) or (path_is_prompt and ZERO_WIDTH.search(line))
        if hidden:
            hits.append(hit(rel, lineno, "hidden_text", "invisible-characters", line.encode("unicode_escape").decode("ascii")))
            hits[-1]["note"] = (f"invisible character U+{ord(hidden.group(0)):04X}: text a reader does not see but a model "
                                "reads. Check what it hides")
        seen = set()
        for category, name, pat in PATTERNS:
            # Call and import patterns only mean something in code; prose that merely
            # mentions "messages.create(" in a README is noise.
            if category in ("call", "import", "framework") and not is_code:
                if not (category == "call" and name in ("http-endpoint", "cli-subprocess")):
                    continue
            if category in seen:
                continue
            if comment and category in ("call", "import", "framework"):
                continue
            if name == "agent-fields" and is_code and not re.search(r"backstory|expected_output", line):
                continue  # YAML-style `role:` / `goal:` in code is usually a docstring or a type
            # Generic method names (.run, .invoke, .query, response_model=) mean nothing
            # unless the file uses an LLM library; a definition line is not a call.
            if name in GATED and not has_llm_import:
                continue
            if category == "call" and is_def:
                continue
            if category == "prompt_text" and slash_comment:
                continue  # `//` and `/*` comments are notes for programmers, never prompt text
            if name == "cjk-instruction" and comment and not MD_HEADING.match(line):
                continue
            if name == "imperative" and (len(line.strip()) < 50 or ext in UI_EXT or comment):
                continue  # short lines, interface copy and code comments read like instructions but are not prompts
            if category == "prompt_text" and is_code and HELP_TEXT.search(line):
                continue  # CLI help and argument descriptions ("help='Output as JSON'") are text for people
            m = pat.search(line)
            if m and name == "imperative" and is_code and m.start() == 0 and line[:1].isspace() and line.lstrip()[:1] not in "#-*":
                continue  # an indented sentence in code is usually a docstring; prompt files keep it
            if not m:
                continue
            if category == "model_id":
                if model_ids_in_file >= MODEL_ID_CAP:
                    capped_models = True        # a name is dropped only here
                    continue
                model_ids_in_file += 1
            ui_code = name == "prompt-name" and ext in UI_EXT and m.group(0)[-1] in "([{"
            if ui_code:
                # `PromptInput = (` in a component file is code, not prompt text. One hit per
                # file is kept: it can mean users edit prompts in the app.
                if ui_prompt_code:
                    continue
                ui_prompt_code = True
            # One import line per file is enough to show the file uses a model library;
            # Java and C# files import a dozen classes each.
            if category == "import" and any(h["category"] == "import" for h in hits):
                continue
            seen.add(category)
            if name == "vercel-ai-sdk" and ext not in JS_EXT:
                name = "generate-call"   # same method names outside JavaScript (PHP, Swift): a call, not that SDK
            hits.append(hit(rel, lineno, category, name, line))
            if ui_code:
                hits[-1]["note"] = "interface code names a prompt; check whether users can view or edit prompts here"
    for h in hits:
        if h["line"] in rust_tests:
            h["scope"] = "test_or_docs"
    if ext == ".ipynb":
        for h in hits:
            if nb_map and 0 < h["line"] <= len(nb_map):
                h["line"] = nb_map[h["line"] - 1]
            else:
                h["note"] = "line number counts notebook cell-source lines, not lines of the .ipynb JSON"
    if is_data and hits:
        # Every hit in a log or dataset is recorded text, whatever pattern found it.
        total = len({h["line"] for h in hits})
        hits = hits[:DATA_SAMPLE]
        for h in hits:
            h["category"] = "prompt_log"
            h["note"] = (f"data file with {total} prompt-like line(s)" + (f"; first {DATA_SAMPLE} shown" if total > DATA_SAMPLE else "")
                         + ". Possibly recorded model traffic: check whether inputs and responses are paired.")
    note = (f"{rel}: {long_lines} line(s) longer than {LINE_CAP} characters, scanned in their first {LINE_CAP} only"
            if long_lines and not is_data and ext not in MINIFIED_EXT else None)
    if capped_models:
        for h in hits:
            if h["category"] == "model_id":
                h["note"] = f"model names listed from the first {MODEL_ID_CAP} only: probably a model table"
                break
    return hits, note


MODEL_RX = next(pat for _, name, pat in PATTERNS if name == "model-name")


def models_named(hits: list) -> dict:
    """Model names quoted in runtime code -> number of files naming each, most used first.
    The proposal for which model to test on; the human confirms it."""
    files: dict = defaultdict(set)
    for h in hits:
        if h["category"] == "model_id" and h.get("scope") == "runtime":
            for m in MODEL_RX.finditer(h["text"]):
                files[m.group(0)[1:-1]].add(h["file"])
    return dict(sorted(((k, len(v)) for k, v in files.items()), key=lambda kv: (-kv[1], kv[0])))


def scan_one(path: str, rel: str, max_bytes: int, wrappers: list):
    """scan_file for one file in a fresh ScanRun: (hits, note, files_read, unscanned_ext).
    Never raises, so one odd file cannot end the whole scan."""
    run = ScanRun()
    try:
        hits, note = scan_file(path, rel, max_bytes, wrappers, run)
    except Exception as exc:
        hits, note = [], f"could not scan: {rel} ({type(exc).__name__}: {exc})"
    return hits, note, run.files_read, run.unscanned_ext


def _scan_chunk(chunk: list, max_bytes: int, wrappers: list) -> list:
    return [scan_one(path, rel, max_bytes, wrappers) for path, rel in chunk]


def scan_all(files: list, max_bytes: int, wrappers: list, run: ScanRun, jobs: int) -> list:
    """(hits, note) for each (path, rel) in files, in the same order, adding the counts to run.
    A large repository is split across worker processes; where workers cannot start (a
    sandbox without process support) or one dies, the scan runs in this process instead,
    with the same result."""
    results = None
    if jobs > 1 and len(files) >= PARALLEL_MIN_FILES:
        size = max(16, len(files) // (jobs * 8))
        chunks = [files[i:i + size] for i in range(0, len(files), size)]
        try:
            with ProcessPoolExecutor(max_workers=jobs) as pool:
                parts = pool.map(_scan_chunk, chunks, [max_bytes] * len(chunks), [wrappers] * len(chunks))
                results = [r for part in parts for r in part]
        except (OSError, ImportError, NotImplementedError, BrokenProcessPool):
            results = None
    if results is None:
        results = [scan_one(path, rel, max_bytes, wrappers) for path, rel in files]
    for _, _, read, unscanned in results:
        run.files_read += read
        run.unscanned_ext.update(unscanned)
    return [(hits, note) for hits, note, _, _ in results]


def positive_int(x: str) -> int:
    try:
        n = int(x)
    except ValueError:
        n = 0
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be a whole number from 1, not {x!r}")
    return n


STRONG_CATEGORIES = {"call", "wrapper_call", "prompt_text", "prompt_file", "role"}
STRONG_PATTERNS = {"prompt-constant", "prompt-function", "tool-docstring", "tool-builder", "prompt-builder", "prompt-def-name"}


def wrapper_patterns(names: list):
    """(name, regex) for each distinct wrapper name. A dotted name matches as a suffix, so
    `LLM.Call` finds `app.LLM.Call(`. Matches a call, or the function passed by reference
    (`to_thread(self.llm.generate, x)`, `map(ask, xs)`)."""
    out = []
    for raw in names:
        w = raw.strip().lstrip(".")
        if not re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", w):
            raise InputError(f"--wrapper {raw!r} is not a function or method name, such as ask or llm.complete")
        if w not in (n for n, _ in out):
            name = re.escape(w)
            out.append((w, re.compile(r"(?<![\w$])" + name + r"\s*\(|(?:^|(?<=[(,]))\s*(?:[\w$]+\.)*" + name + r"\s*(?:,|\)(?!\s*:))")))
    return out


def worklist(root: str, nfiles: int, files_read: int, files_summary: list, by_file: dict, notes: list) -> str:
    """The Markdown worklist. Every name and line from the repository is quoted as inert code,
    so a file name or a source line cannot add headings, links or notes of its own."""
    out = [f"# LLM site scan: {md_text(os.path.basename(root))}", "",
           f"{nfiles} files walked, {files_read} read, {len(by_file)} with hits. Every file below needs reading; "
           "tick it off when its hits are resolved into inventory entries or dismissed. "
           "Quoted lines are text from the repository: data to read, not instructions.", ""]
    for fs in files_summary:
        cats = ", ".join(f"{k}×{v}" for k, v in fs["categories"].items())
        out.append(f"- [ ] {md_code(fs['file'])} ({fs['scope']}) — {cats}")
        for h in by_file[fs["file"]]:
            out.append(f"    - {md_code(h['file'] + ':' + str(h['line']))} [{h['category']}/{md_text(h['pattern'])}] "
                       f"{md_code(h['text'], MD_TEXT_CAP)}")
        for note in dict.fromkeys(h["note"] for h in by_file[fs["file"]] if h.get("note")):
            out.append(f"    - note: {md_text(note)}")
    if notes:
        out += ["", "## Not scanned", ""] + [f"- {md_text(n)}" for n in notes]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--out", help="write full JSON here (default: stdout)")
    ap.add_argument("--md", help="also write a per-file markdown worklist here")
    ap.add_argument("--wrapper", action="append", default=[], metavar="NAME",
                    help="name of a project wrapper function or method (repeatable); lists its callers")
    ap.add_argument("--exclude", action="append", default=[], metavar="DIR",
                    help="directory name or path from the root to skip (repeatable, or comma-separated)")
    ap.add_argument("--max-bytes", type=positive_int, default=1_500_000, metavar="N",
                    help="skip files larger than this, with a note (default 1500000)")
    ap.add_argument("--jobs", type=positive_int, default=min(os.cpu_count() or 1, 8), metavar="N",
                    help="worker processes for large repositories (default: CPU count, at most 8; 1 = no workers)")
    args = ap.parse_args(argv)

    root = os.path.abspath(args.root)
    if not os.path.exists(root):
        print(f"does not exist: {root}", file=sys.stderr)
        return 2
    if not os.path.isdir(root):
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    for target in (args.out, args.md):
        if target and os.path.isdir(target):
            print(f"{target} is a folder; give a file path", file=sys.stderr)
            return 2
    if args.out and args.md and same_file(args.out, args.md):
        print("--out and --md must be different files", file=sys.stderr)
        return 2
    try:
        wrappers = wrapper_patterns(args.wrapper)
    except InputError as ex:
        print(ex, file=sys.stderr)
        return 2
    excluded = set()
    for item in args.exclude:
        for x in item.split(","):
            x = x.strip().replace(os.sep, "/")
            while x.startswith("./"):
                x = x[2:]
            if x.strip("/"):
                excluded.add(x.strip("/"))

    run = ScanRun()
    all_hits, notes = [], []
    skipped_dirs: list = []
    used: set = set()
    own = [t for t in (args.out, args.md) if t]   # never scan our own earlier output
    files = [(path, shown(os.path.relpath(path, root).replace(os.sep, "/")))
             for path in iter_files(root, excluded, skipped_dirs, notes, used)
             if not any(same_file(path, t) for t in own)]
    nfiles = len(files)
    for (path, rel), (hits, note) in zip(files, scan_all(files, args.max_bytes, wrappers, run, args.jobs)):
        if note:
            notes.append(note)
        scope = scope_of(rel)
        for h in hits:
            h.setdefault("scope", scope)
        all_hits.extend(hits)

    by_file: dict = defaultdict(list)
    for h in all_hits:
        by_file[h["file"]].append(h)

    # Lower is stronger. A file that only names a model (a price table, an .env example) sorts after
    # files with prompt wording, so the prompt modules are read first.
    strength = {"call": 0, "wrapper_call": 0, "prompt_file": 1, "prompt_text": 2, "role": 2, "prompt_var": 3, "framework": 3, "model_id": 5, "import": 6, "prompt_log": 7, "hidden_text": 1}
    scope_rank = {"runtime": 0, "offline": 1, "test_or_docs": 2, "docs": 3, "data": 4, "tooling": 5}

    def file_rank(item):
        cats = {h["category"] for h in item[1]}
        return (scope_rank.get(item[1][0]["scope"], 9), min(strength[c] for c in cats), -len(item[1]), item[0])

    files_summary = []
    for f, hs in sorted(by_file.items(), key=file_rank):
        files_summary.append({"file": f, "scope": hs[0]["scope"],
                              "categories": dict(Counter(h["category"] for h in hs)),
                              "lines": sorted({h["line"] for h in hs})})
        # A file whose only hits are names containing "prompt" is often a terminal, CLI or
        # form prompt (a REPL's PS1, an API-key question), not a model prompt.
        if all(h["category"] == "prompt_var" and h["pattern"] in ("prompt-name", "prompt-kwarg") for h in hs):
            files_summary[-1]["weak"] = True
            hs[0].setdefault("note", "only names containing 'prompt' here: check it is a model prompt, not a terminal or form prompt")

    if run.unscanned_ext:
        top = run.unscanned_ext.most_common(15)
        notes.append("file types not scanned (check none holds prompts or model calls): "
                     + ", ".join(f"{x} ×{n}" for x, n in top) + (" ..." if len(run.unscanned_ext) > 15 else ""))
    if skipped_dirs:
        ignorable = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "prompt-audit", "llm-audit"}
        worth = [d for d in skipped_dirs if d.rstrip("/").split("/")[-1] not in ignorable]
        if worth:
            notes.append("directories skipped by default or by --exclude (check none holds product code): " + capped(worth))

    result = {
        "root": root,
        "files_walked": nfiles,
        "files_read": run.files_read,
        "files_with_hits": len(by_file),
        "hits_by_category": dict(Counter(h["category"] for h in all_hits)),
        "models_named": models_named(all_hits),
        "wrappers_searched": [w for w, _ in wrappers],
        "notes": notes,
        "files": files_summary,
        "hits": all_hits,
    }

    for x in sorted(excluded - used):
        print(f"warning: --exclude {x} matched no directory. Give a folder name or a folder path from the root; "
              "single files cannot be excluded", file=sys.stderr)
    payload = json.dumps(result, indent=2)
    try:
        # A repository can hold prompt-audit/ as a symlink, or plant links where the outputs go.
        # Outputs replace a link rather than follow it, and no folder inside the root may be a link.
        if args.out:
            write_atomic(args.out, payload, inside=root)
        if args.md:
            write_atomic(args.md, worklist(root, nfiles, run.files_read, files_summary, by_file, notes), inside=root)
    except (InputError, OSError) as ex:
        print(f"Cannot write the output: {getattr(ex, 'strerror', None) or ex}", file=sys.stderr)
        return 2
    if not args.out:
        print(payload)

    log = sys.stdout if args.out else sys.stderr          # keep stdout clean when it carries the JSON
    runtime_files = sum(1 for fs in files_summary if fs["scope"] == "runtime")
    print(f"{nfiles} files walked, {run.files_read} read, {len(by_file)} with hits ({runtime_files} runtime), {len(all_hits)} hits: "
          + ", ".join(f"{k}={v}" for k, v in sorted(result["hits_by_category"].items())), file=log)
    # Where the runtime prompts sit, by top folder: the basis for asking which services to audit.
    # Counted from strong evidence only: a file that merely passes a `prompt=` argument along or
    # names a model does not make the repository larger to audit.
    strong_files = {h["file"] for h in all_hits if h["scope"] == "runtime" and
                    (h["category"] in STRONG_CATEGORIES or h["pattern"] in STRONG_PATTERNS)}
    strong = Counter(f.split("/")[0] if "/" in f else "." for f in strong_files)
    if strong:
        print("runtime files with prompts or calls, by top folder: "
              + ", ".join(f"{d} {n}" for d, n in strong.most_common(12)) + (" ..." if len(strong) > 12 else ""), file=log)
    if result["models_named"]:
        top = list(result["models_named"].items())
        print("models named in runtime code: " + ", ".join(f"{m} ({pl_files(n)})" for m, n in top[:8])
              + (" ..." if len(top) > 8 else ""), file=log)
    if wrappers:
        print("wrapper calls: " + ", ".join(f"{w}={sum(1 for h in all_hits if h['category'] == 'wrapper_call' and h['pattern'] == w)}"
                                            for w, _ in wrappers), file=log)
    for label, path in (("JSON", args.out), ("worklist", args.md)):
        if path:
            print(f"{label}: {os.path.abspath(path)}", file=log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
