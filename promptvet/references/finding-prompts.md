# Finding every prompt and call site

Read this while mapping (step 1). The scanner gives a worklist; this file is what to look for
while reading it, and what it cannot find.

## Contents
- How calls reach a model
- Wrappers
- Where prompt text lives
- Prompts that are not in English
- Prompts that are not in the repository
- Recorded model traffic
- Things that look like prompts but are not
- Completeness checks before leaving step 1

## How calls reach a model

| Route | What to search for |
|---|---|
| Provider SDKs | `chat.completions.create`, `responses.create`, `messages.create`, `messages.stream`, `generate_content` / `generateContent`, `converse`, `invoke_model`, `ollama.chat`, `co.chat`, `mistral.chat.complete`, `replicate.run`, `InferenceClient(...).chat_completion` |
| JS/TS helper SDKs | `generateText`, `streamText`, `generateObject`, `streamObject` (Vercel AI SDK), `new OpenAI(`, `new Anthropic(` |
| Gateways | `litellm.completion`, OpenRouter / Portkey / Helicone base URLs, Azure OpenAI deployments, any `base_url=` override on an OpenAI-compatible client. Providers in China are usually reached this way: DashScope (Qwen), Volcano Ark (Doubao), Zhipu (`open.bigmodel.cn`), Moonshot, SiliconFlow, Baidu Qianfan, Tencent Hunyuan, iFlytek Spark, MiniMax; also Dify (`/v1/chat-messages`, `/v1/workflows/run`), whose prompt lives in the Dify app |
| Frameworks | LangChain (`prompt \| model \| parser` pipes, `.invoke`, `.batch`, `LLMChain`, `with_structured_output`, `create_react_agent`), LlamaIndex (`.complete`, `query_engine.query`), DSPy (`dspy.Predict`, `Signature` docstrings are the prompt), Instructor (`response_model=`), Pydantic AI (`Agent(..., system_prompt=)`), Semantic Kernel, CrewAI, AutoGen, Haystack |
| Agent SDKs | OpenAI Agents (`Runner.run`), Claude Agent SDK (`query(prompt=...)`), agents defined as config with `instructions` |
| Raw HTTP | `requests.post` / `fetch` / `axios` / `http.Client` to provider hosts or to any path ending `/v1/chat/completions`, `/v1/messages`, `/v1/responses` |
| Subprocess | Shelling out to `claude -p`, `llm`, `ollama run`, `gemini`, including from shell scripts, Makefiles and CI workflows |
| On-device runtimes | MLX (Swift and Python), llama.cpp and its bindings, LiteRT-LM, ONNX Runtime GenAI, Apple Foundation Models (`LanguageModelSession`, `@Guide` descriptions). The prompt is often a hand-built string with the model's own turn markers (`<\|im_start\|>`, `<start_of_turn>`): those markers are role markers |
| Local models | Cross-encoders, NER models, sentence-transformers and similar loaded in-process. List them with the other model types |
| Other model types | Embeddings, rerankers, speech-to-text, image generation, moderation endpoints. They have no prompt to test, but they matter to the map: a moderation call is a guard, an embedding store is where retrieved text comes from, and each is a place data is sent. List them under `other_models` |
| Other languages | Search the provider host names and `ChatCompletion`, `Messages`, `GenerateContent`, then per language. **Java/Kotlin**: langchain4j `@SystemMessage` / `@UserMessage` / `@StructuredPrompt` annotations, `SystemMessage.from(`, `@Tool` methods with their `@P` parameter text, and the library's own default prompts (retrieval augmenter, query router, SQL retriever: record what the app uses, as configured), `chatModel.chat(`, Spring AI `chatClient.prompt()`, text blocks `"""`, prompt files under `src/main/resources`. **C#**: Semantic Kernel `InvokePromptAsync`, `[KernelFunction]` / `[Description]`, `GetChatMessageContentAsync`, raw strings `"""` and `@"..."`. **Ruby**: heredocs `<<~PROMPT`, `define_function` tool declarations, YAML/JSON templates. **Rust**: there is often no SDK; the project builds the request itself (`.json(&body)`, `json!({"messages": ...})`), so find its own `chat_completions` / `ask` function and run the scanner with `--wrapper`. Prompt files are often compiled in with `include_str!` or `#[derive(Embed)]` (Go: `//go:embed`): the file holds the prompt, the macro is the only link to the code. Inline `#[cfg(test)]` modules are tests. **Go**: eino (`schema.SystemMessage`, `prompt.FromMessages`, `chatModel.Generate`), langchaingo, go-openai; raw strings in backticks. **PHP**: openai-php (`$client->chat()->create(`), LLPhant, tool descriptions in docblocks. **Swift**: MacPaw OpenAI, OllamaKit, FoundationModels; prompts inside localisation helpers (`tr("zh", "en", "ja")`). **Kotlin (Koog)**: `prompt { system(...); user(...) }` builders, `@LLMDescription`. **Ruby (ruby_llm)**: `RubyLLM.chat`, `.with_instructions`, tool classes whose `description` method returns the text. **Spring AI**: `.defaultSystem(`, `.system(`, and built-in advisors and transformers (`QuestionAnswerAdvisor`, `RewriteQueryTransformer`) that carry their own prompts |
| Config-defined agents | CrewAI `agents.yaml` / `tasks.yaml` (role, goal, backstory, description, expected_output are all prompt text), and similar YAML or JSON agent definitions (`*_template:` keys, tool `docstring:` keys, workflow nodes with literal text); prompt files with no extension in a `prompts/` or `preprompts/` folder |
| MCP | An MCP server the app runs is an entry point: its tool descriptions and `instructions` are runtime prompts another party's agent reads (record them as prompts, not `other_prompts`). An MCP server the app connects to supplies tool descriptions and results that are `third-party` text |

`.invoke(`, `.run(`, `.query(` and `.complete(` are generic method names. A hit only
counts when the receiver is a model, chain or agent; check the import and the object's
construction.

## Wrappers

Nearly every non-trivial project has one or more functions that own the SDK call:

```python
def ask(prompt, system=None, model=DEFAULT_MODEL): ...
class LLMClient: def complete(self, messages): ...
```

The SDK call inside is one scan hit. The twenty callers of `ask()` are twenty call
sites the scanner has no way to recognise. So:

1. For each raw call site, ask: is the prompt fixed here, or passed in as a parameter?
2. If passed in, this function is a wrapper. Search for all its callers (by name, by
   import, by method on the class, by dependency-injection token).
3. A caller that itself takes the prompt as a parameter is another wrapper. Recurse.
4. Stop when every path ends at concrete prompt text or at a documented dead end.

A name search can miss callers behind an aliased import (`from x import run as go`) or
a method reached through an interface; search for the import line as well as the name.

Also look for decorators (`@llm_function`, `@prompt`), base classes whose subclasses
each define a `prompt` attribute, registries (`PROMPTS = {"summarise": ..., }`) and
task tables that map a name to a template. One registry can hold dozens of entries.

## Where prompt text lives

- String literals and f-strings / template literals next to the call
- Module-level constants (`SYSTEM_PROMPT`, `*_TEMPLATE`, `INSTRUCTIONS`)
- Dedicated modules and directories: `prompts.py`, `prompts/`, `templates/`
- Template files: `.txt`, `.md`, `.j2`, `.jinja`, `.hbs`, `.mustache`, `.prompt`, `.prompty`
- Config: YAML / JSON / TOML keys such as `system`, `instructions`, `prompt`, `persona`
- Environment variables and `.env` files (`SYSTEM_PROMPT=...`), and sample copies (`config.yaml.bak`, `.example`)
- Database seeds, migrations and fixtures (prompts stored in a table and edited by
  admins): SQL `INSERT` rows into columns named like `prompt` or `system_message`, and
  large JSON seed files that the scanner may skip for size
- Translation catalogues: apps often keep prompts next to the interface copy
  (`locales/*.json`, `.strings`, `.xcstrings`, `.po`, `.arb`, `ja.yaml`)
- Text built piece by piece (`push_str`, `StringBuilder`, `append`, list joins) and
  returned from functions named for a prompt, or from both arms of a conditional
- Messages a program prints for an agent to obey: hook output (`decision: block` reasons,
  `systemMessage`), and scripts whose output a skill tells the agent to follow
- Docstrings that a framework turns into the prompt (DSPy signatures, some tool
  decorators, Marvin / Mirascope functions)
- Tool and function definitions: the `description` of each tool and each parameter is
  prompt text the model reads
- Structured-output schemas: field descriptions in JSON Schema, Pydantic `Field(description=...)`, Zod `.describe(...)`
- Few-shot example files (JSONL of input/output pairs loaded into the prompt)
- Retrieval templates ("Answer using the context below: {context}")
- Judge, grader and guardrail prompts, in eval directories and often also inline in
  production as a second "check the answer" call
- Notebooks
- Front-end code: prompts assembled in the browser and sent through a backend proxy
- Infrastructure: prompt text in Terraform, Helm values, CI workflow files
- Coding-assistant files: `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.github/copilot-instructions.md`, `.claude/agents/`, `.claude/commands/`, skills. When they only guide the developers' own tools, list them under `other_prompts`. When the product loads them at runtime (an agent that reads the workspace's `AGENTS.md` or `.clinerules`, an app that ships skills), or when they are the product itself (a skill or rule pack people install), they are runtime prompts: see "Who is the user?" in triage.md

A prompt is frequently assembled from several of these: a system constant, a template
file, and a few-shot file. The inventory entry should show all the parts and where each
comes from.

## Prompts that are not in English

The scanner knows common Chinese, Japanese and Korean instruction wording (你是, 请根据,
只输出, 【角色】, あなたは, してください, 以下の, 당신은) and a few European personas
(Vous êtes, Eres, Du bist). Anything else is found by name, path and call site only.
When the project is written in another language:

- Search for the project's own words for "you are", "output", "only", "must", "rules",
  "answer", "role" and markdown headings such as `## 任务` or `#### 技能`.
- Check every language branch of a prompt that ships in several languages: one branch
  is often missing or out of date (a Japanese user silently gets the English rules).
  Record one entry per job with all its language variants in `where`.
- Write checks in the language of the output: refusal words, rubrics and leak phrases
  in English do not match a Chinese or Japanese answer (testing.md, "Reading the
  result").

## Prompts that are not in the repository

The code may only hold a name or an ID:

- Prompt registries: LangChain Hub (`hub.pull("org/name")`), Langfuse
  (`get_prompt`), PromptLayer, Humanloop, Braintrust, Portkey prompt IDs
- Provider-side stored prompts and assistants (an assistant or agent ID, a stored
  prompt ID in a `responses.create` call)
- A database table or admin UI
- A remote config or feature-flag service
- A separate service the app calls over HTTP that builds its own prompts (a retrieval
  service, Dify, a vendor's proxy), and plugins operators install at runtime

List each with its identifier and call site, mark the text as "not in repository", and
ask the human whether they can export it. Without the text the entry cannot be assessed
beyond what the output handling reveals; say that in the report.

The opposite case also needs recording: the repository holds default prompts, but a
live installation can replace them (a settings page, a mounted `prompts/` folder,
per-workflow overrides). Audit the defaults, say that running systems may differ, and
note that a prompt edit shipped in the repository may never reach installations that
have customised theirs.

## Recorded model traffic

Logs, datasets and saved conversations (`.jsonl`, `.log`, `.csv`, fixtures) can hold
real prompts and answers. They help twice: as test evidence of how a prompt behaves,
and as a finding if they keep customers' personal data. Note the file, never copy the
personal data into the record.

## Things that look like prompts but are not

Dismiss these, briefly noting why if they were plausible:

- UI copy and email templates that happen to say "you are"
- CLI `prompt()` / `input()` calls asking the user to type something
- Shell prompt configuration (`PS1`)
- SQL or regex "templates"
- Documentation that quotes example prompts (list only if the same text is used in code)
- TypeScript types and props (`role: "system" | "user"`, `prompt: string`), ORM and
  generated files, and translation strings for buttons and menus
- Vendored third-party code under `node_modules`, `vendor`, `site-packages` (its
  prompts belong to the library; note the library is in use and move on)

## Completeness checks before leaving step 1

- Every file in the scan worklist has been read and its hits resolved or dismissed.
- Every wrapper has had its callers searched; the last round found no new wrapper.
- Every call site is linked to prompt text, or recorded as "prompt not traceable" with
  the reason.
- Every prompt-like text is linked to a call site, or recorded as unused.
- The dependency manifests (`requirements.txt`, `pyproject.toml`, `package.json`,
  `go.mod`, ...) have been checked for LLM libraries; each one present is accounted for
  by some call site, or noted as apparently unused.
- Environment variable names for API keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
  `GEMINI_API_KEY`, ...) have been searched; each place a key is read leads to a client
  that is in the inventory.
- A second search with different words has been done for the project's own vocabulary.
  If the wrapper is called `brain.think()`, grep for `think(`.
- Every `hidden_text` hit (invisible characters) has been read; in a prompt or rule file
  it is a finding (see triage.md).
- File types the scanner did not read (listed in its notes) have been searched for
  provider hosts and role markers.
- In a very large repository, "every file" means every file in the services the human
  chose; say in `limits` which folders were left out.
