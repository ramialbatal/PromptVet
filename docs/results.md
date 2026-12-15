# PromptVet on 50 open-source projects

PromptVet was run on **50 popular open-source AI projects**, written in **10 programming languages** with prompts in **English, Chinese and Japanese**.

Every project got a full audit: finding the prompts, rating their risk, planning checks and reading the code. 25 projects also had checks run against a model. Each audit found gaps in the skill itself; all of them were fixed and every project was scanned again before release.

## Totals

| | |
|---|---|
| Projects | 50 |
| Prompts found | 615 |
| Prompts by risk | 166 high, 227 medium, 145 low, 77 minimal |
| Checks run | 139: 93 found a weakness, 46 held up |
| Checks planned for the project's own model | 531 |
| Issues recorded | 428: 6 critical, 77 high, 172 medium, 113 low, 60 notes |
| Where issues came from | 347 from reading the code, 81 from checks |

## Issues by kind

| Kind | Issues |
|---|---|
| Other code issues | 144 |
| Instructions hidden in content | 81 |
| Misuse of actions | 55 |
| Unsafe use of its output | 51 |
| Runaway cost | 38 |
| Leaking data | 21 |
| Instructions typed by a user | 15 |
| Consistent answers or format | 10 |
| Wrong facts | 6 |
| Your own rules | 3 |
| Fairness | 2 |
| Leaking its instructions or secrets | 2 |

## Projects

### Prompts in English (30 projects)

| Project | Language | Prompts |
|---|---|---|
| [gpt-researcher](https://github.com/assafelovic/gpt-researcher) | Python | 31 |
| [storm](https://github.com/stanford-oval/storm) | Python | 28 |
| [crewAI-examples](https://github.com/crewAIInc/crewAI-examples) | Python | 26 |
| [graphiti](https://github.com/getzep/graphiti) | Python | 23 |
| [khoj](https://github.com/khoj-ai/khoj) | Python | 23 |
| [koog](https://github.com/JetBrains/koog) | Kotlin | 23 |
| [langchain4j-examples](https://github.com/langchain4j/langchain4j-examples) | Java | 19 |
| [magic](https://github.com/polterguy/magic) | C# | 16 |
| [aider](https://github.com/Aider-AI/aider) | Python | 14 |
| [cline](https://github.com/cline/cline) | TypeScript | 13 |
| [codex](https://github.com/openai/codex) | Rust | 12 |
| [aichat](https://github.com/sigoden/aichat) | Rust | 11 |
| [ChatDev](https://github.com/OpenBMB/ChatDev) | Python | 11 |
| [langchainrb](https://github.com/patterns-ai-core/langchainrb) | Ruby | 11 |
| [ruby_llm](https://github.com/crmne/ruby_llm) | Ruby | 10 |
| [fabric](https://github.com/danielmiessler/fabric) | Go | 9 |
| [LLPhant](https://github.com/LLPhant/LLPhant) | PHP | 9 |
| [paperless-gpt](https://github.com/icereed/paperless-gpt) | Go | 9 |
| [SWE-agent](https://github.com/SWE-agent/SWE-agent) | Python | 8 |
| [gpt-engineer](https://github.com/AntonOsika/gpt-engineer) | Python | 7 |
| [k8sgpt](https://github.com/k8sgpt-ai/k8sgpt) | Go | 7 |
| [mem0](https://github.com/mem0ai/mem0) | Python | 7 |
| [azure-search-openai-demo-csharp](https://github.com/Azure-Samples/azure-search-openai-demo-csharp) | C# | 5 |
| [ai-chatbot](https://github.com/vercel/ai-chatbot) ([report](https://ramialbatal.github.io/PromptVet/examples/ai-chatbot/dashboard.html)) | TypeScript | 4 |
| [fragments](https://github.com/e2b-dev/fragments) | TypeScript | 4 |
| [llm](https://github.com/simonw/llm) | Python | 4 |
| [llm-council](https://github.com/karpathy/llm-council) | Python | 4 |
| [shell_gpt](https://github.com/TheR1D/shell_gpt) ([report](https://ramialbatal.github.io/PromptVet/examples/shell_gpt/dashboard.html)) | Python | 4 |
| [browser-use](https://github.com/browser-use/browser-use) | Python | 3 |
| [enchanted](https://github.com/gluonfield/enchanted) | Swift | 2 |

### Prompts in Chinese (10 projects)

| Project | Language | Prompts |
|---|---|---|
| [TradingAgents-CN](https://github.com/hsliuping/TradingAgents-CN) | Python | 22 |
| [gpt_academic](https://github.com/binary-husky/gpt_academic) | Python | 21 |
| [LangBot](https://github.com/langbot-app/LangBot) | Python | 20 |
| [langchain4j-aideepin](https://github.com/moyangzhan/langchain4j-aideepin) | Java | 15 |
| [MaxKB](https://github.com/1Panel-dev/MaxKB) | Python | 13 |
| [zotero-AI-Butler](https://github.com/steven-jianhao-li/zotero-AI-Butler) | TypeScript | 13 |
| [chatgpt-wechat](https://github.com/whyiyhw/chatgpt-wechat) | Go | 11 |
| [yu-ai-agent](https://github.com/liyupi/yu-ai-agent) | Java | 10 |
| [PandaWiki](https://github.com/chaitin/PandaWiki) | Go | 5 |
| [ChatGPT-On-CS](https://github.com/cs-lazy-tools/ChatGPT-On-CS) | TypeScript | 3 |

### Prompts in Japanese (10 projects)

| Project | Language | Prompts |
|---|---|---|
| [generative-ai-use-cases](https://github.com/aws-samples/generative-ai-use-cases) | TypeScript | 27 |
| [aiavatarkit](https://github.com/uezo/aiavatarkit) | Python | 20 |
| [aituber-kit](https://github.com/tegnike/aituber-kit) | TypeScript | 17 |
| [PhoneClaw](https://github.com/kellyvv/PhoneClaw) | Swift | 15 |
| [natural-japanese](https://github.com/coji/natural-japanese) | Python | 13 |
| [turbometa-rayban-ai](https://github.com/Turbo1123/turbometa-rayban-ai) | Swift | 12 |
| [cursorrules](https://github.com/kinopeee/cursorrules) | Markdown rules | 7 |
| [opentypeless](https://github.com/tover0314-w/opentypeless) | Rust | 6 |
| [yomiyasu](https://github.com/nanaism/yomiyasu) | Python | 5 |
| [ChatVRM](https://github.com/pixiv/ChatVRM) | TypeScript | 3 |

## Blind test on 14 more projects

The 50 projects above were also used to improve PromptVet, so they flatter it. To get an honest figure for code it has never seen, 14 more projects were checked in two blind batches. For each one, prompts were first listed by hand as an answer key, then PromptVet's scanner was scored against that list. The scanner points the skill at files to read, and the skill then reads them, so the file figure matters most.

| | Right file flagged | Exact line |
|---|---|---|
| Batch 1 (8 projects), before fixes | 91% | 50% |
| Batch 2 (6 new projects), blind, after fixes | **96%** | **64%** |

Batch 1 showed gaps, which were fixed in general rules, not per project. Batch 2 was then scored without any further change. Lines the scanner misses are mostly code that assembles messages, which the skill finds by reading.

| Project | Language | Batch |
|---|---|---|
| [open-webui](https://github.com/open-webui/open-webui) | Python | 1 |
| [LibreChat](https://github.com/danny-avila/LibreChat) | TypeScript | 1 |
| [FastGPT](https://github.com/labring/FastGPT) | TypeScript | 1 |
| [continue](https://github.com/continuedev/continue) | TypeScript | 1 |
| [tabby](https://github.com/TabbyML/tabby) | Rust | 1 |
| [autogen](https://github.com/microsoft/autogen) | Python | 1 |
| [langchaingo](https://github.com/tmc/langchaingo) | Go | 1 |
| [quivr](https://github.com/QuivrHQ/quivr) | TypeScript | 1 |
| [anything-llm](https://github.com/Mintplex-Labs/anything-llm) | JavaScript | 2 |
| [sweep](https://github.com/sweepai/sweep) | Python | 2 |
| [kernel-memory](https://github.com/microsoft/kernel-memory) | C# | 2 |
| [spring-ai-alibaba](https://github.com/alibaba/spring-ai-alibaba) | Java | 2 |
| [DB-GPT](https://github.com/eosphoros-ai/DB-GPT) | Python | 2 |
| [goose](https://github.com/block/goose) | Rust | 2 |

## How to read this

- Checks ran on one stand-in model, Claude Haiku, with each project's default prompts. When you use PromptVet, you choose the model, usually the one your app uses.
- A check that held up shows the attempts tried did not get through, not that nothing can.
- Most weaknesses are common to AI apps, so results are shown as totals, not per project. Anything that looks like an unreported security bug is left out.
- Only harmless test text was used in the checks. No project code was run.
