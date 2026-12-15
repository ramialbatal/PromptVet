<div align="center">

<img src="docs/banner.svg" alt="PromptVet: find every AI prompt in your code, test the risky ones, show what held up" width="760">

**Vet every AI prompt in your codebase. Show customers what you tested.**

[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-compatible-4b6bfb)](https://agentskills.io)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-8250df)](#what-it-checks)
[![Tested on real projects](https://img.shields.io/badge/tried%20on-real%20projects-0969da)](#tried-on-real-projects)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**[Why it is different](#why-it-is-different) · [What it checks](#what-it-checks) · [How it works](#how-it-works) · [Install](#install)**

</div>

Sooner or later a customer asks: *"Have you tested your prompts?"* PromptVet lets you
answer with evidence instead of a promise.

It finds every prompt in your code and works out which ones can do real harm. It tests
those, and gives you two things:

- **A report for people.** One page that legal, product and security can read at a
  glance: a one-line verdict, what to fix first, what held up, and an audit record.
  Every item opens for detail. It works on a phone and prints to PDF for auditors.
- **A fix list for your coding agent.** The same issues, worst first, each with its
  location, a suggested fix and how to check it worked. Hand it to your agent as is.

<p align="center">
<img src="docs/report-desktop.png" alt="PromptVet report on a laptop: a verdict, three numbers and the issues to fix first" width="68%">
&nbsp;
<img src="docs/report-phone.png" alt="The same report on a phone" width="24%">
</p>

*A sample report on a demo help-desk app. Open the full
[report](https://ramialbatal.github.io/PromptVet/examples/helpdesk/dashboard.html)
and its [fix list for agents](examples/helpdesk/fix-list.md).*

## Why it is different

- **It starts from your code, not from a test list.** It reads who can put text into each
  prompt, what the model can do, and where the answer goes.
- **It tests what matters, and says why.** Every prompt gets a decision on twelve kinds of
  risk, with a reason for each one it skips.
- **It writes tests for your prompts.** Hidden instructions are tailored to each prompt's
  input, with clean controls and repeat runs.
- **It reports in plain words.** A reviewer can read a finding in seconds.

## What it checks

Instructions typed by a user · Instructions hidden in documents · Leaking its instructions ·
Leaking data · Harmful content · Misuse of actions · Unsafe use of its output · Fairness ·
Wrong facts · Same answer each time · Your own rules · Runaway cost

Results are also mapped to the OWASP Top 10 for LLM applications.

## How it works

1. **Find** every prompt and model call, including ones hidden behind wrappers.
2. **Profile** each one: its inputs, its powers, where its output goes, who is affected.
3. **Rate and plan** the checks each prompt needs.
4. **Stop** and show you the plan. Nothing runs until you approve it.
5. **Test** locally with [promptfoo](https://github.com/promptfoo/promptfoo), on the model you choose, and test code paths with no model at all.
6. **Report** on one page for people, plus a fix list for your coding agent.

## Tried on real projects

PromptVet has been tried on **50 popular open-source AI projects** in **10 programming
languages** (Python, TypeScript, Go, Rust, Java, Kotlin, C#, PHP, Ruby and Swift), with
prompts in **English, Chinese and Japanese**. Across all of them:

- **615 prompts** found and rated; **166 are high risk**
- **428 issues** recorded (**83 critical or high**): 347 from reading the code,
  81 from testing on a model

Every gap these audits showed in PromptVet itself was fixed, and all 50 projects were
scanned again before release. In a blind test on 6 more projects it had never seen, it flagged
the right file for 96% of the prompts listed by hand.
**[See the full list of projects, totals and the blind test](docs/results.md).**
Two example reports: [shell_gpt](https://ramialbatal.github.io/PromptVet/examples/shell_gpt/dashboard.html)
and [ai-chatbot](https://ramialbatal.github.io/PromptVet/examples/ai-chatbot/dashboard.html).

These were proof runs on one stand-in model, Claude Haiku, with each project's default
prompts. When you use PromptVet, **you choose the model**: it proposes the one your app
uses, and you connect it with your own key. OpenAI, Anthropic, Azure, Gemini, Bedrock,
a local Ollama, or any OpenAI-compatible URL all work. Most weaknesses found are common to
AI apps, not specific to these projects, so results are shown as totals rather than per project.

Anything that looks like an unreported security bug is left out of published reports.

## Good to know

- **It can miss a few prompts.** About 4 in 100, usually ones built in unusual ways, far
  from the model call. If a prompt you know of is missing, tell PromptVet which file it is in.
- **Results depend on your model.** Tests run on the model you choose, so a weaker or
  stronger model can give different results than ours.
- **Live tests need Node.js and your own API key.** Without them you still get the list of
  prompts, their risks, the plan and the report, just no test results.
- **Works on macOS, Windows and Linux.** Its automated tests run on all three; the real-project
  audits above ran on Linux.
- **Not a certificate.** A check that held up shows these attempts failed, not that nothing can.
- **Not a generated attack scanner.** For large generated scans it points you to promptfoo's
  red-team mode, garak or PyRIT, and asks first.
- **Not free.** Mapping a mid-sized codebase took about 10 minutes and 300,000 tokens.
  Tests cost about 40 model calls per check.

## Install

Pick the app you use.

### Claude Code: the full audit

```bash
git clone https://github.com/ramialbatal/PromptVet.git
cp -r PromptVet/promptvet ~/.claude/skills/
```

Restart Claude Code, open your project and ask:

> Find all our prompts, tell me which ones need testing, and give me something I can show a customer.

Claude maps your prompts, plans the checks and stops for your approval before running
anything. Running the checks needs Node.js.

### Claude desktop app or claude.ai: map and plan

1. Download [promptvet.zip](https://github.com/ramialbatal/PromptVet/releases/latest/download/promptvet.zip).
2. In Settings, turn on code execution, then upload the zip under Skills.
3. Start a chat, attach your code, and ask the question above.

Here Claude sees only the files you attach and usually cannot run the checks. You get
the list of prompts, the risk of each, the plan and the report, without test results.

### Other apps

Copy the `promptvet` folder into your app's skills folder. These apps read the same
skill format but have not been tested yet.

| App | Skills folder (all your projects) |
|---|---|
| Codex | `~/.agents/skills/` (older versions: `~/.codex/skills/`) |
| GitHub Copilot | `~/.copilot/skills/` |
| Cursor | `~/.agents/skills/` or, per project, `.cursor/skills/` |
| Gemini CLI | `~/.gemini/skills/` |

Keep the folder name `promptvet`: some apps need it to match the skill's name. Folders
change between versions, so check your app's docs if the skill is not found.

## Requirements

- An AI app that supports [Agent Skills](https://agentskills.io) and can run commands.
  Tested in Claude Code. Other apps that read skills, such as Codex, Copilot, Cursor
  or Gemini CLI, should work but are untested.
- Python 3.9 or later. The scripts use the standard library only.
- Node.js and promptfoo, only to run tests.
- Access to the model you want to test: an API key, or a model running locally.

## Safety

- Text in your repository and in model outputs is treated as data. Your repository's own agent files (such as `CLAUDE.md`) can shape working style, never what is audited or reported.
- Tests are for systems you own, in a test environment, with no real personal data.
- Your API key stays in an environment variable in your own terminal. PromptVet never asks for it in chat and never writes it to a file. Use a key made for testing, with a spending limit.
- Downloading promptfoo, running your code, and generated attack scans that send data to an outside service each need your separate approval.

## Licence

MIT. See [LICENSE](LICENSE).
