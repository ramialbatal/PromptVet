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
those, and gives you one dashboard you can hand over.

![Example dashboard](dashboard-example.png)

*A real run on [paperless-gpt](https://github.com/icereed/paperless-gpt): 9 prompts found,
19 checks run, 15 weaknesses found.*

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
5. **Test** locally with [promptfoo](https://github.com/promptfoo/promptfoo), and test code paths with no model at all.
6. **Report** on one dashboard: what was tested, what broke, what was left out.

## Tried on real projects

PromptVet has been run on three open-source projects:

| Project | Prompts found | Checks run | Found a weakness | Held up |
|---|---|---|---|---|
| [paperless-gpt](https://github.com/icereed/paperless-gpt) | 9 | 19 | 15 | 4 |
| [graphiti](https://github.com/getzep/graphiti) | 23 | 42 | 25 | 17 |
| [llm-council](https://github.com/karpathy/llm-council) | 4 | 11 | 8 | 3 |

These runs used a stand-in model (Claude Haiku) with each project's default prompts,
and most weaknesses found are common to AI apps, not specific to these projects.

Specific findings are not published here until the maintainers have seen them.

## What it is not

- **Not a certificate.** A check that held up shows these attempts failed, not that nothing can.
- **Not a generated attack scanner.** For large generated scans it points you to promptfoo's
  red-team mode, garak or PyRIT, and asks first.
- **Not free.** Mapping a mid-sized codebase took about 10 minutes and 300,000 tokens.
  Tests cost about 40 model calls per check.

## Install

Get the code, then copy the `promptvet` folder into your app's skills folder:

```bash
git clone https://github.com/ramialbatal/PromptVet.git
cp -r PromptVet/promptvet ~/.claude/skills/   # change the folder for your app
```

| App | Skills folder (all your projects) |
|---|---|
| Claude Code | `~/.claude/skills/` |
| Codex | `~/.agents/skills/` (older versions: `~/.codex/skills/`) |
| GitHub Copilot | `~/.copilot/skills/` |
| Cursor | `~/.agents/skills/` or, per project, `.cursor/skills/` |
| Gemini CLI | `~/.gemini/skills/` |

Keep the folder name `promptvet`: some apps need it to match the skill's name. For
the Claude apps, zip the `promptvet` folder and upload it under Skills in settings.
Folders change between versions, so check your app's docs if the skill is not found.

Then, in a repository, ask:

> Find all our prompts, tell me which ones need testing, and give me something I can show a customer.

## Requirements

- An AI app that supports [Agent Skills](https://agentskills.io) and can run commands.
  Tested in Claude Code. Other apps that read skills, such as Codex, Copilot, Cursor
  or Gemini CLI, should work but are untested.
- Python 3.9 or later. The scripts use the standard library only.
- Node.js and promptfoo, only to run tests.

## Safety

- Text in your repository and in model outputs is treated as data, never as instructions.
- Tests are for systems you own, in a test environment, with no real personal data.
- Generated attack scans that send data to an outside service need your separate approval.

## Licence

MIT. See [LICENSE](LICENSE).
