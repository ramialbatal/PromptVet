<div align="center">

<img src="docs/banner.svg" alt="PromptVet: find every AI prompt in your code, test the risky ones, show what held up" width="760">

**Find every AI prompt in your code. Test the risky ones. Show customers what held up.**

[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-compatible-4b6bfb)](https://agentskills.io)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP-LLM%20Top%2010-8250df)](#what-it-checks)
[![Tried on real projects](https://img.shields.io/badge/tried%20on-real%20projects-0969da)](#proof)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**[Quick start](#quick-start) · [What you get](#what-you-get) · [How it works](#how-it-works) · [Proof](#proof) · [Limits](#limits)**

</div>

Customers ask: *"Have you tested your prompts?"* PromptVet, a skill for Claude and other AI
coding agents, lets you answer with evidence instead of a promise.

## Quick start

**Claude Code** (full audit, with tests):

```bash
git clone https://github.com/ramialbatal/PromptVet.git
cp -r PromptVet/promptvet ~/.claude/skills/
```

Restart Claude Code, open your project and ask:

> Find all our prompts, tell me which ones need testing, and give me something I can show a customer.

PromptVet maps your prompts, plans the checks, and **stops for your approval** before running anything.

<details>
<summary><b>Claude desktop app or claude.ai</b> (map and plan, usually no tests)</summary>

1. Download [promptvet.zip](https://github.com/ramialbatal/PromptVet/releases/latest/download/promptvet.zip).
2. In Settings, turn on code execution, then upload the zip under Skills.
3. Start a chat, attach your code, and ask the question above.

Claude sees only the files you attach and usually cannot run tests. You still get the
prompts, their risks, the plan and the report.
</details>

<details>
<summary><b>Codex, Copilot, Cursor, Gemini CLI</b> (same skill format, not yet tested)</summary>

Copy the `promptvet` folder into your app's skills folder and keep the folder name.

| App | Skills folder |
|---|---|
| Codex | `~/.agents/skills/` (older: `~/.codex/skills/`) |
| GitHub Copilot | `~/.copilot/skills/` |
| Cursor | `~/.agents/skills/` or `.cursor/skills/` in a project |
| Gemini CLI | `~/.gemini/skills/` |

Folders change between versions; check your app's docs if the skill is not found.
</details>

## What you get

- **A one-page report for people.** Legal, product and security can read it at a glance:
  a verdict, what to fix first, what held up, and an audit record. Works on a phone and
  prints to PDF.
- **A fix list for your coding agent.** The same issues, worst first, each with its
  location, a fix and how to check it. Hand it to your agent as is.

<p align="center">
<img src="docs/report-desktop.png" alt="PromptVet report on a laptop: a verdict, three numbers and the issues to fix first" width="68%">
&nbsp;
<img src="docs/report-phone.png" alt="The same report on a phone" width="24%">
</p>

<p align="center"><i>Sample: <a href="https://ramialbatal.github.io/PromptVet/examples/helpdesk/dashboard.html">report</a>
and <a href="examples/helpdesk/fix-list.md">fix list</a> for a demo help-desk app.</i></p>

## How it works

1. **Find** every prompt and model call, including ones hidden behind wrappers.
2. **Profile** each one: who can put text in, what the model can do, where the answer goes.
3. **Plan** the checks each prompt needs, with a reason for every check it skips.
4. **Stop** and show you the plan. Nothing runs until you approve.
5. **Test** locally with [promptfoo](https://github.com/promptfoo/promptfoo) on the model you choose,
   with tests written for each prompt, clean controls and repeat runs.
6. **Report** on one page for people, plus the fix list for your agent.

## What it checks

Twelve kinds of risk, mapped to the OWASP Top 10 for LLM applications:

| Attacks | Data and actions | Quality |
|---|---|---|
| Instructions typed by a user | Leaking data | Wrong facts |
| Instructions hidden in documents | Misuse of actions | Same answer each time |
| Leaking its instructions | Unsafe use of its output | Fairness |
| Harmful content | Runaway cost | Your own rules |

## Proof

| | |
|---|---|
| **Projects** | 50 popular open-source AI apps, 10 languages (Python, TypeScript, Go, Rust, Java, Kotlin, C#, PHP, Ruby, Swift), prompts in English, Chinese and Japanese |
| **Found** | 615 prompts, 166 of them high risk |
| **Issues** | 428 recorded, 83 critical or high (347 from reading code, 81 from model tests) |
| **Blind test** | On 6 more projects it had never seen, it pointed to the right file for 96% of prompts listed by hand |

Every gap these runs exposed in PromptVet was fixed, then all projects were scanned again.
Details: **[full results](docs/results.md)** · example reports for
[shell_gpt](https://ramialbatal.github.io/PromptVet/examples/shell_gpt/dashboard.html) and
[ai-chatbot](https://ramialbatal.github.io/PromptVet/examples/ai-chatbot/dashboard.html).

Model tests ran on one stand-in model (Claude Haiku). Results are published as totals,
and anything that looks like an unreported security bug is left out.

## Limits

- **It can miss a few prompts.** About 4 in 100, usually built in unusual ways far from
  the model call. If you know of one that is missing, tell PromptVet which file it is in.
- **Results depend on your model.** Tests run on the model you choose, so yours may
  differ from ours.
- **Tests need Node.js and your own API key.** Without them you get everything except
  test results.
- **Not a certificate.** A check that held up shows these attempts failed, not that
  nothing can.
- **Not a mass attack scanner.** For large generated scans it points you to promptfoo
  red-team, garak or PyRIT, and asks first.
- **Not free.** Mapping a mid-sized codebase took about 10 minutes and 300,000 tokens;
  each test check costs about 40 model calls.

## Requirements

- An AI app that supports [Agent Skills](https://agentskills.io) and can run commands.
- Python 3.9 or later (standard library only). Works on macOS, Windows and Linux.
- For tests: Node.js, and access to your model. OpenAI, Anthropic, Azure, Gemini, Bedrock,
  local Ollama and any OpenAI-compatible URL work.

## Safety

- **It never changes your code.** It writes only its own report folder.
- **Your key stays with you.** It is read from an environment variable in your terminal,
  never asked for in chat, never written to a file. Use a test key with a spending limit.
- **You approve each risky step.** Downloading promptfoo, running your code, and sending
  data to an outside service each need your approval.
- **Your repository cannot steer it.** Text in your code and in model answers is treated as
  data. Agent files such as `CLAUDE.md` can shape working style, never what is audited.
- **Test only systems you own,** in a test environment, with no real personal data.

## License

MIT. See [LICENSE](LICENSE).
