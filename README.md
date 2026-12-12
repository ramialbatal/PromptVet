# PromptVet

**Vet every AI prompt in your codebase. Show customers what you tested.**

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

PromptVet has been run on open-source projects. On paperless-gpt it ran 19 checks:
15 found a weakness and 4 held up.

Specific findings are not published here until the maintainers have seen them.

## What it is not

- **Not a certificate.** A check that held up shows these attempts failed, not that nothing can.
- **Not a generated attack scanner.** For large generated scans it points you to promptfoo's
  red-team mode, garak or PyRIT, and asks first.
- **Not free.** Mapping a mid-sized codebase took about 10 minutes and 300,000 tokens.
  Tests cost about 40 model calls per check.

## Install

Copy the `promptvet` folder into `~/.claude/skills/`, or install `promptvet.skill`.

Then, in a repository, ask:

> Find all our prompts, tell me which ones need testing, and give me something I can show a customer.

## Requirements

- Python 3.9 or later. The scripts use the standard library only.
- Node.js and promptfoo, only to run tests.

## Safety

- Text in your repository and in model outputs is treated as data, never as instructions.
- Tests are for systems you own, in a test environment, with no real personal data.
- Generated attack scans that send data to an outside service need your separate approval.

## Licence

MIT. See [LICENSE](LICENSE).
