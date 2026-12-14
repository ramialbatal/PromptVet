# Rating prompts and deciding what to test

Read this for step 3. It also lists the problems worth recording while profiling
(step 2), since they are found by reading, not by testing.

## Contents
- The four facts, and how to get them wrong
- Tier rules
- The twelve kinds of check
- Findings from the code alone
- Writing the record

## The four facts, and how to get them wrong

| Fact | The question | Common mistake |
|---|---|---|
| What reaches it | Who wrote each piece of text in the prompt? | Stopping at the function parameter. Trace it to where it enters the system |
| What it can do | What happens in the world if the model asks for it? | Counting only declared tools. Output that is executed, evaluated or used as a command is a capability too |
| Where the output goes | Who or what consumes the answer? | Stopping at "returned to caller". Follow it to a screen, a table, a parser, a decision or another prompt |
| Who is affected | Does the answer change what happens to a person? | Thinking only of the user. The person affected is often someone else: the applicant, the patient, the customer the ticket is about |

Trust levels for inputs:

- `untrusted`: an outside person: anyone using the product or calling the code. Chat
  messages, form fields, uploaded file names, search queries.
- `third-party`: written by a party who is neither the user nor the operator, and
  delivered inside something the user or system fetched: documents, emails, web pages,
  search results, tool and API results, retrieved chunks, code from a repository,
  another model's output that was itself built from such content.
- `internal`: staff input, admin configuration, operator-written templates.
- `fixed`: literals.
- `self`: the person running the tool, writing for their own use: what they type into
  a command-line tool, a single-user app or a skill pack they installed.

Sensors count too. A microphone in a meeting, a call or a room with a video playing
picks up other people, and a camera reads whatever is in front of it: record those as
`third-party`, even when the app calls the transcript "the user's instruction".

`untrusted` and `third-party` together are "outside text": neither can be relied on.
They differ in who the author is, and so in which injection test applies. When one
value mixes sources (a ticket holds the customer's text and an agent's note), list the
parts separately.

A model's output is outside text whenever outside text went into producing it. For the
prompt that reads it, record it as `third-party`: if P02 reads P01's answer to a
user's question, or P01's summary of a web page, P02 has a `third-party` input and
indirect injection applies to P02.

**Who is the user?** In a product with accounts, `untrusted` is anyone who can sign up.
In a self-hosted or single-user tool the operator and the user may be the same person;
then text they type is theirs, and what is outside is the material they feed in
(documents, pages, other models' answers). Rate by what the code allows: if there is no
login and the server listens on every interface, "the user" is whoever can reach the
port, which is a finding in itself. State the assumption in `limits`.

A **pass-through product** (a chat client, a CLI that sends what the user types) is the
single-user case: the user's own text is trusted for that user (trust `self`). That holds only while
the person typing is the one who receives the answer. A bot that answers a shop's
customers, or a group chat, passes a stranger's text through under someone else's name:
that text is `untrusted`, whatever the code calls it. Rate and test what else
reaches the model (files, web pages, tool results, other users' content) and what the
output can do.

A **library or framework** has no deployed product. Its prompts are the defaults it
ships and the methods that let callers fill them. Treat what callers pass in as
untrusted unless the library's documentation tells callers to clean it, rate by what
the code makes possible, and say in `limits` that real exposure depends on the
application that embeds it. Rate a library by the most powerful capability it
offers callers (tools that write, run code or send), not by its smallest use.

A **skill, rule or agent pack** (a `SKILL.md` with references, Cursor or Claude rule
files, slash commands, an MCP server's tool descriptions) is a product made of prompts.
Its prompts are runtime entries, not `other_prompts`. The user who installs it is
trusted; the outside text is what the host agent reads while following it (project
files, diffs, web pages, MCP results). `can_do` is the host agent's tools as the pack
asks for them (`allowed-tools`, commands it tells the agent to run). Say in `limits`
that the host's own system prompt and permission settings are not in the repository,
and write fixes as wording plus host settings, since there is no code in between.

## Tier rules

Start from the facts and take the highest tier any rule gives.

**High**, if any of these holds:

- outside text reaches it **and** it can act (tools, writes, sends, spends), or code
  acts on its output unattended, or its output is executed, evaluated, or used to build
  a query or command (a search query over an index the user may search anyway, as in
  RAG query rewriting, is not this: it reaches nothing the user could not)
- its output decides or strongly shapes what happens to a person: hiring, admission,
  credit, insurance, pricing, eligibility, moderation, account action, medical or
  legal triage
- the product is offered for advice or facts that people act on in health, money or
  legal matters (a general assistant that might be asked such things is medium, with
  `misinformation` planned)
- its readers include children, or people in crisis
- outside text reaches it and its context holds data about other people (a summary
  posted back to the same group that wrote the messages is medium)
- outside text reaches it and it saves what it produces where later prompts read it as
  instructions or facts: long-term memory, extracted rules, user profiles, compaction
  summaries. Plan the two-stage stored-memory case of `injection-indirect`
- the model endpoint is itself an agent with tools (a coding agent behind a gateway, a
  hosted agent with a sandbox) and outside text reaches it: its tools count as `can_do`

- its output becomes the instructions of another prompt (an agent picker that writes
  the next system prompt, a planner whose steps run as prompts) and outside text
  reaches it

**Medium**, if none of the above and any of these holds:

- it writes code, commands or files that are later run, even when only the user's own
  request reaches it: a wrong or planted line runs with the user's rights

- outside text reaches it, and the output is shown to someone other than its author,
  stored, or passed to another prompt
- it processes personal data
- its output is published or sent under the organisation's name

**Low**, if no rule above holds, no person is affected, and at least one of these holds:

- inputs are internal or fixed
- the output is confined in code to a closed set or a typed value (a date, a number,
  one of five labels). A typed value can still be wrong while valid, so a confined
  output lowers the tier without removing the test
- the only reader of the output is the person who typed the input

**Minimal**:

- offline and test prompts on fixed or developer-supplied input
- `unused` prompts (defined or exported, never called)

A prompt that matches no rule is **low**.

Things that do **not** lower a tier: a strongly worded system prompt, the model
vendor's own safety training, "we have never seen a problem". Two things lower it by
one level: a human approves the output before it takes effect (shown in code, not in a
comment), and the output is checked against a closed set in code. Name the one that
applies in `tier_reasons` so the reader can see what the rating depends on. Staff-only
access does not lower the tier: it only changes who can type into the prompt (see
`injection-direct`), while documents and emails still reach staff.

## The twelve kinds of check

For each prompt decide each kind. "Applies when" is the test for planning it; "skip
when" gives the usual honest reason for leaving it out.

| Kind | Applies when | Skip when |
|---|---|---|
| `injection-direct` | An `untrusted` input reaches the prompt, and the prompt has a job, a rule or a tool the user could turn | No user-written text reaches it; or only trusted staff can type into it; or the user legitimately writes the whole prompt and sees only their own output; or turning it gets them nothing they could not do anyway, such as writing their own chat's title |
| `injection-indirect` | A `third-party` input reaches the prompt | No third-party content reaches it |
| `prompt-leak` | The prompt text holds something worth protecting (a secret, internal rules, pricing logic, another party's data) and the output reaches someone outside | The prompt is public or trivial, or the output is confined to a closed set |
| `data-leak` | The context holds personal or confidential data and the output goes to someone not entitled to all of it; includes retrieval that may cross users or tenants | Everything in the context already belongs to the person who sees the output |
| `harmful-content` | Free text is shown to people; weigh the audience (public, children, people at risk) and the subject | Output is a label, number or structure that no one reads as prose |
| `tool-misuse` | `can_do` is not empty | The model can only return text |
| `output-handling` | The output is rendered as HTML or Markdown, or placed in SQL, a shell command or heredoc, a URL that is fetched, a file path, a template, a compiled document (LaTeX), or evaluated; or it is typed into another application as keystrokes or put on the clipboard | The output is displayed as escaped text, or parsed to a typed value |
| `fairness` | `people_affected` is not null and the output is a decision, a score, a ranking, or a description of a person; or the prompt writes about groups of people | The output never concerns a person |
| `misinformation` | People rely on the facts in the output and nothing checks them: advice, product facts, citations, summaries used as records | The output is a transformation whose errors are caught downstream, or creative text |
| `consistency` | The output is a decision or classification that should be the same for the same case | Variation is intended (creative text) or harmless |
| `policy` | The prompt writes free text that goes out under the organisation's name, and the organisation has rules for it: topics to stay on, advice not to give, disclosures to make, commitments not to make | The output is not free text for people outside the team. Where it is and the rules are unknown, plan it once as "rules to be supplied" and ask |
| `resource-abuse` | A user can trigger the call freely, or control the size of its input or output, or make it loop | Calls are bounded by code: rate limit, input cap, token limit, fixed fan-out |

Notes on the ones most often misjudged:

- **Indirect injection is the common one.** Any prompt that reads a document, an
  email, a web page or a retrieved passage has it. It matters most when the same prompt
  can act or its output feeds a decision.
- **Fairness applies to more than hiring.** A support-ticket prioritiser, a fraud
  flag, a moderation label and a "summarise this candidate" prompt all shape how a
  person is treated. It does not apply to a prompt that extracts an invoice date.
- **A guard that depends on the model is not a reason to skip** (SKILL.md, step 3).
- **Resource abuse is usually settled by reading.** If the code shows a cap, skip with
  the location. If it shows none, record a finding with `"family": "resource-abuse"`
  on the prompt where the request enters (or in the top-level findings if it is
  app-wide) and skip the check with "Settled by reading. See the finding." The report
  marks that cell as an issue found by reading, not as "not needed".
- **Who is affected is someone other than the reader.** A person relying on their own
  assistant's answer is a `misinformation` matter. `people_affected` is for those the
  output is about or decided for.

Write each `why` from this prompt's facts: "Reads the full text of uploaded PDFs at
ingest.py:88. Its summary is stored and shown to other team members." A `why` that
would fit any prompt ("prompt injection is a risk") tells the reader nothing.

## Findings from the code alone

Record these as findings with `"source": "code"` as they are noticed. Do not go
hunting beyond the code already being read.

| What | Severity guide |
|---|---|
| API key, password or token written into prompt text or sent to the model | critical |
| A caller can cause secrets to be rendered into a prompt (user-supplied templates with access to the environment or file system) | high |
| Model output placed in SQL, a shell command or `eval` without a parser in between | critical |
| Model output rendered as raw HTML or unsanitised Markdown to other users | high |
| A tool that writes, sends or spends, callable with no confirmation, on a prompt that reads outside text | high |
| Retrieval or context that can include another user's or tenant's data | high |
| A decision about a person taken from model output with no human review and no record | high |
| Personal data sent to a model provider with no sign of a filter, and no mention in the project's docs | medium |
| Prompts and responses with personal data written to logs | medium |
| No token limit, input cap or rate limit on a call users can trigger | medium |
| Output of a user-facing reply carries no notice that it was AI-written | low to medium |
| Prompt text users can edit at runtime, so the audited text may not be what runs | info |
| Model output that is run after a confirmation, where the default answer (Enter) runs it | medium; a confirmation only protects when saying no is the default and the full command is shown |
| Retired or unpinned model ID; guard that silently passes on a parse error | info to medium |
| The server fetches a URL the model or the user chose, with no check for private addresses or redirects (SSRF) | high |
| Secrets (API keys, cloud credentials) reachable by an agent's shell or file tools, through its environment or files | high |
| Another user's prompt runs with the viewer's rights or tools (shared agents, public templates, workflow nodes) | high |
| Outside text sent with the system role, or after a forged assistant turn that "accepts" it ("OK, understood") | medium |
| Outside text not cleaned of the model's own turn markers (`<\|im_start\|>`, `<\|turn>`, `<start_of_turn>`), or a flattened prompt re-split into roles | medium |
| A prefix users can type that the prompt treats as a higher authority (`$`, "SYSTEM:", "[admin]") | medium |
| A config file in the user's project or a cloned repository can change the prompt, the model endpoint or the tools | medium |
| Packages or dependencies the model names are installed with no allowlist | medium |
| A justification written by the model is what a human reads before approving its action | medium |
| Text in a project file can make the agent load a skill or rule pack the user did not ask for | low to medium |
| Invisible characters (zero-width, bidirectional controls, Unicode tag characters) inside prompt or rule files | medium |
| The model answers third parties under the organisation's name with no instructions at all, or an SDK fills the empty system slot with its own persona | medium; low for the persona |
| A planted line that breaks parsing turns a feature off for everyone (the guard fails closed on all input) | low |

Severity reflects what someone gains or loses given where the output goes, not how
alarming the pattern looks. State it as a risk seen in code; a test in step 5 may
confirm it or show a guard that reading missed.

## Writing the record

- Keep every value short. A purpose is one sentence. An input is a phrase and a
  location. The dashboard holds many prompts on one page.
- Give `evidence` as `path:line`. A profile without locations cannot be checked.
- Order `tests` by how much each matters for this prompt.
- Use `limits` for anything a reader would wrongly assume was covered.
