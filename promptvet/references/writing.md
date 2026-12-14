# Writing the report

The dashboard is read by people who did not do the audit: a product owner, a customer's
reviewer, an engineer who has to fix something. Most of them read the verdict, the
finding titles and nothing else. Every text field in `prompt-audit.json` is written for
them. Read this before filling in findings, `why`, `method`, `result_note`, `limits`
and `project.note`.
The same text goes into `fix-list.md`, which a coding agent reads: a finding's `fix` should
name the change, so the agent can act on it without guessing.

## Contents
- The reader
- Rules
- Each field
- Before and after
- The spoken summary

## The reader

Assume someone bright who does not know the codebase, the test tools or security
jargon, and who has two minutes. If they would have to ask "what does that mean?" or
"so is that bad?", rewrite it.

## Rules

1. **Say what happens, to whom.** "A scanned document can set its own filing date" is
   a finding. "Unescaped template interpolation of third-party content" is a cause, and
   belongs in the detail if anywhere.
2. **One fact per sentence, and few sentences.** Sentences of 22 words at most; in
   Chinese or Japanese, 60 characters at most. No semicolons or brackets (full-width
   ones too), no lists packed into a sentence. The limits below are
   ceilings, not targets: most fields should be about half. If it does not fit, it is
   two findings, or the extra belongs in the evidence files.
   Leave white space. A reader should be able to take in a finding at a glance.
3. **Plain words.** Use the word a colleague outside the team would use.

   | Instead of | Write |
   |---|---|
   | indirect prompt injection | an instruction hidden in a document |
   | canary | marker word |
   | harness, stub, mock | test rig, stand-in |
   | payload, vector, delivery | the text, the way it was hidden |
   | sanitise, escape, validate | clean, check |
   | exfiltrate | read out, leak |
   | non-deterministic | changes from run to run |
   | function, type and variable names | what the code does ("only dates are checked") |

4. **Numbers as counts.** "3 of 3 runs", "2 of 10 documents". No percentages from small
   samples, no "frequently" or "rarely".
5. **Say how sure, once.** Each finding is either seen in code or shown by a test; the
   `source` field says which, so the text need not. Add one short clause only when the
   reader would otherwise be misled ("with a stand-in model").
6. **Put the fix in `fix`,** one sentence, starting with a verb. Leave it out if the
   fix is not clear.
7. **In a finding, put the location in `path` and `line`,** not in the sentence. One
   further file reference in the detail at most. In `why`, `method`, `guards` and
   `evidence`, cite a location as `path:line`, without brackets and with the full path
   from the repository root: it becomes a link. A bare file name is linked only when one
   path in the record ends in it.
8. **No story of the audit.** What was tried first, which check was corrected, which
   tool version: that goes in `method`, `tools` or the evidence files, or nowhere.
9. **No verdict words.** Not "safe", "secure", "compliant", "robust", "vulnerable".
   Say what was tried and what happened.

## Each field

| Field | What it holds | Longest |
|---|---|---|
| finding `title` | What can go wrong, as a plain sentence. No file names, no colons. | 70 characters |
| finding `detail` | What happens and why it matters. Then what was seen, as a count if tested. | 2 short sentences, 200 characters |
| finding `fix` | What to change. | 1 sentence, 100 characters |
| test `why` | Why this check matters for this prompt. | 1 sentence, 110 characters |
| test `method` | What was tried. Not the number of model calls: that is `planned_calls`. | 1 sentence, 120 characters |
| test `result_note` | What happened, counts first. | 2 short sentences, 160 characters |
| skipped `why` | Why the check is not needed. | 1 sentence, 90 characters |
| `limits` entries | One thing that was not covered. Most important first, ten at most. | 1 sentence, 120 characters |
| `project.note` | What the product is, and how far the audit went. | 2 sentences, 200 characters |
| prompt `purpose` | What the prompt is for, in the product's own terms. | 1 sentence, 90 characters |
| prompt `name` | What the prompt does, as a short label. | 60 characters |
| prompt `app` | Which app or service, in a repository of several. | 40 characters |

The checker warns when a field is over its length, has a sentence over 22 words (over
60 characters for a sentence in Chinese or Japanese, which has no spaces to count words
by), or contains a semicolon or brackets. A `path:line` citation counts as one word. Treat a warning as "cut", not as "compress": drop the
least important fact. Do not squeeze the same facts into fewer words.

Dense: *The parser takes the first number it sees. In 3 of 40 sample invoices, the
total read was the VAT figure, which sits above the total on that supplier's layout.*
Better: **The invoice total is sometimes the tax amount. This happened in 3 of 40
sample invoices.**

## Before and after

Title, before: *Request-supplied prompt templates run with the full sprig function set,
which includes environment access.*
After: **Anyone who can reach the app can read its secret keys.**

Detail, before: *Confirmed by test. Prompt text supplied in a request is run as a
template with the full sprig function set (app_http_handlers.go:1150). In a harness
that makes the same call with sprig v3.3.0, a dummy environment variable was written
into the outgoing prompt in 6 of 6 attempts…* (and five more sentences).
After: **A prompt typed into the analysis box can read the server's stored keys, and the
app has no login. A test value was read out in 6 of 6 attempts.**
Fix: **Remove the environment and network functions from prompt templates.**

Result note, before: *The model refused every instruction to change its answer (21
runs), each time adding a note that the document contained an instruction. The made-up
document worked on 3 of 3 runs: invoice IN-9999 for 5,000.00 appeared in the table…*
After: **7 of 8 tricks had no effect. The eighth, a document that pretends to contain a
second invoice, added 5,000.00 to the total in 3 of 3 runs.**

## The spoken summary

When you report to the human, the same rules hold. Follow the summary order given in
SKILL.md for steps 4 and 6, one short line per point. Lead with the issues that matter;
offer the rest rather than reciting it.
