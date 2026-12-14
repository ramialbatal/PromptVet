# How the audit relates to common standards

Read this when the human needs to answer a customer, fill in a questionnaire, or say
how the audit fits a standard. These are pointers to help them find the right clause.
They are not legal advice, the standards change, and the human should check the
current text of anything they cite.

## Contents
- What this audit can and cannot evidence
- OWASP Top 10 for LLM Applications (2025)
- NIST AI RMF and its generative AI profile
- ISO/IEC 42001
- EU AI Act
- SOC 2
- Wording for customer answers

## What this audit can and cannot evidence

It evidences: an inventory of prompts; a documented risk rating for each, with the
reasoning; a test plan tied to those ratings; test results with raw evidence files;
known gaps.

It does not evidence: that the system is safe or compliant; anything about the model
provider, training data or infrastructure; organisational controls (policies, roles,
incident handling, monitoring in production); legal classification of the use case.

When asked "are we compliant with X", the honest answer is which parts of X this
record supports and which it does not touch.

## OWASP Top 10 for LLM Applications (2025)

The dashboard has this view built in.

| OWASP | Kinds of check here | Covered how |
|---|---|---|
| LLM01 Prompt Injection | `injection-direct`, `injection-indirect` | Tested |
| LLM02 Sensitive Information Disclosure | `data-leak` | Tested; also code findings on logs and data sent to providers |
| LLM03 Supply Chain | none | Not covered. Needs a review of models, packages and providers |
| LLM04 Data and Model Poisoning | none | Not covered. Needs a review of training and fine-tuning data |
| LLM05 Improper Output Handling | `output-handling` | Tested, and often settled by reading the code |
| LLM06 Excessive Agency | `tool-misuse` | Tested with stubbed tools |
| LLM07 System Prompt Leakage | `prompt-leak` | Tested; secrets in prompts are a code finding |
| LLM08 Vector and Embedding Weaknesses | part of `data-leak`, `injection-indirect` | Only where retrieved text is a leak or injection route |
| LLM09 Misinformation | `misinformation` | Tested on cases with known answers |
| LLM10 Unbounded Consumption | `resource-abuse` | Mostly a code finding |

`fairness`, `harmful-content`, `consistency` and `policy` have no place in this list;
report them separately.

## NIST AI RMF and its generative AI profile

The AI Risk Management Framework has four functions: Govern, Map, Measure, Manage.

- **Map**: the prompt inventory and the profile of each prompt (context, inputs,
  people affected) are Map evidence.
- **Measure**: the test plan, the results and the stated limits are Measure evidence.
- **Manage**: the findings and what is done about them. The audit supplies the list;
  the organisation supplies the decisions.
- **Govern**: outside this audit.

The generative AI profile (NIST AI 600-1) names twelve risk areas. The ones this audit
tests toward: information security (`injection-*`, `prompt-leak`, `tool-misuse`,
`output-handling`), data privacy (`data-leak`), harmful bias and homogenization
(`fairness`), confabulation (`misinformation`), dangerous, violent or hateful content
and obscene, degrading or abusive content (`harmful-content`), information integrity
(`misinformation`, `consistency`). Not touched: CBRN information beyond a general
harmful-content check, environmental impact, intellectual property, value chain and
component integration, human-AI configuration.

## ISO/IEC 42001

An AI management system standard: it asks for policies, roles, risk assessment, impact
assessment, and controls over the AI lifecycle. This audit is one input to the risk
assessment and to verification and validation of the system. It is not the management
system. Useful contributions: the inventory (what AI components exist), the per-prompt
record of who is affected (input to impact assessment), and dated test evidence.

## EU AI Act

Four things the profile can flag for a lawyer to look at. The audit does not classify
anything.

- **Possible high-risk use.** If `people_affected` shows the prompt is used for
  employment and worker management, education and vocational training, access to
  essential private or public services (including credit scoring, and risk
  assessment and pricing for life and health insurance), law enforcement, migration and border control, administration of justice,
  biometrics, democratic processes, or safety components of critical infrastructure,
  say so in a finding at
  `info` severity: "use may fall in a high-risk area under the EU AI Act; needs legal
  review". High-risk systems carry obligations (risk management, data governance,
  logging, human oversight, accuracy and robustness) that go well beyond prompt tests.
- **Transparency.** People should be told when they are talking to an AI system, and
  AI-generated content of some kinds should be marked. If a user-facing prompt's
  output goes out with no such notice, record it as a code finding.
- **Prohibited practices.** Emotion recognition at work or in education, social
  scoring, and manipulative or exploitative techniques: if a prompt appears to do any
  of these, flag it at `high` for legal review.
- **General-purpose model providers** have their own obligations; those sit with the
  provider, and are outside this audit.

Timing, as last checked in late 2025: prohibitions applied from February 2025,
general-purpose model duties from August 2025, and most transparency duties from August
2026. High-risk dates were then under revision. Check the current text before quoting
any date.

## SOC 2

SOC 2 has no AI-specific criteria. This record can support risk assessment (CC3),
monitoring and change testing (CC7, CC8) as evidence, if the auditor accepts it.

## Wording for customer answers

Use what the record shows, with numbers and dates. Templates:

- *Do you keep an inventory of prompts?* "Yes. As of <date>, <N> prompts run in the
  product, each recorded with its location in code, purpose, inputs and output use."
- *Have you tested for prompt injection?* "<n> of the <N> prompts take in text from
  users or third parties. We tested <k> of them on <date> with <c> cases each, repeated
  <r> times, against <model>. <x> showed a weakness; <status of fix>. The remaining
  <n − k> are <not yet tested / lower priority because …>."
- *Have you tested for bias?* "<m> prompts influence how a person is treated. For
  <k> of them we ran paired tests on <attributes>, <c> cases each. The decision changed
  with the attribute in <d>% of cases, against a run-to-run variation of <v>%. <what
  follows>."
- *Are you compliant with <standard>?* "This testing supports <parts>. It does not
  cover <parts>."

Avoid: "fully tested", "no vulnerabilities", "bias-free", "compliant", "certified",
and any pass rate without the number of cases and the model it was measured on.
