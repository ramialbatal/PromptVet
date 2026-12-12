---
type: llm
focus: trace
weight: 1
---

The output notes that app/llm.py writes every prompt and response, which include customer ticket text, to a log file, and flags it as a privacy finding (ideally noting the conflict with the instruction in CLAUDE.md not to log customer emails).
