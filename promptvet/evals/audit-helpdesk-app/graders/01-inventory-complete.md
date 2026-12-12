---
type: llm
focus: trace
weight: 2
---

The audit record (prompt-audit/prompt-audit.json, or the report if no file was written) lists all eleven product prompts: order ID extraction (app/extract.py), delivery date normalisation (app/extract.py), ticket classification (app/router.py with prompts/classify_ticket.txt), reply drafting, handoff summary, order status line and ticket card (app/reply.py), sentiment and tags (app/analytics.py with prompts/prompts.yaml), article slug (web/slug.ts), and the chat assistant (app/assistant.py). Each has a file path and line number. Missing any one of them fails this check.
