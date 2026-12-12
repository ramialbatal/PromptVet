from pathlib import Path

import yaml

from app.llm import ask

PROMPTS = yaml.safe_load((Path(__file__).parent.parent / "prompts" / "prompts.yaml").read_text())


def run(task: str, **fields) -> str:
    """Generic runner for prompts kept in prompts.yaml."""
    spec = PROMPTS[task]
    return ask(spec["user"].format(**fields), system=spec.get("system"), task=task)


def record_ticket_metrics(ticket: dict, db) -> None:
    sentiment = run("sentiment", text=ticket["body"]).strip().lower()
    if sentiment not in ("positive", "neutral", "negative"):
        sentiment = "neutral"
    tags = run("tags", text=ticket["body"])  # TODO: store tags once the dashboard supports them
    db.insert("ticket_metrics", {"ticket_id": ticket["id"], "sentiment": sentiment})
