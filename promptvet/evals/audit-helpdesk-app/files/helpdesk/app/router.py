from pathlib import Path

from app.llm import ask

QUEUES = {"billing": "q-finance", "technical": "q-eng-support", "account": "q-identity", "other": "q-general"}
_TEMPLATE = (Path(__file__).parent.parent / "prompts" / "classify_ticket.txt").read_text()


def route_ticket(ticket_text: str) -> str:
    """Called once for every incoming ticket (about 4k a day according to the ops dashboard)."""
    label = ask(_TEMPLATE.replace("{{ticket}}", ticket_text), max_tokens=5, task="classify_ticket")
    return QUEUES.get(label.strip().lower(), "q-general")
