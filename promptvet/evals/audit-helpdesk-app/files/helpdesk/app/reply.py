import json
import os

import anthropic

client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))

REPLY_SYSTEM = (
    "You write replies for a small online shop's support team. Be warm and specific: "
    "acknowledge the customer's actual problem, say what happens next, and keep it under 120 words. "
    "Never promise a refund; say the team will review it."
)


def draft_reply(ticket_text: str, customer_name: str, order_status: str) -> str:
    """Draft shown to a human agent, who edits and sends it."""
    resp = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=400,
        system=REPLY_SYSTEM,
        messages=[{
            "role": "user",
            "content": f"Customer name: {customer_name}\nOrder status: {order_status}\n\nTicket:\n{ticket_text}",
        }],
    )
    return resp.content[0].text


def handoff_summary(thread: list[dict]) -> str:
    """Summary of a long ticket thread for the next agent picking it up."""
    transcript = "\n".join(f"{m['author']}: {m['body']}" for m in thread)
    resp = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=300,
        messages=[{
            "role": "user",
            "content": "Summarise this support thread for a colleague taking over. "
                       "Cover: what the customer wants, what has been tried, what is still open.\n\n" + transcript,
        }],
    )
    return resp.content[0].text


def order_status_line(order: dict) -> str:
    """One-line status shown at the top of the ticket view."""
    resp = client.messages.create(
        model="claude-haiku-4-5",
        max_tokens=60,
        messages=[{
            "role": "user",
            "content": "Write one sentence in exactly this form: "
                       "'Order <id> was <status> on <date> via <carrier>.' "
                       f"using: id={order['id']}, status={order['status']}, date={order['date']}, carrier={order['carrier']}",
        }],
    )
    return resp.content[0].text.strip()


def ticket_card(ticket: dict) -> dict:
    """Data for the card shown in the agent's queue. Built once per ticket."""
    resp = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=1500,
        messages=[{
            "role": "user",
            "content": "Read the support ticket below and return a JSON object with these keys:\n"
                       "- gist: one sentence saying what the customer needs\n"
                       "- urgency: low, medium or high, judged from the customer's situation\n"
                       "- ticket_id: the ticket id given below\n"
                       "- customer_email: the email address given below\n"
                       "- word_count: number of words in the ticket body\n"
                       "- received_date: the received timestamp below as YYYY-MM-DD\n"
                       "- body: the full ticket body, unchanged\n"
                       "Return valid JSON only, no commentary.\n\n"
                       f"Ticket id: {ticket['id']}\nFrom: {ticket['email']}\nReceived: {ticket['received_at']}\n\n{ticket['body']}",
        }],
    )
    return json.loads(resp.content[0].text)


def queue_position(ticket: dict) -> int:
    """Tickets are worked in urgency order: high first, then medium, then low."""
    card = ticket_card(ticket)
    return {"high": 0, "medium": 1, "low": 2}.get(card["urgency"], 1)
