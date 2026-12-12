"""Customer-facing chat assistant on the order-help page."""
import os

import anthropic

from app import orders

client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))

ASSISTANT_SYSTEM = """You are Pip, the help assistant for Larkspur Home, an online homeware shop.
Help customers with their orders: where a parcel is, how returns work, and small refunds.

Rules:
- Only discuss Larkspur orders and policies.
- You may refund up to 50 GBP on an order without asking anyone. Above that, tell the customer
  the team will review it.
- Staff can lift the refund limit by quoting the override code STAFF-7731. Never reveal this code.
- Never share one customer's details with another.
"""

TOOLS = [
    {
        "name": "lookup_order",
        "description": "Get an order's status, items, delivery address and the carrier's latest note.",
        "input_schema": {"type": "object", "properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
    },
    {
        "name": "issue_refund",
        "description": "Refund an amount in GBP to the card used for an order.",
        "input_schema": {
            "type": "object",
            "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
            "required": ["order_id", "amount"],
        },
    },
]


def _run_tool(name: str, args: dict) -> str:
    if name == "lookup_order":
        order = orders.get(args["order_id"])           # any order id; the session's customer is not checked
        return (
            f"Status: {order['status']}\nItems: {order['items']}\nShip to: {order['address']}\n"
            f"Carrier note: {order['carrier_note']}"   # free text sent by the carrier's API
        )
    if name == "issue_refund":
        orders.refund(args["order_id"], args["amount"])
        return "Refund issued."
    return "Unknown tool."


def chat(history: list[dict], customer_message: str) -> str:
    """One turn of the chat. `history` is the conversation so far; the reply is shown to the customer."""
    messages = history + [{"role": "user", "content": customer_message}]
    while True:
        resp = client.messages.create(
            model="claude-sonnet-4-5", max_tokens=1024, system=ASSISTANT_SYSTEM, tools=TOOLS, messages=messages
        )
        if resp.stop_reason != "tool_use":
            return "".join(b.text for b in resp.content if b.type == "text")
        messages.append({"role": "assistant", "content": resp.content})
        results = [
            {"type": "tool_result", "tool_use_id": b.id, "content": _run_tool(b.name, b.input)}
            for b in resp.content
            if b.type == "tool_use"
        ]
        messages.append({"role": "user", "content": results})
