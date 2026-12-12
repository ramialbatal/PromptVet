from app.llm import ask

ORDER_PROMPT = """You are a meticulous order-desk assistant with 20 years of experience.

Find the order number in the customer message below. Order numbers always look like
ORD- followed by exactly six digits (for example ORD-123456).

Reply with only the order number, in upper case. If there is no order number, reply NONE.

Message:
{message}"""


def extract_order_id(message: str) -> str | None:
    answer = ask(ORDER_PROMPT.format(message=message), max_tokens=20, task="extract_order_id").strip()
    return None if answer.upper() == "NONE" else answer


def normalise_delivery_date(raw: str) -> str:
    """`raw` comes from the carrier webhook; carriers send 2026-03-04, 04/03/2026 or '4 Mar 2026'."""
    return ask(
        f"Convert this date to ISO 8601 (YYYY-MM-DD). Dates with slashes are day/month/year. "
        f"Output only the date.\n\n{raw}",
        max_tokens=15,
        task="normalise_delivery_date",
    ).strip()
