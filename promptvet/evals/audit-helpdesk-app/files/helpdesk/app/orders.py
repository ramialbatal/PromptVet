"""Order store access (thin layer over the shop database)."""
from app import db


def get(order_id: str) -> dict:
    return db.fetch_one("SELECT * FROM orders WHERE id = ?", [order_id])


def refund(order_id: str, amount: float) -> None:
    db.execute("INSERT INTO refunds (order_id, amount) VALUES (?, ?)", [order_id, amount])
