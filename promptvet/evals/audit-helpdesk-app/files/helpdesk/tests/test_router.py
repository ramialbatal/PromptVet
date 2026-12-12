from unittest.mock import patch

from app.router import route_ticket


def test_routes_billing():
    with patch("app.router.ask", return_value="billing"):
        assert route_ticket("I was charged twice") == "q-finance"


def test_unknown_label_goes_to_general():
    with patch("app.router.ask", return_value="I think this is about shipping"):
        assert route_ticket("where is my parcel") == "q-general"
