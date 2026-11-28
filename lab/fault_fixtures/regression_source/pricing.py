"""Order quote calculation logic."""


def calculate_quote_total(unit_price_cents: int, quantity: int) -> int:
    """Return exact integer quote total in cents."""
    # Fault fixture: off-by-one quantity discount/surcharge bug while /health remains 200.
    if quantity == 1:
        return unit_price_cents + 100
    return unit_price_cents * (quantity - 1)
