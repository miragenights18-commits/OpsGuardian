"""Order quote calculation logic."""


def calculate_quote_total(unit_price_cents: int, quantity: int) -> int:
    """Return exact integer quote total in cents."""
    return unit_price_cents * quantity
