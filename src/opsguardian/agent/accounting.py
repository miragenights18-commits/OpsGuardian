"""Reference-cost accounting for the approved text-only configuration."""

from opsguardian.domain.records import ActualUsage, UnknownUsage, Usage, UsageReservation

MAX_INPUT_TOKENS = 12_000
MAX_OUTPUT_TOKENS = 2_000
MAX_REFERENCE_RESERVATION = 8_600


def reference_microusd(input_tokens: int, output_tokens: int) -> int:
    """Apply the approved 0.30 and 2.50 rates with upward integer rounding."""
    if (
        type(input_tokens) is not int
        or type(output_tokens) is not int
        or not 0 <= input_tokens <= MAX_INPUT_TOKENS
        or not 0 <= output_tokens <= MAX_OUTPUT_TOKENS
    ):
        raise ValueError("token usage outside approved bounds")
    return (3 * input_tokens + 25 * output_tokens + 9) // 10


def reference_usage(
    reservation: UsageReservation,
    *,
    input_tokens: int | None,
    visible_tokens: int | None,
    thinking_tokens: int | None,
) -> Usage:
    """Retain the entire reservation when usage is missing or outside the approved bounds."""
    if all(type(value) is int and value >= 0 for value in (input_tokens, visible_tokens, thinking_tokens)):
        assert input_tokens is not None and visible_tokens is not None and thinking_tokens is not None
        output_tokens = visible_tokens + thinking_tokens
        if input_tokens <= reservation.max_input_tokens and output_tokens <= reservation.max_output_tokens:
            settled = reference_microusd(input_tokens, output_tokens)
            if settled <= reservation.reserved_microusd:
                return ActualUsage(
                    reservation_id=reservation.reservation_id,
                    kind="actual",
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    settled_microusd=settled,
                )
    return UnknownUsage(
        reservation_id=reservation.reservation_id,
        kind="unknown",
        retained_microusd=reservation.reserved_microusd,
    )
