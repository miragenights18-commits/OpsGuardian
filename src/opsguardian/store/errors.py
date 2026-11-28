"""Typed store errors aligned with OpsGuardian v2.3 error codes."""


class StoreError(Exception):
    """Base error for durable store failures."""

    error_code = "INTERNAL_ERROR"


class SchemaMismatchError(StoreError):
    error_code = "AUDIT_UNAVAILABLE"


class AuditUnavailableError(StoreError):
    error_code = "AUDIT_UNAVAILABLE"


class NotFoundError(StoreError):
    error_code = "NOT_FOUND"


class ConflictError(StoreError):
    error_code = "INVALID_STATE"


class InvalidStateError(ConflictError):
    error_code = "INVALID_STATE"


class IntentConflictError(ConflictError):
    error_code = "INTENT_CONFLICT"


class StaleGenerationError(ConflictError):
    error_code = "STALE_GENERATION"


class LeaseLostError(ConflictError):
    error_code = "LEASE_LOST"


class RouteConflictError(ConflictError):
    error_code = "ROUTE_CONFLICT"


class StaleReceiptError(ConflictError):
    error_code = "STALE_RECEIPT"


class BudgetExceededError(ConflictError):
    error_code = "BUDGET_EXCEEDED"


class DeadlineError(ConflictError):
    error_code = "DEADLINE"


class InvalidEvidenceError(StoreError):
    error_code = "INVALID_EVIDENCE"


class UnknownEffectError(ConflictError):
    error_code = "UNKNOWN_EFFECT"
