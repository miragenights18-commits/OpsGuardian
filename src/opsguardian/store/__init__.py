"""Durable SQLite storage package for OpsGuardian v2.3."""

from .broker import BrokerStore
from .common import StoreReader, bootstrap_target_state
from .controller import ControllerStore
from .db import EXPECTED_SCHEMA_VERSION, apply_migrations, connect_sqlite, utc_now, verify_schema_version
from .errors import (
    AuditUnavailableError,
    BudgetExceededError,
    ConflictError,
    DeadlineError,
    IntentConflictError,
    InvalidEvidenceError,
    InvalidStateError,
    LeaseLostError,
    NotFoundError,
    RouteConflictError,
    SchemaMismatchError,
    StaleGenerationError,
    StaleReceiptError,
    StoreError,
    UnknownEffectError,
)

__all__ = [
    "AuditUnavailableError",
    "BrokerStore",
    "BudgetExceededError",
    "ConflictError",
    "ControllerStore",
    "DeadlineError",
    "EXPECTED_SCHEMA_VERSION",
    "IntentConflictError",
    "InvalidEvidenceError",
    "InvalidStateError",
    "LeaseLostError",
    "NotFoundError",
    "RouteConflictError",
    "SchemaMismatchError",
    "StaleGenerationError",
    "StaleReceiptError",
    "StoreError",
    "StoreReader",
    "UnknownEffectError",
    "apply_migrations",
    "bootstrap_target_state",
    "connect_sqlite",
    "utc_now",
    "verify_schema_version",
]
