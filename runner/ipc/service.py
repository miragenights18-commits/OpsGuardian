"""Broker protocol service backed by durable A01b store and injectable executor."""

from datetime import datetime, timedelta, timezone
import sqlite3
from typing import Protocol
from uuid import uuid4

from opsguardian.domain.broker import (
    Acceptance,
    ActionEnvelope,
    CloseRequest,
    ControlSnapshot,
    FaultRequest,
    LeaseAcquireRequest,
    LeaseAcquireResponse,
    LeaseHeartbeatRequest,
    LeaseHeartbeatResponse,
    LeaseReleaseRequest,
    OperatorAcceptance,
    OperatorIntent,
    OperatorReceipt,
    RearmRequest,
    RearmResponse,
    Receipt,
    ResetRequest,
    StopRequest,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.records import Incident
from opsguardian.store import (
    BrokerStore,
    ConflictError,
    InvalidStateError,
    NotFoundError,
    StoreReader,
    utc_now,
)


def _utc_plus_seconds(stamp: str, seconds: int) -> str:
    dt = datetime.fromisoformat(stamp) + timedelta(seconds=seconds)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


class ActionExecutor(Protocol):
    """Typed execution boundary implemented by A03b (or TEST doubles)."""

    def execute(self, envelope: ActionEnvelope) -> Receipt | None:
        """Execute an already-admitted envelope; return terminal Receipt or None if async."""


class BrokerProtocolService:
    """Protocol handler binding /v1 routes to durable A01b store invariants."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        executor: ActionExecutor | None = None,
        allow_test_executor: bool = False,
        lease_seconds: int = 10,
    ) -> None:
        if executor is not None and not allow_test_executor and getattr(executor, "is_test_double", False):
            raise ValueError("TEST executor double requires explicit allow_test_executor=True")
        self.conn = conn
        self.broker_store = BrokerStore(conn)
        self.reader = StoreReader(conn)
        self.executor = executor
        self.allow_test_executor = allow_test_executor
        self.lease_seconds = lease_seconds

    def dispatch(self, envelope: ActionEnvelope, *, safety: bool = False) -> tuple[int, Acceptance | Receipt]:
        admitted, duplicate = self.broker_store.admit_action(envelope, safety=safety)
        if duplicate:
            if isinstance(admitted, Acceptance):
                return 202, admitted
            return 200, admitted

        if self.executor is None:
            return 202, admitted

        receipt = self.executor.execute(envelope)
        if receipt is None:
            return 202, admitted
        persisted = self.broker_store.record_action_result(receipt, envelope)
        return 200, persisted

    def get_receipt(self, action_id: str) -> Receipt:
        return self.reader.get_receipt(action_id)

    def get_control(self) -> ControlSnapshot:
        return self.reader.get_control_snapshot()

    def stop(self, _req: StopRequest) -> tuple[int, ControlSnapshot]:
        snap = self.broker_store.request_stop(reason="stop relay requested")
        status = 202 if snap.state == "STOPPING" else 200
        return status, snap

    def reset(self, req: ResetRequest) -> ControlSnapshot:
        return self.broker_store.reset_control(
            expected_generation=req.expected_generation,
            reason="operator reset",
        )

    def rearm(self, req: RearmRequest) -> RearmResponse:
        ctrl, episode_id = self.broker_store.rearm_episode(
            target_id=req.target_id,
            expected_generation=req.expected_generation,
            expected_episode_id=req.expected_episode_id,
        )
        return RearmResponse(control=ctrl, episode_id=episode_id)

    def acquire_lease(self, req: LeaseAcquireRequest) -> LeaseAcquireResponse:
        now = utc_now()
        expires_at = _utc_plus_seconds(now, self.lease_seconds)
        lease = self.broker_store.acquire_lease(
            incident_id=req.incident_id,
            target_id=req.target_id,
            generation=req.generation,
            expires_at=expires_at,
            now=now,
        )
        return LeaseAcquireResponse(
            lease_id=lease.lease_id,
            expires_at=lease.expires_at,
            generation=lease.generation,
        )

    def heartbeat_lease(self, req: LeaseHeartbeatRequest) -> LeaseHeartbeatResponse:
        now = utc_now()
        new_exp = _utc_plus_seconds(now, self.lease_seconds)
        expires_at = self.broker_store.heartbeat_lease(
            incident_id=req.incident_id,
            lease_id=req.lease_id,
            generation=req.generation,
            new_expires_at=new_exp,
            now=now,
        )
        return LeaseHeartbeatResponse(expires_at=expires_at)

    def release_lease(self, req: LeaseReleaseRequest) -> None:
        self.broker_store.release_lease(
            incident_id=req.incident_id,
            lease_id=req.lease_id,
            generation=req.generation,
        )

    def close_incident(self, incident_id: str, req: CloseRequest) -> Incident:
        satisfied = {
            "ESCALATED": frozenset({"known_state_no_safe_plan_or_budget"}),
            "FAILED_SAFE": frozenset({"attempted_known_unhealthy_no_safe_plan"}),
            "CANCELLED": frozenset({"acknowledged_stop_and_known_unchanged_effect"}),
            "RECOVERY_REQUIRED": frozenset({"recovery_fence_required"}),
        }.get(req.terminal_state, frozenset())
        return self.broker_store.close_incident(
            incident_id=incident_id,
            expected_incident_version=req.expected_incident_version,
            generation=req.generation,
            terminal_state=req.terminal_state,
            outcome=req.outcome,
            lease_id=req.lease_id,
            error_code=req.error_code,
            satisfied=satisfied,
        )

    def get_closure(self, incident_id: str) -> Incident:
        incident = self.reader.get_incident(incident_id)
        if incident.terminal_at is None:
            raise InvalidStateError(f"incident {incident_id} is still open")
        return incident

    def operator_fault(self, req: FaultRequest) -> tuple[int, OperatorAcceptance | OperatorReceipt]:
        req_sha = canonical_sha256(req.model_dump(mode="json"))
        try:
            existing = self.reader.get_operator_receipt(req.operation_id)
        except NotFoundError:
            existing = None

        if existing is not None:
            intent = OperatorIntent(
                operation_id=req.operation_id,
                expected_generation=req.expected_generation,
                expected_route=req.expected_route,
                scenario=req.scenario,
                admitted_at=utc_now(),
            )
            self.broker_store.record_operator_intent(intent, request_sha256=req_sha)
            if existing.phase in ("ACCEPTED", "RUNNING"):
                return 202, OperatorAcceptance(
                    operation_id=req.operation_id, phase=existing.phase, receipt_available=False
                )
            return 200, existing

        intent = OperatorIntent(
            operation_id=req.operation_id,
            expected_generation=req.expected_generation,
            expected_route=req.expected_route,
            scenario=req.scenario,
            admitted_at=utc_now(),
        )
        self.broker_store.record_operator_intent(intent, request_sha256=req_sha)
        return 202, OperatorAcceptance(
            operation_id=req.operation_id, phase="ACCEPTED", receipt_available=False
        )

    def get_operator_receipt(self, operation_id: str) -> OperatorReceipt:
        return self.reader.get_operator_receipt(operation_id)
