"""Broker protocol service backed by durable A01b store and injectable executor."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import sqlite3
import threading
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
    AuditUnavailableError,
    BrokerStore,
    ConflictError,
    InvalidStateError,
    NotFoundError,
    StoreReader,
    utc_now,
)
from opsguardian.store.db import write_tx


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
        gate: threading.RLock | None = None,
    ) -> None:
        if executor is not None and not allow_test_executor and getattr(executor, "is_test_double", False):
            raise ValueError("TEST executor double requires explicit allow_test_executor=True")
        self.conn = conn
        self._gate = gate or getattr(executor, "gate", None) or threading.RLock()
        self.broker_store = BrokerStore(conn)
        self.reader = StoreReader(conn)
        self.executor = executor
        self.allow_test_executor = allow_test_executor
        self.lease_seconds = lease_seconds

    def dispatch(self, envelope: ActionEnvelope, *, safety: bool = False) -> tuple[int, Acceptance | Receipt]:
        is_test = bool(self.executor is not None and getattr(self.executor, "is_test_double", False))
        expected_suite_sha = getattr(getattr(self.executor, "config", None), "expected_suite_sha256", None)
        with self._gate:
            admitted, duplicate = self.broker_store.admit_action(
                envelope, safety=safety, expected_suite_sha256=expected_suite_sha
            )
            if duplicate:
                if isinstance(admitted, Acceptance):
                    return 202, admitted
                return 200, admitted

            if self.executor is None:
                return 202, admitted

            if not is_test:
                admitted = self.broker_store.mark_action_running(envelope.action_id)

        try:
            receipt = self.executor.execute(envelope)
        except Exception as exc:
            with self._gate:
                try:
                    self.broker_store.mark_recovery_required(
                        reason=f"executor exception on {envelope.operation.name}: {type(exc).__name__}"
                    )
                except Exception:
                    pass
                try:
                    self.broker_store.record_action_result(
                        Receipt(action_id=envelope.action_id, phase="UNKNOWN"), envelope
                    )
                except Exception:
                    pass
            raise AuditUnavailableError(f"executor failure fenced: {type(exc).__name__}") from exc

        if receipt is None:
            return 202, admitted
        with self._gate:
            try:
                persisted = self.broker_store.record_action_result(receipt, envelope)
            except Exception as exc:
                try:
                    self.broker_store.mark_recovery_required(
                        reason=f"receipt persistence failure on {envelope.operation.name}"
                    )
                except Exception:
                    pass
                try:
                    self.broker_store.record_action_result(
                        Receipt(action_id=envelope.action_id, phase="UNKNOWN"), envelope
                    )
                except Exception:
                    pass
                raise AuditUnavailableError("failed to persist terminal receipt; fenced UNKNOWN") from exc
            return 200, persisted

    def get_receipt(self, action_id: str) -> Receipt:
        with self._gate:
            return self.reader.get_receipt(action_id)

    def get_control(self) -> ControlSnapshot:
        with self._gate:
            return self.reader.get_control_snapshot()

    def stop(self, _req: StopRequest) -> tuple[int, ControlSnapshot]:
        with self._gate:
            snap = self.broker_store.request_stop(reason="stop relay requested")
            status = 202 if snap.state == "STOPPING" else 200
            return status, snap

    def reset(self, req: ResetRequest) -> ControlSnapshot:
        with self._gate:
            return self.broker_store.reset_control(
                expected_generation=req.expected_generation,
                reason="operator reset",
            )

    def rearm(self, req: RearmRequest) -> RearmResponse:
        with self._gate:
            ctrl, episode_id = self.broker_store.rearm_episode(
                target_id=req.target_id,
                expected_generation=req.expected_generation,
                expected_episode_id=req.expected_episode_id,
            )
            return RearmResponse(control=ctrl, episode_id=episode_id)

    def acquire_lease(self, req: LeaseAcquireRequest) -> LeaseAcquireResponse:
        with self._gate:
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
        with self._gate:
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
        with self._gate:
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
        with self._gate:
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
        with self._gate:
            incident = self.reader.get_incident(incident_id)
        if incident.terminal_at is None:
            raise InvalidStateError(f"incident {incident_id} is still open")
        return incident

    def operator_fault(self, req: FaultRequest) -> tuple[int, OperatorAcceptance | OperatorReceipt]:
        req_sha = canonical_sha256(req.model_dump(mode="json"))
        op_exec = getattr(self.executor, "execute_operator_fault", None)
        with self._gate:
            try:
                existing = self.reader.get_operator_receipt(req.operation_id)
            except NotFoundError:
                existing = None

            intent = OperatorIntent(
                operation_id=req.operation_id,
                expected_generation=req.expected_generation,
                expected_route=req.expected_route,
                scenario=req.scenario,
                admitted_at=utc_now(),
            )
            if existing is not None:
                self.broker_store.record_operator_intent(intent, request_sha256=req_sha)
                if existing.phase in ("ACCEPTED", "RUNNING"):
                    return 202, OperatorAcceptance(
                        operation_id=req.operation_id, phase=existing.phase, receipt_available=False
                    )
                return 200, existing

            self.broker_store.record_operator_intent(intent, request_sha256=req_sha)
            if op_exec is None:
                return 202, OperatorAcceptance(
                    operation_id=req.operation_id, phase="ACCEPTED", receipt_available=False
                )
            with write_tx(self.conn):
                self.conn.execute(
                    "UPDATE operator_operations SET phase = 'RUNNING' WHERE operation_id = ?",
                    (req.operation_id,),
                )

        try:
            op_receipt = op_exec(req)
        except Exception as exc:
            with self._gate:
                try:
                    self.broker_store.mark_recovery_required(
                        reason=f"operator fault execution failed: {type(exc).__name__}"
                    )
                except Exception:
                    pass
                try:
                    self.broker_store.record_operator_receipt(
                        OperatorReceipt(operation_id=req.operation_id, phase="UNKNOWN")
                    )
                except Exception:
                    pass
            raise AuditUnavailableError(f"operator fault failure fenced: {type(exc).__name__}") from exc

        with self._gate:
            try:
                persisted = self.broker_store.record_operator_receipt(op_receipt)
            except Exception as exc:
                try:
                    self.broker_store.mark_recovery_required(reason="operator receipt write failure")
                except Exception:
                    pass
                raise AuditUnavailableError("operator receipt persistence failed") from exc
            return 200, persisted

    def get_operator_receipt(self, operation_id: str) -> OperatorReceipt:
        with self._gate:
            return self.reader.get_operator_receipt(operation_id)
