"""Shared row hydration, bootstrap initialization, and read queries."""

import base64
import json
import sqlite3
from typing import Any
from uuid import uuid4

from opsguardian.domain.api import Budget, CursorValue, IncidentDetailResponse
from opsguardian.domain.audit import AuditEvent
from opsguardian.domain.broker import (
    ActionView,
    ControlSnapshot,
    OperatorReceipt,
    Receipt,
    Reconciliation,
    ToolResult,
)
from opsguardian.domain.context import Decision
from opsguardian.domain.records import (
    BootstrapCheck,
    BrokerCounters,
    Episode,
    Evidence,
    Incident,
    Lease,
    Report,
    RouteRef,
    VerificationReceipt,
)
from opsguardian.domain.wire import Target

from .audit import parse_audit_row
from .db import read_tx, utc_now, verify_schema_version, write_tx
from .errors import AuditUnavailableError, InvalidStateError, NotFoundError


def bootstrap_target_state(
    conn: sqlite3.Connection,
    *,
    registry_hash: str,
    initial_route: RouteRef,
    session_id: str,
    session_cap_microusd: int,
    episode_id: str | None = None,
    generation: int = 0,
    initial_state: str = "STOPPED",
    now: str | None = None,
) -> Episode:
    """Initialize baseline target, control_state, route_state, episode, and session budget."""
    verify_schema_version(conn)
    if initial_state not in ("STOPPED", "RUNNING"):
        raise InvalidStateError(f"invalid bootstrap initial control state: {initial_state}")
    stamp = now or utc_now()
    ep_id = episode_id or str(uuid4())
    route_json = initial_route.wire_bytes().decode("utf-8")
    with write_tx(conn):
        existing = conn.execute(
            "SELECT target_id FROM targets WHERE target_id = ?", (initial_route.target_id,)
        ).fetchone()
        if existing is not None:
            raise InvalidStateError(f"target already bootstrapped: {initial_route.target_id}")
        conn.execute(
            """
            INSERT INTO targets (target_id, registry_hash, enabled, created_at, updated_at)
            VALUES (?, ?, 1, ?, ?)
            """,
            (initial_route.target_id, registry_hash, stamp, stamp),
        )
        conn.execute(
            """
            INSERT INTO control_state (
                id, state, generation, requested_at, ack_at, reason, reconciled, updated_at
            ) VALUES (1, ?, ?, NULL, NULL, ?, 1, ?)
            """,
            (initial_state, generation, "bootstrap initialized", stamp),
        )
        conn.execute(
            """
            INSERT INTO route_state (
                target_id, slot, revision_id, slot_epoch, route_epoch,
                route_json, pending_operation, pending_action_id, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?)
            """,
            (
                initial_route.target_id,
                initial_route.slot,
                initial_route.revision_id,
                initial_route.slot_epoch,
                initial_route.route_epoch,
                route_json,
                stamp,
            ),
        )
        conn.execute(
            """
            INSERT INTO monitor_episodes (
                target_id, episode_id, failure_streak, healthy_streak,
                suppressed, active_incident_id, updated_at
            ) VALUES (?, ?, 0, 0, 0, NULL, ?)
            """,
            (initial_route.target_id, ep_id, stamp),
        )
        conn.execute(
            """
            INSERT INTO usage_budget (
                session_id, session_cap_microusd, reserved_microusd, settled_microusd,
                created_at, updated_at
            ) VALUES (?, ?, 0, 0, ?, ?)
            """,
            (session_id, session_cap_microusd, stamp, stamp),
        )
    return Episode(
        target_id=initial_route.target_id,
        episode_id=ep_id,
        failure_streak=0,
        healthy_streak=0,
        suppressed=False,
        active_incident_id=None,
    )


def hydrate_incident(row: sqlite3.Row) -> Incident:
    payload: dict[str, Any] = {
        "id": row["id"],
        "target_id": row["target_id"],
        "episode_id": row["episode_id"],
        "fingerprint": row["fingerprint"],
        "state": row["state"],
        "version": row["version"],
        "trigger_kind": row["trigger_kind"],
        "trigger_evidence_id": row["trigger_evidence_id"],
        "initial_route": json.loads(row["initial_route_json"]),
        "attempt_count": row["attempt_count"],
        "decision_count": row["decision_count"],
        "tool_count": row["tool_count"],
        "controller_op_count": row["controller_op_count"],
        "generation": row["generation"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "deadline_at": row["deadline_at"],
    }
    if row["current_route_json"] is not None:
        payload["current_route"] = json.loads(row["current_route_json"])
    if row["candidate_id"] is not None:
        payload["candidate_id"] = row["candidate_id"]
    if row["recovery_mode"] is not None:
        payload["recovery_mode"] = row["recovery_mode"]
    if row["lease_id"] is not None:
        payload["lease_id"] = row["lease_id"]
    if row["terminal_at"] is not None:
        payload["terminal_at"] = row["terminal_at"]
    if row["outcome"] is not None:
        payload["outcome"] = row["outcome"]
    if row["error_code"] is not None:
        payload["error_code"] = row["error_code"]
    if row["resolution_verification_id"] is not None:
        payload["resolution_verification_id"] = row["resolution_verification_id"]
    if row["report_ref"] is not None:
        payload["report_ref"] = row["report_ref"]
    return Incident.model_validate(payload)


def hydrate_control(row: sqlite3.Row, route: RouteRef | None) -> ControlSnapshot:
    payload: dict[str, Any] = {
        "state": row["state"],
        "generation": row["generation"],
        "reconciled": bool(row["reconciled"]),
        "runner_ready": bool(row["reconciled"]) and row["state"] != "RECOVERY_REQUIRED",
    }
    if row["requested_at"] is not None:
        payload["requested_at"] = row["requested_at"]
    if row["ack_at"] is not None:
        payload["ack_at"] = row["ack_at"]
    if row["reason"] is not None:
        payload["reason"] = row["reason"]
    if route is not None:
        payload["route"] = route.model_dump(mode="json")
    return ControlSnapshot.model_validate(payload)


def hydrate_episode(row: sqlite3.Row) -> Episode:
    return Episode(
        target_id=row["target_id"],
        episode_id=row["episode_id"],
        failure_streak=row["failure_streak"],
        healthy_streak=row["healthy_streak"],
        suppressed=bool(row["suppressed"]),
        active_incident_id=row["active_incident_id"],
    )


def hydrate_lease(row: sqlite3.Row) -> Lease:
    return Lease(
        lease_id=row["lease_id"],
        incident_id=row["incident_id"],
        target_id=row["target_id"],
        generation=row["generation"],
        expires_at=row["expires_at"],
    )


def _encode_cursor(created_at: str, incident_id: str) -> str:
    raw = CursorValue(created_at=created_at, id=incident_id).wire_bytes()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_cursor(cursor: str) -> CursorValue:
    raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != cursor:
        raise ValueError("noncanonical cursor encoding")
    val = CursorValue.from_wire(raw)
    if val.wire_bytes() != raw:
        raise ValueError("noncanonical cursor JSON")
    return val


class StoreReader:
    """Read-only queries over the durable SQLite store."""

    def __init__(self, conn: sqlite3.Connection, *, expected_schema_version: int = 1) -> None:
        self.conn = conn
        self.expected_schema_version = expected_schema_version
        verify_schema_version(conn, expected_version=expected_schema_version)

    def get_control_snapshot(self, target_id: Target = "orders-lab") -> ControlSnapshot:
        with read_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise AuditUnavailableError("control_state missing")
            route_row = self.conn.execute(
                "SELECT route_json, pending_operation FROM route_state WHERE target_id = ?",
                (target_id,),
            ).fetchone()
            route = RouteRef.from_wire(route_row["route_json"].encode("utf-8")) if route_row else None
            return hydrate_control(ctrl, route)

    def get_route_state(self, target_id: Target = "orders-lab") -> tuple[RouteRef, bool]:
        with read_tx(self.conn):
            row = self.conn.execute(
                "SELECT route_json, pending_operation FROM route_state WHERE target_id = ?",
                (target_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"route_state missing for {target_id}")
            return RouteRef.from_wire(row["route_json"].encode("utf-8")), bool(row["pending_operation"])

    def get_episode(self, target_id: Target = "orders-lab") -> Episode:
        with read_tx(self.conn):
            row = self.conn.execute(
                "SELECT * FROM monitor_episodes WHERE target_id = ?", (target_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"episode missing for {target_id}")
            return hydrate_episode(row)

    def get_lease(self, target_id: Target = "orders-lab") -> Lease | None:
        with read_tx(self.conn):
            row = self.conn.execute("SELECT * FROM leases WHERE target_id = ?", (target_id,)).fetchone()
            return hydrate_lease(row) if row is not None else None

    def get_incident(self, incident_id: str) -> Incident:
        with read_tx(self.conn):
            row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"incident not found: {incident_id}")
            return hydrate_incident(row)

    def get_active_incident(self) -> Incident | None:
        with read_tx(self.conn):
            row = self.conn.execute("SELECT * FROM incidents WHERE terminal_at IS NULL").fetchone()
            return hydrate_incident(row) if row is not None else None

    def list_incidents(self, *, limit: int = 50, cursor: str | None = None) -> tuple[list[Incident], str | None]:
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        with read_tx(self.conn):
            if cursor is not None:
                cur = _decode_cursor(cursor)
                rows = self.conn.execute(
                    """
                    SELECT * FROM incidents
                    WHERE created_at < ? OR (created_at = ? AND id < ?)
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?
                    """,
                    (cur.created_at, cur.created_at, cur.id, limit + 1),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM incidents ORDER BY created_at DESC, id DESC LIMIT ?",
                    (limit + 1,),
                ).fetchall()
            items = [hydrate_incident(row) for row in rows[:limit]]
            next_cursor = None
            if len(rows) > limit and items:
                last = items[-1]
                next_cursor = _encode_cursor(last.created_at, last.id)
            return items, next_cursor

    def get_incident_detail(self, incident_id: str) -> IncidentDetailResponse:
        with read_tx(self.conn):
            inc_row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if inc_row is None:
                raise NotFoundError(f"incident not found: {incident_id}")
            incident = hydrate_incident(inc_row)
            ev_rows = self.conn.execute(
                "SELECT record_json FROM evidence WHERE incident_id = ? ORDER BY observed_at ASC, rowid ASC",
                (incident_id,),
            ).fetchall()
            evidence = [Evidence.from_wire(r["record_json"].encode("utf-8")) for r in ev_rows]

            dec_rows = self.conn.execute(
                "SELECT record_json FROM decisions WHERE incident_id = ? ORDER BY created_at ASC, rowid ASC",
                (incident_id,),
            ).fetchall()
            decisions = [Decision.from_wire(r["record_json"].encode("utf-8")) for r in dec_rows]

            act_rows = self.conn.execute(
                "SELECT * FROM actions WHERE incident_id = ? ORDER BY created_at ASC, rowid ASC",
                (incident_id,),
            ).fetchall()
            actions = [self._hydrate_action_view(r) for r in act_rows]

            ver_rows = self.conn.execute(
                "SELECT record_json FROM verification_receipts WHERE incident_id = ? ORDER BY completed_at ASC, rowid ASC",
                (incident_id,),
            ).fetchall()
            verifications = [VerificationReceipt.from_wire(r["record_json"].encode("utf-8")) for r in ver_rows]

            rep_row = self.conn.execute(
                "SELECT record_json FROM reports WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            report = Report.from_wire(rep_row["record_json"].encode("utf-8")) if rep_row else None

            return IncidentDetailResponse(
                schema_version="2.3",
                incident=incident,
                evidence=evidence,
                decisions=decisions,
                actions=actions,
                verifications=verifications,
                report=report,
            )

    def _hydrate_action_view(self, row: sqlite3.Row) -> ActionView:
        payload: dict[str, Any] = {
            "action_id": row["action_id"],
            "incident_id": row["incident_id"],
            "operation": row["operation"],
            "phase": row["phase"],
            "intent_sha256": row["intent_sha256"],
            "created_at": row["created_at"],
        }
        if row["result_json"] is not None:
            result = json.loads(row["result_json"])
            ev_ids = json.loads(row["evidence_ids_json"])
            if ev_ids:
                result["evidence_ids"] = ev_ids
            payload["result"] = result
        if row["phase"] == "UNKNOWN":
            rec_row = self.conn.execute(
                """
                SELECT record_json FROM action_reconciliations
                WHERE action_id = ? ORDER BY audit_sequence DESC LIMIT 1
                """,
                (row["action_id"],),
            ).fetchone()
            if rec_row is not None:
                payload["reconciliation"] = json.loads(rec_row["record_json"])
        return ActionView.model_validate(payload)

    def get_receipt(self, action_id: str) -> Receipt:
        with read_tx(self.conn):
            row = self.conn.execute(
                "SELECT * FROM broker_receipts WHERE action_id = ?", (action_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"broker receipt not found: {action_id}")
            payload: dict[str, Any] = {
                "action_id": row["action_id"],
                "phase": row["phase"],
            }
            if row["result_json"] is not None:
                payload["result"] = json.loads(row["result_json"])
            if row["verification_id"] is not None:
                vrow = self.conn.execute(
                    "SELECT record_json FROM verification_receipts WHERE verification_id = ?",
                    (row["verification_id"],),
                ).fetchone()
                if vrow is None:
                    raise AuditUnavailableError("verification receipt missing for broker receipt")
                payload["verification"] = json.loads(vrow["record_json"])
            if row["phase"] == "UNKNOWN":
                rec_row = self.conn.execute(
                    """
                    SELECT record_json FROM action_reconciliations
                    WHERE action_id = ? ORDER BY audit_sequence DESC LIMIT 1
                    """,
                    (action_id,),
                ).fetchone()
                if rec_row is not None:
                    payload["reconciliation"] = json.loads(rec_row["record_json"])
            return Receipt.model_validate(payload)

    def list_events(self, *, after: int = 0, limit: int = 100) -> tuple[list[AuditEvent], int]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        with read_tx(self.conn):
            rows = self.conn.execute(
                "SELECT record_json FROM audit_events WHERE sequence > ? ORDER BY sequence ASC LIMIT ?",
                (after, limit),
            ).fetchall()
            events = [parse_audit_row(row) for row in rows]
            next_after = events[-1].sequence if events else after
            return events, next_after

    def list_incident_events(
        self, incident_id: str, *, after: int = 0, limit: int = 100
    ) -> tuple[list[AuditEvent], int]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        with read_tx(self.conn):
            rows = self.conn.execute(
                """
                SELECT record_json FROM audit_events
                WHERE incident_id = ? AND sequence > ?
                ORDER BY sequence ASC LIMIT ?
                """,
                (incident_id, after, limit),
            ).fetchall()
            events = [parse_audit_row(row) for row in rows]
            next_after = events[-1].sequence if events else after
            return events, next_after

    def get_budget_summary(self, session_id: str) -> Budget:
        with read_tx(self.conn):
            row = self.conn.execute(
                "SELECT * FROM usage_budget WHERE session_id = ?", (session_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"usage budget session not found: {session_id}")
            cap = int(row["session_cap_microusd"])
            reserved = int(row["reserved_microusd"])
            settled = int(row["settled_microusd"])
            return Budget(
                session_cap_microusd=cap,
                reserved_microusd=reserved,
                settled_microusd=settled,
                remaining_microusd=cap - reserved - settled,
            )

    def get_broker_counters(self, incident_id: str) -> BrokerCounters:
        with read_tx(self.conn):
            row = self.conn.execute(
                "SELECT * FROM broker_counters WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"broker counters not found: {incident_id}")
            return BrokerCounters(
                incident_id=row["incident_id"],
                normal_ops=row["normal_ops"],
                safety_ops=row["safety_ops"],
                in_flight_count=row["in_flight_count"],
                deadline_at=row["deadline_at"],
                safety_deadline_at=row["safety_deadline_at"],
            )

    def get_latest_bootstrap_check(self, target_id: Target = "orders-lab") -> BootstrapCheck | None:
        with read_tx(self.conn):
            row = self.conn.execute(
                """
                SELECT record_json FROM bootstrap_checks
                WHERE target_id = ? ORDER BY completed_at DESC, rowid DESC LIMIT 1
                """,
                (target_id,),
            ).fetchone()
            return BootstrapCheck.from_wire(row["record_json"].encode("utf-8")) if row else None

    def get_operator_receipt(self, operation_id: str) -> OperatorReceipt:
        with read_tx(self.conn):
            row = self.conn.execute(
                "SELECT * FROM operator_operations WHERE operation_id = ?", (operation_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"operator operation not found: {operation_id}")
            payload: dict[str, Any] = {
                "operation_id": row["operation_id"],
                "phase": row["phase"],
            }
            if row["result_json"] is not None:
                payload["result"] = json.loads(row["result_json"])
            return OperatorReceipt.model_validate(payload)
