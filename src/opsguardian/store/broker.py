"""Broker-owned durable SQLite repository operations."""

import json
import sqlite3
from uuid import uuid4

from pydantic import TypeAdapter

from opsguardian.domain.actions import ModelAction
from opsguardian.domain.broker import (
    CONTROLLER_INITIAL_DIAGNOSTICS,
    Acceptance,
    ActionEnvelope,
    BrokerOperation,
    ControlSnapshot,
    OperatorIntent,
    OperatorReceipt,
    Receipt,
    Reconciliation,
)
from opsguardian.domain.records import (
    BootstrapCheck,
    CandidateRef,
    ControlState,
    ErrorCode,
    Incident,
    IncidentState,
    Lease,
    RESOLUTION_OUTCOMES,
    RouteRef,
    TERMINAL_OUTCOMES,
    VerificationReceipt,
)
from opsguardian.domain.transitions import can_transition, can_transition_action
from opsguardian.domain.wire import Target

from .audit import append_audit_event
from .common import hydrate_control, hydrate_incident, hydrate_lease
from .db import parse_utc_ms, utc_now, verify_schema_version, write_tx
from .errors import (
    BudgetExceededError,
    ConflictError,
    DeadlineError,
    IntentConflictError,
    InvalidStateError,
    LeaseLostError,
    NotFoundError,
    RouteConflictError,
    StaleGenerationError,
    StaleReceiptError,
    UnknownEffectError,
)

_PROMOTE_RESERVE_MS = 180_000
_PROMOTE_RESERVE_OPS = 4
_BROKER_EXEMPT_OPS = frozenset({"reconcile", "finalize_resolution"})
_SAFETY_ALLOWED_OPS = frozenset({"discard_candidate", "reconcile", "rollback_slot", "verify_active"})
_MODEL_ACTION_ADAPTER = TypeAdapter(ModelAction)


def _model_action_matches_operation(model_action: ModelAction, operation: BrokerOperation) -> bool:
    name = model_action.name
    op_name = operation.name
    m_args = model_action.arguments.model_dump(mode="json", exclude_unset=True)
    o_args = operation.arguments.model_dump(mode="json", exclude_unset=True)
    direct = {
        "get_health": "inspect_health",
        "get_logs": "inspect_logs",
        "get_revision": "inspect_revision",
        "get_recent_diff": "inspect_diff",
        "probe_dependency": "inspect_dependency",
        "read_source": "inspect_source",
        "restart_dependency": "restart_dependency",
    }
    if name in direct:
        return op_name == direct[name] and m_args == o_args
    if name == "stage_config":
        return (
            op_name == "create_candidate"
            and o_args.get("strategy") == ({"kind": "config"} | m_args)
        )
    if name == "stage_known_good":
        return op_name == "create_candidate" and o_args.get("strategy") == {"kind": "known_good"}
    return False


class BrokerStore:
    """Durable store operations owned exclusively by the trusted broker."""

    def __init__(self, conn: sqlite3.Connection, *, expected_schema_version: int = 1) -> None:
        self.conn = conn
        self.expected_schema_version = expected_schema_version
        verify_schema_version(conn, expected_version=expected_schema_version)

    def _control_snapshot_in_tx(self, target_id: Target = "orders-lab") -> ControlSnapshot:
        ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
        if ctrl is None:
            raise InvalidStateError("control_state missing")
        route_row = self.conn.execute(
            "SELECT route_json FROM route_state WHERE target_id = ?", (target_id,)
        ).fetchone()
        route = RouteRef.from_wire(route_row["route_json"].encode("utf-8")) if route_row else None
        return hydrate_control(ctrl, route)

    def record_bootstrap_check(
        self, check: BootstrapCheck, *, target_id: Target = "orders-lab"
    ) -> BootstrapCheck:
        """Persist an operator bootstrap check and BOOTSTRAP_CHECK audit event."""
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT generation FROM control_state WHERE id = 1").fetchone()
            generation = int(ctrl["generation"]) if ctrl is not None else 0
            self.conn.execute(
                """
                INSERT INTO bootstrap_checks (
                    check_id, target_id, suite_sha256, route_json, assertions_json,
                    started_at, completed_at, passed, config_sha256, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    check.check_id,
                    target_id,
                    check.suite_sha256,
                    check.route.wire_bytes().decode("utf-8"),
                    json.dumps([a.model_dump(mode="json") for a in check.assertions]),
                    check.started_at,
                    check.completed_at,
                    int(check.passed),
                    check.config_sha256,
                    check.wire_bytes().decode("utf-8"),
                ),
            )
            append_audit_event(
                self.conn,
                timestamp=check.completed_at,
                generation=generation,
                event_type="BOOTSTRAP_CHECK",
                actor="operator",
                summary="bootstrap verification check recorded",
                sanitized_details={"check_id": check.check_id, "passed": check.passed},
            )
            return check

    def request_stop(self, *, reason: str = "operator stop", now: str | None = None) -> ControlSnapshot:
        """Flip control state to STOPPING and increment generation under serialized write lock."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            if ctrl["state"] in ("STOPPING", "STOPPED", "RECOVERY_REQUIRED"):
                return self._control_snapshot_in_tx()
            new_gen = int(ctrl["generation"]) + 1
            self.conn.execute(
                """
                UPDATE control_state
                SET state = 'STOPPING', generation = ?, requested_at = ?, ack_at = NULL,
                    reason = ?, reconciled = 0, updated_at = ?
                WHERE id = 1
                """,
                (new_gen, stamp, reason, stamp),
            )
            self.conn.execute(
                "UPDATE monitor_episodes SET failure_streak = 0, healthy_streak = 0, updated_at = ?",
                (stamp,),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                generation=new_gen,
                event_type="STOP_REQUESTED",
                actor="broker",
                summary=reason,
                sanitized_details={"control_state": "STOPPING"},
            )
            return self._control_snapshot_in_tx()

    def ack_stop(
        self, *, expected_generation: int, reason: str = "quiescent", now: str | None = None
    ) -> ControlSnapshot:
        """Acknowledge STOPPED only when reconciled and zero in-flight operations remain."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            if int(ctrl["generation"]) != expected_generation:
                raise StaleGenerationError("stop ack generation mismatch")
            if ctrl["state"] == "STOPPED":
                return self._control_snapshot_in_tx()
            if ctrl["state"] != "STOPPING":
                raise InvalidStateError(f"cannot ack stop from state {ctrl['state']}")
            in_flight = self.conn.execute(
                "SELECT COALESCE(SUM(in_flight_count), 0) AS total FROM broker_counters"
            ).fetchone()["total"]
            pending_route = self.conn.execute(
                "SELECT COUNT(*) AS cnt FROM route_state WHERE pending_operation = 1"
            ).fetchone()["cnt"]
            pending_receipts = self.conn.execute(
                "SELECT COUNT(*) AS cnt FROM broker_receipts WHERE phase IN ('ACCEPTED', 'RUNNING')"
            ).fetchone()["cnt"]
            pending_op_ops = self.conn.execute(
                "SELECT COUNT(*) AS cnt FROM operator_operations WHERE phase IN ('ACCEPTED', 'RUNNING')"
            ).fetchone()["cnt"]
            if int(in_flight) > 0 or int(pending_route) > 0 or int(pending_receipts) > 0 or int(pending_op_ops) > 0:
                raise UnknownEffectError("cannot acknowledge stop while operations are in flight or unreconciled")
            self.conn.execute(
                """
                UPDATE control_state
                SET state = 'STOPPED', ack_at = ?, reason = ?, reconciled = 1, updated_at = ?
                WHERE id = 1 AND generation = ?
                """,
                (stamp, reason, stamp, expected_generation),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                generation=expected_generation,
                event_type="STOP_ACK",
                actor="broker",
                summary=reason,
                sanitized_details={"control_state": "STOPPED"},
            )
            return self._control_snapshot_in_tx()

    def mark_recovery_required(
        self, *, reason: str, now: str | None = None
    ) -> ControlSnapshot:
        """Fence control state as RECOVERY_REQUIRED when effects are uncertain."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            new_gen = int(ctrl["generation"]) + 1
            self.conn.execute(
                """
                UPDATE control_state
                SET state = 'RECOVERY_REQUIRED', generation = ?, ack_at = NULL,
                    reason = ?, reconciled = 0, updated_at = ?
                WHERE id = 1
                """,
                (new_gen, reason, stamp),
            )
            self.conn.execute(
                "UPDATE monitor_episodes SET failure_streak = 0, healthy_streak = 0, updated_at = ?",
                (stamp,),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                generation=new_gen,
                event_type="STOP_UNKNOWN",
                actor="broker",
                summary=reason,
                sanitized_details={"control_state": "RECOVERY_REQUIRED"},
            )
            return self._control_snapshot_in_tx()

    def mark_reconciled(self, *, expected_generation: int, now: str | None = None) -> ControlSnapshot:
        """Mark control_state reconciled after broker quiescence/route verification."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            cur = self.conn.execute(
                """
                UPDATE control_state SET reconciled = 1, updated_at = ?
                WHERE id = 1 AND generation = ?
                """,
                (stamp, expected_generation),
            )
            if cur.rowcount != 1:
                raise StaleGenerationError("control generation mismatch during reconciliation")
            append_audit_event(
                self.conn,
                timestamp=stamp,
                generation=expected_generation,
                event_type="RECONCILIATION",
                actor="broker",
                summary="broker startup/runtime reconciliation verified",
                sanitized_details={"reconciled": True},
            )
            return self._control_snapshot_in_tx()

    def reset_control(
        self,
        *,
        expected_generation: int,
        target_state: ControlState = "RUNNING",
        reason: str = "operator reset",
        now: str | None = None,
    ) -> ControlSnapshot:
        """Reset reconciled idle control state to RUNNING without resuming or unsuppressing."""
        if target_state != "RUNNING":
            raise InvalidStateError("reset only activates RUNNING")
        stamp = now or utc_now()
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            if int(ctrl["generation"]) != expected_generation:
                raise StaleGenerationError("reset generation mismatch")
            if ctrl["state"] not in ("STOPPED", "RUNNING") or not bool(ctrl["reconciled"]):
                raise InvalidStateError("cannot reset unreconciled, stopping, or recovery-fenced control state")
            active_inc = self.conn.execute(
                "SELECT id FROM incidents WHERE terminal_at IS NULL"
            ).fetchone()
            active_lease = self.conn.execute("SELECT lease_id FROM leases").fetchone()
            in_flight = self.conn.execute(
                "SELECT COALESCE(SUM(in_flight_count), 0) AS total FROM broker_counters"
            ).fetchone()["total"]
            pending_route = self.conn.execute(
                "SELECT COUNT(*) AS cnt FROM route_state WHERE pending_operation = 1"
            ).fetchone()["cnt"]
            pending_receipts = self.conn.execute(
                "SELECT COUNT(*) AS cnt FROM broker_receipts WHERE phase IN ('ACCEPTED', 'RUNNING')"
            ).fetchone()["cnt"]
            pending_op_ops = self.conn.execute(
                "SELECT COUNT(*) AS cnt FROM operator_operations WHERE phase IN ('ACCEPTED', 'RUNNING')"
            ).fetchone()["cnt"]
            if (
                active_inc is not None
                or active_lease is not None
                or int(in_flight) > 0
                or int(pending_route) > 0
                or int(pending_receipts) > 0
                or int(pending_op_ops) > 0
            ):
                raise InvalidStateError("cannot reset while incident, lease, or operation is active")

            new_gen = expected_generation + 1
            self.conn.execute(
                """
                UPDATE control_state
                SET state = 'RUNNING', generation = ?, requested_at = NULL, ack_at = NULL,
                    reason = ?, reconciled = 1, updated_at = ?
                WHERE id = 1 AND generation = ?
                """,
                (new_gen, reason, stamp, expected_generation),
            )
            self.conn.execute(
                "UPDATE monitor_episodes SET failure_streak = 0, healthy_streak = 0, updated_at = ?",
                (stamp,),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                generation=new_gen,
                event_type="RESET",
                actor="operator",
                summary=reason,
                sanitized_details={"control_state": "RUNNING"},
            )
            return self._control_snapshot_in_tx()

    def rearm_episode(
        self,
        *,
        target_id: Target,
        expected_generation: int,
        expected_episode_id: str,
        new_episode_id: str | None = None,
        now: str | None = None,
    ) -> tuple[ControlSnapshot, str]:
        """Clear terminal outage suppression and start a fresh episode under broker gate."""
        stamp = now or utc_now()
        next_ep = new_episode_id or str(uuid4())
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            if int(ctrl["generation"]) != expected_generation:
                raise StaleGenerationError("rearm generation mismatch")
            if ctrl["state"] != "RUNNING" or not bool(ctrl["reconciled"]):
                raise InvalidStateError("rearm requires reconciled RUNNING state")
            active_inc = self.conn.execute(
                "SELECT id FROM incidents WHERE terminal_at IS NULL"
            ).fetchone()
            active_lease = self.conn.execute("SELECT lease_id FROM leases").fetchone()
            if active_inc is not None or active_lease is not None:
                raise InvalidStateError("cannot rearm while incident or lease exists")

            ep = self.conn.execute(
                "SELECT * FROM monitor_episodes WHERE target_id = ?", (target_id,)
            ).fetchone()
            if ep is None:
                raise NotFoundError(f"episode missing for {target_id}")
            if ep["episode_id"] != expected_episode_id:
                raise ConflictError("expected_episode_id mismatch")
            if not bool(ep["suppressed"]):
                raise InvalidStateError("episode is not suppressed")

            self.conn.execute(
                """
                UPDATE monitor_episodes
                SET episode_id = ?, failure_streak = 0, healthy_streak = 0,
                    suppressed = 0, active_incident_id = NULL, updated_at = ?
                WHERE target_id = ? AND episode_id = ?
                """,
                (next_ep, stamp, target_id, expected_episode_id),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                generation=expected_generation,
                event_type="REARM",
                actor="broker",
                summary="terminal outage suppression cleared for fresh episode",
                sanitized_details={"episode_id": next_ep},
            )
            return self._control_snapshot_in_tx(target_id), next_ep

    def acquire_lease(
        self,
        *,
        incident_id: str,
        target_id: Target,
        generation: int,
        expires_at: str,
        safety_deadline_at: str | None = None,
        lease_id: str | None = None,
        now: str | None = None,
    ) -> Lease:
        """Acquire exclusive target lease for a nonterminal incident."""
        stamp = now or utc_now()
        lid = lease_id or str(uuid4())
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None or ctrl["state"] != "RUNNING" or not bool(ctrl["reconciled"]):
                raise InvalidStateError("lease acquisition requires reconciled RUNNING control state")
            if int(ctrl["generation"]) != generation:
                raise StaleGenerationError("lease acquisition generation mismatch")

            inc_row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if inc_row is None:
                raise NotFoundError(f"incident not found: {incident_id}")
            incident = hydrate_incident(inc_row)
            if incident.terminal_at is not None or incident.target_id != target_id:
                raise InvalidStateError("lease requires nonterminal matching incident")
            if incident.generation != generation:
                raise StaleGenerationError("incident generation mismatch")

            existing = self.conn.execute(
                "SELECT * FROM leases WHERE target_id = ?", (target_id,)
            ).fetchone()
            if existing is not None:
                raise ConflictError("target lease already held")

            self.conn.execute(
                """
                INSERT INTO leases (
                    target_id, lease_id, incident_id, generation, expires_at, acquired_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (target_id, lid, incident_id, generation, expires_at, stamp, stamp),
            )
            self.conn.execute(
                "UPDATE incidents SET lease_id = ?, updated_at = ? WHERE id = ?",
                (lid, stamp, incident_id),
            )
            counters_exists = self.conn.execute(
                "SELECT 1 FROM broker_counters WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if counters_exists is None:
                self.conn.execute(
                    """
                    INSERT INTO broker_counters (
                        incident_id, normal_ops, safety_ops, in_flight_count,
                        deadline_at, safety_deadline_at
                    ) VALUES (?, 0, 0, 0, ?, ?)
                    """,
                    (incident_id, incident.deadline_at, safety_deadline_at or incident.deadline_at),
                )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=incident_id,
                generation=generation,
                event_type="LEASE_ACQUIRED",
                actor="broker",
                summary="target lease acquired",
                sanitized_details={"lease_id": lid},
            )
            return Lease(
                lease_id=lid,
                incident_id=incident_id,
                target_id=target_id,
                generation=generation,
                expires_at=expires_at,
            )

    def heartbeat_lease(
        self,
        *,
        incident_id: str,
        lease_id: str,
        generation: int,
        new_expires_at: str,
        now: str | None = None,
    ) -> str:
        """Renew an unexpired active lease."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT generation FROM control_state WHERE id = 1").fetchone()
            if ctrl is None or int(ctrl["generation"]) != generation:
                raise StaleGenerationError("heartbeat generation mismatch")
            row = self.conn.execute(
                "SELECT * FROM leases WHERE incident_id = ? AND lease_id = ? AND generation = ?",
                (incident_id, lease_id, generation),
            ).fetchone()
            if row is None:
                raise LeaseLostError("active lease not found")
            if parse_utc_ms(stamp) >= parse_utc_ms(row["expires_at"]):
                raise LeaseLostError("cannot renew expired lease")
            self.conn.execute(
                "UPDATE leases SET expires_at = ?, updated_at = ? WHERE lease_id = ?",
                (new_expires_at, stamp, lease_id),
            )
            return new_expires_at

    def release_lease(
        self,
        *,
        incident_id: str,
        lease_id: str,
        generation: int,
        now: str | None = None,
    ) -> None:
        """Release lease or consult durable release proof on retry without affecting successors."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            counters = self.conn.execute(
                "SELECT in_flight_count FROM broker_counters WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if counters is not None and int(counters["in_flight_count"]) > 0:
                raise InvalidStateError("cannot release lease while broker operations are in flight")

            row = self.conn.execute(
                "SELECT * FROM leases WHERE incident_id = ? AND lease_id = ? AND generation = ?",
                (incident_id, lease_id, generation),
            ).fetchone()
            if row is not None:
                self.conn.execute("DELETE FROM leases WHERE lease_id = ?", (lease_id,))
                self.conn.execute(
                    "UPDATE incidents SET lease_id = NULL, updated_at = ? WHERE id = ? AND lease_id = ?",
                    (stamp, incident_id, lease_id),
                )
                append_audit_event(
                    self.conn,
                    timestamp=stamp,
                    incident_id=incident_id,
                    generation=generation,
                    event_type="LEASE_RELEASED",
                    actor="broker",
                    summary="target lease released",
                    sanitized_details={"lease_id": lease_id},
                )
                return

            proof = self.conn.execute(
                """
                SELECT sequence FROM audit_events
                WHERE incident_id = ? AND generation = ? AND event_type = 'LEASE_RELEASED'
                  AND json_extract(sanitized_details_json, '$.lease_id') = ?
                LIMIT 1
                """,
                (incident_id, generation, lease_id),
            ).fetchone()
            if proof is not None:
                return
            raise LeaseLostError("lease missing without matching release proof")

    def _validate_decision_binding_in_tx(
        self,
        envelope: ActionEnvelope,
        current_route: RouteRef,
        *,
        require_current_route_evidence: bool,
    ) -> list[str]:
        if envelope.decision_id is None:
            raise InvalidStateError(f"{envelope.operation.name} requires a bound decision_id")
        dec_row = self.conn.execute(
            "SELECT * FROM decisions WHERE decision_id = ? AND incident_id = ?",
            (envelope.decision_id, envelope.incident_id),
        ).fetchone()
        if dec_row is None:
            raise InvalidStateError("bound decision record missing for incident")
        model_action = _MODEL_ACTION_ADAPTER.validate_json(dec_row["action_json"])
        if not _model_action_matches_operation(model_action, envelope.operation):
            raise InvalidStateError("envelope operation does not match bound decision action")
        evidence_ids = json.loads(dec_row["evidence_ids_json"])
        if not isinstance(evidence_ids, list) or not evidence_ids:
            raise InvalidStateError("bound decision must cite incident evidence")
        placeholders = ",".join("?" for _ in evidence_ids)
        ev_rows = self.conn.execute(
            f"SELECT id, route_json FROM evidence WHERE incident_id = ? AND id IN ({placeholders})",
            (envelope.incident_id, *evidence_ids),
        ).fetchall()
        if len(ev_rows) != len(set(evidence_ids)):
            raise InvalidStateError("bound decision references missing or foreign evidence")
        if require_current_route_evidence:
            has_current_route = any(
                row["route_json"] is not None
                and RouteRef.from_wire(row["route_json"].encode("utf-8")) == current_route
                for row in ev_rows
            )
            if not has_current_route:
                raise InvalidStateError("mutation decision lacks evidence for current active route")
        return [str(eid) for eid in evidence_ids]

    def _validate_operation_admission_in_tx(
        self,
        envelope: ActionEnvelope,
        *,
        action_row: sqlite3.Row,
        ctrl: sqlite3.Row,
        incident: Incident,
        current_route: RouteRef,
        safety: bool,
        now_ms: int,
        expected_suite_sha256: str | None,
    ) -> None:
        op = envelope.operation.name
        args = envelope.operation.arguments

        if op.startswith("inspect_"):
            if incident.state != "INVESTIGATING":
                raise InvalidStateError(f"{op} requires incident state INVESTIGATING")
            if envelope.decision_id is not None:
                self._validate_decision_binding_in_tx(
                    envelope, current_route, require_current_route_evidence=False
                )
                return
            if op not in CONTROLLER_INITIAL_DIAGNOSTICS:
                raise InvalidStateError(f"{op} requires a bound decision_id")
            if incident.lease_id != envelope.lease_id:
                raise LeaseLostError("controller diagnostic requires the incident's current lease")
            if action_row["decision_id"] is not None:
                raise IntentConflictError("persisted action intent carries unexpected decision_id")
            if incident.controller_op_count < 1 or incident.controller_op_count > 20:
                raise BudgetExceededError(
                    "autonomous controller diagnostics require 1 <= controller_op_count <= 20"
                )
            # record_action_intent commits this event, the action, and its charge together.
            charged_intent = self.conn.execute(
                """
                SELECT 1 FROM audit_events
                WHERE action_id = ? AND incident_id = ? AND generation = ?
                  AND actor = 'controller' AND event_type = 'ACTION_INTENT'
                LIMIT 1
                """,
                (envelope.action_id, incident.id, envelope.generation),
            ).fetchone()
            if charged_intent is None:
                raise BudgetExceededError("controller diagnostic lacks a durable action charge")
            if (
                action_row["phase"] != "INTENT_RECORDED"
                or action_row["intended_effect"] != "none"
                or action_row["envelope_json"] != envelope.wire_bytes().decode("utf-8")
            ):
                raise IntentConflictError("persisted controller diagnostic does not match intent")
            return

        if op == "create_candidate":
            if incident.state != "EXECUTING" or incident.recovery_mode == "rollback":
                raise InvalidStateError("create_candidate requires EXECUTING without rollback mode")
            if incident.candidate_id is not None:
                raise InvalidStateError("incident already references an active candidate")
            active_cand = self.conn.execute(
                "SELECT candidate_id FROM candidates WHERE incident_id = ? AND lifecycle_state = 'ACTIVE'",
                (incident.id,),
            ).fetchone()
            if active_cand is not None:
                raise InvalidStateError("active candidate already exists for incident")
            admitted_attempts = self.conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM broker_receipts br
                JOIN actions a ON a.action_id = br.action_id
                WHERE br.incident_id = ? AND a.operation IN ('create_candidate', 'restart_dependency')
                """,
                (incident.id,),
            ).fetchone()["cnt"]
            if incident.attempt_count < 1 or incident.attempt_count > 3 or int(admitted_attempts) >= 3:
                raise BudgetExceededError("attempt_count budget exhausted or uncharged")
            evidence_ids = self._validate_decision_binding_in_tx(
                envelope, current_route, require_current_route_evidence=True
            )
            prior_promos = self.conn.execute(
                """
                SELECT action_id, outcome_effect, updated_at
                FROM route_journal
                WHERE incident_id = ? AND operation = 'promote_candidate'
                ORDER BY rowid DESC
                """,
                (incident.id,),
            ).fetchall()
            if prior_promos:
                if any(row["outcome_effect"] != "none" for row in prior_promos):
                    raise InvalidStateError(
                        "ADR 0007 forbids new candidate after applied/unknown/pending promotion"
                    )
                discarded = self.conn.execute(
                    "SELECT 1 FROM candidates WHERE incident_id = ? AND lifecycle_state = 'DISCARDED' LIMIT 1",
                    (incident.id,),
                ).fetchone()
                if discarded is None:
                    raise InvalidStateError("ADR 0007 requires confirmed candidate discard before replacement")
                latest_promo = prior_promos[0]
                promo_seq_row = self.conn.execute(
                    "SELECT MAX(sequence) AS seq FROM audit_events WHERE incident_id = ? AND action_id = ?",
                    (incident.id, latest_promo["action_id"]),
                ).fetchone()
                promo_seq = int(promo_seq_row["seq"]) if promo_seq_row and promo_seq_row["seq"] is not None else 0
                ev_added = self.conn.execute(
                    """
                    SELECT sequence, evidence_ids_json
                    FROM audit_events
                    WHERE incident_id = ? AND event_type = 'EVIDENCE_ADDED' AND sequence > ?
                    """,
                    (incident.id, promo_seq),
                ).fetchall()
                fresh_ids: set[str] = set()
                for ev_row in ev_added:
                    fresh_ids.update(json.loads(ev_row["evidence_ids_json"]))
                if not any(eid in fresh_ids for eid in evidence_ids):
                    raise InvalidStateError("ADR 0007 requires fresh progress evidence after failed promotion")
            return

        if op == "verify_candidate":
            if incident.state != "VERIFYING_CANDIDATE":
                raise InvalidStateError("verify_candidate requires VERIFYING_CANDIDATE state")
            cand_row = self.conn.execute(
                """
                SELECT record_json FROM candidates
                WHERE candidate_id = ? AND incident_id = ? AND lifecycle_state = 'ACTIVE'
                """,
                (args.candidate_id, incident.id),
            ).fetchone()
            if cand_row is None or incident.candidate_id != args.candidate_id:
                raise InvalidStateError("requested candidate is not the incident's active candidate")
            cand = CandidateRef.from_wire(cand_row["record_json"].encode("utf-8"))
            if cand.slot == current_route.slot or cand.base_route != current_route:
                raise RouteConflictError("candidate slot or base_route conflicts with active route")
            if cand.created_generation != envelope.generation:
                raise StaleGenerationError("candidate created under stale generation")
            return

        if op == "discard_candidate":
            if not safety:
                if incident.state not in ("VERIFYING_CANDIDATE", "INVESTIGATING", "PLANNING", "PROMOTING"):
                    raise InvalidStateError(f"discard_candidate forbidden in state {incident.state}")
                if incident.state == "PROMOTING":
                    bad_promo = self.conn.execute(
                        """
                        SELECT 1 FROM route_journal
                        WHERE incident_id = ? AND operation = 'promote_candidate' AND outcome_effect != 'none'
                        LIMIT 1
                        """,
                        (incident.id,),
                    ).fetchone()
                    if bad_promo is not None:
                        raise InvalidStateError("cannot discard candidate after applied/unknown promotion")
            cand_row = self.conn.execute(
                """
                SELECT record_json FROM candidates
                WHERE candidate_id = ? AND incident_id = ? AND lifecycle_state = 'ACTIVE'
                """,
                (args.candidate_id, incident.id),
            ).fetchone()
            if cand_row is None:
                raise InvalidStateError("active candidate not found for discard")
            cand = CandidateRef.from_wire(cand_row["record_json"].encode("utf-8"))
            if cand.slot == current_route.slot:
                raise RouteConflictError("cannot discard active route slot")
            return

        if op == "promote_candidate":
            if incident.state != "PROMOTING" or incident.recovery_mode == "rollback":
                raise InvalidStateError("promote_candidate requires PROMOTING without rollback mode")
            cand_row = self.conn.execute(
                """
                SELECT record_json FROM candidates
                WHERE candidate_id = ? AND incident_id = ? AND lifecycle_state = 'ACTIVE'
                """,
                (args.candidate_id, incident.id),
            ).fetchone()
            if cand_row is None or incident.candidate_id != args.candidate_id:
                raise InvalidStateError("requested candidate is not active")
            cand = CandidateRef.from_wire(cand_row["record_json"].encode("utf-8"))
            if cand.slot == current_route.slot or cand.base_route != current_route:
                raise RouteConflictError("candidate slot/base_route conflicts with current route")
            v_row = self.conn.execute(
                """
                SELECT vr.record_json, br.phase, br.status, br.effect
                FROM verification_receipts vr
                JOIN broker_receipts br ON br.action_id = vr.action_id
                WHERE vr.verification_id = ?
                """,
                (args.verification_id,),
            ).fetchone()
            if v_row is None:
                raise StaleReceiptError("candidate verification receipt not found")
            if v_row["phase"] != "FINISHED" or v_row["status"] != "OK" or v_row["effect"] != "none":
                raise StaleReceiptError("candidate verification parent action is not FINISHED OK/none")
            ver = VerificationReceipt.from_wire(v_row["record_json"].encode("utf-8"))
            age_ms = now_ms - parse_utc_ms(ver.completed_at)
            if (
                not ver.passed
                or ver.subject != "candidate"
                or ver.candidate_id != cand.candidate_id
                or ver.incident_id != incident.id
                or ver.generation != envelope.generation
                or ver.revision_id != cand.artifact.revision_id
                or ver.slot_epoch != cand.slot_epoch
                or (expected_suite_sha256 is not None and ver.suite_sha256 != expected_suite_sha256)
                or age_ms < 0
                or age_ms > 60_000
            ):
                raise StaleReceiptError("candidate verification receipt failed, stale, or mismatched")
            return

        if op == "verify_active":
            if incident.state != "VERIFYING_ACTIVE":
                raise InvalidStateError("verify_active requires VERIFYING_ACTIVE state")
            return

        if op == "rollback_slot":
            if ctrl["state"] != "RUNNING":
                raise InvalidStateError("rollback_slot forbidden unless control state RUNNING")
            if incident.state != "ROLLING_BACK" or incident.recovery_mode != "candidate":
                raise InvalidStateError("rollback_slot requires ROLLING_BACK in candidate mode")
            prior_rb = self.conn.execute(
                """
                SELECT 1 FROM route_journal
                WHERE incident_id = ? AND operation = 'rollback_slot' AND outcome_effect != 'none'
                LIMIT 1
                """,
                (incident.id,),
            ).fetchone()
            if prior_rb is not None:
                raise InvalidStateError("second rollback forbidden")
            rj = self.conn.execute(
                """
                SELECT rj.before_route_json, rj.after_route_json, br.phase, br.status
                FROM route_journal rj
                JOIN broker_receipts br ON br.action_id = rj.action_id
                WHERE rj.action_id = ? AND rj.incident_id = ?
                  AND rj.operation = 'promote_candidate' AND rj.outcome_effect = 'applied'
                """,
                (args.promotion_action_id, incident.id),
            ).fetchone()
            if rj is None or rj["after_route_json"] is None:
                raise InvalidStateError("applied promotion journal entry not found")
            prev_route = RouteRef.from_wire(rj["before_route_json"].encode("utf-8"))
            after_route = RouteRef.from_wire(rj["after_route_json"].encode("utf-8"))
            if after_route != current_route or prev_route.slot == current_route.slot:
                raise RouteConflictError("rollback base or active route mismatch")
            failed_active_ver = self.conn.execute(
                """
                SELECT vr.verification_id
                FROM verification_receipts vr
                JOIN broker_receipts br ON br.action_id = vr.action_id
                WHERE vr.incident_id = ? AND vr.subject = 'active' AND vr.passed = 0
                  AND vr.generation = ? AND vr.route_epoch = ? AND vr.route_json = ?
                  AND br.phase = 'FINISHED'
                LIMIT 1
                """,
                (
                    incident.id,
                    envelope.generation,
                    current_route.route_epoch,
                    current_route.wire_bytes().decode("utf-8"),
                ),
            ).fetchone()
            post_promo_failed = rj["phase"] == "FINISHED" and rj["status"] == "FAILED"
            if failed_active_ver is None and not post_promo_failed:
                raise InvalidStateError(
                    "rollback_slot requires persisted failed active verification or post-promotion validation failure"
                )
            return

        if op == "restart_dependency":
            if incident.state != "EXECUTING" or incident.recovery_mode == "rollback":
                raise InvalidStateError("restart_dependency requires EXECUTING without rollback mode")
            admitted_attempts = self.conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM broker_receipts br
                JOIN actions a ON a.action_id = br.action_id
                WHERE br.incident_id = ? AND a.operation IN ('create_candidate', 'restart_dependency')
                """,
                (incident.id,),
            ).fetchone()["cnt"]
            if incident.attempt_count < 1 or incident.attempt_count > 3 or int(admitted_attempts) >= 3:
                raise BudgetExceededError("attempt_count budget exhausted or uncharged")
            self._validate_decision_binding_in_tx(
                envelope, current_route, require_current_route_evidence=True
            )
            dep_ev = self.conn.execute(
                """
                SELECT route_json FROM evidence
                WHERE incident_id = ? AND kind = 'dependency_probe'
                  AND source_id IN ('broker', 'gateway', 'monitor')
                """,
                (incident.id,),
            ).fetchall()
            ev_down = any(
                row["route_json"] is not None
                and RouteRef.from_wire(row["route_json"].encode("utf-8")) == current_route
                for row in dep_ev
            )
            dep_receipt_rows = self.conn.execute(
                """
                SELECT br.result_json
                FROM broker_receipts br
                JOIN actions a ON a.action_id = br.action_id
                WHERE br.incident_id = ? AND a.operation = 'inspect_dependency'
                  AND br.phase = 'FINISHED' AND br.status = 'OK'
                """,
                (incident.id,),
            ).fetchall()
            receipt_down = False
            for rrow in dep_receipt_rows:
                if rrow["result_json"] is None:
                    continue
                res_obj = json.loads(rrow["result_json"])
                obs = res_obj.get("observed_route")
                summary = str(res_obj.get("result_summary", ""))
                if (
                    obs is not None
                    and RouteRef.model_validate(obs) == current_route
                    and ("running=False" in summary or "gateway_ready=False" in summary)
                ):
                    receipt_down = True
                    break
            if not ev_down and not receipt_down:
                raise InvalidStateError(
                    "restart_dependency requires persisted independent probe confirming dependency down"
                )
            return

        if op == "reconcile":
            return

        if op == "finalize_resolution":
            if ctrl["state"] != "RUNNING" or incident.state != "VERIFYING_ACTIVE":
                raise InvalidStateError("finalize_resolution requires RUNNING and VERIFYING_ACTIVE")
            if incident.version != args.expected_incident_version:
                raise ConflictError("incident version CAS mismatch on finalize_resolution")
            if incident.recovery_mode is None or RESOLUTION_OUTCOMES[incident.recovery_mode] != args.outcome:
                raise ConflictError("outcome does not match incident recovery_mode")
            v_row = self.conn.execute(
                """
                SELECT vr.record_json, br.phase, br.status, br.effect
                FROM verification_receipts vr
                JOIN broker_receipts br ON br.action_id = vr.action_id
                WHERE vr.verification_id = ?
                """,
                (args.verification_id,),
            ).fetchone()
            if v_row is None:
                raise StaleReceiptError("active verification receipt not found")
            if v_row["phase"] != "FINISHED" or v_row["status"] != "OK" or v_row["effect"] != "none":
                raise StaleReceiptError("parent verifier action is not FINISHED OK/none")
            ver = VerificationReceipt.from_wire(v_row["record_json"].encode("utf-8"))
            age_ms = now_ms - parse_utc_ms(ver.completed_at)
            if (
                not ver.passed
                or ver.subject != "active"
                or ver.incident_id != incident.id
                or ver.generation != envelope.generation
                or ver.route != current_route
                or ver.route_epoch != current_route.route_epoch
                or (expected_suite_sha256 is not None and ver.suite_sha256 != expected_suite_sha256)
                or age_ms < 0
                or age_ms > 60_000
            ):
                raise StaleReceiptError("active verification receipt failed, stale, or route/epoch mismatched")
            return

    def admit_action(
        self,
        envelope: ActionEnvelope,
        *,
        safety: bool = False,
        expected_suite_sha256: str | None = None,
        now: str | None = None,
    ) -> tuple[Acceptance | Receipt, bool]:
        """Admit a typed ActionEnvelope under broker lease, generation, route, and budget gates."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            action_row = self.conn.execute(
                "SELECT * FROM actions WHERE action_id = ?", (envelope.action_id,)
            ).fetchone()
            if action_row is None:
                raise NotFoundError(f"controller intent not recorded for action: {envelope.action_id}")
            if action_row["intent_sha256"] != envelope.intent_sha256:
                raise IntentConflictError("action_id digest disagrees with persisted intent")
            if (
                action_row["incident_id"] != envelope.incident_id
                or action_row["operation"] != envelope.operation.name
            ):
                raise IntentConflictError("action_id binding disagrees with persisted intent")

            receipt_row = self.conn.execute(
                "SELECT * FROM broker_receipts WHERE action_id = ?", (envelope.action_id,)
            ).fetchone()
            if receipt_row is not None:
                if receipt_row["envelope_sha256"] != envelope.intent_sha256:
                    raise IntentConflictError("duplicate action_id with conflicting digest")
                phase = receipt_row["phase"]
                if phase in ("ACCEPTED", "RUNNING"):
                    return Acceptance(
                        action_id=envelope.action_id, phase=phase, receipt_available=False
                    ), True
                return self._hydrate_receipt_row(receipt_row), True

            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            if int(ctrl["generation"]) != envelope.generation:
                raise StaleGenerationError("envelope generation mismatch")
            if safety:
                if ctrl["state"] not in ("RUNNING", "STOPPING"):
                    raise InvalidStateError(f"cannot admit safety action in control state {ctrl['state']}")
                if envelope.operation.name not in _SAFETY_ALLOWED_OPS:
                    raise InvalidStateError(f"{envelope.operation.name} is not permitted under safety reserve")
            elif ctrl["state"] != "RUNNING" or not bool(ctrl["reconciled"]):
                raise InvalidStateError(
                    f"cannot admit normal action in control state {ctrl['state']} (reconciled={ctrl['reconciled']})"
                )

            lease = self.conn.execute(
                "SELECT * FROM leases WHERE incident_id = ? AND lease_id = ? AND generation = ?",
                (envelope.incident_id, envelope.lease_id, envelope.generation),
            ).fetchone()
            if lease is None or parse_utc_ms(stamp) >= parse_utc_ms(lease["expires_at"]):
                raise LeaseLostError("valid active lease required for action admission")

            inc_row = self.conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (envelope.incident_id,)
            ).fetchone()
            if inc_row is None:
                raise NotFoundError(f"incident not found: {envelope.incident_id}")
            incident = hydrate_incident(inc_row)
            if incident.terminal_at is not None:
                raise InvalidStateError("incident is already terminal")
            if incident.target_id != envelope.target_id:
                raise InvalidStateError("envelope target_id disagrees with incident")
            if incident.generation != envelope.generation:
                raise StaleGenerationError("envelope generation disagrees with incident")
            if safety and envelope.operation.name == "verify_active" and incident.recovery_mode != "rollback":
                raise InvalidStateError("safety verify_active allowed only in rollback recovery_mode")

            route_row = self.conn.execute(
                "SELECT route_json, pending_operation FROM route_state WHERE target_id = ?",
                (envelope.target_id,),
            ).fetchone()
            if route_row is None:
                raise RouteConflictError("route_state missing")
            if bool(route_row["pending_operation"]) and envelope.operation.name != "reconcile":
                raise RouteConflictError("pending route operation blocks admission")
            current_route = RouteRef.from_wire(route_row["route_json"].encode("utf-8"))
            if envelope.expected_route != current_route and envelope.operation.name != "reconcile":
                raise RouteConflictError("expected_route does not match authoritative route_state")

            counters = self.conn.execute(
                "SELECT * FROM broker_counters WHERE incident_id = ?", (envelope.incident_id,)
            ).fetchone()
            if counters is None:
                raise InvalidStateError("broker_counters missing")
            if int(counters["in_flight_count"]) > 0 and envelope.operation.name != "reconcile":
                raise InvalidStateError("another broker operation is currently in flight")

            now_ms = parse_utc_ms(stamp)
            deadline_ms = min(parse_utc_ms(counters["deadline_at"]), parse_utc_ms(envelope.deadline_at))
            safety_deadline_ms = parse_utc_ms(counters["safety_deadline_at"])
            normal_ops = int(counters["normal_ops"])
            safety_ops = int(counters["safety_ops"])

            if envelope.operation.name == "promote_candidate":
                if normal_ops + _PROMOTE_RESERVE_OPS > 20 or (deadline_ms - now_ms) < _PROMOTE_RESERVE_MS:
                    raise BudgetExceededError("insufficient normal operation or time reserve for promotion")

            if envelope.operation.name not in _BROKER_EXEMPT_OPS:
                if safety:
                    if safety_ops >= 6 or now_ms >= safety_deadline_ms:
                        raise BudgetExceededError("safety reserve exhausted")
                    safety_ops += 1
                else:
                    if normal_ops >= 20:
                        raise BudgetExceededError("normal_ops limit (20) reached")
                    if now_ms >= deadline_ms:
                        raise DeadlineError("normal incident deadline exceeded")
                    normal_ops += 1

            self._validate_operation_admission_in_tx(
                envelope,
                action_row=action_row,
                ctrl=ctrl,
                incident=incident,
                current_route=current_route,
                safety=safety,
                now_ms=now_ms,
                expected_suite_sha256=expected_suite_sha256,
            )

            self.conn.execute(
                """
                UPDATE broker_counters
                SET normal_ops = ?, safety_ops = ?, in_flight_count = in_flight_count + 1
                WHERE incident_id = ?
                """,
                (normal_ops, safety_ops, envelope.incident_id),
            )
            self.conn.execute(
                "UPDATE actions SET phase = 'ACCEPTED', updated_at = ? WHERE action_id = ?",
                (stamp, envelope.action_id),
            )
            self.conn.execute(
                """
                INSERT INTO broker_receipts (
                    action_id, incident_id, envelope_sha256, phase, recorded_at
                ) VALUES (?, ?, ?, 'ACCEPTED', ?)
                """,
                (envelope.action_id, envelope.incident_id, envelope.intent_sha256, stamp),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=envelope.incident_id,
                action_id=envelope.action_id,
                generation=envelope.generation,
                event_type="ACTION_ACCEPTED",
                actor="broker",
                summary=f"action admitted ({envelope.operation.name})",
                sanitized_details={"phase": "ACCEPTED"},
            )
            return Acceptance(action_id=envelope.action_id, phase="ACCEPTED", receipt_available=False), False

    def mark_action_running(
        self, action_id: str, *, started_at: str | None = None
    ) -> Acceptance:
        """Transition ACCEPTED -> RUNNING before external sub-operation."""
        stamp = started_at or utc_now()
        with write_tx(self.conn):
            row = self.conn.execute(
                "SELECT * FROM broker_receipts WHERE action_id = ?", (action_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"broker receipt not found: {action_id}")
            if not can_transition_action(row["phase"], "RUNNING", actor="broker"):
                raise InvalidStateError(f"cannot transition action {row['phase']} -> RUNNING")
            act = self.conn.execute(
                "SELECT incident_id FROM actions WHERE action_id = ?", (action_id,)
            ).fetchone()
            inc = self.conn.execute(
                "SELECT generation FROM incidents WHERE id = ?", (act["incident_id"],)
            ).fetchone()
            self.conn.execute(
                "UPDATE broker_receipts SET phase = 'RUNNING', started_at = ? WHERE action_id = ?",
                (stamp, action_id),
            )
            self.conn.execute(
                "UPDATE actions SET phase = 'RUNNING', updated_at = ? WHERE action_id = ?",
                (stamp, action_id),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=act["incident_id"],
                action_id=action_id,
                generation=int(inc["generation"]),
                event_type="ACTION_STARTED",
                actor="broker",
                summary="action execution started",
                sanitized_details={"phase": "RUNNING"},
            )
            return Acceptance(action_id=action_id, phase="RUNNING", receipt_available=False)

    def record_action_result(
        self,
        receipt: Receipt,
        intent: ActionEnvelope,
        *,
        now: str | None = None,
    ) -> Receipt:
        """Persist terminal action receipt and optional validated VerificationReceipt."""
        if receipt.action_id != intent.action_id:
            raise StaleReceiptError("receipt action_id does not match intent")
        if receipt.phase in ("ACCEPTED", "RUNNING"):
            raise InvalidStateError("record_action_result requires terminal action phase")
        if receipt.verification is not None and not receipt.matches_verification_intent(intent):
            raise StaleReceiptError("verification receipt fails phase/effect/intent binding")
        if (
            intent.operation.name in ("verify_active", "verify_candidate")
            and receipt.phase == "FINISHED"
            and receipt.result is not None
            and receipt.result.status == "OK"
            and not receipt.has_passing_verification(intent)
        ):
            raise StaleReceiptError("successful verifier action requires passing VerificationReceipt")

        stamp = now or (receipt.result.completed_at if receipt.result else utc_now())
        with write_tx(self.conn):
            br_row = self.conn.execute(
                "SELECT * FROM broker_receipts WHERE action_id = ?", (receipt.action_id,)
            ).fetchone()
            if br_row is None:
                raise NotFoundError(f"broker admission missing for action: {receipt.action_id}")
            if br_row["envelope_sha256"] != intent.intent_sha256:
                raise IntentConflictError("intent digest mismatch on receipt persistence")
            if not can_transition_action(br_row["phase"], receipt.phase, actor="broker"):
                raise InvalidStateError(f"illegal action transition {br_row['phase']} -> {receipt.phase}")

            if receipt.result is not None and receipt.result.candidate is not None:
                self._upsert_candidate_on_result(
                    receipt.result.candidate, intent.operation.name, receipt.result.status
                )
            if (
                intent.operation.name == "discard_candidate"
                and receipt.phase == "FINISHED"
                and receipt.result is not None
                and receipt.result.status == "OK"
            ):
                self.conn.execute(
                    """
                    UPDATE candidates
                    SET lifecycle_state = 'DISCARDED', discarded_at = ?
                    WHERE candidate_id = ? AND incident_id = ? AND lifecycle_state = 'ACTIVE'
                    """,
                    (stamp, intent.operation.arguments.candidate_id, intent.incident_id),
                )

            ver_id: str | None = None
            if receipt.verification is not None:
                v = receipt.verification
                ver_id = v.verification_id
                self.conn.execute(
                    """
                    INSERT INTO verification_receipts (
                        verification_id, action_id, incident_id, subject, candidate_id,
                        route_json, revision_id, slot_epoch, route_epoch, generation,
                        suite_sha256, assertions_json, process_exit_code, stability_samples,
                        started_at, completed_at, duration_ms, passed, error_code,
                        artifact_ref, record_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        v.verification_id,
                        v.action_id,
                        v.incident_id,
                        v.subject,
                        v.candidate_id,
                        v.route.wire_bytes().decode("utf-8") if v.route is not None else None,
                        v.revision_id,
                        v.slot_epoch,
                        v.route_epoch,
                        v.generation,
                        v.suite_sha256,
                        json.dumps([a.model_dump(mode="json") for a in v.assertions]),
                        v.process_exit_code,
                        v.stability_samples,
                        v.started_at,
                        v.completed_at,
                        v.duration_ms,
                        int(v.passed),
                        v.error_code,
                        v.artifact_ref,
                        v.wire_bytes().decode("utf-8"),
                    ),
                )

            res = receipt.result
            res_json = res.wire_bytes().decode("utf-8") if res is not None else None
            self.conn.execute(
                """
                UPDATE broker_receipts
                SET phase = ?, status = ?, effect = ?, result_json = ?,
                    verification_id = ?, started_at = COALESCE(started_at, ?),
                    completed_at = ?, recorded_at = ?
                WHERE action_id = ?
                """,
                (
                    receipt.phase,
                    res.status if res is not None else None,
                    res.effect if res is not None else None,
                    res_json,
                    ver_id,
                    res.started_at if res is not None else None,
                    res.completed_at if res is not None else stamp,
                    stamp,
                    receipt.action_id,
                ),
            )
            self.conn.execute(
                """
                UPDATE actions
                SET phase = ?, result_json = ?, receipt_id = ?, updated_at = ?
                WHERE action_id = ?
                """,
                (
                    receipt.phase,
                    res_json,
                    res.receipt_id if res is not None else None,
                    stamp,
                    receipt.action_id,
                ),
            )
            self.conn.execute(
                """
                UPDATE broker_counters
                SET in_flight_count = MAX(0, in_flight_count - 1)
                WHERE incident_id = ?
                """,
                (intent.incident_id,),
            )

            details: dict[str, object] = {"phase": receipt.phase}
            if res is not None:
                details["effect"] = res.effect
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=intent.incident_id,
                action_id=receipt.action_id,
                generation=intent.generation,
                event_type="ACTION_FINISHED",
                actor="broker",
                summary=f"action ended ({receipt.phase})",
                error_code=res.error_code if res is not None else None,
                duration_ms=res.duration_ms if res is not None else None,
                sanitized_details=details,
            )
            if receipt.verification is not None:
                append_audit_event(
                    self.conn,
                    timestamp=receipt.verification.completed_at,
                    incident_id=intent.incident_id,
                    action_id=receipt.action_id,
                    generation=intent.generation,
                    event_type="VERIFICATION_FINISHED",
                    actor="verifier",
                    summary=f"verification completed (passed={receipt.verification.passed})",
                    error_code=receipt.verification.error_code,
                    duration_ms=receipt.verification.duration_ms,
                    sanitized_details={
                        "verification_id": receipt.verification.verification_id,
                        "passed": receipt.verification.passed,
                    },
                )
            return receipt

    def _upsert_candidate_on_result(
        self, candidate: CandidateRef, operation: str, status: str
    ) -> None:
        existing = self.conn.execute(
            "SELECT candidate_id FROM candidates WHERE candidate_id = ?",
            (candidate.candidate_id,),
        ).fetchone()
        if existing is None and operation == "create_candidate" and status == "OK":
            self.conn.execute(
                """
                INSERT INTO candidates (
                    candidate_id, incident_id, slot, artifact_json, revision_id,
                    slot_epoch, created_generation, base_route_json, created_at,
                    lifecycle_state, discarded_at, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', NULL, ?)
                """,
                (
                    candidate.candidate_id,
                    candidate.incident_id,
                    candidate.slot,
                    candidate.artifact.wire_bytes().decode("utf-8"),
                    candidate.artifact.revision_id,
                    candidate.slot_epoch,
                    candidate.created_generation,
                    candidate.base_route.wire_bytes().decode("utf-8"),
                    candidate.created_at,
                    candidate.wire_bytes().decode("utf-8"),
                ),
            )

    def record_action_reconciliation(
        self, reconciliation: Reconciliation
    ) -> Reconciliation:
        """Append an immutable reconciliation record for an UNKNOWN action."""
        with write_tx(self.conn):
            br_row = self.conn.execute(
                "SELECT phase, incident_id FROM broker_receipts WHERE action_id = ?",
                (reconciliation.action_id,),
            ).fetchone()
            if br_row is None:
                raise NotFoundError(f"broker receipt not found: {reconciliation.action_id}")
            if br_row["phase"] != "UNKNOWN":
                raise InvalidStateError("reconciliation allowed only for UNKNOWN actions")
            if br_row["incident_id"] != reconciliation.incident_id:
                raise ConflictError("reconciliation incident_id mismatch")

            audit_ev = append_audit_event(
                self.conn,
                timestamp=reconciliation.recorded_at,
                incident_id=reconciliation.incident_id,
                action_id=reconciliation.action_id,
                generation=reconciliation.generation,
                event_type="ACTION_RECONCILED",
                actor="broker",
                summary=f"unknown action reconciled ({reconciliation.effect})",
                sanitized_details={
                    "reconciliation_id": reconciliation.reconciliation_id,
                    "effect": reconciliation.effect,
                },
            )
            updated = Reconciliation.model_validate(
                reconciliation.model_dump(mode="json") | {"audit_sequence": audit_ev.sequence}
            )
            self.conn.execute(
                """
                INSERT INTO action_reconciliations (
                    reconciliation_id, action_id, incident_id, operation,
                    started_at, observed_at, recorded_at, route_json,
                    control_state, generation, effect, evidence_refs_json,
                    audit_sequence, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    updated.reconciliation_id,
                    updated.action_id,
                    updated.incident_id,
                    updated.operation,
                    updated.started_at,
                    updated.observed_at,
                    updated.recorded_at,
                    updated.route.wire_bytes().decode("utf-8") if updated.route is not None else None,
                    updated.control_state,
                    updated.generation,
                    updated.effect,
                    json.dumps(updated.evidence_refs),
                    updated.audit_sequence,
                    updated.wire_bytes().decode("utf-8"),
                ),
            )
            return updated

    def journal_route_change(
        self,
        *,
        action_id: str,
        incident_id: str,
        operation: str,
        before_route: RouteRef,
        now: str | None = None,
    ) -> None:
        """Journal pending route mutation before touching gateway route file."""
        if operation not in ("promote_candidate", "rollback_slot", "restart_dependency"):
            raise ValueError(f"unsupported route operation: {operation}")
        stamp = now or utc_now()
        with write_tx(self.conn):
            rs = self.conn.execute(
                "SELECT route_json, pending_operation FROM route_state WHERE target_id = ?",
                (before_route.target_id,),
            ).fetchone()
            if rs is None:
                raise RouteConflictError("route_state missing")
            if bool(rs["pending_operation"]):
                raise RouteConflictError("another route change is already pending")
            current = RouteRef.from_wire(rs["route_json"].encode("utf-8"))
            if current != before_route:
                raise RouteConflictError("route CAS mismatch against authoritative route_state")

            self.conn.execute(
                """
                INSERT INTO route_journal (
                    action_id, incident_id, operation, before_route_json,
                    outcome_effect, recorded_at, updated_at
                ) VALUES (?, ?, ?, ?, 'pending', ?, ?)
                """,
                (action_id, incident_id, operation, before_route.wire_bytes().decode("utf-8"), stamp, stamp),
            )
            self.conn.execute(
                """
                UPDATE route_state
                SET pending_operation = 1, pending_action_id = ?, updated_at = ?
                WHERE target_id = ?
                """,
                (action_id, stamp, before_route.target_id),
            )

    def complete_route_change(
        self,
        *,
        action_id: str,
        outcome_effect: str,
        after_route: RouteRef | None,
        readback_route: RouteRef | None,
        generation: int,
        candidate_id: str | None = None,
        now: str | None = None,
    ) -> RouteRef:
        """Commit route_journal and monotonically advance route_state after readback."""
        if outcome_effect not in ("applied", "none", "unknown"):
            raise ValueError(f"invalid route outcome_effect: {outcome_effect}")
        stamp = now or utc_now()
        with write_tx(self.conn):
            rj = self.conn.execute(
                "SELECT * FROM route_journal WHERE action_id = ?", (action_id,)
            ).fetchone()
            if rj is None:
                raise NotFoundError(f"route_journal missing for action: {action_id}")
            before = RouteRef.from_wire(rj["before_route_json"].encode("utf-8"))

            if outcome_effect == "applied":
                if after_route is None or readback_route is None or after_route != readback_route:
                    raise RouteConflictError("applied route change requires matching readback")
                if after_route.route_epoch <= before.route_epoch:
                    raise RouteConflictError("route_epoch must strictly increase")
                if after_route.slot_epoch < before.slot_epoch:
                    raise RouteConflictError("slot_epoch cannot decrease")
                self.conn.execute(
                    """
                    UPDATE route_state
                    SET slot = ?, revision_id = ?, slot_epoch = ?, route_epoch = ?,
                        route_json = ?, pending_operation = 0, pending_action_id = NULL, updated_at = ?
                    WHERE target_id = ? AND pending_action_id = ?
                    """,
                    (
                        after_route.slot,
                        after_route.revision_id,
                        after_route.slot_epoch,
                        after_route.route_epoch,
                        after_route.wire_bytes().decode("utf-8"),
                        stamp,
                        after_route.target_id,
                        action_id,
                    ),
                )
                self.conn.execute(
                    "UPDATE incidents SET current_route_json = ?, updated_at = ? WHERE id = ?",
                    (after_route.wire_bytes().decode("utf-8"), stamp, rj["incident_id"]),
                )
                if candidate_id is not None and rj["operation"] == "promote_candidate":
                    self.conn.execute(
                        "UPDATE candidates SET lifecycle_state = 'PROMOTED' WHERE candidate_id = ?",
                        (candidate_id,),
                    )
                event_type = "ROLLBACK_FINISHED" if rj["operation"] == "rollback_slot" else "ROUTE_CHANGED"
                append_audit_event(
                    self.conn,
                    timestamp=stamp,
                    incident_id=rj["incident_id"],
                    action_id=action_id,
                    generation=generation,
                    event_type=event_type,
                    actor="broker",
                    summary=f"{rj['operation']} route updated",
                    sanitized_details={
                        "before": before.model_dump(mode="json"),
                        "after": after_route.model_dump(mode="json"),
                    },
                )
                final_route = after_route
            else:
                self.conn.execute(
                    """
                    UPDATE route_state
                    SET pending_operation = 0, pending_action_id = NULL, updated_at = ?
                    WHERE target_id = ? AND pending_action_id = ?
                    """,
                    (stamp, before.target_id, action_id),
                )
                final_route = before

            self.conn.execute(
                """
                UPDATE route_journal
                SET after_route_json = ?, outcome_effect = ?, readback_route_json = ?, updated_at = ?
                WHERE action_id = ?
                """,
                (
                    after_route.wire_bytes().decode("utf-8") if after_route is not None else None,
                    outcome_effect,
                    readback_route.wire_bytes().decode("utf-8") if readback_route is not None else None,
                    stamp,
                    action_id,
                ),
            )
            return final_route

    def record_operator_intent(self, intent: OperatorIntent, *, request_sha256: str) -> None:
        """Persist an operator fault admission intent under idle RUNNING fence."""
        with write_tx(self.conn):
            existing = self.conn.execute(
                "SELECT request_sha256 FROM operator_operations WHERE operation_id = ?",
                (intent.operation_id,),
            ).fetchone()
            if existing is not None:
                if existing["request_sha256"] != request_sha256:
                    raise IntentConflictError("duplicate operator operation_id with different request")
                return
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None or ctrl["state"] != "RUNNING" or not bool(ctrl["reconciled"]):
                raise InvalidStateError("operator fault requires reconciled RUNNING state")
            if int(ctrl["generation"]) != intent.expected_generation:
                raise StaleGenerationError("operator expected_generation mismatch")
            active_inc = self.conn.execute(
                "SELECT id FROM incidents WHERE terminal_at IS NULL"
            ).fetchone()
            active_lease = self.conn.execute("SELECT lease_id FROM leases").fetchone()
            if active_inc is not None or active_lease is not None:
                raise InvalidStateError("operator fault forbidden while incident or lease exists")
            self.conn.execute(
                """
                INSERT INTO operator_operations (
                    operation_id, target_id, request_sha256, scenario,
                    expected_generation, expected_route_json, phase, intent_json, admitted_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'ACCEPTED', ?, ?)
                """,
                (
                    intent.operation_id,
                    intent.expected_route.target_id,
                    request_sha256,
                    intent.scenario,
                    intent.expected_generation,
                    intent.expected_route.wire_bytes().decode("utf-8"),
                    intent.wire_bytes().decode("utf-8"),
                    intent.admitted_at,
                ),
            )
            append_audit_event(
                self.conn,
                timestamp=intent.admitted_at,
                generation=intent.expected_generation,
                event_type="OPERATOR_INTENT",
                actor="operator",
                summary="operator fault operation admitted",
                sanitized_details={"operation_id": intent.operation_id, "phase": "ACCEPTED"},
            )

    def record_operator_receipt(self, receipt: OperatorReceipt) -> OperatorReceipt:
        """Persist terminal OperatorReceipt for an operator fault operation."""
        if receipt.phase in ("ACCEPTED", "RUNNING"):
            raise InvalidStateError("operator receipt requires terminal phase")
        stamp = receipt.result.completed_at if receipt.result else utc_now()
        with write_tx(self.conn):
            row = self.conn.execute(
                "SELECT * FROM operator_operations WHERE operation_id = ?",
                (receipt.operation_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"operator operation not found: {receipt.operation_id}")
            if row["phase"] in ("FINISHED", "REJECTED", "UNKNOWN"):
                raise InvalidStateError("operator operation already terminal")
            res_json = receipt.result.wire_bytes().decode("utf-8") if receipt.result else None
            self.conn.execute(
                """
                UPDATE operator_operations
                SET phase = ?, result_json = ?, completed_at = ?
                WHERE operation_id = ?
                """,
                (receipt.phase, res_json, stamp, receipt.operation_id),
            )
            if receipt.result is not None and receipt.result.after is not None and receipt.result.effect == "applied":
                after = receipt.result.after
                self.conn.execute(
                    """
                    UPDATE route_state
                    SET slot = ?, revision_id = ?, slot_epoch = ?, route_epoch = ?,
                        route_json = ?, updated_at = ?
                    WHERE target_id = ?
                    """,
                    (
                        after.slot,
                        after.revision_id,
                        after.slot_epoch,
                        after.route_epoch,
                        after.wire_bytes().decode("utf-8"),
                        stamp,
                        after.target_id,
                    ),
                )
                self.conn.execute(
                    "UPDATE monitor_episodes SET failure_streak = 0, healthy_streak = 0, updated_at = ?",
                    (stamp,),
                )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                generation=int(row["expected_generation"]),
                event_type="OPERATOR_RECEIPT",
                actor="operator",
                summary=f"operator fault ended ({receipt.phase})",
                sanitized_details={"operation_id": receipt.operation_id, "phase": receipt.phase},
            )
            return receipt

    def finalize_resolution(
        self,
        *,
        incident_id: str,
        expected_incident_version: int,
        generation: int,
        lease_id: str,
        verification_id: str,
        expected_suite_sha256: str,
        outcome: str,
        now: str | None = None,
    ) -> Incident:
        """Broker-only atomic RESOLVED commit against active verification, route, and lease."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None or ctrl["state"] != "RUNNING" or not bool(ctrl["reconciled"]):
                raise InvalidStateError("finalize_resolution requires reconciled RUNNING state")
            if int(ctrl["generation"]) != generation:
                raise StaleGenerationError("finalize_resolution generation mismatch")

            inc_row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if inc_row is None:
                raise NotFoundError(f"incident not found: {incident_id}")
            before = hydrate_incident(inc_row)
            if before.version != expected_incident_version:
                raise ConflictError("incident version CAS mismatch on finalize_resolution")
            if before.generation != generation:
                raise StaleGenerationError("incident generation mismatch")
            if not can_transition(
                before,
                "RESOLVED",
                actor="broker",
                stop=False,
                satisfied=frozenset({"finalize_resolution_checks"}),
            ):
                raise InvalidStateError(f"cannot finalize RESOLVED from {before.state}")
            if before.recovery_mode is None or RESOLUTION_OUTCOMES[before.recovery_mode] != outcome:
                raise ConflictError("outcome does not match incident recovery_mode")

            lease = self.conn.execute(
                "SELECT * FROM leases WHERE incident_id = ? AND lease_id = ? AND generation = ?",
                (incident_id, lease_id, generation),
            ).fetchone()
            if lease is None or parse_utc_ms(stamp) >= parse_utc_ms(lease["expires_at"]):
                raise LeaseLostError("valid active lease required for finalize_resolution")

            rs = self.conn.execute(
                "SELECT route_json, pending_operation FROM route_state WHERE target_id = ?",
                (before.target_id,),
            ).fetchone()
            if rs is None or bool(rs["pending_operation"]):
                raise RouteConflictError("pending route mutation blocks finalize_resolution")
            current_route = RouteRef.from_wire(rs["route_json"].encode("utf-8"))

            v_row = self.conn.execute(
                "SELECT * FROM verification_receipts WHERE verification_id = ?",
                (verification_id,),
            ).fetchone()
            if v_row is None:
                raise NotFoundError(f"verification receipt not found: {verification_id}")
            verification = VerificationReceipt.from_wire(v_row["record_json"].encode("utf-8"))
            if not verification.passed or verification.subject != "active":
                raise StaleReceiptError("RESOLVED requires passing active verification receipt")
            if verification.incident_id != incident_id or verification.generation != generation:
                raise StaleReceiptError("verification receipt lineage mismatch")
            if verification.suite_sha256 != expected_suite_sha256:
                raise StaleReceiptError("verification suite digest mismatch")
            if verification.route != current_route or verification.route_epoch != current_route.route_epoch:
                raise StaleReceiptError("verification receipt route/epoch stale")

            br_row = self.conn.execute(
                "SELECT phase, status, effect FROM broker_receipts WHERE action_id = ?",
                (verification.action_id,),
            ).fetchone()
            if (
                br_row is None
                or br_row["phase"] != "FINISHED"
                or br_row["status"] != "OK"
                or br_row["effect"] != "none"
            ):
                raise StaleReceiptError("parent verifier broker action is not FINISHED OK/none")

            age_ms = parse_utc_ms(stamp) - parse_utc_ms(verification.completed_at)
            if age_ms < 0 or age_ms > 60_000:
                raise StaleReceiptError("active verification receipt expired (>60s)")

            payload = before.model_dump(mode="json", exclude_unset=True)
            payload.update(
                {
                    "state": "RESOLVED",
                    "version": before.version + 1,
                    "updated_at": stamp,
                    "terminal_at": stamp,
                    "outcome": outcome,
                    "resolution_verification_id": verification_id,
                }
            )
            payload.pop("lease_id", None)
            after = Incident.model_validate(payload)

            cur = self.conn.execute(
                """
                UPDATE incidents
                SET state = 'RESOLVED', version = ?, updated_at = ?, terminal_at = ?,
                    outcome = ?, resolution_verification_id = ?, lease_id = NULL
                WHERE id = ? AND version = ? AND terminal_at IS NULL
                """,
                (
                    after.version,
                    after.updated_at,
                    after.terminal_at,
                    after.outcome,
                    after.resolution_verification_id,
                    after.id,
                    before.version,
                ),
            )
            if cur.rowcount != 1:
                raise ConflictError("concurrent terminalization race detected")
            self.conn.execute(
                """
                UPDATE monitor_episodes
                SET active_incident_id = NULL, suppressed = 1, failure_streak = 0,
                    healthy_streak = 0, updated_at = ?
                WHERE target_id = ?
                """,
                (stamp, before.target_id),
            )
            self.conn.execute("DELETE FROM leases WHERE lease_id = ?", (lease_id,))
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=after.id,
                generation=generation,
                event_type="LEASE_RELEASED",
                actor="broker",
                summary="lease released at resolution",
                sanitized_details={"lease_id": lease_id},
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=after.id,
                generation=generation,
                event_type="INCIDENT_CLOSED",
                actor="broker",
                state_from=before.state,
                state_to="RESOLVED",
                summary=f"incident resolved ({outcome})",
                sanitized_details={"episode_id": after.episode_id, "outcome": outcome},
            )
            return after

    def close_incident(
        self,
        *,
        incident_id: str,
        expected_incident_version: int,
        generation: int,
        terminal_state: IncidentState,
        outcome: str,
        lease_id: str | None = None,
        error_code: ErrorCode | None = None,
        satisfied: frozenset[str] = frozenset(),
        now: str | None = None,
    ) -> Incident:
        """Broker-only atomic non-RESOLVED terminal commit with lease release and episode suppression."""
        if terminal_state == "RESOLVED" or terminal_state not in TERMINAL_OUTCOMES:
            raise InvalidStateError(f"close_incident cannot commit {terminal_state}")
        if TERMINAL_OUTCOMES[terminal_state] != outcome:
            raise ConflictError("terminal_state and outcome do not match")
        stamp = now or utc_now()
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            if int(ctrl["generation"]) != generation:
                raise StaleGenerationError("close_incident generation mismatch")
            stop = ctrl["state"] != "RUNNING"

            inc_row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if inc_row is None:
                raise NotFoundError(f"incident not found: {incident_id}")
            before = hydrate_incident(inc_row)
            if before.version != expected_incident_version:
                raise ConflictError("incident version CAS mismatch on close_incident")

            if not can_transition(
                before,
                terminal_state,
                actor="broker",
                stop=stop,
                satisfied=satisfied,
            ):
                raise InvalidStateError(f"illegal terminal close {before.state} -> {terminal_state}")

            held_lease = self.conn.execute(
                "SELECT * FROM leases WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if lease_id is None:
                admitted = self.conn.execute(
                    "SELECT 1 FROM broker_receipts WHERE incident_id = ? LIMIT 1", (incident_id,)
                ).fetchone()
                if before.state != "DETECTED" or admitted is not None or held_lease is not None:
                    raise LeaseLostError("lease_id required unless DETECTED with no admitted effects")
            elif held_lease is not None and held_lease["lease_id"] != lease_id:
                raise LeaseLostError("lease_id mismatch on close_incident")

            if terminal_state == "ESCALATED" and before.state == "INVESTIGATING":
                pending = self.conn.execute(
                    """
                    SELECT 1 FROM broker_receipts
                    WHERE incident_id = ? AND phase IN ('ACCEPTED', 'RUNNING', 'UNKNOWN')
                    LIMIT 1
                    """,
                    (incident_id,),
                ).fetchone()
                if pending is not None or not bool(ctrl["reconciled"]):
                    raise InvalidStateError("cannot escalate with outstanding or unknown broker effects")
                if held_lease is not None and (
                    held_lease["generation"] != generation
                    or parse_utc_ms(stamp) >= parse_utc_ms(held_lease["expires_at"])
                ):
                    raise LeaseLostError("cannot escalate under an expired or stale lease")

            payload = before.model_dump(mode="json", exclude_unset=True)
            payload.update(
                {
                    "state": terminal_state,
                    "version": before.version + 1,
                    "updated_at": stamp,
                    "terminal_at": stamp,
                    "outcome": outcome,
                }
            )
            if error_code is not None:
                payload["error_code"] = error_code
            payload.pop("lease_id", None)
            after = Incident.model_validate(payload)

            cur = self.conn.execute(
                """
                UPDATE incidents
                SET state = ?, version = ?, updated_at = ?, terminal_at = ?,
                    outcome = ?, error_code = ?, lease_id = NULL
                WHERE id = ? AND version = ? AND terminal_at IS NULL
                """,
                (
                    after.state,
                    after.version,
                    after.updated_at,
                    after.terminal_at,
                    after.outcome,
                    after.error_code,
                    after.id,
                    before.version,
                ),
            )
            if cur.rowcount != 1:
                raise ConflictError("concurrent terminal close race detected")

            self.conn.execute(
                """
                UPDATE monitor_episodes
                SET active_incident_id = NULL, suppressed = 1, failure_streak = 0,
                    healthy_streak = 0, updated_at = ?
                WHERE target_id = ?
                """,
                (stamp, before.target_id),
            )
            if held_lease is not None:
                self.conn.execute("DELETE FROM leases WHERE lease_id = ?", (held_lease["lease_id"],))
                append_audit_event(
                    self.conn,
                    timestamp=stamp,
                    incident_id=after.id,
                    generation=generation,
                    event_type="LEASE_RELEASED",
                    actor="broker",
                    summary="lease released at terminal close",
                    sanitized_details={"lease_id": held_lease["lease_id"]},
                )

            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=after.id,
                generation=generation,
                event_type="INCIDENT_CLOSED",
                actor="broker",
                state_from=before.state,
                state_to=terminal_state,
                summary=f"incident closed ({outcome})",
                error_code=error_code,
                sanitized_details={"episode_id": after.episode_id, "outcome": outcome},
            )
            return after

    def expire_lease(
        self,
        *,
        target_id: Target = "orders-lab",
        fence_control: bool = True,
        force: bool = False,
        expected_lease_id: str | None = None,
        expected_incident_id: str | None = None,
        expected_generation: int | None = None,
        now: str | None = None,
    ) -> Lease | None:
        """Expire an elapsed (or forced) target lease matching optional identity guards and fence generation."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            row = self.conn.execute(
                "SELECT * FROM leases WHERE target_id = ?", (target_id,)
            ).fetchone()
            if row is None:
                return None
            lease = hydrate_lease(row)
            if expected_lease_id is not None and lease.lease_id != expected_lease_id:
                return None
            if expected_incident_id is not None and lease.incident_id != expected_incident_id:
                return None
            if expected_generation is not None and lease.generation != expected_generation:
                return None
            if not force and parse_utc_ms(stamp) < parse_utc_ms(lease.expires_at):
                return None
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            cur_gen = int(ctrl["generation"])
            new_gen = cur_gen + 1 if (fence_control and ctrl["state"] == "RUNNING") else cur_gen
            if new_gen != cur_gen:
                self.conn.execute(
                    "UPDATE control_state SET generation = ?, updated_at = ? WHERE id = 1",
                    (new_gen, stamp),
                )
            self.conn.execute("DELETE FROM leases WHERE lease_id = ?", (lease.lease_id,))
            self.conn.execute(
                "UPDATE incidents SET lease_id = NULL, updated_at = ? WHERE id = ? AND lease_id = ?",
                (stamp, lease.incident_id, lease.lease_id),
            )
            self.conn.execute(
                "UPDATE monitor_episodes SET failure_streak = 0, healthy_streak = 0, updated_at = ? WHERE target_id = ?",
                (stamp, target_id),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=lease.incident_id,
                generation=new_gen,
                event_type="LEASE_EXPIRED",
                actor="broker",
                summary="target lease expired; generation fenced",
                error_code="LEASE_LOST",
                sanitized_details={"lease_id": lease.lease_id},
            )
            return lease

    def terminalize_interrupted_incident(
        self,
        *,
        incident_id: str | None = None,
        acknowledged_stop: bool = False,
        unknown_or_unfinished_active: bool = False,
        error_code: ErrorCode | None = None,
        reason: str = "broker interruption closure",
        now: str | None = None,
    ) -> Incident | None:
        """Atomically terminalize an interrupted nonterminal incident under broker gate (CONTRACTS §10.1)."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            ctrl = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl is None:
                raise InvalidStateError("control_state missing")
            generation = int(ctrl["generation"])
            if incident_id is not None:
                inc_row = self.conn.execute(
                    "SELECT * FROM incidents WHERE id = ? AND terminal_at IS NULL", (incident_id,)
                ).fetchone()
            else:
                inc_row = self.conn.execute(
                    "SELECT * FROM incidents WHERE terminal_at IS NULL LIMIT 1"
                ).fetchone()
            if inc_row is None:
                return None
            before = hydrate_incident(inc_row)

            has_unknown = bool(
                self.conn.execute(
                    "SELECT 1 FROM broker_receipts WHERE incident_id = ? AND phase IN ('ACCEPTED', 'RUNNING', 'UNKNOWN') LIMIT 1",
                    (before.id,),
                ).fetchone()
            )
            has_pending_route = bool(
                self.conn.execute(
                    "SELECT 1 FROM route_journal WHERE incident_id = ? AND outcome_effect IN ('pending', 'unknown') LIMIT 1",
                    (before.id,),
                ).fetchone()
            )
            has_applied_or_attempt = bool(
                before.attempt_count > 0
                or before.recovery_mode in ("candidate", "dependency", "rollback")
                or self.conn.execute(
                    "SELECT 1 FROM route_journal WHERE incident_id = ? AND outcome_effect = 'applied' LIMIT 1",
                    (before.id,),
                ).fetchone()
            )

            if unknown_or_unfinished_active or has_unknown or has_pending_route or ctrl["state"] == "RECOVERY_REQUIRED":
                terminal_state: IncidentState = "RECOVERY_REQUIRED"
                derived_err: ErrorCode = error_code or "UNKNOWN_EFFECT"
            elif acknowledged_stop and not has_applied_or_attempt:
                terminal_state = "CANCELLED"
                derived_err = error_code or "CANCELLED"
            elif acknowledged_stop and before.state in (
                "DETECTED", "INVESTIGATING", "PLANNING", "EXECUTING", "VERIFYING_CANDIDATE"
            ):
                # Candidate/pre-promotion work did not alter active route; active unchanged -> CANCELLED.
                terminal_state = "CANCELLED"
                derived_err = error_code or "CANCELLED"
            elif has_applied_or_attempt:
                terminal_state = "FAILED_SAFE"
                derived_err = error_code or "DEADLINE"
            else:
                terminal_state = "ESCALATED"
                derived_err = error_code or "LEASE_LOST"

            outcome = TERMINAL_OUTCOMES[terminal_state]
            payload = before.model_dump(mode="json", exclude_unset=True)
            payload.update(
                {
                    "state": terminal_state,
                    "version": before.version + 1,
                    "updated_at": stamp,
                    "terminal_at": stamp,
                    "outcome": outcome,
                    "error_code": derived_err,
                }
            )
            payload.pop("lease_id", None)
            after = Incident.model_validate(payload)

            cur = self.conn.execute(
                """
                UPDATE incidents
                SET state = ?, version = ?, updated_at = ?, terminal_at = ?,
                    outcome = ?, error_code = ?, lease_id = NULL
                WHERE id = ? AND version = ? AND terminal_at IS NULL
                """,
                (
                    after.state,
                    after.version,
                    after.updated_at,
                    after.terminal_at,
                    after.outcome,
                    after.error_code,
                    after.id,
                    before.version,
                ),
            )
            if cur.rowcount != 1:
                raise ConflictError("concurrent interruption terminalization detected")

            self.conn.execute(
                """
                UPDATE monitor_episodes
                SET active_incident_id = NULL, suppressed = 1, failure_streak = 0,
                    healthy_streak = 0, updated_at = ?
                WHERE target_id = ?
                """,
                (stamp, before.target_id),
            )
            held_lease = self.conn.execute(
                "SELECT lease_id FROM leases WHERE incident_id = ?", (before.id,)
            ).fetchone()
            if held_lease is not None:
                self.conn.execute("DELETE FROM leases WHERE lease_id = ?", (held_lease["lease_id"],))
                append_audit_event(
                    self.conn,
                    timestamp=stamp,
                    incident_id=after.id,
                    generation=generation,
                    event_type="LEASE_RELEASED",
                    actor="broker",
                    summary="lease released on interruption closure",
                    sanitized_details={"lease_id": held_lease["lease_id"]},
                )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=after.id,
                generation=generation,
                event_type="INCIDENT_CLOSED",
                actor="broker",
                state_from=before.state,
                state_to=terminal_state,
                summary=f"{reason} ({outcome})",
                error_code=derived_err,
                sanitized_details={"episode_id": after.episode_id, "outcome": outcome},
            )
            return after

    def _hydrate_receipt_row(self, row: sqlite3.Row) -> Receipt:
        payload: dict[str, object] = {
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
            if vrow is not None:
                payload["verification"] = json.loads(vrow["record_json"])
        if row["phase"] == "UNKNOWN":
            rec = self.conn.execute(
                """
                SELECT record_json FROM action_reconciliations
                WHERE action_id = ? ORDER BY audit_sequence DESC LIMIT 1
                """,
                (row["action_id"],),
            ).fetchone()
            if rec is not None:
                payload["reconciliation"] = json.loads(rec["record_json"])
        return Receipt.model_validate(payload)
