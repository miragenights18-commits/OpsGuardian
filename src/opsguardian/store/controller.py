"""Controller-owned durable SQLite repository operations."""

import json
import sqlite3
from uuid import uuid4

from opsguardian.domain.actions import ToolName
from opsguardian.domain.api import Budget
from opsguardian.domain.broker import ActionEnvelope, ActionView, ControlSnapshot
from opsguardian.domain.context import Decision
from opsguardian.domain.records import (
    ActualUsage,
    Episode,
    Evidence,
    Incident,
    IncidentState,
    Lease,
    MonitorSample,
    Report,
    RouteRef,
    TERMINAL_OUTCOMES,
    UnknownUsage,
    Usage,
    UsageReservation,
)
from opsguardian.domain.transitions import PromotionRetry, can_transition

from .audit import append_audit_event
from .common import hydrate_control, hydrate_episode, hydrate_incident
from .db import parse_utc_ms, utc_now, verify_schema_version, write_tx
from .errors import (
    BudgetExceededError,
    ConflictError,
    IntentConflictError,
    InvalidEvidenceError,
    InvalidStateError,
    LeaseLostError,
    NotFoundError,
    StaleGenerationError,
)

MAX_EVIDENCE_BYTES_PER_INCIDENT = 2 * 1024 * 1024
_TERMINAL_STATES = frozenset(TERMINAL_OUTCOMES) | {"RESOLVED"}
_CONTROLLER_EXEMPT_OPS = frozenset({"reconcile", "finalize_resolution"})


class ControllerStore:
    """Durable store operations owned by the control plane (no terminal commits)."""

    def __init__(self, conn: sqlite3.Connection, *, expected_schema_version: int = 1) -> None:
        self.conn = conn
        self.expected_schema_version = expected_schema_version
        verify_schema_version(conn, expected_version=expected_schema_version)

    def record_monitor_sample(
        self,
        sample: MonitorSample,
        *,
        failure_threshold: int = 3,
        healthy_threshold: int = 3,
        trigger_evidence: Evidence | None = None,
        incident_id: str | None = None,
        fingerprint: str | None = None,
        deadline_at: str | None = None,
    ) -> tuple[Episode, Incident | None, bool]:
        """Persist a monitor sample and atomically open an incident on failure streak.

        Returns (episode, opened_incident_or_none, stale_sample).
        """
        with write_tx(self.conn):
            ctrl_row = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            route_row = self.conn.execute(
                "SELECT route_json, pending_operation FROM route_state WHERE target_id = ?",
                (sample.target_id,),
            ).fetchone()
            ep_row = self.conn.execute(
                "SELECT * FROM monitor_episodes WHERE target_id = ?",
                (sample.target_id,),
            ).fetchone()
            if ctrl_row is None or route_row is None or ep_row is None:
                raise NotFoundError(f"target state not initialized: {sample.target_id}")

            current_route = RouteRef.from_wire(route_row["route_json"].encode("utf-8"))
            pending_op = bool(route_row["pending_operation"])
            episode = hydrate_episode(ep_row)
            lease_row = self.conn.execute(
                "SELECT lease_id FROM leases WHERE target_id = ?", (sample.target_id,)
            ).fetchone()

            self.conn.execute(
                """
                INSERT INTO monitor_samples (
                    sample_id, target_id, generation, observed_at, route_json,
                    process_ok, ready_ok, functional_ok
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sample.sample_id,
                    sample.target_id,
                    sample.generation,
                    sample.observed_at,
                    sample.route.wire_bytes().decode("utf-8") if sample.route is not None else None,
                    int(sample.process_ok),
                    int(sample.ready_ok),
                    int(sample.functional_ok),
                ),
            )
            append_audit_event(
                self.conn,
                timestamp=sample.observed_at,
                generation=sample.generation,
                event_type="MONITOR_SAMPLE",
                actor="monitor",
                summary="monitor probe sample recorded",
                sanitized_details={
                    "sample_id": sample.sample_id,
                    "process_ok": sample.process_ok,
                    "ready_ok": sample.ready_ok,
                    "functional_ok": sample.functional_ok,
                },
            )

            pending_operator = bool(
                self.conn.execute(
                    "SELECT 1 FROM operator_operations WHERE phase IN ('ACCEPTED', 'RUNNING') LIMIT 1"
                ).fetchone()
            )
            stale = (
                sample.generation != ctrl_row["generation"]
                or pending_op
                or pending_operator
                or not bool(ctrl_row["reconciled"])
                or (sample.route is not None and sample.route != current_route)
            )
            if stale or ctrl_row["state"] != "RUNNING":
                return episode, None, stale
            if episode.active_incident_id is not None or lease_row is not None:
                return episode, None, False

            healthy = (
                sample.route is not None
                and sample.process_ok
                and sample.ready_ok
                and sample.functional_ok
            )
            if healthy:
                new_healthy = episode.healthy_streak + 1
                new_failure = 0
                new_ep_id = episode.episode_id
                new_suppressed = episode.suppressed
                if episode.suppressed and new_healthy >= healthy_threshold:
                    new_ep_id = str(uuid4())
                    new_suppressed = False
                    new_healthy = 0
                self.conn.execute(
                    """
                    UPDATE monitor_episodes
                    SET episode_id = ?, failure_streak = ?, healthy_streak = ?,
                        suppressed = ?, updated_at = ?
                    WHERE target_id = ?
                    """,
                    (new_ep_id, new_failure, new_healthy, int(new_suppressed), sample.observed_at, sample.target_id),
                )
                return (
                    Episode(
                        target_id=episode.target_id,
                        episode_id=new_ep_id,
                        failure_streak=new_failure,
                        healthy_streak=new_healthy,
                        suppressed=new_suppressed,
                        active_incident_id=None,
                    ),
                    None,
                    False,
                )

            if episode.suppressed:
                self.conn.execute(
                    """
                    UPDATE monitor_episodes
                    SET healthy_streak = 0, updated_at = ?
                    WHERE target_id = ?
                    """,
                    (sample.observed_at, sample.target_id),
                )
                return (
                    Episode(
                        target_id=episode.target_id,
                        episode_id=episode.episode_id,
                        failure_streak=episode.failure_streak,
                        healthy_streak=0,
                        suppressed=True,
                        active_incident_id=None,
                    ),
                    None,
                    False,
                )

            if sample.route is None:
                self.conn.execute(
                    """
                    UPDATE monitor_episodes
                    SET healthy_streak = 0, updated_at = ?
                    WHERE target_id = ?
                    """,
                    (sample.observed_at, sample.target_id),
                )
                return (
                    Episode(
                        target_id=episode.target_id,
                        episode_id=episode.episode_id,
                        failure_streak=episode.failure_streak,
                        healthy_streak=0,
                        suppressed=episode.suppressed,
                        active_incident_id=None,
                    ),
                    None,
                    False,
                )

            new_failure = episode.failure_streak + 1
            if new_failure < failure_threshold:
                self.conn.execute(
                    """
                    UPDATE monitor_episodes
                    SET failure_streak = ?, healthy_streak = 0, updated_at = ?
                    WHERE target_id = ?
                    """,
                    (new_failure, sample.observed_at, sample.target_id),
                )
                return (
                    Episode(
                        target_id=episode.target_id,
                        episode_id=episode.episode_id,
                        failure_streak=new_failure,
                        healthy_streak=0,
                        suppressed=False,
                        active_incident_id=None,
                    ),
                    None,
                    False,
                )

            if trigger_evidence is None or deadline_at is None or fingerprint is None:
                raise InvalidEvidenceError(
                    "opening an incident requires trigger_evidence, fingerprint, and deadline_at"
                )
            inc_id = incident_id or trigger_evidence.incident_id
            if trigger_evidence.incident_id != inc_id:
                raise InvalidEvidenceError("trigger evidence incident_id mismatch")

            incident = Incident(
                id=inc_id,
                target_id=sample.target_id,
                episode_id=episode.episode_id,
                fingerprint=fingerprint,
                state="DETECTED",
                version=0,
                trigger_kind="monitor",
                trigger_evidence_id=trigger_evidence.id,
                initial_route=sample.route,
                current_route=sample.route,
                attempt_count=0,
                decision_count=0,
                tool_count=0,
                controller_op_count=0,
                generation=ctrl_row["generation"],
                created_at=sample.observed_at,
                updated_at=sample.observed_at,
                deadline_at=deadline_at,
            )

            self.conn.execute(
                """
                INSERT INTO incidents (
                    id, target_id, episode_id, fingerprint, state, version,
                    trigger_kind, trigger_evidence_id, initial_route_json, current_route_json,
                    candidate_id, recovery_mode, attempt_count, decision_count,
                    tool_count, controller_op_count, generation, lease_id,
                    created_at, updated_at, deadline_at, terminal_at, outcome,
                    error_code, resolution_verification_id, report_ref
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, 0, 0, 0, ?, NULL, ?, ?, ?, NULL, NULL, NULL, NULL, NULL)
                """,
                (
                    incident.id,
                    incident.target_id,
                    incident.episode_id,
                    incident.fingerprint,
                    incident.state,
                    incident.version,
                    incident.trigger_kind,
                    incident.trigger_evidence_id,
                    incident.initial_route.wire_bytes().decode("utf-8"),
                    incident.current_route.wire_bytes().decode("utf-8"),
                    incident.generation,
                    incident.created_at,
                    incident.updated_at,
                    incident.deadline_at,
                ),
            )
            self._insert_evidence_row(trigger_evidence)
            self.conn.execute(
                """
                UPDATE monitor_episodes
                SET failure_streak = ?, healthy_streak = 0, active_incident_id = ?, updated_at = ?
                WHERE target_id = ?
                """,
                (new_failure, incident.id, sample.observed_at, sample.target_id),
            )
            append_audit_event(
                self.conn,
                timestamp=sample.observed_at,
                incident_id=incident.id,
                generation=incident.generation,
                event_type="INCIDENT_OPENED",
                actor="monitor",
                state_to="DETECTED",
                summary="incident opened on repeated functional/health failure",
                evidence_ids=[trigger_evidence.id],
                sanitized_details={"episode_id": episode.episode_id},
            )
            updated_ep = Episode(
                target_id=episode.target_id,
                episode_id=episode.episode_id,
                failure_streak=new_failure,
                healthy_streak=0,
                suppressed=False,
                active_incident_id=incident.id,
            )
            return updated_ep, incident, False

    def _insert_evidence_row(self, evidence: Evidence) -> None:
        raw_bytes = len(evidence.excerpt.encode("utf-8"))
        existing = self.conn.execute(
            "SELECT COALESCE(SUM(byte_count), 0) AS total FROM evidence WHERE incident_id = ?",
            (evidence.incident_id,),
        ).fetchone()["total"]
        if int(existing) + raw_bytes > MAX_EVIDENCE_BYTES_PER_INCIDENT:
            raise InvalidEvidenceError("per-incident sanitized evidence cap (2 MiB) exceeded")
        self.conn.execute(
            """
            INSERT INTO evidence (
                id, incident_id, kind, source_id, observed_at, route_json, trust_label,
                excerpt, byte_count, sha256, artifact_ref, truncated, redaction_count,
                related_action_id, record_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence.id,
                evidence.incident_id,
                evidence.kind,
                evidence.source_id,
                evidence.observed_at,
                evidence.route.wire_bytes().decode("utf-8") if evidence.route is not None else None,
                evidence.trust_label,
                evidence.excerpt,
                raw_bytes,
                evidence.sha256,
                evidence.artifact_ref,
                int(evidence.truncated),
                evidence.redaction_count,
                evidence.related_action_id,
                evidence.wire_bytes().decode("utf-8"),
            ),
        )

    def _verify_rollback_evidence_in_tx(self, before: Incident) -> None:
        if before.recovery_mode != "candidate":
            raise InvalidStateError("rollback requires candidate recovery_mode")
        prior_rb = self.conn.execute(
            "SELECT 1 FROM route_journal WHERE incident_id = ? AND operation = 'rollback_slot' AND outcome_effect != 'none'",
            (before.id,),
        ).fetchone()
        if prior_rb is not None:
            raise InvalidStateError("second rollback forbidden")
        promo = self.conn.execute(
            """
            SELECT rj.action_id, rj.after_route_json, br.phase, br.status
            FROM route_journal rj
            JOIN broker_receipts br ON br.action_id = rj.action_id
            WHERE rj.incident_id = ? AND rj.operation = 'promote_candidate' AND rj.outcome_effect = 'applied'
            ORDER BY rj.rowid DESC LIMIT 1
            """,
            (before.id,),
        ).fetchone()
        if promo is None or promo["after_route_json"] is None:
            raise InvalidStateError("rollback requires an applied promote_candidate journal entry")
        rs = self.conn.execute(
            "SELECT route_json FROM route_state WHERE target_id = ?", (before.target_id,)
        ).fetchone()
        if rs is None or rs["route_json"] != promo["after_route_json"]:
            raise InvalidStateError("rollback requires active route to match applied promotion")
        promoted_route = RouteRef.from_wire(promo["after_route_json"].encode("utf-8"))
        if before.state == "PROMOTING":
            if not (promo["phase"] == "FINISHED" and promo["status"] == "FAILED"):
                raise InvalidStateError(
                    "PROMOTING -> ROLLING_BACK requires persisted post-promotion validation failure"
                )
            return
        failed_ver = self.conn.execute(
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
                before.id,
                before.generation,
                promoted_route.route_epoch,
                promo["after_route_json"],
            ),
        ).fetchone()
        if failed_ver is None:
            raise InvalidStateError(
                "VERIFYING_ACTIVE -> ROLLING_BACK requires persisted failing active verification"
            )

    def transition_incident(
        self,
        incident_id: str,
        target_state: IncidentState,
        *,
        expected_version: int,
        satisfied: frozenset[str],
        promotion_retry: tuple[Lease, ControlSnapshot, PromotionRetry, str] | None = None,
        current_route: RouteRef | None = None,
        candidate_id: str | None = None,
        clear_candidate: bool = False,
        recovery_mode: str | None = None,
        summary: str = "state transitioned",
        now: str | None = None,
    ) -> Incident:
        """Execute a controller-owned nonterminal incident transition with CAS."""
        if target_state in _TERMINAL_STATES:
            raise InvalidStateError(f"controller cannot commit terminal state: {target_state}")
        stamp = now or utc_now()
        with write_tx(self.conn):
            row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"incident not found: {incident_id}")
            before = hydrate_incident(row)
            if before.version != expected_version:
                raise ConflictError(
                    f"incident CAS mismatch: expected {expected_version}, got {before.version}"
                )
            ctrl_row = self.conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
            if ctrl_row is None:
                raise InvalidStateError("control_state missing")
            stop = ctrl_row["state"] != "RUNNING"
            if not can_transition(
                before,
                target_state,
                actor="controller",
                stop=stop,
                satisfied=satisfied,
                promotion_retry=promotion_retry,
            ):
                raise InvalidStateError(f"illegal transition {before.state} -> {target_state}")
            if target_state == "ROLLING_BACK":
                self._verify_rollback_evidence_in_tx(before)

            payload = before.model_dump(mode="json", exclude_unset=True)
            payload["state"] = target_state
            payload["version"] = before.version + 1
            payload["updated_at"] = stamp
            if current_route is not None:
                payload["current_route"] = current_route.model_dump(mode="json")
            if clear_candidate:
                payload.pop("candidate_id", None)
            elif candidate_id is not None:
                payload["candidate_id"] = candidate_id
            if recovery_mode is not None:
                payload["recovery_mode"] = recovery_mode
            after = Incident.model_validate(payload)

            cur = self.conn.execute(
                """
                UPDATE incidents
                SET state = ?, version = ?, updated_at = ?, current_route_json = ?,
                    candidate_id = ?, recovery_mode = ?
                WHERE id = ? AND version = ?
                """,
                (
                    after.state,
                    after.version,
                    after.updated_at,
                    after.current_route.wire_bytes().decode("utf-8")
                    if after.current_route is not None
                    else None,
                    after.candidate_id,
                    after.recovery_mode,
                    after.id,
                    before.version,
                ),
            )
            if cur.rowcount != 1:
                raise ConflictError("concurrent incident update detected")
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=after.id,
                generation=after.generation,
                event_type="STATE_CHANGED",
                actor="controller",
                state_from=before.state,
                state_to=after.state,
                summary=summary,
                sanitized_details={},
            )
            return after

    def append_evidence(self, evidence: Evidence, *, now: str | None = None) -> Evidence:
        """Append sanitized evidence within the 2 MiB per-incident budget."""
        stamp = now or evidence.observed_at
        with write_tx(self.conn):
            row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (evidence.incident_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"incident not found: {evidence.incident_id}")
            incident = hydrate_incident(row)
            if incident.terminal_at is not None:
                raise InvalidStateError("cannot append evidence to terminal incident")
            self._insert_evidence_row(evidence)
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=incident.id,
                action_id=evidence.related_action_id,
                generation=incident.generation,
                event_type="EVIDENCE_ADDED",
                actor="controller",
                summary=f"evidence added ({evidence.kind})",
                evidence_ids=[evidence.id],
                sanitized_details={},
            )
            return evidence

    def reserve_model_budget(
        self, reservation: UsageReservation, *, authority: tuple[Lease, RouteRef] | None = None
    ) -> Budget:
        """Atomically reserve worst-case micro-USD budget before a provider call."""
        with write_tx(self.conn):
            inc_row = self.conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (reservation.incident_id,)
            ).fetchone()
            if inc_row is None:
                raise NotFoundError(f"incident not found: {reservation.incident_id}")
            incident = hydrate_incident(inc_row)
            if incident.terminal_at is not None:
                raise InvalidStateError("cannot reserve budget for terminal incident")

            if authority is not None:
                self._validate_reference_reservation(reservation, incident, *authority)

            cur = self.conn.execute(
                """
                UPDATE usage_budget
                SET reserved_microusd = reserved_microusd + ?, updated_at = ?
                WHERE session_id = ?
                  AND (reserved_microusd + settled_microusd + ?) <= session_cap_microusd
                """,
                (
                    reservation.reserved_microusd,
                    reservation.requested_at,
                    reservation.session_id,
                    reservation.reserved_microusd,
                ),
            )
            if cur.rowcount != 1:
                exists = self.conn.execute(
                    "SELECT 1 FROM usage_budget WHERE session_id = ?", (reservation.session_id,)
                ).fetchone()
                if exists is None:
                    raise NotFoundError(f"usage budget session not found: {reservation.session_id}")
                raise BudgetExceededError("session micro-USD budget exhausted")

            self.conn.execute(
                """
                INSERT INTO usage_reservations (
                    reservation_id, session_id, incident_id, requested_at,
                    max_input_tokens, max_output_tokens, reserved_microusd, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'RESERVED')
                """,
                (
                    reservation.reservation_id,
                    reservation.session_id,
                    reservation.incident_id,
                    reservation.requested_at,
                    reservation.max_input_tokens,
                    reservation.max_output_tokens,
                    reservation.reserved_microusd,
                ),
            )
            append_audit_event(
                self.conn,
                timestamp=reservation.requested_at,
                incident_id=reservation.incident_id,
                generation=incident.generation,
                event_type="BUDGET_RESERVED",
                actor="controller",
                summary="model budget reserved",
                sanitized_details={"reservation_id": reservation.reservation_id},
            )
            if authority is not None:
                append_audit_event(
                    self.conn,
                    timestamp=reservation.requested_at,
                    incident_id=incident.id,
                    generation=incident.generation,
                    event_type="MODEL_REQUESTED",
                    actor="controller",
                    summary="model request reserved against reference budget",
                    sanitized_details={"reservation_id": reservation.reservation_id},
                )
            row = self.conn.execute(
                "SELECT * FROM usage_budget WHERE session_id = ?", (reservation.session_id,)
            ).fetchone()
            cap = int(row["session_cap_microusd"])
            res = int(row["reserved_microusd"])
            set_ = int(row["settled_microusd"])
            return Budget(
                session_cap_microusd=cap,
                reserved_microusd=res,
                settled_microusd=set_,
                remaining_microusd=cap - res - set_,
            )

    def _validate_reference_reservation(
        self, reservation: UsageReservation, incident: Incident, lease: Lease, route: RouteRef
    ) -> None:
        state = self.conn.execute(
            """
            SELECT c.state, c.reconciled, c.generation, l.lease_id, l.expires_at,
                   l.generation AS lease_generation, r.route_json, r.pending_operation
            FROM control_state c
            JOIN leases l ON l.incident_id = ?
            JOIN route_state r ON r.target_id = l.target_id
            WHERE c.id = 1
            """,
            (incident.id,),
        ).fetchone()
        if (
            state is None or state["state"] != "RUNNING" or not state["reconciled"]
            or incident.state != "INVESTIGATING" or incident.id != lease.incident_id
            or incident.lease_id != lease.lease_id or state["lease_id"] != lease.lease_id
            or not state["generation"] == state["lease_generation"] == incident.generation == lease.generation
            or parse_utc_ms(utc_now()) >= min(
                parse_utc_ms(state["expires_at"]), parse_utc_ms(incident.deadline_at)
            )
            or state["pending_operation"] or RouteRef.from_wire(state["route_json"].encode()) != route
        ):
            raise LeaseLostError("model request lacks current incident authority")
        session = self.conn.execute(
            "SELECT session_cap_microusd FROM usage_budget WHERE session_id = ?", (reservation.session_id,)
        ).fetchone()
        if (
            session is None or session["session_cap_microusd"] != 1_000_000
            or (reservation.max_input_tokens, reservation.max_output_tokens, reservation.reserved_microusd)
            != (12_000, 2_000, 8_600)
        ):
            raise BudgetExceededError("model request requires the approved reference budget")
        totals = self.conn.execute(
            """
            SELECT COUNT(*) AS attempts, COALESCE(SUM(
                CASE status WHEN 'ACTUAL' THEN settled_microusd
                            WHEN 'UNKNOWN' THEN retained_microusd
                            ELSE reserved_microusd END
            ), 0) AS charged
            FROM usage_reservations WHERE incident_id = ?
            """,
            (incident.id,),
        ).fetchone()
        if totals["attempts"] >= 12 or incident.tool_count >= 24:
            raise BudgetExceededError("model request count exhausted")
        if totals["charged"] + reservation.reserved_microusd > 120_000:
            raise BudgetExceededError("incident reference budget exhausted")

    def settle_model_budget(
        self, usage: Usage, *, incident_id: str, now: str | None = None
    ) -> Budget:
        """Settle confirmed actual usage or retain unknown billing reservation."""
        stamp = now or utc_now()
        with write_tx(self.conn):
            res_row = self.conn.execute(
                "SELECT * FROM usage_reservations WHERE reservation_id = ?",
                (usage.reservation_id,),
            ).fetchone()
            if res_row is None:
                raise NotFoundError(f"usage reservation not found: {usage.reservation_id}")
            if res_row["incident_id"] != incident_id:
                raise ConflictError("usage reservation belongs to another incident")
            if res_row["status"] != "RESERVED":
                raise InvalidStateError(f"usage reservation already settled: {res_row['status']}")

            inc_row = self.conn.execute("SELECT generation FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            generation = int(inc_row["generation"]) if inc_row is not None else 0
            reserved_amount = int(res_row["reserved_microusd"])

            if isinstance(usage, ActualUsage):
                cur = self.conn.execute(
                    """
                    UPDATE usage_budget
                    SET reserved_microusd = reserved_microusd - ?,
                        settled_microusd = settled_microusd + ?,
                        updated_at = ?
                    WHERE session_id = ?
                      AND reserved_microusd >= ?
                      AND (reserved_microusd - ? + settled_microusd + ?) <= session_cap_microusd
                    """,
                    (
                        reserved_amount,
                        usage.settled_microusd,
                        stamp,
                        res_row["session_id"],
                        reserved_amount,
                        reserved_amount,
                        usage.settled_microusd,
                    ),
                )
                if cur.rowcount != 1:
                    raise BudgetExceededError("settled cost exceeds session cap")
                self.conn.execute(
                    """
                    UPDATE usage_reservations
                    SET status = 'ACTUAL', input_tokens = ?, output_tokens = ?,
                        settled_microusd = ?, settled_at = ?
                    WHERE reservation_id = ?
                    """,
                    (
                        usage.input_tokens,
                        usage.output_tokens,
                        usage.settled_microusd,
                        stamp,
                        usage.reservation_id,
                    ),
                )
            elif isinstance(usage, UnknownUsage):
                if usage.retained_microusd > reserved_amount:
                    raise BudgetExceededError("retained unknown cost cannot exceed reserved amount")
                release_delta = reserved_amount - usage.retained_microusd
                if release_delta:
                    self.conn.execute(
                        """
                        UPDATE usage_budget
                        SET reserved_microusd = reserved_microusd - ?, updated_at = ?
                        WHERE session_id = ? AND reserved_microusd >= ?
                        """,
                        (release_delta, stamp, res_row["session_id"], release_delta),
                    )
                self.conn.execute(
                    """
                    UPDATE usage_reservations
                    SET status = 'UNKNOWN', retained_microusd = ?, settled_at = ?
                    WHERE reservation_id = ?
                    """,
                    (usage.retained_microusd, stamp, usage.reservation_id),
                )

            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=incident_id,
                generation=generation,
                event_type="BUDGET_SETTLED",
                actor="controller",
                summary=f"model usage settled ({usage.kind})",
                usage=usage.model_dump(mode="json"),
                sanitized_details={"reservation_id": usage.reservation_id},
            )
            row = self.conn.execute(
                "SELECT * FROM usage_budget WHERE session_id = ?", (res_row["session_id"],)
            ).fetchone()
            cap = int(row["session_cap_microusd"])
            res = int(row["reserved_microusd"])
            set_ = int(row["settled_microusd"])
            return Budget(
                session_cap_microusd=cap,
                reserved_microusd=res,
                settled_microusd=set_,
                remaining_microusd=cap - res - set_,
            )

    def record_decision(self, decision: Decision, *, reservation_id: str) -> Decision:
        """Persist a validated controller Decision and increment decision_count."""
        with write_tx(self.conn):
            row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (decision.incident_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"incident not found: {decision.incident_id}")
            incident = hydrate_incident(row)
            if incident.terminal_at is not None:
                raise InvalidStateError("cannot record decision on terminal incident")
            if incident.decision_count >= 12:
                raise BudgetExceededError("decision_count limit (12) reached")
            if decision.evidence_ids:
                placeholders = ",".join("?" for _ in decision.evidence_ids)
                found = self.conn.execute(
                    f"SELECT id FROM evidence WHERE incident_id = ? AND id IN ({placeholders})",
                    (incident.id, *decision.evidence_ids),
                ).fetchall()
                if len(found) != len(decision.evidence_ids):
                    raise InvalidEvidenceError("decision references missing or foreign evidence")

            self.conn.execute(
                """
                INSERT INTO decisions (
                    decision_id, incident_id, model_id, request_id, prompt_version,
                    hypothesis, evidence_ids_json, uncertainty, action_json,
                    expected_result, created_at, duration_ms, usage_json, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.decision_id,
                    decision.incident_id,
                    decision.model_id,
                    decision.request_id,
                    decision.prompt_version,
                    decision.hypothesis,
                    json.dumps(decision.evidence_ids),
                    decision.uncertainty,
                    decision.action.wire_bytes().decode("utf-8"),
                    decision.expected_result,
                    decision.created_at,
                    decision.duration_ms,
                    decision.usage.wire_bytes().decode("utf-8") if decision.usage is not None else None,
                    decision.wire_bytes().decode("utf-8"),
                ),
            )
            self.conn.execute(
                "UPDATE incidents SET decision_count = decision_count + 1, updated_at = ? WHERE id = ?",
                (decision.created_at, incident.id),
            )
            append_audit_event(
                self.conn,
                timestamp=decision.created_at,
                incident_id=incident.id,
                generation=incident.generation,
                event_type="MODEL_DECISION",
                actor="controller",
                summary=f"model decision recorded ({decision.action.name})",
                evidence_ids=list(decision.evidence_ids),
                duration_ms=decision.duration_ms,
                usage=decision.usage.model_dump(mode="json") if decision.usage is not None else None,
                sanitized_details={"reservation_id": reservation_id},
            )
            return decision

    def record_action_intent(
        self,
        envelope: ActionEnvelope,
        *,
        intended_effect: str = "none",
        charge_attempt: bool = False,
        now: str | None = None,
    ) -> ActionView:
        """Persist durable action intent and reserve controller counters before IPC."""
        if intended_effect not in ("none", "mutation", "reconcile", "finalize"):
            raise ValueError(f"invalid intended_effect: {intended_effect}")
        stamp = now or utc_now()
        with write_tx(self.conn):
            existing = self.conn.execute(
                "SELECT * FROM actions WHERE action_id = ?", (envelope.action_id,)
            ).fetchone()
            if existing is not None:
                if existing["intent_sha256"] != envelope.intent_sha256:
                    raise IntentConflictError("duplicate action_id with conflicting intent digest")
                return ActionView(
                    action_id=existing["action_id"],
                    incident_id=existing["incident_id"],
                    operation=existing["operation"],
                    phase=existing["phase"],
                    intent_sha256=existing["intent_sha256"],
                    created_at=existing["created_at"],
                )

            inc_row = self.conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (envelope.incident_id,)
            ).fetchone()
            if inc_row is None:
                raise NotFoundError(f"incident not found: {envelope.incident_id}")
            incident = hydrate_incident(inc_row)
            if incident.terminal_at is not None:
                raise InvalidStateError("cannot record action intent on terminal incident")
            if incident.generation != envelope.generation:
                raise StaleGenerationError("envelope generation does not match incident")
            if incident.lease_id != envelope.lease_id:
                raise LeaseLostError("envelope lease_id does not match incident")

            tool_delta = 1 if envelope.decision_id is not None else 0
            ctrl_delta = (
                1
                if envelope.decision_id is None and envelope.operation.name not in _CONTROLLER_EXEMPT_OPS
                else 0
            )
            attempt_delta = 1 if charge_attempt else 0
            if incident.tool_count + tool_delta > 24:
                raise BudgetExceededError("model tool_count limit (24) reached")
            if incident.controller_op_count + ctrl_delta > 20:
                raise BudgetExceededError("controller_op_count limit (20) reached")
            if incident.attempt_count + attempt_delta > 3:
                raise BudgetExceededError("attempt_count limit (3) reached")

            self.conn.execute(
                """
                INSERT INTO actions (
                    action_id, incident_id, decision_id, operation, envelope_json,
                    intent_sha256, phase, intended_effect, expected_route_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'INTENT_RECORDED', ?, ?, ?, ?)
                """,
                (
                    envelope.action_id,
                    envelope.incident_id,
                    envelope.decision_id,
                    envelope.operation.name,
                    envelope.wire_bytes().decode("utf-8"),
                    envelope.intent_sha256,
                    intended_effect,
                    envelope.expected_route.wire_bytes().decode("utf-8"),
                    stamp,
                    stamp,
                ),
            )
            self.conn.execute(
                """
                UPDATE incidents
                SET tool_count = tool_count + ?,
                    controller_op_count = controller_op_count + ?,
                    attempt_count = attempt_count + ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (tool_delta, ctrl_delta, attempt_delta, stamp, incident.id),
            )
            append_audit_event(
                self.conn,
                timestamp=stamp,
                incident_id=incident.id,
                action_id=envelope.action_id,
                generation=incident.generation,
                event_type="ACTION_INTENT",
                actor="controller",
                summary=f"action intent recorded ({envelope.operation.name})",
                sanitized_details={"phase": "INTENT_RECORDED"},
            )
            return ActionView(
                action_id=envelope.action_id,
                incident_id=envelope.incident_id,
                operation=envelope.operation.name,
                phase="INTENT_RECORDED",
                intent_sha256=envelope.intent_sha256,
                created_at=stamp,
            )

    def attach_action_evidence(
        self, action_id: str, evidence_ids: list[str], *, now: str | None = None
    ) -> None:
        """Attach persisted evidence IDs to the controller's action projection."""
        if len(evidence_ids) > 16 or len(set(evidence_ids)) != len(evidence_ids):
            raise InvalidEvidenceError("evidence_ids must be <=16 unique IDs")
        stamp = now or utc_now()
        with write_tx(self.conn):
            row = self.conn.execute(
                "SELECT incident_id, result_json FROM actions WHERE action_id = ?", (action_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"action not found: {action_id}")
            if row["result_json"] is None:
                raise InvalidStateError("cannot attach evidence before broker result exists")
            if evidence_ids:
                placeholders = ",".join("?" for _ in evidence_ids)
                found = self.conn.execute(
                    f"SELECT id FROM evidence WHERE incident_id = ? AND id IN ({placeholders})",
                    (row["incident_id"], *evidence_ids),
                ).fetchall()
                if len(found) != len(evidence_ids):
                    raise InvalidEvidenceError("attached evidence missing or belongs to another incident")
            self.conn.execute(
                "UPDATE actions SET evidence_ids_json = ?, updated_at = ? WHERE action_id = ?",
                (json.dumps(list(evidence_ids)), stamp, action_id),
            )

    def save_report(self, report: Report) -> Report:
        """Persist post-terminal incident report without mutating terminal fields."""
        with write_tx(self.conn):
            row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (report.incident_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"incident not found: {report.incident_id}")
            incident = hydrate_incident(row)
            if incident.terminal_at is None:
                raise InvalidStateError("cannot attach report to nonterminal incident")
            if incident.outcome != report.outcome:
                raise ConflictError("report outcome does not match terminal incident outcome")
            self.conn.execute(
                """
                INSERT INTO reports (
                    incident_id, report_id, summary, outcome, created_at,
                    first_sequence, last_sequence, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.incident_id,
                    report.report_id,
                    report.summary,
                    report.outcome,
                    report.created_at,
                    report.first_sequence,
                    report.last_sequence,
                    report.wire_bytes().decode("utf-8"),
                ),
            )
            self.conn.execute(
                "UPDATE incidents SET report_ref = ?, updated_at = ? WHERE id = ?",
                (report.report_id, report.created_at, report.incident_id),
            )
            append_audit_event(
                self.conn,
                timestamp=report.created_at,
                incident_id=report.incident_id,
                generation=incident.generation,
                event_type="REPORT_WRITTEN",
                actor="controller",
                summary="incident report written",
                sanitized_details={"report_id": report.report_id},
            )
            return report
