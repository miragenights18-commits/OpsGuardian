"""Durable SQLite storage tests for migrations, monitor, controller/broker boundaries, and verification."""

import json
import sqlite3
from typing import get_args

import pytest

from opsguardian.domain.broker import (
    ActionEnvelope,
    OperatorIntent,
    OperatorReceipt,
    OperatorResult,
    Receipt,
    Reconciliation,
    ToolResult,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.context import Decision
from opsguardian.domain.records import (
    AssertionId,
    BootstrapCheck,
    CandidateRef,
    Evidence,
    MonitorSample,
    Report,
    RouteRef,
    VerificationReceipt,
)
from opsguardian.store import (
    AuditUnavailableError,
    BrokerStore,
    BudgetExceededError,
    ConflictError,
    ControllerStore,
    InvalidEvidenceError,
    InvalidStateError,
    LeaseLostError,
    RouteConflictError,
    SchemaMismatchError,
    StaleReceiptError,
    apply_migrations,
    bootstrap_target_state,
    connect_sqlite,
)
from opsguardian.store.audit import format_trace_jsonl
from opsguardian.store.common import StoreReader

ID1 = "11111111-1111-4111-8111-111111111111"
ID2 = "22222222-2222-4222-8222-222222222222"
ID3 = "33333333-3333-4333-8333-333333333333"
ID4 = "44444444-4444-4444-8444-444444444444"
ID5 = "55555555-5555-4555-8555-555555555555"
ID6 = "66666666-6666-4666-8666-666666666666"
ID7 = "77777777-7777-4777-8777-777777777777"
ID8 = "88888888-8888-4888-8888-888888888888"

T0 = "2026-11-28T17:00:00.000Z"
T1 = "2026-11-28T17:00:10.000Z"
T2 = "2026-11-28T17:00:20.000Z"
T3 = "2026-11-28T17:00:30.000Z"
T_DEADLINE = "2026-11-28T17:05:00.000Z"
T_LEASE = "2026-11-28T17:01:00.000Z"

SUITE_SHA = "b" * 64
CFG_SHA = "c" * 64
SRC_SHA = "d" * 64
RUNTIME_DIGEST = "sha256:" + "e" * 64
REV_ID = canonical_sha256(
    {"source_sha256": SRC_SHA, "config_sha256": CFG_SHA, "runtime_digest": RUNTIME_DIGEST}
)
ROUTE_A1 = RouteRef(
    target_id="orders-lab", slot="A", revision_id=REV_ID, slot_epoch=1, route_epoch=1
)


def make_assertions(*, all_passed: bool = True) -> list[dict]:
    return [
        {
            "id": name,
            "passed": True if all_passed else (name != "QUOTE_P100_2"),
            "expected_summary": "ok",
            "observed_summary": "ok" if all_passed else "mismatch",
        }
        for name in get_args(AssertionId)
    ]


def setup_db(tmp_path, *, initial_state="RUNNING", cap_microusd=100_000):
    db_path = tmp_path / "opsguardian.db"
    version = apply_migrations(db_path)
    assert version == 1
    conn = connect_sqlite(db_path)
    episode = bootstrap_target_state(
        conn,
        registry_hash="a" * 64,
        initial_route=ROUTE_A1,
        session_id=ID1,
        session_cap_microusd=cap_microusd,
        episode_id=ID2,
        generation=1,
        initial_state=initial_state,
        now=T0,
    )
    return db_path, conn, episode


def open_incident_via_monitor(ctrl: ControllerStore, *, now=T1):
    for idx, suffix in enumerate(("1", "2", "3"), start=1):
        sid = f"00000000-0000-4000-8000-00000000000{suffix}"
        trig_ev = None
        if idx == 3:
            trig_ev = Evidence(
                id=ID3,
                incident_id=ID4,
                kind="functional_probe",
                source_id="monitor",
                observed_at=now,
                route=ROUTE_A1,
                trust_label="TRUSTED_OBSERVATION",
                excerpt="quote total mismatch",
                sha256=canonical_sha256("quote total mismatch"),
                truncated=False,
                redaction_count=0,
            )
        sample = MonitorSample(
            sample_id=sid,
            target_id="orders-lab",
            generation=1,
            observed_at=now,
            route=ROUTE_A1,
            process_ok=True,
            ready_ok=True,
            functional_ok=False,
        )
        ep, inc, stale = ctrl.record_monitor_sample(
            sample,
            trigger_evidence=trig_ev,
            incident_id=ID4,
            fingerprint="f" * 64,
            deadline_at=T_DEADLINE,
        )
        assert not stale
    assert inc is not None
    assert ep.active_incident_id == inc.id
    return inc


def make_envelope(
    *,
    action_id: str,
    incident_id: str,
    lease_id: str,
    operation: dict,
    generation: int = 1,
    expected_route: RouteRef = ROUTE_A1,
    decision_id: str | None = None,
    deadline_at: str = T_DEADLINE,
) -> ActionEnvelope:
    payload = {
        "protocol_version": "2.3",
        "action_id": action_id,
        "incident_id": incident_id,
        "target_id": "orders-lab",
        "lease_id": lease_id,
        "generation": generation,
        "expected_route": expected_route.model_dump(mode="json"),
        "deadline_at": deadline_at,
        "policy_version": "1",
        "operation": operation,
    }
    if decision_id is not None:
        payload["decision_id"] = decision_id
    return ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})


def test_sqlite_pragmas_migrations_and_schema_mismatch(tmp_path):
    empty_db = tmp_path / "unmigrated.db"
    empty_conn = connect_sqlite(empty_db)
    try:
        with pytest.raises(SchemaMismatchError):
            ControllerStore(empty_conn)
    finally:
        empty_conn.close()

    db_path, conn, _ = setup_db(tmp_path)
    try:
        # Re-running apply_migrations on an already-migrated DB is idempotent.
        assert apply_migrations(db_path) == 1
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000

        with pytest.raises(SchemaMismatchError):
            ControllerStore(conn, expected_schema_version=99)

        conn.execute("UPDATE schema_migrations SET sha256 = ? WHERE version = 1", ("0" * 64,))
        with pytest.raises(SchemaMismatchError):
            BrokerStore(conn, expected_schema_version=1)
    finally:
        conn.close()


def test_bootstrap_check_and_monitor_stale_vs_open(tmp_path):
    _, conn, ep = setup_db(tmp_path)
    try:
        broker = BrokerStore(conn)
        ctrl = ControllerStore(conn)
        reader = StoreReader(conn)

        bcheck = BootstrapCheck(
            check_id=ID5,
            suite_sha256=SUITE_SHA,
            route=ROUTE_A1,
            assertions=make_assertions(all_passed=True),
            started_at=T0,
            completed_at=T0,
            passed=True,
            config_sha256=CFG_SHA,
        )
        broker.record_bootstrap_check(bcheck)
        assert reader.get_latest_bootstrap_check() == bcheck

        # Stale generation sample does not increment failure streak.
        stale_sample = MonitorSample(
            sample_id=ID6,
            target_id="orders-lab",
            generation=0,
            observed_at=T1,
            route=ROUTE_A1,
            process_ok=False,
            ready_ok=False,
            functional_ok=False,
        )
        ep_after, inc, stale = ctrl.record_monitor_sample(stale_sample)
        assert stale is True
        assert inc is None
        assert ep_after.failure_streak == 0

        # Mismatched route sample is also stale.
        wrong_route = RouteRef(
            target_id="orders-lab", slot="B", revision_id=REV_ID, slot_epoch=1, route_epoch=2
        )
        ep_after2, inc2, stale2 = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=ID7,
                target_id="orders-lab",
                generation=1,
                observed_at=T1,
                route=wrong_route,
                process_ok=False,
                ready_ok=False,
                functional_ok=False,
            )
        )
        assert stale2 is True
        assert inc2 is None
        assert ep_after2.failure_streak == 0

        opened = open_incident_via_monitor(ctrl)
        assert opened.state == "DETECTED"
        assert opened.episode_id == ep.episode_id
        detail = reader.get_incident_detail(opened.id)
        assert len(detail.evidence) == 1
        assert detail.evidence[0].id == opened.trigger_evidence_id
    finally:
        conn.close()


def test_controller_cannot_commit_terminal_and_broker_finalizes_resolved(tmp_path):
    _, conn, _ = setup_db(tmp_path)
    try:
        ctrl = ControllerStore(conn)
        broker = BrokerStore(conn)
        reader = StoreReader(conn)

        inc = open_incident_via_monitor(ctrl)
        lease = broker.acquire_lease(
            incident_id=inc.id,
            target_id="orders-lab",
            generation=1,
            expires_at=T_LEASE,
            now=T1,
        )

        # Controller cannot commit terminal states.
        for terminal in ("RESOLVED", "ESCALATED", "FAILED_SAFE", "CANCELLED", "RECOVERY_REQUIRED"):
            with pytest.raises(InvalidStateError):
                ctrl.transition_incident(
                    inc.id,
                    terminal,  # type: ignore[arg-type]
                    expected_version=0,
                    satisfied=frozenset({"finalize_resolution_checks"}),
                    now=T1,
                )

        inc = ctrl.transition_incident(
            inc.id,
            "INVESTIGATING",
            expected_version=0,
            satisfied=frozenset({"durable_trigger_and_lease"}),
            now=T1,
        )
        inc = ctrl.transition_incident(
            inc.id,
            "VERIFYING_ACTIVE",
            expected_version=inc.version,
            satisfied=frozenset({"monitor_indicates_self_recovery"}),
            recovery_mode="self",
            now=T1,
        )

        # Record verify_active intent, broker admission, and passing VerificationReceipt.
        env = make_envelope(
            action_id=ID5,
            incident_id=inc.id,
            lease_id=lease.lease_id,
            operation={"name": "verify_active", "arguments": {}},
        )
        ctrl.record_action_intent(env, intended_effect="none", now=T1)
        broker.admit_action(env, now=T1)
        broker.mark_action_running(env.action_id, started_at=T1)

        v_pass = VerificationReceipt(
            verification_id=ID6,
            incident_id=inc.id,
            action_id=env.action_id,
            subject="active",
            candidate_id=None,
            route=ROUTE_A1,
            revision_id=REV_ID,
            slot_epoch=1,
            route_epoch=1,
            generation=1,
            suite_sha256=SUITE_SHA,
            assertions=make_assertions(all_passed=True),
            process_exit_code=0,
            stability_samples=3,
            started_at=T1,
            completed_at=T2,
            duration_ms=100,
            passed=True,
        )
        receipt = Receipt(
            action_id=env.action_id,
            phase="FINISHED",
            result=ToolResult(
                action_id=env.action_id,
                status="OK",
                started_at=T1,
                completed_at=T2,
                duration_ms=100,
                observed_route=ROUTE_A1,
                evidence_ids=[],
                result_summary="active verified",
                artifact_refs=[],
                effect="none",
            ),
            verification=v_pass,
        )
        broker.record_action_result(receipt, env, now=T2)

        # Wrong outcome (recovered instead of self_recovered) must be rejected.
        with pytest.raises(ConflictError):
            broker.finalize_resolution(
                incident_id=inc.id,
                expected_incident_version=inc.version,
                generation=1,
                lease_id=lease.lease_id,
                verification_id=v_pass.verification_id,
                expected_suite_sha256=SUITE_SHA,
                outcome="recovered",
                now=T2,
            )

        # Expired verification (>60s) must be rejected while lease is still valid.
        broker.heartbeat_lease(
            incident_id=inc.id,
            lease_id=lease.lease_id,
            generation=1,
            new_expires_at="2026-11-28T17:02:00.000Z",
            now=T2,
        )
        with pytest.raises(StaleReceiptError):
            broker.finalize_resolution(
                incident_id=inc.id,
                expected_incident_version=inc.version,
                generation=1,
                lease_id=lease.lease_id,
                verification_id=v_pass.verification_id,
                expected_suite_sha256=SUITE_SHA,
                outcome="self_recovered",
                now="2026-11-28T17:01:21.000Z",
            )

        resolved = broker.finalize_resolution(
            incident_id=inc.id,
            expected_incident_version=inc.version,
            generation=1,
            lease_id=lease.lease_id,
            verification_id=v_pass.verification_id,
            expected_suite_sha256=SUITE_SHA,
            outcome="self_recovered",
            now=T3,
        )
        assert resolved.state == "RESOLVED"
        assert resolved.outcome == "self_recovered"
        assert resolved.resolution_verification_id == v_pass.verification_id
        assert reader.get_lease("orders-lab") is None

        ep_after = reader.get_episode("orders-lab")
        assert ep_after.active_incident_id is None
        assert ep_after.suppressed is True

        # Post-terminal report attachment succeeds without mutating terminal fields.
        events, _ = reader.list_incident_events(inc.id)
        report = Report(
            report_id=ID7,
            incident_id=inc.id,
            summary="self recovered and verified",
            outcome="self_recovered",
            created_at=T3,
            first_sequence=events[0].sequence,
            last_sequence=events[-1].sequence,
        )
        ctrl.save_report(report)
        detail = reader.get_incident_detail(inc.id)
        assert detail.incident.report_ref == ID7
        assert detail.incident.state == "RESOLVED"
        jsonl = format_trace_jsonl(events, mode="TEST")
        assert jsonl.startswith(b'{"first_sequence":')

        # Terminal immutability: controller and broker cannot transition or re-close RESOLVED.
        with pytest.raises(InvalidStateError):
            ctrl.transition_incident(
                inc.id,
                "INVESTIGATING",
                expected_version=resolved.version,
                satisfied=frozenset({"durable_trigger_and_lease"}),
                now=T3,
            )
        with pytest.raises(InvalidStateError):
            broker.close_incident(
                incident_id=inc.id,
                expected_incident_version=resolved.version,
                generation=1,
                terminal_state="ESCALATED",
                outcome="escalated",
                satisfied=frozenset({"known_state_no_safe_plan_or_budget"}),
                now=T3,
            )
        with pytest.raises(InvalidStateError):
            ctrl.append_evidence(
                Evidence(
                    id=ID8,
                    incident_id=inc.id,
                    kind="error",
                    source_id="system" if False else "monitor",
                    observed_at=T3,
                    trust_label="TRUSTED_OBSERVATION",
                    excerpt="late",
                    sha256=canonical_sha256("late"),
                    truncated=False,
                    redaction_count=0,
                )
            )
    finally:
        conn.close()


def test_storage_rejects_invalid_verification_bindings_and_retains_diagnostic_failure(tmp_path):
    _, conn, _ = setup_db(tmp_path)
    try:
        ctrl = ControllerStore(conn)
        broker = BrokerStore(conn)
        reader = StoreReader(conn)

        inc = open_incident_via_monitor(ctrl)
        lease = broker.acquire_lease(
            incident_id=inc.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )
        inc = ctrl.transition_incident(
            inc.id,
            "INVESTIGATING",
            expected_version=0,
            satisfied=frozenset({"durable_trigger_and_lease"}),
            now=T1,
        )
        inc = ctrl.transition_incident(
            inc.id,
            "VERIFYING_ACTIVE",
            expected_version=inc.version,
            satisfied=frozenset({"monitor_indicates_self_recovery"}),
            recovery_mode="self",
            now=T1,
        )

        # 1) Authoritative failed verification is preserved as diagnostic record, never eligible for RESOLVED.
        env_fail = make_envelope(
            action_id=ID5,
            incident_id=inc.id,
            lease_id=lease.lease_id,
            operation={"name": "verify_active", "arguments": {}},
        )
        ctrl.record_action_intent(env_fail, intended_effect="none", now=T1)
        broker.admit_action(env_fail, now=T1)

        v_fail = VerificationReceipt(
            verification_id=ID6,
            incident_id=inc.id,
            action_id=env_fail.action_id,
            subject="active",
            candidate_id=None,
            route=ROUTE_A1,
            revision_id=REV_ID,
            slot_epoch=1,
            route_epoch=1,
            generation=1,
            suite_sha256=SUITE_SHA,
            assertions=make_assertions(all_passed=False),
            process_exit_code=1,
            stability_samples=0,
            started_at=T1,
            completed_at=T2,
            duration_ms=50,
            passed=False,
            error_code="VERIFY_FAILED",
        )
        fail_receipt = Receipt(
            action_id=env_fail.action_id,
            phase="FINISHED",
            result=ToolResult(
                action_id=env_fail.action_id,
                status="FAILED",
                error_code="VERIFY_FAILED",
                completed_at=T2,
                duration_ms=50,
                evidence_ids=[],
                result_summary="quote assertion failed",
                artifact_refs=[],
                effect="none",
            ),
            verification=v_fail,
        )
        broker.record_action_result(fail_receipt, env_fail, now=T2)
        with pytest.raises(StaleReceiptError):
            broker.finalize_resolution(
                incident_id=inc.id,
                expected_incident_version=inc.version,
                generation=1,
                lease_id=lease.lease_id,
                verification_id=v_fail.verification_id,
                expected_suite_sha256=SUITE_SHA,
                outcome="self_recovered",
                now=T2,
            )

        # 2) Passing verification attached to UNKNOWN/REJECTED bypassed via model_construct is still rejected at storage boundary.
        env_unk = make_envelope(
            action_id=ID7,
            incident_id=inc.id,
            lease_id=lease.lease_id,
            operation={"name": "verify_active", "arguments": {}},
        )
        ctrl.record_action_intent(env_unk, intended_effect="none", now=T2)
        broker.admit_action(env_unk, now=T2)

        v_pass = VerificationReceipt(
            verification_id=ID8,
            incident_id=inc.id,
            action_id=env_unk.action_id,
            subject="active",
            candidate_id=None,
            route=ROUTE_A1,
            revision_id=REV_ID,
            slot_epoch=1,
            route_epoch=1,
            generation=1,
            suite_sha256=SUITE_SHA,
            assertions=make_assertions(all_passed=True),
            process_exit_code=0,
            stability_samples=3,
            started_at=T2,
            completed_at=T2,
            duration_ms=10,
            passed=True,
        )
        forged_unknown = Receipt.model_construct(
            action_id=env_unk.action_id,
            phase="UNKNOWN",
            result=ToolResult(
                action_id=env_unk.action_id,
                status="UNKNOWN",
                completed_at=T2,
                duration_ms=10,
                evidence_ids=[],
                result_summary="forged",
                artifact_refs=[],
                effect="unknown",
            ),
            verification=v_pass,
            reconciliation=None,
        )
        with pytest.raises(StaleReceiptError):
            broker.record_action_result(forged_unknown, env_unk, now=T2)

        forged_rejected = Receipt.model_construct(
            action_id=env_unk.action_id,
            phase="REJECTED",
            result=ToolResult(
                action_id=env_unk.action_id,
                status="DENIED",
                completed_at=T2,
                duration_ms=10,
                evidence_ids=[],
                result_summary="forged",
                artifact_refs=[],
                effect="none",
            ),
            verification=v_pass,
            reconciliation=None,
        )
        with pytest.raises(StaleReceiptError):
            broker.record_action_result(forged_rejected, env_unk, now=T2)

        forged_applied = Receipt.model_construct(
            action_id=env_unk.action_id,
            phase="FINISHED",
            result=ToolResult(
                action_id=env_unk.action_id,
                status="OK",
                completed_at=T2,
                duration_ms=10,
                evidence_ids=[],
                result_summary="forged",
                artifact_refs=[],
                effect="applied",
            ),
            verification=v_pass,
            reconciliation=None,
        )
        with pytest.raises(StaleReceiptError):
            broker.record_action_result(forged_applied, env_unk, now=T2)

        # Store legitimate UNKNOWN and append-only reconciliation (cannot convert to passing).
        legit_unknown = Receipt(
            action_id=env_unk.action_id,
            phase="UNKNOWN",
            result=ToolResult(
                action_id=env_unk.action_id,
                status="UNKNOWN",
                completed_at=T2,
                duration_ms=10,
                evidence_ids=[],
                result_summary="transport lost",
                artifact_refs=[],
                effect="unknown",
            ),
        )
        broker.record_action_result(legit_unknown, env_unk, now=T2)

        # Raw SQLite CHECK constraint also blocks attaching verification_id to UNKNOWN broker_receipt.
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE broker_receipts SET verification_id = ? WHERE action_id = ?",
                (v_fail.verification_id, env_unk.action_id),
            )

        rec = Reconciliation(
            reconciliation_id="99999999-9999-4999-8999-999999999999",
            action_id=env_unk.action_id,
            incident_id=inc.id,
            operation="verify_active",
            started_at=T2,
            observed_at=T3,
            recorded_at=T3,
            route=ROUTE_A1,
            control_state="RUNNING",
            generation=1,
            effect="none",
            evidence_refs=[],
            audit_sequence=1,
        )
        persisted_rec = broker.record_action_reconciliation(rec)
        stored_receipt = reader.get_receipt(env_unk.action_id)
        assert stored_receipt.phase == "UNKNOWN"
        assert stored_receipt.reconciliation == persisted_rec
    finally:
        conn.close()


def test_rollback_on_failed_audit_write_and_fk_order(tmp_path):
    _, conn, _ = setup_db(tmp_path)
    try:
        ctrl = ControllerStore(conn)
        broker = BrokerStore(conn)
        reader = StoreReader(conn)

        # Direct SQL insert of incident without trigger evidence fails at commit (deferred FK).
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO incidents (
                    id, target_id, episode_id, fingerprint, state, version,
                    trigger_kind, trigger_evidence_id, initial_route_json,
                    attempt_count, decision_count, tool_count, controller_op_count,
                    generation, created_at, updated_at, deadline_at
                ) VALUES (?, 'orders-lab', ?, ?, 'DETECTED', 0, 'monitor', ?, ?, 0, 0, 0, 0, 1, ?, ?, ?)
                """,
                (ID4, ID2, "f" * 64, ID3, ROUTE_A1.wire_bytes().decode("utf-8"), T1, T1, T_DEADLINE),
            )
            conn.execute("COMMIT")
        if conn.in_transaction:
            conn.execute("ROLLBACK")

        inc = open_incident_via_monitor(ctrl)
        broker.acquire_lease(
            incident_id=inc.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )

        # Simulate audit_events failure during transition_incident -> entire transition rolls back.
        conn.execute(
            """
            CREATE TRIGGER fail_audit_insert BEFORE INSERT ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'simulated audit failure');
            END;
            """
        )
        with pytest.raises(AuditUnavailableError):
            ctrl.transition_incident(
                inc.id,
                "INVESTIGATING",
                expected_version=0,
                satisfied=frozenset({"durable_trigger_and_lease"}),
                now=T1,
            )
        assert reader.get_incident(inc.id).state == "DETECTED"
        assert reader.get_incident(inc.id).version == 0
    finally:
        conn.close()


def test_operator_fault_records_decisions_evidence_attachment_and_pagination(tmp_path):
    _, conn, _ = setup_db(tmp_path)
    try:
        ctrl = ControllerStore(conn)
        broker = BrokerStore(conn)
        reader = StoreReader(conn)

        # Operator fault intent and terminal receipt update route_state cleanly.
        op_intent = OperatorIntent(
            operation_id=ID5,
            expected_generation=1,
            expected_route=ROUTE_A1,
            scenario="config",
            admitted_at=T0,
        )
        broker.record_operator_intent(op_intent, request_sha256=canonical_sha256({"s": "config"}))
        route_a2 = RouteRef(
            target_id="orders-lab", slot="A", revision_id="1" * 64, slot_epoch=2, route_epoch=2
        )
        broker.record_operator_receipt(
            OperatorReceipt(
                operation_id=ID5,
                phase="FINISHED",
                result=OperatorResult(
                    effect="applied",
                    status="OK",
                    generation=1,
                    before=ROUTE_A1,
                    after=route_a2,
                    completed_at=T0,
                ),
            )
        )
        assert reader.get_operator_receipt(ID5).result.after == route_a2
        assert reader.get_route_state("orders-lab")[0] == route_a2

        # Open incident on new route, acquire lease, record decision + action + attached evidence.
        for idx in range(1, 4):
            sid = f"00000000-0000-4000-8000-00000000004{idx}"
            trig = None
            if idx == 3:
                trig = Evidence(
                    id=ID3,
                    incident_id=ID4,
                    kind="readiness",
                    source_id="monitor",
                    observed_at=T1,
                    route=route_a2,
                    trust_label="TRUSTED_OBSERVATION",
                    excerpt="503",
                    sha256=canonical_sha256("503"),
                    truncated=False,
                    redaction_count=0,
                )
            _, inc, _ = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=sid,
                    target_id="orders-lab",
                    generation=1,
                    observed_at=T1,
                    route=route_a2,
                    process_ok=True,
                    ready_ok=False,
                    functional_ok=False,
                ),
                trigger_evidence=trig,
                incident_id=ID4,
                fingerprint="f" * 64,
                deadline_at=T_DEADLINE,
            )
        assert inc is not None
        lease = broker.acquire_lease(
            incident_id=inc.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )
        inc = ctrl.transition_incident(
            inc.id,
            "INVESTIGATING",
            expected_version=0,
            satisfied=frozenset({"durable_trigger_and_lease"}),
            now=T1,
        )
        dec = Decision(
            decision_id=ID6,
            incident_id=inc.id,
            model_id="test-model",
            prompt_version="1",
            hypothesis="probe logs",
            evidence_ids=[ID3],
            uncertainty="low",
            action={"name": "get_logs", "arguments": {"component": "app", "lines": 10}},
            expected_result="see config error",
            created_at=T1,
            duration_ms=10,
        )
        ctrl.record_decision(dec, reservation_id=ID7)

        env = make_envelope(
            action_id=ID8,
            incident_id=inc.id,
            lease_id=lease.lease_id,
            expected_route=route_a2,
            decision_id=dec.decision_id,
            operation={"name": "inspect_logs", "arguments": {"component": "app", "lines": 10}},
        )
        ctrl.record_action_intent(env, now=T1)
        broker.admit_action(env, now=T1)
        broker.record_action_result(
            Receipt(
                action_id=env.action_id,
                phase="FINISHED",
                result=ToolResult(
                    action_id=env.action_id,
                    status="OK",
                    completed_at=T2,
                    duration_ms=5,
                    evidence_ids=[],
                    result_summary="logs read",
                    artifact_refs=[],
                    effect="none",
                ),
            ),
            env,
            now=T2,
        )
        log_ev = Evidence(
            id="99999999-9999-4999-8999-999999999998",
            incident_id=inc.id,
            kind="log_excerpt",
            source_id="app",
            observed_at=T2,
            trust_label="UNTRUSTED_CONTENT",
            excerpt="port 8002 refused",
            sha256=canonical_sha256("port 8002 refused"),
            truncated=False,
            redaction_count=0,
            related_action_id=env.action_id,
        )
        ctrl.append_evidence(log_ev)
        ctrl.attach_action_evidence(env.action_id, [log_ev.id], now=T2)

        detail = reader.get_incident_detail(inc.id)
        assert detail.actions[0].result is not None
        assert detail.actions[0].result.evidence_ids == [log_ev.id]
        # Broker receipt remains clean (empty evidence_ids at broker boundary).
        assert reader.get_receipt(env.action_id).result.evidence_ids == []

        items, cursor = reader.list_incidents(limit=1)
        assert len(items) == 1 and items[0].id == inc.id and cursor is None
    finally:
        conn.close()


def test_candidate_lifecycle_healthy_streak_guard_and_audit_sequence(tmp_path):
    _, conn, _ = setup_db(tmp_path)
    try:
        ctrl = ControllerStore(conn)
        broker = BrokerStore(conn)
        reader = StoreReader(conn)

        inc = open_incident_via_monitor(ctrl)
        lease = broker.acquire_lease(
            incident_id=inc.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )
        # Healthy samples while incident/lease active do not advance healthy_streak (S41).
        for idx in range(1, 4):
            ep, _, _ = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=f"00000000-0000-4000-8000-00000000005{idx}",
                    target_id="orders-lab",
                    generation=1,
                    observed_at=T1,
                    route=ROUTE_A1,
                    process_ok=True,
                    ready_ok=True,
                    functional_ok=True,
                )
            )
            assert ep.healthy_streak == 0

        inc = ctrl.transition_incident(
            inc.id, "INVESTIGATING", expected_version=0,
            satisfied=frozenset({"durable_trigger_and_lease"}), now=T1,
        )
        dec = Decision(
            decision_id=ID6,
            incident_id=inc.id,
            model_id="test-model",
            prompt_version="1",
            hypothesis="fix config",
            evidence_ids=[ID3],
            uncertainty="low",
            action={"name": "stage_config", "arguments": {"key": "catalog_port", "value": 8001}},
            expected_result="candidate ready",
            created_at=T1,
            duration_ms=5,
        )
        ctrl.record_decision(dec, reservation_id=ID7)
        inc = ctrl.transition_incident(
            inc.id, "PLANNING", expected_version=inc.version,
            satisfied=frozenset({"valid_mutation_with_evidence"}), now=T1,
        )
        inc = ctrl.transition_incident(
            inc.id, "EXECUTING", expected_version=inc.version,
            satisfied=frozenset({"policy_intent_and_lease"}), recovery_mode="candidate", now=T1,
        )

        cand = CandidateRef(
            candidate_id=ID7,
            incident_id=inc.id,
            slot="B",
            artifact={
                "revision_id": REV_ID,
                "source_sha256": SRC_SHA,
                "config_sha256": CFG_SHA,
                "runtime_digest": RUNTIME_DIGEST,
                "registry_id": "orders-lab-baseline",
            },
            slot_epoch=1,
            created_generation=1,
            base_route=ROUTE_A1,
            created_at=T1,
        )
        env_create = make_envelope(
            action_id=ID5,
            incident_id=inc.id,
            lease_id=lease.lease_id,
            decision_id=dec.decision_id,
            operation={
                "name": "create_candidate",
                "arguments": {"strategy": {"kind": "config", "key": "catalog_port", "value": 8001}},
            },
        )
        ctrl.record_action_intent(env_create, intended_effect="mutation", charge_attempt=True, now=T1)
        broker.admit_action(env_create, now=T1)
        broker.record_action_result(
            Receipt(
                action_id=env_create.action_id,
                phase="FINISHED",
                result=ToolResult(
                    action_id=env_create.action_id,
                    status="OK",
                    completed_at=T1,
                    duration_ms=10,
                    candidate=cand,
                    evidence_ids=[],
                    result_summary="candidate created",
                    artifact_refs=[],
                    effect="applied",
                ),
            ),
            env_create,
            now=T1,
        )

        # Verify candidate in VERIFYING_CANDIDATE and confirm candidate receipt cannot finalize RESOLVED.
        inc = ctrl.transition_incident(
            inc.id, "VERIFYING_CANDIDATE", expected_version=inc.version,
            satisfied=frozenset({"candidate_prepared"}), candidate_id=cand.candidate_id, now=T2,
        )
        env_ver = make_envelope(
            action_id=ID8,
            incident_id=inc.id,
            lease_id=lease.lease_id,
            operation={"name": "verify_candidate", "arguments": {"candidate_id": cand.candidate_id}},
        )
        ctrl.record_action_intent(env_ver, intended_effect="none", now=T2)
        broker.admit_action(env_ver, now=T2)
        v_cand = VerificationReceipt(
            verification_id="99999999-9999-4999-8999-999999999997",
            incident_id=inc.id,
            action_id=env_ver.action_id,
            subject="candidate",
            candidate_id=cand.candidate_id,
            route=None,
            revision_id=REV_ID,
            slot_epoch=1,
            generation=1,
            suite_sha256=SUITE_SHA,
            assertions=make_assertions(all_passed=True),
            process_exit_code=0,
            stability_samples=3,
            started_at=T2,
            completed_at=T2,
            duration_ms=20,
            passed=True,
        )
        broker.record_action_result(
            Receipt(
                action_id=env_ver.action_id,
                phase="FINISHED",
                result=ToolResult(
                    action_id=env_ver.action_id,
                    status="OK",
                    completed_at=T2,
                    duration_ms=20,
                    candidate=cand,
                    evidence_ids=[],
                    result_summary="candidate verified",
                    artifact_refs=[],
                    effect="none",
                ),
                verification=v_cand,
            ),
            env_ver,
            now=T2,
        )
        inc = ctrl.transition_incident(
            inc.id, "PROMOTING", expected_version=inc.version,
            satisfied=frozenset({"bound_verification_and_reserve"}), now=T2,
        )
        inc = ctrl.transition_incident(
            inc.id, "VERIFYING_ACTIVE", expected_version=inc.version,
            satisfied=frozenset({"verified_route_update"}), now=T2,
        )
        with pytest.raises(StaleReceiptError):
            broker.finalize_resolution(
                incident_id=inc.id,
                expected_incident_version=inc.version,
                generation=1,
                lease_id=lease.lease_id,
                verification_id=v_cand.verification_id,
                expected_suite_sha256=SUITE_SHA,
                outcome="recovered",
                now=T2,
            )

        events, next_after = reader.list_events(after=0, limit=500)
        seqs = [e.sequence for e in events]
        assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
        assert next_after == seqs[-1]
    finally:
        conn.close()
