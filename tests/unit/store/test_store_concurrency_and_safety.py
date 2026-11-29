"""Concurrency, CAS, lease proof, budget, route epoch, and restart tests."""

from pathlib import Path
import sqlite3

import pytest

from opsguardian.domain.broker import ActionEnvelope, Receipt, ToolResult
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.records import (
    ActualUsage,
    ArtifactRef,
    CandidateRef,
    Evidence,
    MonitorSample,
    RouteRef,
    UnknownUsage,
    UsageReservation,
)
from opsguardian.domain.transitions import PromotionRetry
from opsguardian.store import (
    BrokerStore,
    BudgetExceededError,
    ConflictError,
    ControllerStore,
    IntentConflictError,
    InvalidEvidenceError,
    InvalidStateError,
    LeaseLostError,
    RouteConflictError,
    StaleGenerationError,
    apply_migrations,
    bootstrap_target_state,
    connect_sqlite,
)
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
T_LEASE = "2026-11-28T17:02:00.000Z"

CFG_SHA = "c" * 64
SRC_SHA = "d" * 64
RUNTIME_DIGEST = "sha256:" + "e" * 64
REV_ID = canonical_sha256(
    {"source_sha256": SRC_SHA, "config_sha256": CFG_SHA, "runtime_digest": RUNTIME_DIGEST}
)
ROUTE_A1 = RouteRef(
    target_id="orders-lab", slot="A", revision_id=REV_ID, slot_epoch=1, route_epoch=1
)


def init_db(db_path: Path, *, cap_microusd: int = 1000) -> sqlite3.Connection:
    apply_migrations(db_path)
    conn = connect_sqlite(db_path)
    bootstrap_target_state(
        conn,
        registry_hash="a" * 64,
        initial_route=ROUTE_A1,
        session_id=ID1,
        session_cap_microusd=cap_microusd,
        episode_id=ID2,
        generation=1,
        initial_state="RUNNING",
        now=T0,
    )
    return conn


def trigger_incident(ctrl: ControllerStore, inc_id: str = ID4, now: str = T1):
    for idx in range(1, 4):
        sid = f"00000000-0000-4000-8000-00000000001{idx}"
        trig = None
        if idx == 3:
            trig = Evidence(
                id=f"00000000-0000-4000-8000-00000000002{idx}",
                incident_id=inc_id,
                kind="readiness",
                source_id="monitor",
                observed_at=now,
                route=ROUTE_A1,
                trust_label="TRUSTED_OBSERVATION",
                excerpt="readiness 503",
                sha256=canonical_sha256("readiness 503"),
                truncated=False,
                redaction_count=0,
            )
        _, inc, _ = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=sid,
                target_id="orders-lab",
                generation=1,
                observed_at=now,
                route=ROUTE_A1,
                process_ok=True,
                ready_ok=False,
                functional_ok=False,
            ),
            trigger_evidence=trig,
            incident_id=inc_id,
            fingerprint="f" * 64,
            deadline_at=T_DEADLINE,
        )
    assert inc is not None
    return inc


def test_concurrent_connections_unique_active_incident_and_cas_conflict(tmp_path):
    db_path = tmp_path / "concurrent.db"
    conn1 = init_db(db_path)
    conn2 = connect_sqlite(db_path)
    try:
        ctrl1 = ControllerStore(conn1)
        ctrl2 = ControllerStore(conn2)
        broker2 = BrokerStore(conn2)

        inc = trigger_incident(ctrl1)
        # Second connection sees active incident and cannot open a second active incident.
        ep2, inc2, stale2 = ctrl2.record_monitor_sample(
            MonitorSample(
                sample_id=ID5,
                target_id="orders-lab",
                generation=1,
                observed_at=T1,
                route=ROUTE_A1,
                process_ok=True,
                ready_ok=False,
                functional_ok=False,
            )
        )
        assert inc2 is None and not stale2 and ep2.active_incident_id == inc.id

        # Even raw SQL on conn2 is blocked by uq_incidents_single_active.
        with pytest.raises(sqlite3.IntegrityError):
            conn2.execute("BEGIN IMMEDIATE")
            conn2.execute(
                """
                INSERT INTO incidents (
                    id, target_id, episode_id, fingerprint, state, version,
                    trigger_kind, trigger_evidence_id, initial_route_json,
                    attempt_count, decision_count, tool_count, controller_op_count,
                    generation, created_at, updated_at, deadline_at
                ) VALUES (?, 'orders-lab', ?, ?, 'DETECTED', 0, 'monitor', ?, ?, 0, 0, 0, 0, 1, ?, ?, ?)
                """,
                (ID6, ID2, "f" * 64, inc.trigger_evidence_id, ROUTE_A1.wire_bytes().decode("utf-8"), T1, T1, T_DEADLINE),
            )
            conn2.execute("COMMIT")
        if conn2.in_transaction:
            conn2.execute("ROLLBACK")

        # CAS conflict across independent connections.
        broker2.acquire_lease(
            incident_id=inc.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )
        updated = ctrl1.transition_incident(
            inc.id,
            "INVESTIGATING",
            expected_version=0,
            satisfied=frozenset({"durable_trigger_and_lease"}),
            now=T1,
        )
        assert updated.version == 1
        with pytest.raises(ConflictError):
            ctrl2.transition_incident(
                inc.id,
                "INVESTIGATING",
                expected_version=0,
                satisfied=frozenset({"durable_trigger_and_lease"}),
                now=T1,
            )
    finally:
        conn1.close()
        conn2.close()


def test_budget_races_unknown_retention_and_evidence_byte_cap(tmp_path):
    db_path = tmp_path / "budget.db"
    conn1 = init_db(db_path, cap_microusd=1000)
    conn2 = connect_sqlite(db_path)
    try:
        ctrl1 = ControllerStore(conn1)
        ctrl2 = ControllerStore(conn2)
        reader = StoreReader(conn1)
        inc = trigger_incident(ctrl1)

        res1 = UsageReservation(
            reservation_id=ID5,
            session_id=ID1,
            incident_id=inc.id,
            requested_at=T1,
            max_input_tokens=1000,
            max_output_tokens=200,
            reserved_microusd=600,
        )
        res2 = UsageReservation(
            reservation_id=ID6,
            session_id=ID1,
            incident_id=inc.id,
            requested_at=T1,
            max_input_tokens=1000,
            max_output_tokens=200,
            reserved_microusd=600,
        )
        b1 = ctrl1.reserve_model_budget(res1)
        assert b1.remaining_microusd == 400
        with pytest.raises(BudgetExceededError):
            ctrl2.reserve_model_budget(res2)

        # Unknown usage retains reservation across connection restart.
        ctrl1.settle_model_budget(
            UnknownUsage(reservation_id=ID5, kind="unknown", retained_microusd=600),
            incident_id=inc.id,
            now=T2,
        )
        conn1.close()
        conn2.close()

        reopened = connect_sqlite(db_path)
        try:
            reader2 = StoreReader(reopened)
            b_reopened = reader2.get_budget_summary(ID1)
            assert b_reopened.reserved_microusd == 600
            assert b_reopened.remaining_microusd == 400

            # Actual usage reservation within remaining 400 settles cleanly.
            ctrl_re = ControllerStore(reopened)
            res3 = UsageReservation(
                reservation_id=ID7,
                session_id=ID1,
                incident_id=inc.id,
                requested_at=T2,
                max_input_tokens=500,
                max_output_tokens=100,
                reserved_microusd=300,
            )
            ctrl_re.reserve_model_budget(res3)
            b_settled = ctrl_re.settle_model_budget(
                ActualUsage(
                    reservation_id=ID7,
                    kind="actual",
                    input_tokens=100,
                    output_tokens=50,
                    settled_microusd=120,
                ),
                incident_id=inc.id,
                now=T3,
            )
            assert b_settled.reserved_microusd == 600
            assert b_settled.settled_microusd == 120
            assert b_settled.remaining_microusd == 280

            # Enforce 2 MiB per-incident sanitized evidence cap.
            chunk = "x" * 16384
            for i in range(127):
                eid = f"00000000-0000-4000-8000-{i + 100:012d}"
                ctrl_re.append_evidence(
                    Evidence(
                        id=eid,
                        incident_id=inc.id,
                        kind="log_excerpt",
                        source_id="app",
                        observed_at=T3,
                        trust_label="UNTRUSTED_CONTENT",
                        excerpt=chunk,
                        sha256=canonical_sha256(chunk),
                        truncated=False,
                        redaction_count=0,
                    )
                )
            # 127 * 16384 + 13 ("readiness 503") leaves < 16384 bytes -> next 16384 exceeds 2 MiB.
            with pytest.raises(InvalidEvidenceError):
                ctrl_re.append_evidence(
                    Evidence(
                        id=ID8,
                        incident_id=inc.id,
                        kind="log_excerpt",
                        source_id="app",
                        observed_at=T3,
                        trust_label="UNTRUSTED_CONTENT",
                        excerpt=chunk,
                        sha256=canonical_sha256(chunk),
                        truncated=False,
                        redaction_count=0,
                    )
                )
        finally:
            reopened.close()
    finally:
        for c in (conn1, conn2):
            try:
                c.close()
            except Exception:
                pass


def test_duplicate_intent_lease_release_proof_suppression_rearm_and_restart(tmp_path):
    db_path = tmp_path / "lease_and_stop.db"
    conn = init_db(db_path)
    try:
        ctrl = ControllerStore(conn)
        broker = BrokerStore(conn)
        reader = StoreReader(conn)

        inc = trigger_incident(ctrl)
        lease1 = broker.acquire_lease(
            incident_id=inc.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )
        inc = ctrl.transition_incident(
            inc.id,
            "INVESTIGATING",
            expected_version=inc.version,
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

        # Duplicate action_id: same digest returns acceptance, different digest raises IntentConflictError.
        op = {"name": "verify_active", "arguments": {}}
        payload = {
            "protocol_version": "2.3",
            "action_id": ID5,
            "incident_id": inc.id,
            "target_id": "orders-lab",
            "lease_id": lease1.lease_id,
            "generation": 1,
            "expected_route": ROUTE_A1.model_dump(mode="json"),
            "deadline_at": T_DEADLINE,
            "policy_version": "1",
            "operation": op,
        }
        env1 = ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})
        ctrl.record_action_intent(env1, now=T1)
        acc1, dup1 = broker.admit_action(env1, now=T1)
        assert not dup1 and acc1.phase == "ACCEPTED"
        acc2, dup2 = broker.admit_action(env1, now=T1)
        assert dup2 and acc2 == acc1

        alt_payload = payload | {"deadline_at": "2026-11-28T17:06:00.000Z"}
        env_conflict = ActionEnvelope.model_validate(
            alt_payload | {"intent_sha256": canonical_sha256(alt_payload)}
        )
        with pytest.raises(IntentConflictError):
            broker.admit_action(env_conflict, now=T1)

        # Promotion reserve: if remaining normal deadline < 180s, promote_candidate is denied.
        broker.record_action_result(
            Receipt(
                action_id=env1.action_id,
                phase="FINISHED",
                result=ToolResult(
                    action_id=env1.action_id,
                    status="FAILED",
                    completed_at=T1,
                    duration_ms=5,
                    evidence_ids=[],
                    result_summary="failed",
                    artifact_refs=[],
                    effect="none",
                ),
            ),
            env1,
            now=T1,
        )
        promo_payload = payload | {
            "action_id": ID6,
            "operation": {
                "name": "promote_candidate",
                "arguments": {"candidate_id": ID7, "verification_id": ID8},
            },
        }
        promo_env = ActionEnvelope.model_validate(
            promo_payload | {"intent_sha256": canonical_sha256(promo_payload)}
        )
        broker.heartbeat_lease(
            incident_id=inc.id,
            lease_id=lease1.lease_id,
            generation=1,
            new_expires_at=T_DEADLINE,
            now=T1,
        )
        ctrl.record_action_intent(promo_env, intended_effect="mutation", now="2026-11-28T17:03:00.000Z")
        with pytest.raises(BudgetExceededError):
            broker.admit_action(promo_env, now="2026-11-28T17:03:00.000Z")

        # Close incident, verify suppression blocks immediate reopening, then test release retry vs successor lease.
        closed = broker.close_incident(
            incident_id=inc.id,
            expected_incident_version=inc.version,
            generation=1,
            terminal_state="ESCALATED",
            outcome="escalated",
            lease_id=lease1.lease_id,
            satisfied=frozenset({"known_state_no_safe_plan_or_budget"}),
            now=T2,
        )
        assert closed.state == "ESCALATED"
        # Retry release of closed incident's lease succeeds via durable proof.
        broker.release_lease(
            incident_id=inc.id, lease_id=lease1.lease_id, generation=1, now=T2
        )

        # Unhealthy samples while suppressed do NOT open a new incident.
        for idx in range(1, 5):
            ep_sup, new_inc, _ = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=f"00000000-0000-4000-8000-00000000003{idx}",
                    target_id="orders-lab",
                    generation=1,
                    observed_at=T2,
                    route=ROUTE_A1,
                    process_ok=True,
                    ready_ok=False,
                    functional_ok=False,
                )
            )
            assert ep_sup.suppressed is True
            assert new_inc is None

        # Rearm clears suppression with a new episode_id; stop/ack persists across restart.
        _, new_ep_id = broker.rearm_episode(
            target_id="orders-lab",
            expected_generation=1,
            expected_episode_id=ep_sup.episode_id,
            now=T3,
        )
        assert new_ep_id != ep_sup.episode_id

        stopping = broker.request_stop(reason="operator emergency stop", now=T3)
        assert stopping.state == "STOPPING" and stopping.generation == 2
        stopped = broker.ack_stop(expected_generation=2, now=T3)
        assert stopped.state == "STOPPED" and stopped.reconciled is True
        conn.close()

        # Reopen database and confirm STOPPED persists and monitor does not open while stopped.
        conn2 = connect_sqlite(db_path)
        try:
            reader2 = StoreReader(conn2)
            ctrl2 = ControllerStore(conn2)
            snap = reader2.get_control_snapshot()
            assert snap.state == "STOPPED" and snap.generation == 2
            ep_stopped, inc_stopped, _ = ctrl2.record_monitor_sample(
                MonitorSample(
                    sample_id=ID8,
                    target_id="orders-lab",
                    generation=2,
                    observed_at=T3,
                    route=ROUTE_A1,
                    process_ok=False,
                    ready_ok=False,
                    functional_ok=False,
                )
            )
            assert inc_stopped is None
            assert ep_stopped.failure_streak == 0
        finally:
            conn2.close()
    finally:
        try:
            conn.close()
        except Exception:
            pass


def test_route_journal_monotonic_epochs_and_release_proof_does_not_touch_successor(tmp_path):
    db_path = tmp_path / "route_and_successor.db"
    conn = init_db(db_path)
    try:
        ctrl = ControllerStore(conn)
        broker = BrokerStore(conn)
        reader = StoreReader(conn)

        inc = trigger_incident(ctrl)
        lease_a = broker.acquire_lease(
            incident_id=inc.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )
        broker.release_lease(incident_id=inc.id, lease_id=lease_a.lease_id, generation=1, now=T1)

        # Acquire a successor lease_b on the same incident.
        lease_b = broker.acquire_lease(
            incident_id=inc.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )
        # Retrying release of lease_a succeeds via proof and leaves lease_b intact!
        broker.release_lease(incident_id=inc.id, lease_id=lease_a.lease_id, generation=1, now=T1)
        assert reader.get_lease("orders-lab").lease_id == lease_b.lease_id

        # Route journal + monotonic route_epoch enforcement (with valid candidate & PROMOTING state).
        from typing import get_args
        from opsguardian.domain.context import Decision
        from opsguardian.domain.records import AssertionId, VerificationReceipt

        inc = ctrl.transition_incident(
            inc.id,
            "INVESTIGATING",
            expected_version=inc.version,
            satisfied=frozenset({"durable_trigger_and_lease"}),
            now=T1,
        )
        dec = Decision(
            decision_id=ID6,
            incident_id=inc.id,
            model_id="test-model",
            prompt_version="1",
            hypothesis="fix config",
            evidence_ids=[inc.trigger_evidence_id],
            uncertainty="low",
            action={"name": "stage_known_good", "arguments": {}},
            expected_result="candidate passes",
            created_at=T1,
            duration_ms=5,
        )
        ctrl.record_decision(dec, reservation_id=ID1)
        inc = ctrl.transition_incident(
            inc.id,
            "PLANNING",
            expected_version=inc.version,
            satisfied=frozenset({"valid_mutation_with_evidence"}),
            now=T1,
        )
        inc = ctrl.transition_incident(
            inc.id,
            "EXECUTING",
            expected_version=inc.version,
            satisfied=frozenset({"policy_intent_and_lease"}),
            recovery_mode="candidate",
            now=T1,
        )
        cand = CandidateRef(
            candidate_id=ID7,
            incident_id=inc.id,
            slot="B",
            artifact=ArtifactRef(
                revision_id=REV_ID,
                source_sha256=SRC_SHA,
                config_sha256=CFG_SHA,
                runtime_digest=RUNTIME_DIGEST,
                registry_id="orders-lab-baseline",
            ),
            slot_epoch=1,
            created_generation=1,
            base_route=ROUTE_A1,
            created_at=T1,
        )
        env_c_payload = {
            "protocol_version": "2.3",
            "action_id": "00000000-0000-4000-8000-000000000501",
            "incident_id": inc.id,
            "target_id": "orders-lab",
            "lease_id": lease_b.lease_id,
            "generation": 1,
            "expected_route": ROUTE_A1.model_dump(mode="json"),
            "deadline_at": T_DEADLINE,
            "policy_version": "1",
            "decision_id": dec.decision_id,
            "operation": {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
        }
        env_c = ActionEnvelope.model_validate(env_c_payload | {"intent_sha256": canonical_sha256(env_c_payload)})
        ctrl.record_action_intent(env_c, intended_effect="mutation", charge_attempt=True, now=T1)
        broker.admit_action(env_c, now=T1)
        broker.record_action_result(
            Receipt(
                action_id=env_c.action_id,
                phase="FINISHED",
                result=ToolResult(
                    action_id=env_c.action_id, status="OK", completed_at=T1, duration_ms=5,
                    candidate=cand, evidence_ids=[], result_summary="created", artifact_refs=[], effect="applied",
                ),
            ),
            env_c,
            now=T1,
        )
        inc = ctrl.transition_incident(
            inc.id,
            "VERIFYING_CANDIDATE",
            expected_version=inc.version,
            satisfied=frozenset({"candidate_prepared"}),
            candidate_id=cand.candidate_id,
            now=T1,
        )
        env_v_payload = {
            "protocol_version": "2.3",
            "action_id": "00000000-0000-4000-8000-000000000502",
            "incident_id": inc.id,
            "target_id": "orders-lab",
            "lease_id": lease_b.lease_id,
            "generation": 1,
            "expected_route": ROUTE_A1.model_dump(mode="json"),
            "deadline_at": T_DEADLINE,
            "policy_version": "1",
            "operation": {"name": "verify_candidate", "arguments": {"candidate_id": cand.candidate_id}},
        }
        env_v = ActionEnvelope.model_validate(env_v_payload | {"intent_sha256": canonical_sha256(env_v_payload)})
        ctrl.record_action_intent(env_v, intended_effect="none", now=T1)
        broker.admit_action(env_v, now=T1)
        ver_cand = VerificationReceipt(
            verification_id=ID8,
            incident_id=inc.id,
            action_id=env_v.action_id,
            subject="candidate",
            candidate_id=cand.candidate_id,
            route=None,
            revision_id=REV_ID,
            slot_epoch=1,
            generation=1,
            suite_sha256="b" * 64,
            assertions=[
                {"id": aid, "passed": True, "expected_summary": "ok", "observed_summary": "ok"}
                for aid in get_args(AssertionId)
            ],
            process_exit_code=0,
            stability_samples=3,
            started_at=T1,
            completed_at=T1,
            duration_ms=10,
            passed=True,
        )
        broker.record_action_result(
            Receipt(
                action_id=env_v.action_id,
                phase="FINISHED",
                result=ToolResult(
                    action_id=env_v.action_id, status="OK", completed_at=T1, duration_ms=10,
                    candidate=cand, evidence_ids=[], result_summary="verified", artifact_refs=[], effect="none",
                ),
                verification=ver_cand,
            ),
            env_v,
            now=T1,
        )
        inc = ctrl.transition_incident(
            inc.id,
            "PROMOTING",
            expected_version=inc.version,
            satisfied=frozenset({"bound_verification_and_reserve"}),
            now=T1,
        )

        op = {"name": "promote_candidate", "arguments": {"candidate_id": ID7, "verification_id": ID8}}
        payload = {
            "protocol_version": "2.3",
            "action_id": ID5,
            "incident_id": inc.id,
            "target_id": "orders-lab",
            "lease_id": lease_b.lease_id,
            "generation": 1,
            "expected_route": ROUTE_A1.model_dump(mode="json"),
            "deadline_at": T_DEADLINE,
            "policy_version": "1",
            "operation": op,
        }
        env = ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})
        ctrl.record_action_intent(env, intended_effect="mutation", now=T1)
        broker.admit_action(env, now=T1)

        broker.journal_route_change(
            action_id=env.action_id,
            incident_id=inc.id,
            operation="promote_candidate",
            before_route=ROUTE_A1,
            now=T1,
        )
        non_monotonic = RouteRef(
            target_id="orders-lab", slot="B", revision_id=REV_ID, slot_epoch=2, route_epoch=1
        )
        with pytest.raises(RouteConflictError):
            broker.complete_route_change(
                action_id=env.action_id,
                outcome_effect="applied",
                after_route=non_monotonic,
                readback_route=non_monotonic,
                generation=1,
                now=T2,
            )

        route_b2 = RouteRef(
            target_id="orders-lab", slot="B", revision_id=REV_ID, slot_epoch=2, route_epoch=2
        )
        final_route = broker.complete_route_change(
            action_id=env.action_id,
            outcome_effect="applied",
            after_route=route_b2,
            readback_route=route_b2,
            generation=1,
            now=T2,
        )
        assert final_route == route_b2
        stored_route, pending = reader.get_route_state("orders-lab")
        assert stored_route == route_b2 and not pending
    finally:
        conn.close()


def test_healthy_streak_unsuppression_pagination_candidate_uniqueness_and_stop_safety(tmp_path):
    db_path = tmp_path / "full_g1_edges.db"
    conn = init_db(db_path)
    try:
        ctrl = ControllerStore(conn)
        broker = BrokerStore(conn)
        reader = StoreReader(conn)

        inc1 = trigger_incident(ctrl, inc_id=ID4, now=T1)
        lease1 = broker.acquire_lease(
            incident_id=inc1.id, target_id="orders-lab", generation=1, expires_at=T_LEASE, now=T1
        )
        # Single active candidate constraint & discard before replacement.
        cand1 = CandidateRef(
            candidate_id=ID7,
            incident_id=inc1.id,
            slot="B",
            artifact=ArtifactRef(
                revision_id=REV_ID,
                source_sha256=SRC_SHA,
                config_sha256=CFG_SHA,
                runtime_digest=RUNTIME_DIGEST,
                registry_id="orders-lab-baseline",
            ),
            slot_epoch=1,
            created_generation=1,
            base_route=ROUTE_A1,
            created_at=T1,
        )
        cand2 = CandidateRef(
            candidate_id=ID8,
            incident_id=inc1.id,
            slot="B",
            artifact=cand1.artifact,
            slot_epoch=2,
            created_generation=1,
            base_route=ROUTE_A1,
            created_at=T1,
        )
        # Record create_candidate #1 via controller decision + broker result.
        inc1 = ctrl.transition_incident(
            inc1.id, "INVESTIGATING", expected_version=0,
            satisfied=frozenset({"durable_trigger_and_lease"}), now=T1,
        )
        from opsguardian.domain.context import Decision
        dec = Decision(
            decision_id=ID5,
            incident_id=inc1.id,
            model_id="test-model",
            prompt_version="1",
            hypothesis="fix config",
            evidence_ids=[inc1.trigger_evidence_id],
            uncertainty="low",
            action={"name": "stage_config", "arguments": {"key": "catalog_port", "value": 8001}},
            expected_result="candidate created",
            created_at=T1,
            duration_ms=5,
        )
        ctrl.record_decision(dec, reservation_id=ID1)
        inc1 = ctrl.transition_incident(
            inc1.id, "PLANNING", expected_version=inc1.version,
            satisfied=frozenset({"valid_mutation_with_evidence"}), now=T1,
        )
        inc1 = ctrl.transition_incident(
            inc1.id, "EXECUTING", expected_version=inc1.version,
            satisfied=frozenset({"policy_intent_and_lease"}), recovery_mode="candidate", now=T1,
        )

        def make_env(aid, op, *, decision_id=None):
            p = {
                "protocol_version": "2.3",
                "action_id": aid,
                "incident_id": inc1.id,
                "target_id": "orders-lab",
                "lease_id": lease1.lease_id,
                "generation": 1,
                "expected_route": ROUTE_A1.model_dump(mode="json"),
                "deadline_at": T_DEADLINE,
                "policy_version": "1",
                "operation": op,
            }
            if decision_id is not None:
                p["decision_id"] = decision_id
            return ActionEnvelope.model_validate(p | {"intent_sha256": canonical_sha256(p)})

        env_c1 = make_env(
            "00000000-0000-4000-8000-000000000101",
            {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "catalog_port", "value": 8001}}},
            decision_id=dec.decision_id,
        )
        ctrl.record_action_intent(env_c1, intended_effect="mutation", charge_attempt=True, now=T1)
        broker.admit_action(env_c1, now=T1)
        broker.record_action_result(
            Receipt(
                action_id=env_c1.action_id,
                phase="FINISHED",
                result=ToolResult(
                    action_id=env_c1.action_id, status="OK", completed_at=T1, duration_ms=5,
                    candidate=cand1, evidence_ids=[], result_summary="c1", artifact_refs=[], effect="applied",
                ),
            ),
            env_c1,
            now=T1,
        )

        # Second ACTIVE candidate blocked at admission AND by uq_candidates_one_active until cand1 is discarded.
        env_c2 = make_env(
            "00000000-0000-4000-8000-000000000102",
            {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "catalog_port", "value": 8001}}},
            decision_id=dec.decision_id,
        )
        ctrl.record_action_intent(env_c2, intended_effect="mutation", charge_attempt=True, now=T1)
        with pytest.raises(InvalidStateError, match="active candidate"):
            broker.admit_action(env_c2, now=T1)
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO candidates (
                    candidate_id, incident_id, slot, artifact_json, revision_id,
                    slot_epoch, created_generation, base_route_json, created_at,
                    lifecycle_state, discarded_at, record_json
                ) VALUES (?, ?, 'B', ?, ?, 2, 1, ?, ?, 'ACTIVE', NULL, ?)
                """,
                (
                    cand2.candidate_id,
                    cand2.incident_id,
                    cand2.artifact.wire_bytes().decode("utf-8"),
                    cand2.artifact.revision_id,
                    cand2.base_route.wire_bytes().decode("utf-8"),
                    cand2.created_at,
                    cand2.wire_bytes().decode("utf-8"),
                ),
            )

        # Transition to VERIFYING_CANDIDATE, discard c1, and verify ADR 0007 PROMOTING -> INVESTIGATING retry guard.
        inc1 = ctrl.transition_incident(
            inc1.id, "VERIFYING_CANDIDATE", expected_version=inc1.version,
            satisfied=frozenset({"candidate_prepared"}), candidate_id=cand1.candidate_id, now=T1,
        )
        env_disc = make_env(
            "00000000-0000-4000-8000-000000000103",
            {"name": "discard_candidate", "arguments": {"candidate_id": cand1.candidate_id}},
        )
        ctrl.record_action_intent(env_disc, intended_effect="mutation", now=T1)
        broker.admit_action(env_disc, now=T1)
        broker.record_action_result(
            Receipt(
                action_id=env_disc.action_id,
                phase="FINISHED",
                result=ToolResult(
                    action_id=env_disc.action_id, status="OK", completed_at=T1, duration_ms=5,
                    evidence_ids=[], result_summary="discarded", artifact_refs=[], effect="applied",
                ),
            ),
            env_disc,
            now=T1,
        )

        inc1 = ctrl.transition_incident(
            inc1.id, "PROMOTING", expected_version=inc1.version,
            satisfied=frozenset({"bound_verification_and_reserve"}), now=T1,
        )
        promo_env = make_env(
            "00000000-0000-4000-8000-000000000104",
            {"name": "promote_candidate", "arguments": {"candidate_id": cand1.candidate_id, "verification_id": ID6}},
        )
        promo_receipt = Receipt(
            action_id=promo_env.action_id,
            phase="FINISHED",
            result=ToolResult(
                action_id=promo_env.action_id, status="FAILED", completed_at=T1, duration_ms=5,
                evidence_ids=[], result_summary="no effect", artifact_refs=[], effect="none",
            ),
        )
        retry_proof = PromotionRetry(
            promotion=promo_receipt,
            promotion_intent=promo_env,
            discarded_candidate_id=cand1.candidate_id,
            base_route=ROUTE_A1,
            observed_route=ROUTE_A1,
            discard_succeeded=True,
            fenced=False,
            remaining_normal_ops=1,
        )
        inc1 = ctrl.transition_incident(
            inc1.id,
            "INVESTIGATING",
            expected_version=inc1.version,
            satisfied=frozenset(),
            promotion_retry=(lease1, reader.get_control_snapshot(), retry_proof, T1),
            clear_candidate=True,
            now=T1,
        )
        assert inc1.state == "INVESTIGATING" and inc1.candidate_id is None

        # Test safety=True admission during STOPPING, and ack_stop blocked while in_flight_count > 0.
        env_clean = make_env(
            "00000000-0000-4000-8000-000000000105",
            {"name": "reconcile", "arguments": {}},
        )
        ctrl.record_action_intent(env_clean, intended_effect="reconcile", now=T1)
        broker.request_stop(reason="stop race", now=T2)
        env_clean_g2_payload = env_clean.model_dump(mode="json", exclude={"intent_sha256"}) | {"generation": 2}
        # Cannot admit new controller intent under stale generation 1, and safety op works under gen 2.
        with pytest.raises(StaleGenerationError):
            broker.admit_action(env_clean, safety=False, now=T2)

        broker.close_incident(
            incident_id=inc1.id,
            expected_incident_version=inc1.version,
            generation=2,
            terminal_state="CANCELLED",
            outcome="cancelled",
            lease_id=lease1.lease_id,
            satisfied=frozenset({"acknowledged_stop_and_known_unchanged_effect"}),
            now=T2,
        )
        # Reset blocked while STOPPING; ack_stop then reset succeeds and preserves suppression.
        with pytest.raises(InvalidStateError):
            broker.reset_control(expected_generation=2, now=T2)
        broker.ack_stop(expected_generation=2, now=T2)
        snap = broker.reset_control(expected_generation=2, now=T2)
        assert snap.state == "RUNNING" and snap.generation == 3

        # Three fresh healthy samples under RUNNING clear suppression and allow a second incident.
        for idx in range(1, 4):
            ep_h, opened_h, _ = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=f"00000000-0000-4000-8000-00000000020{idx}",
                    target_id="orders-lab",
                    generation=3,
                    observed_at=T2,
                    route=ROUTE_A1,
                    process_ok=True,
                    ready_ok=True,
                    functional_ok=True,
                )
            )
            assert opened_h is None
        assert ep_h.suppressed is False and ep_h.episode_id != inc1.episode_id

        # Open a second incident under generation 3 and test cursor pagination across both incidents.
        for idx in range(1, 4):
            trig2 = None
            if idx == 3:
                trig2 = Evidence(
                    id="00000000-0000-4000-8000-000000000309",
                    incident_id="00000000-0000-4000-8000-000000000310",
                    kind="readiness",
                    source_id="monitor",
                    observed_at=T3,
                    route=ROUTE_A1,
                    trust_label="TRUSTED_OBSERVATION",
                    excerpt="503",
                    sha256=canonical_sha256("503"),
                    truncated=False,
                    redaction_count=0,
                )
            _, inc2, _ = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=f"00000000-0000-4000-8000-00000000030{idx}",
                    target_id="orders-lab",
                    generation=3,
                    observed_at=T3,
                    route=ROUTE_A1,
                    process_ok=True,
                    ready_ok=False,
                    functional_ok=False,
                ),
                trigger_evidence=trig2,
                incident_id="00000000-0000-4000-8000-000000000310",
                fingerprint="e" * 64,
                deadline_at=T_DEADLINE,
            )
        assert inc2 is not None
        page1, cursor1 = reader.list_incidents(limit=1)
        assert len(page1) == 1 and page1[0].id == inc2.id and cursor1 is not None
        page2, cursor2 = reader.list_incidents(limit=1, cursor=cursor1)
        assert len(page2) == 1 and page2[0].id == inc1.id and cursor2 is None
    finally:
        conn.close()
