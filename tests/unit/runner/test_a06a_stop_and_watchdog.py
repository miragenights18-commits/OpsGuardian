"""Unit and concurrency tests for A06a STOP supervisor, watchdog, locks, relay, and lifecycle."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any, Literal, get_args
from uuid import uuid4

import pytest

from lab.application.config import LabConfig
from lab.verifier.suite import compute_suite_sha256
from opsguardian.domain.broker import (
    ActionEnvelope,
    CloseRequest,
    LeaseAcquireRequest,
    LeaseHeartbeatRequest,
    Receipt,
    ResetRequest,
    StopRequest,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.context import Decision
from opsguardian.domain.records import (
    ArtifactRef,
    AssertionId,
    Evidence,
    MonitorSample,
    RouteRef,
    Slot,
    UsageReservation,
)
from opsguardian.runner_client import RunnerClient, RunnerProtocolError, observe_runner_health_and_control
from opsguardian.store.broker import BrokerStore
from opsguardian.store.common import StoreReader, bootstrap_target_state
from opsguardian.store.controller import ControllerStore
from opsguardian.store.db import apply_migrations, connect_sqlite, utc_now
from opsguardian.store.errors import InvalidStateError, SchemaMismatchError, UnknownEffectError
from runner.config import BrokerConfig, ensure_safe_subpath
from runner.executor import BrokerExecutor, CrashWindowHooks, reconcile_startup_state
from runner.ipc.auth import BrokerCredentials
from runner.ipc.server import UdsBrokerServer
from runner.ipc.service import BrokerProtocolService
from runner.lab_ops import ContainerSnapshot, GatewayProbe, SubprocessTracker, _run_bounded
from runner.locks import AdvisoryFileLock, LockError, acquire_controller_locks, maintenance_lock
from runner.relay import StopRelay, StopRelayConfig
from runner.supervisor import BrokerSupervisor, ModelTaskCancellationBridge
from scripts.bootstrap import build_baseline_artifact
from scripts.reset_lab import offline_reset_lab, request_operator_reset
from scripts.run import BrokerRuntime, StartupValidationError

REPO_ROOT = Path(__file__).resolve().parents[3]
OCI_DIGEST = "sha256:" + "1" * 64
BASELINE_ARTIFACT, _ = build_baseline_artifact(runtime_digest=OCI_DIGEST)
SUITE_SHA = compute_suite_sha256()

CREDS = BrokerCredentials(
    worker_token="unit-worker-token-0001",
    operator_token="unit-operator-token-0002",
    stop_relay_token="unit-relay-token-0003",
)

T0 = "2026-11-28T18:00:00.000Z"
T_PAST_DEADLINE = "2026-11-28T18:10:00.000Z"
T_WITHIN_SAFETY = "2026-11-28T18:10:45.000Z"
T_FUTURE = "2099-11-28T18:30:00.000Z"


class _UnitLabOps:
    """Explicit TEST double supporting SubprocessTracker and quiescence assertions."""

    is_test_double = True

    def __init__(self, config: BrokerConfig, initial_route: RouteRef) -> None:
        self.config = config
        self.tracker = SubprocessTracker()
        self.route_file_value: RouteRef | None = initial_route
        self.gateway_route: RouteRef | None = initial_route
        self.gateway_ready = True
        self.verifier_passed = True
        self.daemon_quiescent = True
        self.quiescence_reason = "daemon quiescent and active route confirmed"
        self.containers: dict[str, ContainerSnapshot] = {
            svc: ContainerSnapshot(
                service=svc,
                container_id=f"cid-{svc}",
                running=True,
                status="running",
                started_at=T0,
                image_id=OCI_DIGEST,
                exit_code=0,
            )
            for svc in ("app-a", "app-b", "catalog-a", "catalog-b", "gateway")
        }
        self.slot_configs: dict[Slot, LabConfig] = {
            "A": LabConfig(catalog_port=8001, request_timeout_ms=1000, catalog_host="catalog-a"),
            "B": LabConfig(catalog_port=8001, request_timeout_ms=1000, catalog_host="catalog-b"),
        }
        self.slot_artifacts: dict[Slot, ArtifactRef] = {"A": BASELINE_ARTIFACT, "B": BASELINE_ARTIFACT}
        self.slow_verify_started: threading.Event | None = None
        self.slow_subprocess_command: list[str] | None = None

    def inspect_container(self, service: str) -> ContainerSnapshot:
        return self.containers[service]

    def recreate_service(self, service: str, *, wait_running: bool = True) -> ContainerSnapshot:
        del wait_running
        snap = self.containers[service]
        nxt = ContainerSnapshot(
            service=service,
            container_id=snap.container_id,
            running=True,
            status="running",
            started_at=T0,
            image_id=OCI_DIGEST,
            exit_code=0,
        )
        self.containers[service] = nxt
        return nxt

    def stop_service(self, service: str) -> ContainerSnapshot:
        snap = self.containers[service]
        nxt = ContainerSnapshot(
            service=service,
            container_id=snap.container_id,
            running=False,
            status="exited",
            started_at=snap.started_at,
            image_id=snap.image_id,
            exit_code=0,
        )
        self.containers[service] = nxt
        return nxt

    def stage_slot(
        self,
        slot: Slot,
        *,
        config_obj: LabConfig,
        pricing_src: Path | None = None,
        registry_id: str = "orders-lab-baseline",
    ) -> ArtifactRef:
        if pricing_src is not None and (pricing_src.is_symlink() or not pricing_src.is_file()):
            raise ValueError("invalid pricing override")
        self.slot_configs[slot] = config_obj
        cfg_hash = canonical_sha256(config_obj.canonical_config_dict())
        src_hash = BASELINE_ARTIFACT.source_sha256 if pricing_src is None else canonical_sha256(pricing_src.read_text())
        rev_id = canonical_sha256(
            {"source_sha256": src_hash, "config_sha256": cfg_hash, "runtime_digest": OCI_DIGEST}
        )
        art = ArtifactRef(
            revision_id=rev_id,
            source_sha256=src_hash,
            config_sha256=cfg_hash,
            runtime_digest=OCI_DIGEST,
            registry_id=registry_id,
        )
        self.slot_artifacts[slot] = art
        return art

    def verify_slot_artifact(self, slot: Slot, artifact: ArtifactRef) -> bool:
        return self.slot_artifacts[slot] == artifact

    def read_slot_config(self, slot: Slot) -> LabConfig:
        return self.slot_configs[slot]

    def read_slot_file(self, slot: Slot, kind: Literal["business", "config"]) -> str:
        if kind == "config":
            return json.dumps(self.slot_configs[slot].canonical_config_dict())
        return (REPO_ROOT / "lab" / "application" / "pricing.py").read_text(encoding="utf-8")

    def read_route_file(self) -> RouteRef | None:
        return self.route_file_value

    def write_route_file(self, route: RouteRef) -> None:
        self.route_file_value = route
        self.gateway_route = route

    def probe_gateway(self) -> GatewayProbe:
        return GatewayProbe(
            reachable=True,
            health_ok=True,
            ready_ok=self.gateway_ready,
            functional_ok=self.gateway_ready,
            route=self.gateway_route,
            summary="unit gateway probe",
        )

    def read_logs(self, service: str, *, lines: int) -> str:
        del service, lines
        return "ok\n"

    def cleanup_transient_verifiers(self) -> list[str]:
        return []

    def verify_daemon_quiescence(
        self,
        *,
        active_slot: Slot | None,
        expected_route: RouteRef | None,
        killed_cli_ops: list[tuple[str, str]] | None = None,
    ) -> tuple[bool, str]:
        del active_slot, expected_route
        if not self.daemon_quiescent:
            return False, self.quiescence_reason
        if killed_cli_ops:
            mut = [lbl for kind, lbl in killed_cli_ops if kind == "mutation"]
            if mut:
                return False, f"mutating Docker CLI killed ({','.join(mut)}); daemon effect uncertain"
        return True, self.quiescence_reason

    def run_verifier(
        self,
        *,
        subject: Literal["candidate", "active"],
        slot: Slot | None = None,
        expected_route: RouteRef | None = None,
    ) -> tuple[int, str, bool]:
        if self.slow_subprocess_command is not None:
            if self.slow_verify_started is not None:
                self.slow_verify_started.set()
            rc, out, _, timed_out = _run_bounded(
                self.slow_subprocess_command,
                env=dict(os.environ),
                timeout_s=10.0,
                tracker=self.tracker,
                kind="verifier",
                label=f"verifier-{subject}",
            )
            return rc, out, timed_out
        now_ts = utc_now()
        assertions = [
            {
                "id": aid,
                "passed": self.verifier_passed,
                "expected_summary": "ok",
                "observed_summary": "ok" if self.verifier_passed else "failed",
            }
            for aid in get_args(AssertionId)
        ]
        payload: dict[str, Any] = {
            "subject": subject,
            "suite_sha256": SUITE_SHA,
            "assertions": assertions,
            "stability_samples": 3,
            "started_at": now_ts,
            "completed_at": now_ts,
            "duration_ms": 500,
            "passed": self.verifier_passed,
            "error_code": None if self.verifier_passed else "VERIFY_FAILED",
            "observed_route_before": expected_route.model_dump(mode="json") if expected_route else None,
            "observed_route_after": expected_route.model_dump(mode="json") if expected_route else None,
        }
        del slot
        return (0 if self.verifier_passed else 1), json.dumps(payload), False


def _make_config(tmp_path: Path, *, lease_seconds: int = 10) -> BrokerConfig:
    rt = tmp_path / "runtime"
    rt.mkdir(parents=True, exist_ok=True)
    return BrokerConfig(
        compose_file=REPO_ROOT / "compose.yaml",
        runtime_dir=rt,
        base_app_dir=REPO_ROOT / "lab" / "application",
        baseline_config_path=REPO_ROOT / "lab" / "fixtures" / "config.json",
        fault_fixtures_dir=REPO_ROOT / "lab" / "fault_fixtures",
        app_runtime_digest=OCI_DIGEST,
        known_good_artifact=BASELINE_ARTIFACT,
        expected_suite_sha256=SUITE_SHA,
        lease_seconds=lease_seconds,
    )


def _setup_db(
    cfg: BrokerConfig,
    route: RouteRef,
    *,
    with_incident: bool = True,
    initial_state: Literal["RUNNING", "STOPPED"] = "RUNNING",
    deadline_at: str = T_FUTURE,
) -> tuple[sqlite3.Connection, str | None]:
    db_path = cfg.runtime_dir / "opsguardian.db"
    apply_migrations(db_path)
    conn = connect_sqlite(db_path)
    bootstrap_target_state(
        conn,
        registry_hash=BASELINE_ARTIFACT.revision_id,
        initial_route=route,
        session_id=str(uuid4()),
        session_cap_microusd=5_000_000,
        generation=1,
        initial_state=initial_state,
        now=T0,
    )
    if not with_incident:
        return conn, None
    ctrl = ControllerStore(conn)
    inc_id = str(uuid4())
    inc = None
    for idx in range(1, 4):
        trig = (
            Evidence(
                id=str(uuid4()),
                incident_id=inc_id,
                kind="readiness",
                source_id="monitor",
                observed_at=T0,
                route=route,
                trust_label="TRUSTED_OBSERVATION",
                excerpt="503",
                sha256=canonical_sha256("503"),
                truncated=False,
                redaction_count=0,
            )
            if idx == 3
            else None
        )
        _, inc, _ = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=str(uuid4()),
                target_id="orders-lab",
                generation=1,
                observed_at=T0,
                route=route,
                process_ok=True,
                ready_ok=False,
                functional_ok=False,
            ),
            trigger_evidence=trig,
            incident_id=inc_id,
            fingerprint="a" * 64,
            deadline_at=deadline_at,
        )
    assert inc is not None
    return conn, inc_id


def _envelope(
    action_id: str,
    incident_id: str,
    lease_id: str,
    op: dict[str, Any],
    *,
    route: RouteRef,
    decision_id: str | None = None,
    generation: int = 1,
    deadline: str = T_FUTURE,
) -> ActionEnvelope:
    payload: dict[str, Any] = {
        "protocol_version": "2.3",
        "action_id": action_id,
        "incident_id": incident_id,
        "target_id": "orders-lab",
        "lease_id": lease_id,
        "generation": generation,
        "expected_route": route.model_dump(mode="json"),
        "deadline_at": deadline,
        "policy_version": "1",
        "operation": op,
    }
    if decision_id is not None:
        payload["decision_id"] = decision_id
    return ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})


def _record_decision(
    conn: sqlite3.Connection,
    incident_id: str,
    route: RouteRef,
    action: dict[str, Any],
) -> tuple[str, str]:
    ctrl = ControllerStore(conn)
    ev_id = str(uuid4())
    ctrl.append_evidence(
        Evidence(
            id=ev_id,
            incident_id=incident_id,
            kind="readiness",
            source_id="gateway",
            observed_at=T0,
            route=route,
            trust_label="TRUSTED_OBSERVATION",
            excerpt="503",
            sha256=canonical_sha256("503"),
            truncated=False,
            redaction_count=0,
        )
    )
    sess_id = conn.execute("SELECT session_id FROM usage_budget LIMIT 1").fetchone()["session_id"]
    res_id = str(uuid4())
    ctrl.reserve_model_budget(
        UsageReservation(
            reservation_id=res_id,
            session_id=sess_id,
            incident_id=incident_id,
            requested_at=T0,
            max_input_tokens=100,
            max_output_tokens=100,
            reserved_microusd=1_000,
        )
    )
    dec_id = str(uuid4())
    ctrl.record_decision(
        Decision(
            decision_id=dec_id,
            incident_id=incident_id,
            model_id="test-model",
            prompt_version="1",
            created_at=T0,
            duration_ms=5,
            hypothesis="recover slot",
            evidence_ids=[ev_id],
            uncertainty="low",
            action=action,
            expected_result="healthy",
        ),
        reservation_id=res_id,
    )
    return dec_id, res_id


def _transition_to_executing(conn: sqlite3.Connection, inc_id: str) -> int:
    ctrl = ControllerStore(conn)
    v = StoreReader(conn).get_incident(inc_id).version
    for nxt, sat in (
        ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
        ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
        ("EXECUTING", frozenset({"policy_intent_and_lease"})),
    ):
        v = ctrl.transition_incident(
            inc_id,
            nxt,  # type: ignore[arg-type]
            expected_version=v,
            satisfied=sat,
        ).version
    return v


def _prepare_verified_candidate(
    conn: sqlite3.Connection,
    inc_id: str,
    lease_id: str,
    worker: RunnerClient,
    route: RouteRef,
) -> tuple[str, str, int]:
    ctrl = ControllerStore(conn)
    v = _transition_to_executing(conn, inc_id)
    dec_c, _ = _record_decision(
        conn, inc_id, route, {"name": "stage_config", "arguments": {"key": "request_timeout_ms", "value": 1500}}
    )
    env_c = _envelope(
        str(uuid4()),
        inc_id,
        lease_id,
        {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "request_timeout_ms", "value": 1500}}},
        route=route,
        decision_id=dec_c,
    )
    ctrl.record_action_intent(env_c, intended_effect="mutation", charge_attempt=True)
    st_c, r_c = worker.dispatch(env_c)
    assert st_c == 200 and isinstance(r_c, Receipt) and r_c.result is not None and r_c.result.candidate is not None
    cand_id = r_c.result.candidate.candidate_id

    v = ctrl.transition_incident(
        inc_id,
        "VERIFYING_CANDIDATE",
        expected_version=v,
        satisfied=frozenset({"candidate_prepared"}),
        candidate_id=cand_id,
        recovery_mode="candidate",
    ).version
    env_v = _envelope(
        str(uuid4()),
        inc_id,
        lease_id,
        {"name": "verify_candidate", "arguments": {"candidate_id": cand_id}},
        route=route,
    )
    ctrl.record_action_intent(env_v, intended_effect="none")
    st_v, r_v = worker.dispatch(env_v)
    assert st_v == 200 and isinstance(r_v, Receipt) and r_v.verification is not None and r_v.verification.passed is True
    return cand_id, r_v.verification.verification_id, v


def test_s18_model_task_cancels_immediately_ignores_late_and_retains_unknown_usage(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, inc_id = _setup_db(cfg, route)
    assert inc_id is not None
    ctrl_conn = connect_sqlite(cfg.runtime_dir / "opsguardian.db")
    try:
        ctrl = ControllerStore(ctrl_conn)
        sess_id = ctrl_conn.execute("SELECT session_id FROM usage_budget LIMIT 1").fetchone()["session_id"]
        res_id = str(uuid4())
        ctrl.reserve_model_budget(
            UsageReservation(
                reservation_id=res_id,
                session_id=sess_id,
                incident_id=inc_id,
                requested_at=T0,
                max_input_tokens=100,
                max_output_tokens=100,
                reserved_microusd=12_000,
            )
        )
        bridge = ModelTaskCancellationBridge()
        gate = threading.RLock()
        lab = _UnitLabOps(cfg, route)
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), gate=gate)
        sup = BrokerSupervisor(svc, lab, watchdog_interval_s=0.1, on_cancel_model=bridge.cancel)
        svc.on_stop_requested = sup.handle_stop_requested

        started = threading.Event()
        late_result: list[str | None] = []

        def _blocked_provider(cancel_ev: threading.Event) -> str | None:
            started.set()
            cancel_ev.wait(timeout=5.0)
            return "late-model-decision"

        t = threading.Thread(
            target=lambda: late_result.append(
                bridge.run_stub_task(
                    ctrl,
                    generation=1,
                    incident_id=inc_id,
                    reservation_id=res_id,
                    retained_microusd=12_000,
                    wait_fn=_blocked_provider,
                )
            )
        )
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            sup.start()
            t.start()
            assert started.wait(timeout=1.0)
            t0 = time.monotonic()
            relay = StopRelay(StopRelayConfig(socket_path=sock, stop_relay_token=CREDS.stop_relay_token))
            status, snap = relay.request_stop(wait_for_ack=True, wait_timeout_s=2.0, poll_interval_s=0.02)
            elapsed = time.monotonic() - t0
            t.join(timeout=1.0)
            sup.stop()

        assert status == 202 and snap.state == "STOPPED"
        assert elapsed < 1.0
        assert late_result == [None]
        assert bridge.cancelled_generations == [1]
        assert bridge.ignored_late_generations == [1]
        res_row = ctrl_conn.execute(
            "SELECT status, retained_microusd FROM usage_reservations WHERE reservation_id = ?", (res_id,)
        ).fetchone()
        assert res_row["status"] == "UNKNOWN" and int(res_row["retained_microusd"]) == 12_000
        bud = ctrl_conn.execute("SELECT reserved_microusd FROM usage_budget WHERE session_id = ?", (sess_id,)).fetchone()
        assert int(bud["reserved_microusd"]) >= 12_000
    finally:
        ctrl_conn.close()
        conn.close()


def test_s19_stop_cancels_slow_verifier_subprocess_within_two_seconds(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, inc_id = _setup_db(cfg, route)
    assert inc_id is not None
    try:
        lab = _UnitLabOps(cfg, route)
        lab.slow_verify_started = threading.Event()
        lab.slow_subprocess_command = [sys.executable, "-c", "import time; time.sleep(30)"]
        gate = threading.RLock()
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), gate=gate)
        sup = BrokerSupervisor(svc, lab, watchdog_interval_s=1.0)
        svc.on_stop_requested = sup.handle_stop_requested
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            sup.start()
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1)
                )
                v = _transition_to_executing(conn, inc_id)
                dec_c, _ = _record_decision(
                    conn, inc_id, route, {"name": "stage_config", "arguments": {"key": "request_timeout_ms", "value": 1500}}
                )
                env_c = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "request_timeout_ms", "value": 1500}}},
                    route=route,
                    decision_id=dec_c,
                )
                ctrl = ControllerStore(conn)
                ctrl.record_action_intent(env_c, intended_effect="mutation", charge_attempt=True)
                _, r_c = worker.dispatch(env_c)
                assert isinstance(r_c, Receipt) and r_c.result is not None and r_c.result.candidate is not None
                cand_id = r_c.result.candidate.candidate_id

                ctrl.transition_incident(
                    inc_id,
                    "VERIFYING_CANDIDATE",
                    expected_version=v,
                    satisfied=frozenset({"candidate_prepared"}),
                    candidate_id=cand_id,
                    recovery_mode="candidate",
                )
                env_v = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "verify_candidate", "arguments": {"candidate_id": cand_id}},
                    route=route,
                )
                ctrl.record_action_intent(env_v, intended_effect="none")

                dispatch_res: list[Any] = []
                th = threading.Thread(target=lambda: dispatch_res.append(worker.dispatch(env_v)))
                th.start()
                assert lab.slow_verify_started.wait(timeout=2.0)

                t0 = time.monotonic()
                relay = StopRelay(StopRelayConfig(socket_path=sock, stop_relay_token=CREDS.stop_relay_token))
                status, ack = relay.request_stop(wait_for_ack=True, wait_timeout_s=2.0, poll_interval_s=0.02)
                elapsed = time.monotonic() - t0
                th.join(timeout=2.0)
            sup.stop()

        assert status == 202 and ack.state == "STOPPED" and ack.ack_at is not None
        assert elapsed < 2.0
        assert lab.tracker.active_count() == 0
        inc_after = StoreReader(conn).get_incident(inc_id)
        assert inc_after.state == "CANCELLED" and inc_after.terminal_at is not None
        rec = StoreReader(conn).get_receipt(env_v.action_id)
        assert rec.result is not None and rec.result.status == "CANCELLED" and rec.result.effect == "none"
    finally:
        conn.close()


def test_stop_races_close_without_false_ack(tmp_path: Path) -> None:
    """ADR 0004 annex regression: STOP races with active work/close/uncertain daemon never forge STOPPED ACK."""
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, inc_id = _setup_db(cfg, route)
    assert inc_id is not None
    try:
        lab = _UnitLabOps(cfg, route)
        gate = threading.RLock()
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), gate=gate)
        sup = BrokerSupervisor(svc, lab, watchdog_interval_s=1.0)
        started = threading.Event()
        proc_res: list[tuple[int, str, str, bool]] = []

        def _mut_subproc() -> None:
            started.set()
            proc_res.append(
                _run_bounded(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    env=dict(os.environ),
                    timeout_s=10.0,
                    tracker=lab.tracker,
                    kind="mutation",
                    label="recreate_service:app-b",
                )
            )

        th = threading.Thread(target=_mut_subproc)
        th.start()
        assert started.wait(timeout=1.0)
        deadline = time.monotonic() + 1.0
        while lab.tracker.active_count() == 0 and time.monotonic() < deadline:
            time.sleep(0.01)

        svc.stop(StopRequest(protocol_version="2.3"))
        snap = sup.run_watchdog_once()
        th.join(timeout=1.0)
        assert snap.state == "RECOVERY_REQUIRED" and snap.ack_at is None
        assert StoreReader(conn).get_incident(inc_id).state == "RECOVERY_REQUIRED"
    finally:
        conn.close()

    cfg2 = _make_config(tmp_path / "case2")
    conn2, inc_id2 = _setup_db(cfg2, route)
    assert inc_id2 is not None
    try:
        lab2 = _UnitLabOps(cfg2, route)
        gate2 = threading.RLock()
        svc2 = BrokerProtocolService(conn2, executor=BrokerExecutor(conn2, cfg2, lab2, gate=gate2), gate=gate2)
        sup2 = BrokerSupervisor(svc2, lab2)
        sock2 = tmp_path / "case2" / "broker.sock"
        with UdsBrokerServer(sock2, svc2, CREDS):
            with RunnerClient(sock2, token=CREDS.worker_token) as worker, RunnerClient(
                sock2, token=CREDS.stop_relay_token
            ) as relay:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(protocol_version="2.3", incident_id=inc_id2, target_id="orders-lab", generation=1)
                )
                _transition_to_executing(conn2, inc_id2)
                dec2, _ = _record_decision(
                    conn2, inc_id2, route, {"name": "stage_config", "arguments": {"key": "request_timeout_ms", "value": 1500}}
                )
                env_inflight = _envelope(
                    str(uuid4()),
                    inc_id2,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "request_timeout_ms", "value": 1500}}},
                    route=route,
                    decision_id=dec2,
                )
                ControllerStore(conn2).record_action_intent(env_inflight, intended_effect="mutation", charge_attempt=True)
                BrokerStore(conn2).admit_action(env_inflight, now=T0)

                ver_before = StoreReader(conn2).get_incident(inc_id2).version
                status, stop_snap = relay.stop(StopRequest(protocol_version="2.3"))
                assert status == 202 and stop_snap.state == "STOPPING"
                with pytest.raises(RunnerProtocolError) as exc_close:
                    worker.close_incident(
                        inc_id2,
                        CloseRequest(
                            protocol_version="2.3",
                            expected_incident_version=ver_before,
                            generation=1,
                            lease_id=lease.lease_id,
                            terminal_state="CANCELLED",
                            outcome="cancelled",
                            error_code="CANCELLED",
                        ),
                    )
                assert exc_close.value.status_code == 409

                with pytest.raises((InvalidStateError, UnknownEffectError)):
                    BrokerStore(conn2).ack_stop(expected_generation=stop_snap.generation)
                final_ctrl = sup2.run_watchdog_once()
                assert final_ctrl.state == "RECOVERY_REQUIRED" and final_ctrl.ack_at is None
                assert StoreReader(conn2).get_incident(inc_id2).state == "RECOVERY_REQUIRED"
    finally:
        conn2.close()


def test_unknown_reconciliation_preserves_original_and_fences(tmp_path: Path) -> None:
    """ADR 0004 annex regression: reconciling UNKNOWN preserves original receipt and keeps RECOVERY_REQUIRED fence."""
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, inc_id = _setup_db(cfg, route)
    assert inc_id is not None
    try:
        lab = _UnitLabOps(cfg, route)
        gate = threading.RLock()
        ex_crash = BrokerExecutor(
            conn,
            cfg,
            lab,
            gate=gate,
            crash_hooks=CrashWindowHooks(fail_after_pointer_write=True),
            allow_crash_hooks=True,
        )
        svc_crash = BrokerProtocolService(conn, executor=ex_crash, gate=gate)
        promo_id = str(uuid4())
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc_crash, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1)
                )
                cand_id, ver_id, v = _prepare_verified_candidate(conn, inc_id, lease.lease_id, worker, route)
                ctrl = ControllerStore(conn)
                ctrl.transition_incident(
                    inc_id,
                    "PROMOTING",
                    expected_version=v,
                    satisfied=frozenset({"bound_verification_and_reserve"}),
                )
                env_p = _envelope(
                    promo_id,
                    inc_id,
                    lease.lease_id,
                    {"name": "promote_candidate", "arguments": {"candidate_id": cand_id, "verification_id": ver_id}},
                    route=route,
                )
                ctrl.record_action_intent(env_p, intended_effect="mutation")
                with pytest.raises(RunnerProtocolError) as exc_crash:
                    worker.dispatch(env_p)
                assert exc_crash.value.status_code == 503

        snap = reconcile_startup_state(conn, cfg, lab, now=utc_now())
        assert snap.state == "RECOVERY_REQUIRED" and snap.reconciled is False
        orig = StoreReader(conn).get_receipt(promo_id)
        assert orig.phase == "UNKNOWN"

        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), gate=gate)
        sup = BrokerSupervisor(svc, lab)
        env_r = _envelope(
            str(uuid4()),
            inc_id,
            lease.lease_id,
            {"name": "reconcile", "arguments": {"action_id": promo_id}},
            route=route,
            generation=snap.generation,
        )
        rec_receipt = svc.executor.execute(env_r)  # type: ignore[union-attr]
        assert rec_receipt.phase == "FINISHED"
        orig_after = StoreReader(conn).get_receipt(promo_id)
        assert orig_after.phase == "UNKNOWN"
        assert orig_after.reconciliation is not None and orig_after.reconciliation.effect == "applied"
        assert StoreReader(conn).get_control_snapshot().state == "RECOVERY_REQUIRED"

        sock2 = tmp_path / "run2" / "broker.sock"
        with UdsBrokerServer(sock2, svc, CREDS):
            with RunnerClient(sock2, token=CREDS.operator_token) as operator:
                with pytest.raises(RunnerProtocolError) as exc_reset:
                    operator.reset(ResetRequest(protocol_version="2.3", expected_generation=snap.generation, confirm=True))
                assert exc_reset.value.status_code == 409

        sup_after = sup.run_watchdog_once(now=utc_now())
        assert sup_after.state == "RECOVERY_REQUIRED"
        with pytest.raises(InvalidStateError):
            offline_reset_lab(cfg, confirm_recovery_reset=False, skip_docker=True, lab=lab)  # type: ignore[arg-type]
    finally:
        conn.close()


def test_s20_stop_relay_least_privilege_and_standalone_cli(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, _ = _setup_db(cfg, route, with_incident=False, initial_state="RUNNING")
    try:
        lab = _UnitLabOps(cfg, route)
        gate = threading.RLock()
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), gate=gate)
        sup = BrokerSupervisor(svc, lab, watchdog_interval_s=0.1)
        svc.on_stop_requested = sup.handle_stop_requested
        sock = tmp_path / "run" / "broker.sock"
        tok_file = tmp_path / "relay.tok"
        tok_file.write_text(CREDS.stop_relay_token + "\n", encoding="utf-8")

        with UdsBrokerServer(sock, svc, CREDS):
            sup.start()
            with RunnerClient(sock, token=CREDS.stop_relay_token) as relay_client:
                with pytest.raises(RunnerProtocolError) as exc_lease:
                    relay_client.acquire_lease(
                        LeaseAcquireRequest(protocol_version="2.3", incident_id=str(uuid4()), target_id="orders-lab", generation=1)
                    )
                assert exc_lease.value.status_code == 403
                with pytest.raises(RunnerProtocolError) as exc_reset:
                    relay_client.reset(ResetRequest(protocol_version="2.3", expected_generation=1, confirm=True))
                assert exc_reset.value.status_code == 403

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "runner.relay",
                    "--socket",
                    str(sock),
                    "--token-file",
                    str(tok_file),
                    "--action",
                    "stop",
                    "--wait-ack",
                    "--wait-timeout",
                    "2.0",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            sup.stop()

        assert proc.returncode == 0, proc.stderr
        payload = json.loads(proc.stdout)
        assert payload["http_status"] == 202
        assert payload["control"]["state"] == "STOPPED"
        assert StoreReader(conn).get_control_snapshot().state == "STOPPED"
    finally:
        conn.close()


def test_s22_s23_startup_reconciliation_stopping_vs_unknown(tmp_path: Path) -> None:
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)

    cfg1 = _make_config(tmp_path / "s22")
    conn1, inc1 = _setup_db(cfg1, route)
    assert inc1 is not None
    try:
        lab1 = _UnitLabOps(cfg1, route)
        bs1 = BrokerStore(conn1)
        bs1.acquire_lease(incident_id=inc1, target_id="orders-lab", generation=1, expires_at=T_FUTURE, safety_deadline_at=T_FUTURE, now=T0)
        bs1.request_stop(reason="restart while stopping", now=T0)
        snap1 = reconcile_startup_state(conn1, cfg1, lab1, now=T0)
        assert snap1.state == "STOPPED" and snap1.reconciled is True and snap1.ack_at is not None
        assert StoreReader(conn1).get_incident(inc1).state == "CANCELLED"
        assert StoreReader(conn1).get_lease("orders-lab") is None
    finally:
        conn1.close()

    cfg2 = _make_config(tmp_path / "s23")
    conn2, inc2 = _setup_db(cfg2, route)
    assert inc2 is not None
    try:
        lab2 = _UnitLabOps(cfg2, route)
        lab2.daemon_quiescent = False
        lab2.quiescence_reason = "transient verifier container still running in Docker daemon"
        BrokerStore(conn2).request_stop(reason="stopping with leftover verifier", now=T0)
        snap2 = reconcile_startup_state(conn2, cfg2, lab2, now=T0)
        assert snap2.state == "RECOVERY_REQUIRED" and snap2.reconciled is False and snap2.ack_at is None
        assert StoreReader(conn2).get_incident(inc2).state == "RECOVERY_REQUIRED"
    finally:
        conn2.close()


def test_s30_watchdog_expires_lease_fences_generation_and_rejects_late_worker(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, lease_seconds=5)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, inc_id = _setup_db(cfg, route)
    assert inc_id is not None
    try:
        lab = _UnitLabOps(cfg, route)
        gate = threading.RLock()
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), lease_seconds=5, gate=gate)
        sup = BrokerSupervisor(svc, lab, watchdog_interval_s=0.1)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1)
                )
                ctrl_snap = sup.run_watchdog_once(now="2099-11-28T18:00:00.000Z")
                assert ctrl_snap.generation == 2 and ctrl_snap.state == "RUNNING"
                assert StoreReader(conn).get_lease("orders-lab") is None
                inc_closed = StoreReader(conn).get_incident(inc_id)
                assert inc_closed.state == "ESCALATED" and inc_closed.error_code == "LEASE_LOST"
                ev_types = [
                    r["event_type"]
                    for r in conn.execute("SELECT event_type FROM audit_events ORDER BY sequence ASC").fetchall()
                ]
                assert "LEASE_EXPIRED" in ev_types

                with pytest.raises(RunnerProtocolError) as exc_hb:
                    worker.heartbeat_lease(
                        LeaseHeartbeatRequest(
                            protocol_version="2.3",
                            incident_id=inc_id,
                            lease_id=lease.lease_id,
                            generation=1,
                        )
                    )
                assert exc_hb.value.status_code == 409

        conn_live, inc_live = _setup_db(_make_config(tmp_path / "live"), route)
        assert inc_live is not None
        try:
            lab_live = _UnitLabOps(_make_config(tmp_path / "live"), route)
            gate_l = threading.RLock()
            svc_l = BrokerProtocolService(conn_live, executor=BrokerExecutor(conn_live, cfg, lab_live, gate=gate_l), gate=gate_l)
            BrokerStore(conn_live).acquire_lease(
                incident_id=inc_live,
                target_id="orders-lab",
                generation=1,
                expires_at=T0,
                safety_deadline_at=T_FUTURE,
                now=T0,
            )
            sup_l = BrokerSupervisor(svc_l, lab_live, watchdog_interval_s=0.05)
            sup_l.start()
            deadline = time.monotonic() + 1.5
            while StoreReader(conn_live).get_lease("orders-lab") is not None and time.monotonic() < deadline:
                time.sleep(0.02)
            sup_l.stop()
            assert StoreReader(conn_live).get_lease("orders-lab") is None
            assert StoreReader(conn_live).get_control_snapshot().generation == 2
        finally:
            conn_live.close()
    finally:
        conn.close()


def test_s34_safety_reserve_allows_rollback_after_normal_exhaustion_and_stop_overrides(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, inc_id = _setup_db(cfg, route, deadline_at=T_FUTURE)
    assert inc_id is not None
    try:
        lab = _UnitLabOps(cfg, route)
        gate = threading.RLock()
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), gate=gate)
        sup = BrokerSupervisor(svc, lab)
        bs = BrokerStore(conn)
        ctrl = ControllerStore(conn)

        lease = bs.acquire_lease(
            incident_id=inc_id,
            target_id="orders-lab",
            generation=1,
            expires_at=T_FUTURE,
            safety_deadline_at=T_FUTURE,
            now=T0,
        )
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                cand_id, ver_id, v = _prepare_verified_candidate(conn, inc_id, lease.lease_id, worker, route)
                v = ctrl.transition_incident(
                    inc_id,
                    "PROMOTING",
                    expected_version=v,
                    satisfied=frozenset({"bound_verification_and_reserve"}),
                ).version
                env_promo = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "promote_candidate", "arguments": {"candidate_id": cand_id, "verification_id": ver_id}},
                    route=route,
                )
                ctrl.record_action_intent(env_promo, intended_effect="mutation")
                st_pr, r_pr = worker.dispatch(env_promo)
                assert st_pr == 200 and isinstance(r_pr, Receipt) and r_pr.result is not None and r_pr.result.observed_route is not None
                promoted_route = r_pr.result.observed_route

        with svc._gate:
            conn.execute(
                "UPDATE broker_counters SET normal_ops = 20, deadline_at = ?, safety_deadline_at = ? WHERE incident_id = ?",
                (T_PAST_DEADLINE, T_FUTURE, inc_id),
            )
        assert sup.run_watchdog_once(now=T_WITHIN_SAFETY).state == "RUNNING"
        assert StoreReader(conn).get_lease("orders-lab") is not None

        v = ctrl.transition_incident(
            inc_id,
            "VERIFYING_ACTIVE",
            expected_version=v,
            satisfied=frozenset({"verified_route_update"}),
            current_route=promoted_route,
        ).version
        lab.verifier_passed = False
        env_va = _envelope(
            str(uuid4()),
            inc_id,
            lease.lease_id,
            {"name": "verify_active", "arguments": {}},
            route=promoted_route,
        )
        ctrl.record_action_intent(env_va, intended_effect="none")
        # Even though normal_ops==20 and normal deadline passed, restore normal temporarily to run verify_active or verify safety rollback:
        # First test verify_active failing normally at normal deadline, or exhaust normal after failing active verification!
        with svc._gate:
            conn.execute(
                "UPDATE broker_counters SET normal_ops = 10, deadline_at = ? WHERE incident_id = ?",
                (T_FUTURE, inc_id),
            )
        st_va, r_va = svc.dispatch(env_va)
        assert st_va == 200 and r_va.verification is not None and r_va.verification.passed is False

        # Exhaust normal budget/deadline inside safety window and run safety rollback_slot -> rollback_slot consumes safety_ops!
        with svc._gate:
            conn.execute(
                "UPDATE broker_counters SET normal_ops = 20, deadline_at = ?, safety_deadline_at = ? WHERE incident_id = ?",
                (T_PAST_DEADLINE, T_FUTURE, inc_id),
            )

        dec_new, _ = _record_decision(
            conn, inc_id, promoted_route, {"name": "stage_config", "arguments": {"key": "catalog_port", "value": 8002}}
        )
        env_blocked = _envelope(
            str(uuid4()),
            inc_id,
            lease.lease_id,
            {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "catalog_port", "value": 8002}}},
            route=promoted_route,
            decision_id=dec_new,
        )
        ctrl.record_action_intent(env_blocked, intended_effect="mutation")
        with pytest.raises(Exception):
            svc.dispatch(env_blocked)

        ctrl.transition_incident(
            inc_id,
            "ROLLING_BACK",
            expected_version=v,
            satisfied=frozenset({"candidate_verification_failed_known_route"}),
        )
        env_rb = _envelope(
            str(uuid4()),
            inc_id,
            lease.lease_id,
            {"name": "rollback_slot", "arguments": {"promotion_action_id": env_promo.action_id}},
            route=promoted_route,
        )
        ctrl.record_action_intent(env_rb, intended_effect="mutation")
        st_rb, r_rb = svc.dispatch(env_rb)
        assert (
            st_rb == 200
            and r_rb.phase == "FINISHED"
            and r_rb.result is not None
            and r_rb.result.observed_route is not None
            and r_rb.result.observed_route.slot == "A"
            and r_rb.result.observed_route.route_epoch == 3
        )
        rolled_route = r_rb.result.observed_route
        cnt_row = conn.execute("SELECT safety_ops FROM broker_counters WHERE incident_id = ?", (inc_id,)).fetchone()
        assert int(cnt_row["safety_ops"]) == 1

        # Also prove STOP overrides a rollback in progress (separate STOPPING gate blocks further safety rollback/verify).
        st_stop, snap_stop = svc.stop(StopRequest(protocol_version="2.3"))
        assert st_stop == 202 and snap_stop.state == "STOPPING"
        env_va2 = _envelope(
            str(uuid4()),
            inc_id,
            lease.lease_id,
            {"name": "verify_active", "arguments": {}},
            route=rolled_route,
        )
        ctrl.record_action_intent(env_va2, intended_effect="none")
        with pytest.raises(Exception):
            svc.dispatch(env_va2)
        acked = sup.run_watchdog_once(now=utc_now())
        assert acked.state == "STOPPED"
        assert StoreReader(conn).get_incident(inc_id).state == "FAILED_SAFE"
    finally:
        conn.close()


def test_s25_s39_s40_s46_locks_startup_validation_observability_and_reset(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)

    with pytest.raises(StartupValidationError):
        BrokerRuntime(cfg, CREDS).start()

    outside = tmp_path / "outside.sock"
    with pytest.raises(ValueError):
        ensure_safe_subpath(cfg.runtime_dir, outside)
    with pytest.raises(NotImplementedError):
        BrokerRuntime(cfg, CREDS, launch_model=True)

    conn, _ = _setup_db(cfg, route, with_incident=False, initial_state="STOPPED")
    conn.close()

    with pytest.raises(SchemaMismatchError):
        BrokerRuntime(cfg, CREDS, expected_registry_hash="f" * 64).start()

    lab = _UnitLabOps(cfg, route)
    with maintenance_lock(cfg.runtime_dir, exclusive=True):
        with pytest.raises(LockError):
            BrokerRuntime(cfg, CREDS, lab=lab).start()  # type: ignore[arg-type]

    sock = cfg.runtime_dir / "broker" / "broker.sock"
    with BrokerRuntime(cfg, CREDS, socket_path=sock, expected_registry_hash=BASELINE_ARTIFACT.revision_id, lab=lab) as rt:  # type: ignore[arg-type]
        assert rt.startup_control is not None and rt.startup_control.state == "STOPPED"
        with pytest.raises(LockError):
            BrokerRuntime(cfg, CREDS, socket_path=cfg.runtime_dir / "broker" / "broker2.sock", lab=lab).start()  # type: ignore[arg-type]
        with pytest.raises(LockError):
            offline_reset_lab(cfg, skip_docker=True, lab=lab)  # type: ignore[arg-type]
        with acquire_controller_locks(cfg.runtime_dir):
            with pytest.raises(LockError):
                AdvisoryFileLock(cfg.runtime_dir / "controller.lock", exclusive=True).acquire()

        health, ctrl_obs = observe_runner_health_and_control(sock, token=CREDS.stop_relay_token)
        assert health.process_ok is True and health.runner_reachable is True
        assert ctrl_obs.kind == "available" and ctrl_obs.snapshot.state == "STOPPED"
        with RunnerClient(sock, token="invalid-wrong-token-value") as bad_client:
            with pytest.raises(RunnerProtocolError) as exc_unauth:
                bad_client.get_control()
            assert exc_unauth.value.status_code == 401
        bad_health, bad_ctrl = observe_runner_health_and_control(sock, token="invalid-wrong-token-value")
        assert bad_health.runner_reachable is False and bad_ctrl.kind == "unavailable"

        reset_snap = request_operator_reset(
            sock, operator_token=CREDS.operator_token, expected_generation=ctrl_obs.snapshot.generation
        )
        assert reset_snap.state == "RUNNING" and reset_snap.generation == ctrl_obs.snapshot.generation + 1

    check_conn = connect_sqlite(cfg.runtime_dir / "opsguardian.db")
    try:
        prior_events = check_conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()["cnt"]
        off_ctrl, off_route = offline_reset_lab(cfg, skip_docker=True, lab=lab)  # type: ignore[arg-type]
        assert off_ctrl.state == "STOPPED" and off_ctrl.reconciled is True
        assert off_route.route_epoch == 2 and off_route.slot_epoch == 2
        after_events = check_conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()["cnt"]
        assert after_events == prior_events + 1
    finally:
        check_conn.close()


def test_subprocess_tracker_fence_prevents_untracked_spawn_and_resets_only_on_operator_reset(tmp_path: Path) -> None:
    tracker = SubprocessTracker()
    tracker.begin_fence()
    rc, _, err, timed_out = _run_bounded(
        [sys.executable, "-c", "print('should not run')"],
        env=dict(os.environ),
        timeout_s=5.0,
        tracker=tracker,
        kind="verifier",
        label="verifier-fenced",
    )
    assert rc < 0 and not timed_out and "fenced" in err

    # Even if a caller spawned directly just as fence flipped, register() kills the child atomically.
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    assert tracker.register(proc, kind="mutation", label="recreate_service:app-b") is False
    proc.wait(timeout=2.0)
    assert tracker.active_count() == 0
    assert tracker.drain_killed_records() == [("mutation", "recreate_service:app-b")]

    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, _ = _setup_db(cfg, route, with_incident=False, initial_state="RUNNING")
    try:
        lab = _UnitLabOps(cfg, route)
        lab.tracker = tracker
        tracker.clear_fence()
        gate = threading.RLock()
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), gate=gate)
        sup = BrokerSupervisor(svc, lab)
        svc.stop(StopRequest(protocol_version="2.3"))
        assert tracker.is_fenced() is True
        assert sup.run_watchdog_once().state == "STOPPED"
        assert tracker.is_fenced() is True
        snap_after_reset = svc.reset(ResetRequest(protocol_version="2.3", expected_generation=2, confirm=True))
        assert snap_after_reset.state == "RUNNING"
        assert tracker.is_fenced() is False
    finally:
        conn.close()


def test_expire_lease_identity_guard_never_expires_successor_lease(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, inc_id = _setup_db(cfg, route)
    assert inc_id is not None
    try:
        bs = BrokerStore(conn)
        lease1 = bs.acquire_lease(
            incident_id=inc_id,
            target_id="orders-lab",
            generation=1,
            expires_at=T_FUTURE,
            safety_deadline_at=T_FUTURE,
            now=T0,
        )
        bs.release_lease(incident_id=inc_id, lease_id=lease1.lease_id, generation=1, now=T0)
        lease2 = bs.acquire_lease(
            incident_id=inc_id,
            target_id="orders-lab",
            generation=1,
            expires_at=T_FUTURE,
            safety_deadline_at=T_FUTURE,
            now=T0,
        )
        # Stale lease_id or mismatched incident/generation must NEVER expire the successor lease.
        assert (
            bs.expire_lease(
                target_id="orders-lab",
                force=True,
                expected_lease_id=lease1.lease_id,
                expected_incident_id=inc_id,
                expected_generation=1,
                now=T_FUTURE,
            )
            is None
        )
        assert (
            bs.expire_lease(
                target_id="orders-lab",
                force=True,
                expected_lease_id=lease2.lease_id,
                expected_incident_id=str(uuid4()),
                expected_generation=1,
                now=T_FUTURE,
            )
            is None
        )
        current = StoreReader(conn).get_lease("orders-lab")
        assert current is not None and current.lease_id == lease2.lease_id
    finally:
        conn.close()


def test_stop_admission_unblocked_by_slow_reconcile_io(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1)
    conn, inc_id = _setup_db(cfg, route)
    assert inc_id is not None
    try:
        probe_entered = threading.Event()
        release_probe = threading.Event()

        class _SlowReconcileLab(_UnitLabOps):
            def probe_gateway(self) -> GatewayProbe:
                probe_entered.set()
                release_probe.wait(timeout=2.0)
                return super().probe_gateway()

        lab = _SlowReconcileLab(cfg, route)
        gate = threading.RLock()
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab, gate=gate), gate=gate)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker, RunnerClient(
                sock, token=CREDS.stop_relay_token
            ) as relay:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1)
                )
                env_rec = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "reconcile", "arguments": {}},
                    route=route,
                )
                ControllerStore(conn).record_action_intent(env_rec, intended_effect="reconcile")
                res_holder: list[Any] = []
                th = threading.Thread(target=lambda: res_holder.append(worker.dispatch(env_rec)))
                th.start()
                assert probe_entered.wait(timeout=1.0)
                t0 = time.monotonic()
                st, stop_snap = relay.stop(StopRequest(protocol_version="2.3"))
                elapsed = time.monotonic() - t0
                release_probe.set()
                th.join(timeout=2.0)
        assert st == 202 and stop_snap.state == "STOPPING"
        assert elapsed < 0.25
        assert len(res_holder) == 1
    finally:
        conn.close()
