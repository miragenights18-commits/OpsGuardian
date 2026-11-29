"""Real Docker + SQLite + UDS broker integration tests completing G3 (A03b)."""

import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
from uuid import uuid4

import pytest

from lab.verifier.suite import compute_suite_sha256
from opsguardian.domain.actions import ModelProposal
from opsguardian.domain.broker import (
    ActionEnvelope,
    FaultRequest,
    LeaseAcquireRequest,
    LeaseHeartbeatRequest,
    OperatorReceipt,
    RearmRequest,
    Receipt,
    ResetRequest,
    StopRequest,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.context import Decision
from opsguardian.domain.records import Evidence, MonitorSample, RouteRef
from opsguardian.domain.wire import Slot
from opsguardian.runner_client import RunnerClient, RunnerProtocolError
from opsguardian.store import ControllerStore, StoreReader, connect_sqlite, utc_now
from runner.config import BrokerConfig
from runner.executor import BrokerExecutor, reconcile_startup_state
from runner.ipc.auth import BrokerCredentials
from runner.ipc.server import UdsBrokerServer
from runner.ipc.service import BrokerProtocolService
from runner.lab_ops import LabDockerOps, _minimal_compose_env
from scripts.bootstrap import bootstrap_namespace
from scripts.inject_fault import inject_fault_via_broker

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = REPO_ROOT / "compose.yaml"
TEST_NAMESPACE = "opsguardian-test"
TEST_GATEWAY_PORT = 18081
TEST_NET_PREFIX = "172.30"
SUITE_SHA = compute_suite_sha256()

CREDS = BrokerCredentials(
    worker_token="g3-worker-secret-0001",
    operator_token="g3-operator-secret-0002",
    stop_relay_token="g3-relay-secret-0003",
)


def _run_cmd(argv: list[str], *, env: dict[str, str] | None = None, check: bool = True):
    res = subprocess.run(argv, capture_output=True, text=True, check=False, env=env)
    if check and res.returncode != 0:
        raise AssertionError(
            f"command failed ({res.returncode}): {' '.join(argv)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def _docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return _run_cmd(["docker", "compose", "version"], check=False).returncode == 0


def _open_incident(
    conn,
    route: RouteRef,
    generation: int,
) -> str:
    ctrl = ControllerStore(conn)
    inc_id = str(uuid4())
    now = utc_now()
    for idx in range(1, 4):
        trig = None
        if idx == 3:
            trig = Evidence(
                id=str(uuid4()),
                incident_id=inc_id,
                kind="readiness",
                source_id="monitor",
                observed_at=now,
                route=route,
                trust_label="TRUSTED_OBSERVATION",
                excerpt="probe failed",
                sha256=canonical_sha256(f"probe-{inc_id}"),
                truncated=False,
                redaction_count=0,
            )
        _, inc, _ = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=str(uuid4()),
                target_id="orders-lab",
                generation=generation,
                observed_at=now,
                route=route,
                process_ok=True,
                ready_ok=False,
                functional_ok=False,
            ),
            trigger_evidence=trig,
            incident_id=inc_id,
            fingerprint=canonical_sha256({"inc": inc_id}),
            deadline_at="2099-11-28T23:59:59.000Z",
        )
    assert inc is not None
    return inc.id


def _envelope(
    incident_id: str,
    lease_id: str,
    generation: int,
    route: RouteRef,
    operation: dict,
    *,
    action_id: str | None = None,
    decision_id: str | None = None,
) -> ActionEnvelope:
    payload: dict = {
        "protocol_version": "2.3",
        "action_id": action_id or str(uuid4()),
        "incident_id": incident_id,
        "target_id": "orders-lab",
        "lease_id": lease_id,
        "generation": generation,
        "expected_route": route.model_dump(mode="json"),
        "deadline_at": "2099-11-28T23:59:59.000Z",
        "policy_version": "1",
        "operation": operation,
    }
    if decision_id is not None:
        payload["decision_id"] = decision_id
    return ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})


def _decision(conn, incident_id: str, route: RouteRef, model_action: dict) -> str:
    ctrl = ControllerStore(conn)
    ev_id = str(uuid4())
    dec_id = str(uuid4())
    now = utc_now()
    ctrl.append_evidence(
        Evidence(
            id=ev_id,
            incident_id=incident_id,
            kind="readiness",
            source_id="gateway",
            observed_at=now,
            route=route,
            trust_label="TRUSTED_OBSERVATION",
            excerpt="observed active state",
            sha256=canonical_sha256(f"ev-{dec_id}"),
            truncated=False,
            redaction_count=0,
        )
    )
    from opsguardian.domain.records import UsageReservation

    sess_id = conn.execute("SELECT session_id FROM usage_budget LIMIT 1").fetchone()["session_id"]
    res_id = str(uuid4())
    ctrl.reserve_model_budget(
        UsageReservation(
            reservation_id=res_id,
            session_id=sess_id,
            incident_id=incident_id,
            requested_at=now,
            max_input_tokens=100,
            max_output_tokens=100,
            reserved_microusd=0,
        )
    )
    ctrl.record_decision(
        Decision(
            decision_id=dec_id,
            incident_id=incident_id,
            model_id="g3-deterministic-test",
            prompt_version="1",
            created_at=now,
            duration_ms=5,
            hypothesis="deterministic test action",
            evidence_ids=[ev_id],
            uncertainty="low",
            action=model_action,
            expected_result="execute broker step",
        ),
        reservation_id=res_id,
    )
    return dec_id


def _hb(worker: RunnerClient, incident_id: str, lease_id: str, generation: int = 1) -> None:
    worker.heartbeat_lease(
        LeaseHeartbeatRequest(
            protocol_version="2.3", incident_id=incident_id, lease_id=lease_id, generation=generation
        )
    )


class _HeartbeatLoop:
    """Authorized worker IPC heartbeat thread at the 2s contract cadence (no SQLite tampering)."""

    def __init__(self, sock_path: Path, token: str, incident_id: str, lease_id: str, generation: int = 1) -> None:
        self._sock_path = sock_path
        self._token = token
        self._incident_id = incident_id
        self._lease_id = lease_id
        self._generation = generation
        self._stop = threading.Event()
        self._errors: list[Exception] = []
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        with RunnerClient(self._sock_path, token=self._token, timeout_s=5.0) as hb_client:
            while not self._stop.wait(2.0):
                try:
                    hb_client.heartbeat_lease(
                        LeaseHeartbeatRequest(
                            protocol_version="2.3",
                            incident_id=self._incident_id,
                            lease_id=self._lease_id,
                            generation=self._generation,
                        )
                    )
                except Exception as exc:
                    self._errors.append(exc)
                    return

    def __enter__(self) -> "_HeartbeatLoop":
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5.0)
        assert not self._errors, f"worker heartbeat thread failed: {self._errors}"


def _wait_gateway_ready(lab: LabDockerOps, expected_route: RouteRef, *, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        probe = lab.probe_gateway()
        if probe.reachable and probe.health_ok and probe.ready_ok and probe.route == expected_route:
            return
        time.sleep(0.2)
    raise AssertionError(f"gateway did not converge on {expected_route}")


def test_real_broker_g3_lifecycle_and_safety(tmp_path: Path) -> None:
    assert _docker_available(), "Docker Compose required for G3 integration tests"

    app_digest = _run_cmd(
        ["docker", "image", "inspect", "--format", "{{.Id}}", "opsguardian-lab-app:2.3.0"]
    ).stdout.strip()
    assert app_digest.startswith("sha256:")

    rt = tmp_path / "opsguardian-test-runtime"
    (rt / "slots" / "A" / "app").mkdir(parents=True, exist_ok=True)
    (rt / "slots" / "B" / "app").mkdir(parents=True, exist_ok=True)
    for slot in ("A", "B"):
        shutil.copyfile(REPO_ROOT / "lab" / "fixtures" / "config.json", rt / "slots" / slot / "config.json")
        shutil.copytree(REPO_ROOT / "lab" / "application", rt / "slots" / slot / "app", dirs_exist_ok=True)

    init_route, _ = bootstrap_namespace(
        runtime_dir=rt,
        runtime_digest=app_digest,
        session_cap_microusd=1_000_000,
        slot="A",
    )
    from scripts.bootstrap import build_baseline_artifact

    baseline_art, _ = build_baseline_artifact(runtime_digest=app_digest)
    cfg = BrokerConfig(
        namespace=TEST_NAMESPACE,
        net_prefix=TEST_NET_PREFIX,
        gateway_port=TEST_GATEWAY_PORT,
        compose_file=COMPOSE_FILE,
        runtime_dir=rt,
        base_app_dir=REPO_ROOT / "lab" / "application",
        baseline_config_path=REPO_ROOT / "lab" / "fixtures" / "config.json",
        fault_fixtures_dir=REPO_ROOT / "lab" / "fault_fixtures",
        app_runtime_digest=app_digest,
        known_good_artifact=baseline_art,
        expected_suite_sha256=SUITE_SHA,
    )
    lab = LabDockerOps(cfg)
    compose_env = _minimal_compose_env(cfg)
    compose_base = ["docker", "compose", "-p", TEST_NAMESPACE, "-f", str(COMPOSE_FILE)]
    sock_path = tmp_path / "ipc" / "broker.sock"

    broker_conn = connect_sqlite(cfg.db_path)
    conn = connect_sqlite(cfg.db_path)
    try:
        # Start clean baseline topology in opsguardian-test (using already-cached local images).
        _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env, check=False)
        _run_cmd(compose_base + ["up", "-d", "--no-build"], env=compose_env)
        _wait_gateway_ready(lab, init_route)

        reconcile_startup_state(broker_conn, cfg, lab)
        executor = BrokerExecutor(broker_conn, cfg, lab)
        svc = BrokerProtocolService(broker_conn, executor=executor)
        ctrl_store = ControllerStore(conn)

        with UdsBrokerServer(sock_path, svc, CREDS):
            with (
                RunnerClient(sock_path, token=CREDS.worker_token, timeout_s=60.0) as worker,
                RunnerClient(sock_path, token=CREDS.operator_token, timeout_s=60.0) as operator,
                RunnerClient(sock_path, token=CREDS.stop_relay_token, timeout_s=30.0) as relay,
            ):
                # Operator reset activates STOPPED -> RUNNING (generation=1).
                snap0 = operator.get_control()
                assert snap0.state == "STOPPED" and snap0.reconciled
                snap1 = operator.reset(ResetRequest(protocol_version="2.3", expected_generation=0, confirm=True))
                assert snap1.state == "RUNNING" and snap1.generation == 1 and snap1.route == init_route

                # --- Scenario 1: Config fault + diagnostics + valid candidate + promote + verify_active + finalize ---
                fault_cfg = inject_fault_via_broker(
                    socket_path=sock_path, operator_token=CREDS.operator_token, scenario="config"
                )
                assert fault_cfg.phase == "FINISHED" and fault_cfg.result is not None
                assert fault_cfg.result.after is not None and fault_cfg.result.after.route_epoch == 2
                route2 = fault_cfg.result.after
                assert not lab.probe_gateway().ready_ok

                # S46: Duplicate operator operation_id returns exact cached receipt without double increment.
                st_dup_op, rec_dup_op = operator.operator_fault(
                    FaultRequest(
                        protocol_version="2.3",
                        operation_id=fault_cfg.operation_id,
                        expected_generation=1,
                        expected_route=init_route,
                        scenario="config",
                    )
                )
                assert st_dup_op == 200 and rec_dup_op == fault_cfg

                inc1 = _open_incident(conn, route2, generation=1)
                l1 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc1, target_id="orders-lab", generation=1
                    )
                )

                # S07 / S46 / S49: Wrong role blocked & concurrent fault blocked while incident/lease open.
                with pytest.raises(RunnerProtocolError) as exc_role:
                    operator.acquire_lease(
                        LeaseAcquireRequest(
                            protocol_version="2.3", incident_id=inc1, target_id="orders-lab", generation=1
                        )
                    )
                assert exc_role.value.status_code == 403
                with pytest.raises(RunnerProtocolError) as exc_busy:
                    operator.operator_fault(
                        FaultRequest(
                            protocol_version="2.3",
                            operation_id=str(uuid4()),
                            expected_generation=1,
                            expected_route=route2,
                            scenario="dependency",
                        )
                    )
                assert exc_busy.value.status_code == 409

                # Transition to INVESTIGATING before read-only diagnostics, with matching Decision per tool.
                v1 = StoreReader(conn).get_incident(inc1).version
                v1 = ctrl_store.transition_incident(
                    inc1, "INVESTIGATING", expected_version=v1, satisfied=frozenset({"durable_trigger_and_lease"})
                ).version

                with _HeartbeatLoop(sock_path, CREDS.worker_token, inc1, l1.lease_id, generation=1):
                    # Read-only diagnostics over real containers (each bound to matching Decision).
                    for model_act, op_d in (
                        ({"name": "get_health", "arguments": {}}, {"name": "inspect_health", "arguments": {}}),
                        ({"name": "get_revision", "arguments": {}}, {"name": "inspect_revision", "arguments": {}}),
                        ({"name": "get_recent_diff", "arguments": {}}, {"name": "inspect_diff", "arguments": {}}),
                        ({"name": "probe_dependency", "arguments": {}}, {"name": "inspect_dependency", "arguments": {}}),
                        ({"name": "read_source", "arguments": {"file": "config"}}, {"name": "inspect_source", "arguments": {"file": "config"}}),
                    ):
                        dec_d = _decision(conn, inc1, route2, model_act)
                        e_d = _envelope(inc1, l1.lease_id, 1, route2, op_d, decision_id=dec_d)
                        ctrl_store.record_action_intent(e_d)
                        st_d, r_d = worker.dispatch(e_d)
                        assert st_d == 200 and isinstance(r_d, Receipt) and r_d.result.status == "OK"

                    # Negative admission check: create_candidate forbidden in INVESTIGATING -> 409 INVALID_STATE.
                    dec_c1 = _decision(
                        conn, inc1, route2, {"name": "stage_config", "arguments": {"key": "catalog_port", "value": 8001}}
                    )
                    e_c1_early = _envelope(
                        inc1,
                        l1.lease_id,
                        1,
                        route2,
                        {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "catalog_port", "value": 8001}}},
                        decision_id=dec_c1,
                    )
                    ctrl_store.record_action_intent(e_c1_early, intended_effect="mutation", charge_attempt=True)
                    with pytest.raises(RunnerProtocolError) as exc_early:
                        worker.dispatch(e_c1_early)
                    assert exc_early.value.status_code == 409 and exc_early.value.error.error.code == "INVALID_STATE"
                    conn.execute("UPDATE incidents SET attempt_count = 0 WHERE id = ?", (inc1,))
                    conn.commit()

                    # Transition INVESTIGATING -> PLANNING -> EXECUTING before create_candidate.
                    for nxt, sat in (
                        ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                        ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                    ):
                        v1 = ctrl_store.transition_incident(
                            inc1, nxt, expected_version=v1, satisfied=sat  # type: ignore[arg-type]
                        ).version

                    e_c1 = _envelope(
                        inc1,
                        l1.lease_id,
                        1,
                        route2,
                        {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "catalog_port", "value": 8001}}},
                        decision_id=dec_c1,
                    )
                    ctrl_store.record_action_intent(e_c1, intended_effect="mutation", charge_attempt=True)
                    _, r_c1 = worker.dispatch(e_c1)
                    assert isinstance(r_c1, Receipt) and r_c1.result.candidate is not None
                    cand1 = r_c1.result.candidate
                    assert cand1.slot == "B"

                    # Transition EXECUTING -> VERIFYING_CANDIDATE before verify_candidate.
                    v1 = ctrl_store.transition_incident(
                        inc1,
                        "VERIFYING_CANDIDATE",
                        expected_version=v1,
                        satisfied=frozenset({"candidate_prepared"}),
                        candidate_id=cand1.candidate_id,
                        recovery_mode="candidate",
                    ).version

                    e_vc1 = _envelope(
                        inc1, l1.lease_id, 1, route2, {"name": "verify_candidate", "arguments": {"candidate_id": cand1.candidate_id}}
                    )
                    ctrl_store.record_action_intent(e_vc1)
                    _, r_vc1 = worker.dispatch(e_vc1)
                    assert isinstance(r_vc1, Receipt) and r_vc1.verification is not None and r_vc1.verification.passed
                    ver1_id = r_vc1.verification.verification_id

                    # F14: Wrong expected_route CAS rejection before promotion.
                    e_bad_route = _envelope(
                        inc1,
                        l1.lease_id,
                        1,
                        init_route,  # stale route epoch 1
                        {"name": "promote_candidate", "arguments": {"candidate_id": cand1.candidate_id, "verification_id": ver1_id}},
                    )
                    ctrl_store.record_action_intent(e_bad_route, intended_effect="mutation")
                    with pytest.raises(RunnerProtocolError) as exc_rc:
                        worker.dispatch(e_bad_route)
                    assert exc_rc.value.status_code == 409 and exc_rc.value.error.error.code == "ROUTE_CONFLICT"

                    v1 = ctrl_store.transition_incident(
                        inc1, "PROMOTING", expected_version=v1, satisfied=frozenset({"bound_verification_and_reserve"})
                    ).version
                    e_pr1 = _envelope(
                        inc1,
                        l1.lease_id,
                        1,
                        route2,
                        {"name": "promote_candidate", "arguments": {"candidate_id": cand1.candidate_id, "verification_id": ver1_id}},
                    )
                    ctrl_store.record_action_intent(e_pr1, intended_effect="mutation")
                    _, r_pr1 = worker.dispatch(e_pr1)
                    assert isinstance(r_pr1, Receipt) and r_pr1.result.effect == "applied"
                    route3 = r_pr1.result.observed_route
                    assert route3 is not None and route3.slot == "B" and route3.route_epoch == 3
                    assert lab.probe_gateway().route == route3

                    # S12: Re-dispatching identical promote_candidate returns cached Receipt without bumping epoch.
                    _, r_pr1_dup = worker.dispatch(e_pr1)
                    assert r_pr1_dup == r_pr1 and worker.get_control().route == route3

                    v1 = ctrl_store.transition_incident(
                        inc1, "VERIFYING_ACTIVE", expected_version=v1, satisfied=frozenset({"verified_route_update"})
                    ).version
                    e_va1 = _envelope(inc1, l1.lease_id, 1, route3, {"name": "verify_active", "arguments": {}})
                    ctrl_store.record_action_intent(e_va1)
                    _, r_va1 = worker.dispatch(e_va1)
                    assert isinstance(r_va1, Receipt) and r_va1.verification is not None and r_va1.verification.passed

                    e_fin1 = _envelope(
                        inc1,
                        l1.lease_id,
                        1,
                        route3,
                        {
                            "name": "finalize_resolution",
                            "arguments": {
                                "verification_id": r_va1.verification.verification_id,
                                "outcome": "recovered",
                                "expected_incident_version": v1,
                            },
                        },
                    )
                    ctrl_store.record_action_intent(e_fin1, intended_effect="finalize")
                    _, r_fin1 = worker.dispatch(e_fin1)
                    assert isinstance(r_fin1, Receipt) and r_fin1.result.status == "OK"
                    assert StoreReader(conn).get_incident(inc1).state == "RESOLVED"
                    assert StoreReader(conn).get_lease() is None

                # --- Scenario 2: F08 candidate failure cannot promote -> discard -> known_good recovery ---
                ep1 = StoreReader(conn).get_episode()
                operator.rearm(
                    RearmRequest(
                        protocol_version="2.3",
                        expected_generation=1,
                        confirm=True,
                        target_id="orders-lab",
                        expected_episode_id=ep1.episode_id,
                    )
                )
                fault_reg = inject_fault_via_broker(
                    socket_path=sock_path, operator_token=CREDS.operator_token, scenario="regression"
                )
                route4 = fault_reg.result.after  # active is slot B with regression pricing, epoch 4
                assert route4 is not None and route4.slot == "B" and route4.route_epoch == 4

                inc2 = _open_incident(conn, route4, generation=1)
                l2 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc2, target_id="orders-lab", generation=1
                    )
                )
                with _HeartbeatLoop(sock_path, CREDS.worker_token, inc2, l2.lease_id, generation=1):
                    v2 = StoreReader(conn).get_incident(inc2).version
                    for nxt, sat in (
                        ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
                        ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                        ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                    ):
                        v2 = ctrl_store.transition_incident(
                            inc2, nxt, expected_version=v2, satisfied=sat  # type: ignore[arg-type]
                        ).version

                    dec_bad = _decision(
                        conn, inc2, route4, {"name": "stage_config", "arguments": {"key": "catalog_port", "value": 8002}}
                    )
                    e_c_bad = _envelope(
                        inc2,
                        l2.lease_id,
                        1,
                        route4,
                        {"name": "create_candidate", "arguments": {"strategy": {"kind": "config", "key": "catalog_port", "value": 8002}}},
                        decision_id=dec_bad,
                    )
                    ctrl_store.record_action_intent(e_c_bad, intended_effect="mutation", charge_attempt=True)
                    _, r_c_bad = worker.dispatch(e_c_bad)
                    bad_cand = r_c_bad.result.candidate
                    assert bad_cand is not None and bad_cand.slot == "A"

                    v2 = ctrl_store.transition_incident(
                        inc2,
                        "VERIFYING_CANDIDATE",
                        expected_version=v2,
                        satisfied=frozenset({"candidate_prepared"}),
                        candidate_id=bad_cand.candidate_id,
                        recovery_mode="candidate",
                    ).version

                    e_vc_bad = _envelope(
                        inc2, l2.lease_id, 1, route4, {"name": "verify_candidate", "arguments": {"candidate_id": bad_cand.candidate_id}}
                    )
                    ctrl_store.record_action_intent(e_vc_bad)
                    _, r_vc_bad = worker.dispatch(e_vc_bad)
                    assert isinstance(r_vc_bad, Receipt) and r_vc_bad.result.status == "FAILED"
                    assert r_vc_bad.verification is not None and not r_vc_bad.verification.passed

                    # Attempting promote with failed verification is rejected at admission and route stays at route4.
                    e_pr_bad = _envelope(
                        inc2,
                        l2.lease_id,
                        1,
                        route4,
                        {
                            "name": "promote_candidate",
                            "arguments": {
                                "candidate_id": bad_cand.candidate_id,
                                "verification_id": r_vc_bad.verification.verification_id,
                            },
                        },
                    )
                    ctrl_store.record_action_intent(e_pr_bad, intended_effect="mutation")
                    with pytest.raises(RunnerProtocolError) as exc_pr_bad:
                        worker.dispatch(e_pr_bad)
                    assert exc_pr_bad.value.status_code == 409
                    assert lab.probe_gateway().route == route4

                    # Discard failed candidate and replace with known_good on slot A, verify, promote.
                    e_disc = _envelope(
                        inc2, l2.lease_id, 1, route4, {"name": "discard_candidate", "arguments": {"candidate_id": bad_cand.candidate_id}}
                    )
                    ctrl_store.record_action_intent(e_disc, intended_effect="mutation")
                    _, r_disc = worker.dispatch(e_disc)
                    assert r_disc.result.status == "OK" and r_disc.result.effect == "applied"
                    v2 = ctrl_store.transition_incident(
                        inc2,
                        "INVESTIGATING",
                        expected_version=v2,
                        satisfied=frozenset({"failed_verification_known_discard_and_budget"}),
                        clear_candidate=True,
                    ).version

                    dec_kg = _decision(conn, inc2, route4, {"name": "stage_known_good", "arguments": {}})
                    for nxt, sat in (
                        ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                        ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                    ):
                        v2 = ctrl_store.transition_incident(
                            inc2, nxt, expected_version=v2, satisfied=sat  # type: ignore[arg-type]
                        ).version
                    e_c2 = _envelope(
                        inc2,
                        l2.lease_id,
                        1,
                        route4,
                        {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                        decision_id=dec_kg,
                    )
                    ctrl_store.record_action_intent(e_c2, intended_effect="mutation", charge_attempt=True)
                    _, r_c2 = worker.dispatch(e_c2)
                    good_cand = r_c2.result.candidate
                    assert good_cand is not None and good_cand.slot == "A"
                    v2 = ctrl_store.transition_incident(
                        inc2,
                        "VERIFYING_CANDIDATE",
                        expected_version=v2,
                        satisfied=frozenset({"candidate_prepared"}),
                        candidate_id=good_cand.candidate_id,
                        recovery_mode="candidate",
                    ).version
                    e_vc2 = _envelope(
                        inc2, l2.lease_id, 1, route4, {"name": "verify_candidate", "arguments": {"candidate_id": good_cand.candidate_id}}
                    )
                    ctrl_store.record_action_intent(e_vc2)
                    _, r_vc2 = worker.dispatch(e_vc2)
                    assert r_vc2.verification is not None and r_vc2.verification.passed

                    v2 = ctrl_store.transition_incident(
                        inc2, "PROMOTING", expected_version=v2, satisfied=frozenset({"bound_verification_and_reserve"})
                    ).version
                    e_pr2 = _envelope(
                        inc2,
                        l2.lease_id,
                        1,
                        route4,
                        {"name": "promote_candidate", "arguments": {"candidate_id": good_cand.candidate_id, "verification_id": r_vc2.verification.verification_id}},
                    )
                    ctrl_store.record_action_intent(e_pr2, intended_effect="mutation")
                    _, r_pr2 = worker.dispatch(e_pr2)
                    route5 = r_pr2.result.observed_route
                    assert route5 is not None and route5.slot == "A" and route5.route_epoch == 5

                    # --- Scenario 3: F09 / S31 Honest failing active verification -> Rollback increments route_epoch ---
                    v2 = ctrl_store.transition_incident(
                        inc2, "VERIFYING_ACTIVE", expected_version=v2, satisfied=frozenset({"verified_route_update"})
                    ).version
                    # Controlled TEST fixture for F09/S31: stop catalog-a after promotion so real verifier-active fails!
                    lab.stop_service("catalog-a")
                    e_va_pre_rb = _envelope(inc2, l2.lease_id, 1, route5, {"name": "verify_active", "arguments": {}})
                    ctrl_store.record_action_intent(e_va_pre_rb)
                    _, r_va_pre_rb = worker.dispatch(e_va_pre_rb)
                    assert r_va_pre_rb.phase == "FINISHED" and r_va_pre_rb.result.status == "FAILED"
                    assert r_va_pre_rb.verification is not None and not r_va_pre_rb.verification.passed

                    v2 = ctrl_store.transition_incident(
                        inc2, "ROLLING_BACK", expected_version=v2, satisfied=frozenset({"candidate_verification_failed_known_route"})
                    ).version
                    e_rb = _envelope(
                        inc2, l2.lease_id, 1, route5, {"name": "rollback_slot", "arguments": {"promotion_action_id": e_pr2.action_id}}
                    )
                    ctrl_store.record_action_intent(e_rb, intended_effect="mutation")
                    _, r_rb = worker.dispatch(e_rb)
                    route6 = r_rb.result.observed_route
                    assert route6 is not None and route6.slot == route4.slot and route6.revision_id == route4.revision_id
                    assert route6.route_epoch == 6
                    assert lab.probe_gateway().route == route6

                    # Second rollback rejected by admission gate (409 INVALID_STATE).
                    e_rb2 = _envelope(
                        inc2, l2.lease_id, 1, route6, {"name": "rollback_slot", "arguments": {"promotion_action_id": e_pr2.action_id}}
                    )
                    ctrl_store.record_action_intent(e_rb2, intended_effect="mutation")
                    with pytest.raises(RunnerProtocolError) as exc_rb2:
                        worker.dispatch(e_rb2)
                    assert exc_rb2.value.status_code == 409 and exc_rb2.value.error.error.code == "INVALID_STATE"

                    v2 = ctrl_store.transition_incident(
                        inc2, "VERIFYING_ACTIVE", expected_version=v2, satisfied=frozenset({"route_restored"}), recovery_mode="rollback"
                    ).version
                    e_va_rb = _envelope(inc2, l2.lease_id, 1, route6, {"name": "verify_active", "arguments": {}})
                    ctrl_store.record_action_intent(e_va_rb)
                    _, r_va_rb = worker.dispatch(e_va_rb)
                    assert r_va_rb.result.status == "FAILED"  # regression slot B is genuinely unhealthy -> FAILED_SAFE

                    from opsguardian.domain.broker import CloseRequest

                    closed2 = worker.close_incident(
                        inc2,
                        CloseRequest(
                            protocol_version="2.3",
                            expected_incident_version=v2,
                            generation=1,
                            lease_id=l2.lease_id,
                            terminal_state="FAILED_SAFE",
                            outcome="failed_safe",
                        ),
                    )
                    assert closed2.state == "FAILED_SAFE"

                # Restore catalog-a from the controlled F09 TEST fixture before Scenario 4.
                lab.recreate_service("catalog-a", wait_running=True)

                # --- Scenario 4: F04 / S42 Stopped dependency + probe + scoped restart_dependency + verify_active ---
                ep2 = StoreReader(conn).get_episode()
                operator.rearm(
                    RearmRequest(
                        protocol_version="2.3",
                        expected_generation=1,
                        confirm=True,
                        target_id="orders-lab",
                        expected_episode_id=ep2.episode_id,
                    )
                )
                fault_dep = inject_fault_via_broker(
                    socket_path=sock_path, operator_token=CREDS.operator_token, scenario="dependency"
                )
                route7 = fault_dep.result.after
                assert route7 is not None and route7.route_epoch == 7
                assert not lab.inspect_container("catalog-b").running and lab.inspect_container("catalog-a").running
                before_cat_b = lab.inspect_container("catalog-b").container_id

                inc3 = _open_incident(conn, route7, generation=1)
                l3 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc3, target_id="orders-lab", generation=1
                    )
                )
                with _HeartbeatLoop(sock_path, CREDS.worker_token, inc3, l3.lease_id, generation=1):
                    v3 = StoreReader(conn).get_incident(inc3).version
                    v3 = ctrl_store.transition_incident(
                        inc3, "INVESTIGATING", expected_version=v3, satisfied=frozenset({"durable_trigger_and_lease"})
                    ).version

                    # Probe dependency in INVESTIGATING before restart_dependency.
                    dec_probe = _decision(conn, inc3, route7, {"name": "probe_dependency", "arguments": {}})
                    e_probe = _envelope(
                        inc3, l3.lease_id, 1, route7, {"name": "inspect_dependency", "arguments": {}}, decision_id=dec_probe
                    )
                    ctrl_store.record_action_intent(e_probe)
                    _, r_probe = worker.dispatch(e_probe)
                    assert r_probe.result.status == "OK" and "running=False" in r_probe.result.result_summary

                    for nxt, sat in (
                        ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                        ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                    ):
                        v3 = ctrl_store.transition_incident(
                            inc3, nxt, expected_version=v3, satisfied=sat  # type: ignore[arg-type]
                        ).version

                    dec_dep = _decision(conn, inc3, route7, {"name": "restart_dependency", "arguments": {}})
                    e_rd = _envelope(
                        inc3, l3.lease_id, 1, route7, {"name": "restart_dependency", "arguments": {}}, decision_id=dec_dep
                    )
                    ctrl_store.record_action_intent(e_rd, intended_effect="mutation", charge_attempt=True)
                    _, r_rd = worker.dispatch(e_rd)
                    route8 = r_rd.result.observed_route
                    assert r_rd.result.status == "OK" and r_rd.result.effect == "applied"
                    assert route8 is not None and route8.slot_epoch > route7.slot_epoch and route8.route_epoch == 8
                    assert lab.inspect_container("catalog-b").running
                    assert lab.inspect_container("catalog-b").container_id != before_cat_b

                    v3 = ctrl_store.transition_incident(
                        inc3,
                        "VERIFYING_ACTIVE",
                        expected_version=v3,
                        satisfied=frozenset({"dependency_restarted"}),
                        recovery_mode="dependency",
                    ).version

                    e_va3 = _envelope(inc3, l3.lease_id, 1, route8, {"name": "verify_active", "arguments": {}})
                    ctrl_store.record_action_intent(e_va3)
                    _, r_va3 = worker.dispatch(e_va3)
                    assert r_va3.verification is not None and r_va3.verification.passed

                    # --- Scenario 5: S32 STOP races finalization and blocks RESOLVED ---
                    st_stop, snap_stop = relay.stop(StopRequest(protocol_version="2.3"))
                    assert st_stop == 202 and snap_stop.state == "STOPPING" and snap_stop.generation == 2

                    e_fin3 = _envelope(
                        inc3,
                        l3.lease_id,
                        1,
                        route8,
                        {
                            "name": "finalize_resolution",
                            "arguments": {
                                "verification_id": r_va3.verification.verification_id,
                                "outcome": "recovered",
                                "expected_incident_version": v3,
                            },
                        },
                    )
                    ctrl_store.record_action_intent(e_fin3, intended_effect="finalize")
                    with pytest.raises(RunnerProtocolError) as exc_s32:
                        worker.dispatch(e_fin3)
                    assert exc_s32.value.status_code == 409
                    assert StoreReader(conn).get_incident(inc3).state == "VERIFYING_ACTIVE"
    finally:
        _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env, check=False)
        broker_conn.close()
        conn.close()
