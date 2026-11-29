"""Real Docker + UDS + SQLite integration tests for A06a STOP, watchdog, locks, relay, and reset."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from uuid import uuid4

import pytest

from lab.verifier.suite import compute_suite_sha256
from opsguardian.domain.broker import (
    ActionEnvelope,
    LeaseAcquireRequest,
    LeaseHeartbeatRequest,
    Receipt,
    ResetRequest,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.context import Decision
from opsguardian.domain.records import Evidence, MonitorSample, RouteRef, UsageReservation
from opsguardian.runner_client import RunnerClient, RunnerProtocolError, observe_runner_health_and_control
from opsguardian.store import ControllerStore, StoreReader, connect_sqlite, utc_now
from opsguardian.store.errors import InvalidStateError
from runner.config import BrokerConfig
from runner.ipc.auth import BrokerCredentials
from runner.lab_ops import LabDockerOps, SubprocessTracker, _minimal_compose_env
from runner.locks import LockError
from scripts.bootstrap import bootstrap_namespace, build_baseline_artifact
from scripts.reset_lab import offline_reset_lab, request_operator_reset
from scripts.run import BrokerRuntime

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = REPO_ROOT / "compose.yaml"
TEST_NAMESPACE = "opsguardian-test"
TEST_GATEWAY_PORT = 18081
TEST_NET_PREFIX = "172.30"
SUITE_SHA = compute_suite_sha256()

CREDS = BrokerCredentials(
    worker_token="a06a-worker-secret-0001",
    operator_token="a06a-operator-secret-0002",
    stop_relay_token="a06a-relay-secret-0003",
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


def _wait_gateway_ready(lab: LabDockerOps, expected_route: RouteRef, *, timeout_s: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        probe = lab.probe_gateway()
        if probe.reachable and probe.health_ok and probe.ready_ok and probe.route == expected_route:
            return
        time.sleep(0.2)
    raise AssertionError(f"gateway did not converge on {expected_route}")


def _open_incident(conn, route: RouteRef, generation: int) -> str:
    ctrl = ControllerStore(conn)
    inc_id = str(uuid4())
    now = utc_now()
    for idx in range(1, 4):
        trig = (
            Evidence(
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
            if idx == 3
            else None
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
            fingerprint=canonical_sha256(f"fp-{inc_id}"),
            deadline_at="2099-11-28T18:30:00.000Z",
        )
    assert inc is not None
    return inc_id


def _decision(conn, incident_id: str, route: RouteRef, action: dict) -> str:
    ctrl = ControllerStore(conn)
    now = utc_now()
    ev_id = str(uuid4())
    dec_id = str(uuid4())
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
            model_id="a06a-deterministic-test",
            prompt_version="1",
            created_at=now,
            duration_ms=5,
            hypothesis="deterministic integration action",
            evidence_ids=[ev_id],
            uncertainty="low",
            action=action,
            expected_result="execute broker step",
        ),
        reservation_id=res_id,
    )
    return dec_id


def _envelope(
    incident_id: str,
    lease_id: str,
    generation: int,
    route: RouteRef,
    op: dict,
    *,
    decision_id: str | None = None,
) -> ActionEnvelope:
    payload: dict = {
        "protocol_version": "2.3",
        "action_id": str(uuid4()),
        "incident_id": incident_id,
        "target_id": "orders-lab",
        "lease_id": lease_id,
        "generation": generation,
        "expected_route": route.model_dump(mode="json"),
        "deadline_at": "2099-11-28T18:30:00.000Z",
        "policy_version": "1",
        "operation": op,
    }
    if decision_id is not None:
        payload["decision_id"] = decision_id
    return ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})


class _HeartbeatLoop:
    """Authorized worker IPC heartbeat loop at the 2s contract cadence."""

    def __init__(
        self,
        sock_path: Path,
        token: str,
        incident_id: str,
        lease_id: str,
        generation: int,
        *,
        allow_fence: bool = False,
    ) -> None:
        self._sock_path = sock_path
        self._token = token
        self._incident_id = incident_id
        self._lease_id = lease_id
        self._generation = generation
        self._allow_fence = allow_fence
        self._stop = threading.Event()
        self._errors: list[Exception] = []
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        with RunnerClient(self._sock_path, token=self._token, timeout_s=5.0) as client:
            while not self._stop.wait(2.0):
                try:
                    client.heartbeat_lease(
                        LeaseHeartbeatRequest(
                            protocol_version="2.3",
                            incident_id=self._incident_id,
                            lease_id=self._lease_id,
                            generation=self._generation,
                        )
                    )
                except RunnerProtocolError as exc:
                    if self._allow_fence and exc.status_code == 409:
                        return
                    self._errors.append(exc)
                    return
                except Exception as exc:
                    self._errors.append(exc)
                    return

    def __enter__(self) -> "_HeartbeatLoop":
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5.0)
        assert not self._errors, f"worker heartbeat loop failed: {self._errors}"


def test_real_a06a_stop_watchdog_and_reset_integration(tmp_path: Path) -> None:
    assert _docker_available(), "Docker Compose required for A06a integration tests"
    app_digest = _run_cmd(
        ["docker", "image", "inspect", "--format", "{{.Id}}", "opsguardian-lab-app:2.3.0"]
    ).stdout.strip()
    assert app_digest.startswith("sha256:")

    rt = tmp_path / "rt"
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
        lease_seconds=5,
    )
    tracker = SubprocessTracker()
    lab = LabDockerOps(cfg, tracker=tracker)
    compose_env = _minimal_compose_env(cfg)
    compose_base = ["docker", "compose", "-p", TEST_NAMESPACE, "-f", str(COMPOSE_FILE)]
    sock_path = rt / "b.sock"
    relay_tok = tmp_path / "relay.tok"
    relay_tok.write_text(CREDS.stop_relay_token + "\n", encoding="utf-8")

    ctrl_conn = None
    try:
        _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env, check=False)
        _run_cmd(compose_base + ["up", "-d", "--no-build"], env=compose_env)
        _wait_gateway_ready(lab, init_route)

        ctrl_conn = connect_sqlite(cfg.db_path)
        ctrl_store = ControllerStore(ctrl_conn)

        # 1. Start managed BrokerRuntime (locks, schema/registry checks, startup reconciliation, UDS, watchdog).
        with BrokerRuntime(
            cfg,
            CREDS,
            socket_path=sock_path,
            expected_registry_hash=baseline_art.revision_id,
            watchdog_interval_s=0.5,
            lab=lab,
        ) as runtime:
            assert runtime.startup_control is not None and runtime.startup_control.state == "STOPPED"
            # S40 / S44: lock prevents concurrent broker or offline reset while running.
            with pytest.raises(LockError):
                offline_reset_lab(cfg, skip_docker=True, lab=lab)

            # S46: health/control UDS probe via stop_relay token.
            health, obs = observe_runner_health_and_control(sock_path, token=CREDS.stop_relay_token)
            assert health.process_ok and health.runner_reachable and obs.kind == "available"

            # S25: live operator UDS reset activates STOPPED -> RUNNING (generation=1).
            snap1 = request_operator_reset(sock_path, operator_token=CREDS.operator_token, expected_generation=0)
            assert snap1.state == "RUNNING" and snap1.generation == 1

            # --- Scenario A (S19/S20): Standalone StopRelay cancels live Docker verifier container + ACK ---
            inc1 = _open_incident(ctrl_conn, init_route, snap1.generation)
            with RunnerClient(sock_path, token=CREDS.worker_token, timeout_s=60.0) as worker:
                l1 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc1, target_id="orders-lab", generation=snap1.generation
                    )
                )
                dec1 = _decision(ctrl_conn, inc1, init_route, {"name": "stage_known_good", "arguments": {}})
                v1 = StoreReader(ctrl_conn).get_incident(inc1).version
                for nxt, sat in (
                    ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
                    ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                    ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                ):
                    v1 = ctrl_store.transition_incident(
                        inc1, nxt, expected_version=v1, satisfied=sat  # type: ignore[arg-type]
                    ).version
                env_c1 = _envelope(
                    inc1,
                    l1.lease_id,
                    snap1.generation,
                    init_route,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                    decision_id=dec1,
                )
                ctrl_store.record_action_intent(env_c1, intended_effect="mutation", charge_attempt=True)
                _, rec_c1 = worker.dispatch(env_c1)
                assert isinstance(rec_c1, Receipt) and rec_c1.result is not None and rec_c1.result.candidate is not None
                cand1 = rec_c1.result.candidate
                ctrl_store.transition_incident(
                    inc1,
                    "VERIFYING_CANDIDATE",
                    expected_version=v1,
                    satisfied=frozenset({"candidate_prepared"}),
                    candidate_id=cand1.candidate_id,
                    recovery_mode="candidate",
                )
                env_v1 = _envelope(
                    inc1,
                    l1.lease_id,
                    snap1.generation,
                    init_route,
                    {"name": "verify_candidate", "arguments": {"candidate_id": cand1.candidate_id}},
                )
                ctrl_store.record_action_intent(env_v1)

                with _HeartbeatLoop(
                    sock_path, CREDS.worker_token, inc1, l1.lease_id, snap1.generation, allow_fence=True
                ):
                    ver_thread = threading.Thread(target=lambda: worker.dispatch(env_v1))
                    ver_thread.start()
                    wait_deadline = time.monotonic() + 10.0
                    while tracker.active_count() == 0 and time.monotonic() < wait_deadline:
                        time.sleep(0.05)
                    assert tracker.active_count() > 0, "verifier subprocess did not start in time"

                    relay_proc = subprocess.run(
                        [
                            sys.executable,
                            "-m",
                            "runner.relay",
                            "--socket",
                            str(sock_path),
                            "--token-file",
                            str(relay_tok),
                            "--action",
                            "stop",
                            "--wait-ack",
                            "--wait-timeout",
                            "4.0",
                        ],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    ver_thread.join(timeout=10.0)

                assert relay_proc.returncode == 0, relay_proc.stderr
                relay_out = json.loads(relay_proc.stdout)
                assert relay_out["control"]["state"] == "STOPPED"
                assert lab.list_transient_verifiers() == []
                assert lab.probe_gateway().route == init_route
                assert StoreReader(ctrl_conn).get_incident(inc1).state == "CANCELLED"

        # --- Scenario B (S25 / S30 / S50): Autonomous watchdog lease expiry + offline reset ---
        with BrokerRuntime(
            cfg,
            CREDS,
            socket_path=sock_path,
            expected_registry_hash=baseline_art.revision_id,
            watchdog_interval_s=0.4,
            lab=lab,
        ) as runtime2:
            assert runtime2.startup_control is not None and runtime2.startup_control.state == "STOPPED"
            snap_run = request_operator_reset(
                sock_path, operator_token=CREDS.operator_token, expected_generation=runtime2.startup_control.generation
            )
            assert snap_run.state == "RUNNING"
            _, new_ep = StoreReader(ctrl_conn).get_control_snapshot(), StoreReader(ctrl_conn).get_episode("orders-lab")
            if new_ep.suppressed:
                with RunnerClient(sock_path, token=CREDS.operator_token) as op:
                    from opsguardian.domain.broker import RearmRequest

                    op.rearm(
                        RearmRequest(
                            protocol_version="2.3",
                            expected_generation=snap_run.generation,
                            confirm=True,
                            target_id="orders-lab",
                            expected_episode_id=new_ep.episode_id,
                        )
                    )

            inc2 = _open_incident(ctrl_conn, init_route, snap_run.generation)
            with RunnerClient(sock_path, token=CREDS.worker_token, timeout_s=30.0) as worker2:
                l2 = worker2.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc2, target_id="orders-lab", generation=snap_run.generation
                    )
                )
                # Do NOT send heartbeat: autonomous 5s lease + 0.4s watchdog expires lease, fences gen, & closes inc2.
                exp_deadline = time.monotonic() + 10.0
                while time.monotonic() < exp_deadline:
                    lease_now = StoreReader(ctrl_conn).get_lease("orders-lab")
                    inc2_now = StoreReader(ctrl_conn).get_incident(inc2)
                    if lease_now is None and inc2_now.terminal_at is not None:
                        break
                    time.sleep(0.1)
                assert StoreReader(ctrl_conn).get_lease("orders-lab") is None
                fenced = StoreReader(ctrl_conn).get_control_snapshot()
                assert fenced.generation == snap_run.generation + 1
                assert StoreReader(ctrl_conn).get_incident(inc2).state == "ESCALATED"
                with pytest.raises(RunnerProtocolError) as exc_late:
                    worker2.heartbeat_lease(
                        LeaseHeartbeatRequest(
                            protocol_version="2.3",
                            incident_id=inc2,
                            lease_id=l2.lease_id,
                            generation=snap_run.generation,
                        )
                    )
                assert exc_late.value.status_code == 409

            # S34 real safety reserve: open inc3, promote B, kill catalog-b -> real verify_active fails ->
            # exhaust normal budget -> execute real safety rollback_slot -> active restored to slot A.
            ep3 = StoreReader(ctrl_conn).get_episode("orders-lab")
            if ep3.suppressed:
                with RunnerClient(sock_path, token=CREDS.operator_token) as op3:
                    from opsguardian.domain.broker import RearmRequest

                    op3.rearm(
                        RearmRequest(
                            protocol_version="2.3",
                            expected_generation=fenced.generation,
                            confirm=True,
                            target_id="orders-lab",
                            expected_episode_id=ep3.episode_id,
                        )
                    )
            cur_gen = StoreReader(ctrl_conn).get_control_snapshot().generation
            inc3 = _open_incident(ctrl_conn, init_route, cur_gen)
            with RunnerClient(sock_path, token=CREDS.worker_token, timeout_s=60.0) as worker3:
                l3 = worker3.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc3, target_id="orders-lab", generation=cur_gen
                    )
                )
                with _HeartbeatLoop(sock_path, CREDS.worker_token, inc3, l3.lease_id, cur_gen):
                    dec3 = _decision(ctrl_conn, inc3, init_route, {"name": "stage_known_good", "arguments": {}})
                    v3 = StoreReader(ctrl_conn).get_incident(inc3).version
                    for nxt, sat in (
                        ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
                        ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                        ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                    ):
                        v3 = ctrl_store.transition_incident(
                            inc3, nxt, expected_version=v3, satisfied=sat  # type: ignore[arg-type]
                        ).version
                    env_c3 = _envelope(
                        inc3,
                        l3.lease_id,
                        cur_gen,
                        init_route,
                        {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                        decision_id=dec3,
                    )
                    ctrl_store.record_action_intent(env_c3, intended_effect="mutation", charge_attempt=True)
                    _, rec_c3 = worker3.dispatch(env_c3)
                    cand3 = rec_c3.result.candidate
                    assert cand3 is not None
                    v3 = ctrl_store.transition_incident(
                        inc3,
                        "VERIFYING_CANDIDATE",
                        expected_version=v3,
                        satisfied=frozenset({"candidate_prepared"}),
                        candidate_id=cand3.candidate_id,
                        recovery_mode="candidate",
                    ).version
                    env_v3 = _envelope(
                        inc3,
                        l3.lease_id,
                        cur_gen,
                        init_route,
                        {"name": "verify_candidate", "arguments": {"candidate_id": cand3.candidate_id}},
                    )
                    ctrl_store.record_action_intent(env_v3)
                    _, rec_v3 = worker3.dispatch(env_v3)
                    assert rec_v3.verification is not None and rec_v3.verification.passed is True

                    v3 = ctrl_store.transition_incident(
                        inc3,
                        "PROMOTING",
                        expected_version=v3,
                        satisfied=frozenset({"bound_verification_and_reserve"}),
                    ).version
                    env_p3 = _envelope(
                        inc3,
                        l3.lease_id,
                        cur_gen,
                        init_route,
                        {
                            "name": "promote_candidate",
                            "arguments": {
                                "candidate_id": cand3.candidate_id,
                                "verification_id": rec_v3.verification.verification_id,
                            },
                        },
                    )
                    ctrl_store.record_action_intent(env_p3, intended_effect="mutation")
                    _, rec_p3 = worker3.dispatch(env_p3)
                    assert rec_p3.result is not None and rec_p3.result.observed_route is not None
                    promoted_b = rec_p3.result.observed_route
                    _wait_gateway_ready(lab, promoted_b)

                    # Fail active verification genuinely on slot B by stopping catalog-b.
                    lab.stop_service("catalog-b")
                    v3 = ctrl_store.transition_incident(
                        inc3,
                        "VERIFYING_ACTIVE",
                        expected_version=v3,
                        satisfied=frozenset({"verified_route_update"}),
                        current_route=promoted_b,
                    ).version
                    env_va3 = _envelope(inc3, l3.lease_id, cur_gen, promoted_b, {"name": "verify_active", "arguments": {}})
                    ctrl_store.record_action_intent(env_va3)
                    _, rec_va3 = worker3.dispatch(env_va3)
                    assert rec_va3.verification is not None and rec_va3.verification.passed is False

                    # Simulate exhausted normal_ops inside BrokerCounters and perform real safety rollback_slot -> A.
                    assert runtime2.service is not None
                    with runtime2.service._gate:
                        assert runtime2.conn is not None
                        runtime2.conn.execute(
                            "UPDATE broker_counters SET normal_ops = 20 WHERE incident_id = ?", (inc3,)
                        )
                        runtime2.conn.commit()
                    v3 = ctrl_store.transition_incident(
                        inc3,
                        "ROLLING_BACK",
                        expected_version=v3,
                        satisfied=frozenset({"candidate_verification_failed_known_route"}),
                    ).version
                    env_rb3 = _envelope(
                        inc3,
                        l3.lease_id,
                        cur_gen,
                        promoted_b,
                        {"name": "rollback_slot", "arguments": {"promotion_action_id": env_p3.action_id}},
                    )
                    ctrl_store.record_action_intent(env_rb3, intended_effect="mutation")
                    _, rec_rb3 = worker3.dispatch(env_rb3)
                    assert (
                        rec_rb3.phase == "FINISHED"
                        and rec_rb3.result is not None
                        and rec_rb3.result.observed_route is not None
                        and rec_rb3.result.observed_route.slot == "A"
                    )
                    _wait_gateway_ready(lab, rec_rb3.result.observed_route)

        # Runtime stopped cleanly while inc3 is open -> startup reconciliation closes inc3 & lets offline reset run.
        snap_off, route_off = offline_reset_lab(cfg, confirm_recovery_reset=True, lab=lab)
        assert snap_off.state == "STOPPED" and snap_off.reconciled is True
        assert route_off.slot == "A" and route_off.route_epoch >= 4
        _wait_gateway_ready(lab, route_off)

        # Refuses non-confirm offline reset only if RECOVERY_REQUIRED; verify state is clean idle & confirmed.
        assert StoreReader(ctrl_conn).get_control_snapshot().reconciled is True
    finally:
        if ctrl_conn is not None:
            ctrl_conn.close()
        _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env, check=False)
