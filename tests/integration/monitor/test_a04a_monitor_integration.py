"""Real Docker gateway + broker + monitor trigger & INVESTIGATING integration tests (A04a)."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import threading
import time

import pytest

from lab.verifier.suite import compute_suite_sha256
from opsguardian.domain.broker import CloseRequest, RearmRequest, StopRequest
from opsguardian.domain.records import RouteRef
from opsguardian.monitor import (
    GatewayProber,
    IncidentHandoff,
    IncidentLifecycleCoordinator,
    MonitorConfig,
    MonitorLifecycleConfig,
)
from opsguardian.policy.engine import PolicyConfig
from opsguardian.runner_client import RunnerClient
from opsguardian.store import StoreReader, connect_sqlite
from opsguardian.store.controller import ControllerStore
from runner.config import BrokerConfig
from runner.ipc.auth import BrokerCredentials
from runner.lab_ops import LabDockerOps, SubprocessTracker, _minimal_compose_env
from runner.locks import acquire_controller_locks
from scripts.bootstrap import bootstrap_namespace, build_baseline_artifact
from scripts.inject_fault import inject_fault_via_broker
from scripts.reset_lab import request_operator_reset
from scripts.run import BrokerRuntime

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = REPO_ROOT / "compose.yaml"
TEST_NAMESPACE = "opsguardian-test"
TEST_GATEWAY_PORT = 18081
TEST_NET_PREFIX = "172.30"
SUITE_SHA = compute_suite_sha256()

CREDS = BrokerCredentials(
    worker_token="a04a-worker-secret-0001",
    operator_token="a04a-operator-secret-0002",
    stop_relay_token="a04a-relay-secret-0003",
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


def test_real_docker_monitor_semantic_regression_trigger_and_lifecycle(tmp_path: Path) -> None:
    assert _docker_available(), "Docker Compose required for A04a integration test"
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
    )
    lab = LabDockerOps(cfg, tracker=SubprocessTracker())
    compose_env = _minimal_compose_env(cfg)
    compose_base = ["docker", "compose", "-p", TEST_NAMESPACE, "-f", str(COMPOSE_FILE)]
    sock_path = rt / "b.sock"

    ctrl_conn = None
    try:
        _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env, check=False)
        _run_cmd(compose_base + ["up", "-d", "--no-build", "--pull", "never"], env=compose_env)

        # Wait briefly for gateway readiness.
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            p = lab.probe_gateway()
            if p.reachable and p.ready_ok and p.route == init_route:
                break
            time.sleep(0.2)

        ctrl_conn = connect_sqlite(cfg.db_path)
        with BrokerRuntime(
            cfg,
            CREDS,
            socket_path=sock_path,
            expected_registry_hash=baseline_art.revision_id,
            watchdog_interval_s=0.5,
            lab=lab,
        ):
            snap1 = request_operator_reset(sock_path, operator_token=CREDS.operator_token, expected_generation=0)
            assert snap1.state == "RUNNING"

            prober = GatewayProber(
                MonitorConfig(gateway_base_url=f"http://127.0.0.1:{TEST_GATEWAY_PORT}", poll_interval_s=0.5),
                broker_socket_path=sock_path,
                worker_token=CREDS.worker_token,
            )
            handoffs: list[IncidentHandoff] = []
            closures = []

            def finish_handoff(handoff: IncidentHandoff) -> None:
                handoffs.append(handoff)
                assert any(th.name == "opsguardian-lease-hb" and th.is_alive() for th in threading.enumerate())
                if len(handoffs) == 2:
                    with RunnerClient(sock_path, token=CREDS.stop_relay_token) as relay:
                        _, stopping = relay.stop(StopRequest(protocol_version="2.3"))
                    assert stopping.generation > handoff.generation
                    return
                # F06: a further failed sample cannot open a competing incident while the lease is live.
                sample = prober.probe_once().sample
                assert not sample.functional_ok
                _, opened, stale = ControllerStore(ctrl_conn).record_monitor_sample(sample)
                assert opened is None and not stale
                assert len(StoreReader(ctrl_conn).list_incidents(limit=10)[0]) == 1
                with RunnerClient(sock_path, token=CREDS.worker_token) as worker:
                    closed = worker.close_incident(
                        handoff.incident.id,
                        CloseRequest(
                            protocol_version="2.3",
                            expected_incident_version=handoff.incident.version,
                            generation=handoff.generation,
                            lease_id=handoff.lease.lease_id,
                            terminal_state="ESCALATED",
                            outcome="escalated",
                        ),
                    )
                assert closed.state == "ESCALATED"
                closures.append(closed)

            coord = IncidentLifecycleCoordinator(
                ctrl_conn,
                prober,
                PolicyConfig(
                    policy_version="1",
                    expected_suite_sha256=SUITE_SHA,
                    known_good_artifact=baseline_art,
                ),
                MonitorLifecycleConfig(
                    broker_socket_path=sock_path,
                    require_bootstrap_check=False,
                ),
                worker_token=CREDS.worker_token,
                on_handoff=finish_handoff,
            )

            # 1. F01: Real healthy Docker gateway -> zero incidents.
            coord.verify_startup_baseline()
            r_ok = coord.poll_once()
            assert r_ok.probe.sample.process_ok is True
            assert r_ok.probe.sample.ready_ok is True
            assert r_ok.probe.sample.functional_ok is True
            assert r_ok.opened_incident is None

            # F02: interrupt the disposable gateway for two samples, then let a healthy sample clear the streak.
            _run_cmd(compose_base + ["stop", "gateway"], env=compose_env)
            for streak in (1, 2):
                transient = coord.poll_once()
                assert transient.opened_incident is None
                assert transient.episode is not None and transient.episode.failure_streak == streak
            _run_cmd(compose_base + ["start", "gateway"], env=compose_env)
            deadline = time.monotonic() + 12.0
            while not lab.probe_gateway().functional_ok:
                assert time.monotonic() < deadline
                time.sleep(0.2)
            recovered = coord.poll_once()
            assert recovered.probe.sample.functional_ok
            assert recovered.episode is not None and recovered.episode.failure_streak == 0

            # 3. Operator injects real business-logic regression fault (green /health & /ready, wrong quote total!).
            fault_rec = inject_fault_via_broker(
                socket_path=sock_path, operator_token=CREDS.operator_token, scenario="regression"
            )
            assert fault_rec.phase == "FINISHED" and fault_rec.result is not None and fault_rec.result.after is not None
            fault_route: RouteRef = fault_rec.result.after

            # 4. 1st and 2nd bad gateway samples -> no incident; 3rd opens DETECTED -> lease -> INVESTIGATING -> all 5 diagnostics!
            with acquire_controller_locks(cfg.runtime_dir):
                r_bad1 = coord.poll_once()
                r_bad2 = coord.poll_once()
                assert r_bad1.opened_incident is None and r_bad1.episode is not None and r_bad1.episode.failure_streak == 1
                assert r_bad2.opened_incident is None and r_bad2.episode is not None and r_bad2.episode.failure_streak == 2
                r_trig = coord.poll_once()

                assert r_trig.opened_incident is not None
                assert r_trig.probe.sample.process_ok is True
                assert r_trig.probe.sample.ready_ok is True
                assert r_trig.probe.sample.functional_ok is False
                assert r_trig.probe.sample.route == fault_route
                assert len(handoffs) == 1

                handoff = handoffs[0]
                assert handoff.diagnostics_blocked_reason is None
                assert len(handoff.diagnostic_evidence_ids) == 5

                inc = StoreReader(ctrl_conn).get_incident(r_trig.opened_incident.id)
                assert handoff.incident.state == "INVESTIGATING" and inc.initial_route == fault_route
                assert inc.controller_op_count == 5
                assert inc.decision_count == 0
                assert ctrl_conn.execute("SELECT COUNT(*) AS cnt FROM decisions").fetchone()["cnt"] == 0

                receipts = ctrl_conn.execute(
                    """
                    SELECT a.operation, a.decision_id, r.phase, r.status, r.effect
                    FROM actions a JOIN broker_receipts r ON r.action_id = a.action_id
                    WHERE a.incident_id = ? ORDER BY a.rowid
                    """,
                    (inc.id,),
                ).fetchall()
                assert [r["operation"] for r in receipts] == [
                    "inspect_health", "inspect_revision", "inspect_diff", "inspect_dependency", "inspect_logs",
                ]
                assert all(tuple(r)[1:] == (None, "FINISHED", "OK", "none") for r in receipts)

                ev_rows = ctrl_conn.execute(
                    "SELECT id, kind, trust_label, route_json, excerpt, artifact_ref FROM evidence WHERE incident_id = ? ORDER BY rowid ASC",
                    (inc.id,),
                ).fetchall()
                assert [r["kind"] for r in ev_rows] == [
                    "functional_probe",
                    "health",
                    "revision",
                    "diff",
                    "dependency_probe",
                    "log_excerpt",
                ]
                assert [r["id"] for r in ev_rows[1:]] == handoff.diagnostic_evidence_ids
                assert all(RouteRef.from_wire(r["route_json"].encode()) == fault_route for r in ev_rows)
                by_kind = {r["kind"]: r for r in ev_rows}
                assert by_kind["diff"]["trust_label"] == "UNTRUSTED_CONTENT"
                assert by_kind["log_excerpt"]["trust_label"] == "UNTRUSTED_CONTENT"
                assert by_kind["health"]["trust_label"] == "TRUSTED_OBSERVATION"
                assert by_kind["revision"]["trust_label"] == "TRUSTED_OBSERVATION"
                assert by_kind["dependency_probe"]["trust_label"] == "TRUSTED_OBSERVATION"
                assert by_kind["diff"]["artifact_ref"] is not None
                assert by_kind["log_excerpt"]["artifact_ref"] is not None
                assert not any(th.name == "opsguardian-lease-hb" and th.is_alive() for th in threading.enumerate())

                assert StoreReader(ctrl_conn).get_lease("orders-lab") is None
                closed = closures[0]
                for _ in range(3):
                    r_sup = coord.poll_once()
                    assert r_sup.opened_incident is None
                    assert StoreReader(ctrl_conn).get_episode("orders-lab").suppressed is True
                    assert len(StoreReader(ctrl_conn).list_incidents(limit=10)[0]) == 1

                # Explicit operator rearm clears suppression, and STOP prevents new incident.
                ep = StoreReader(ctrl_conn).get_episode("orders-lab")
                with RunnerClient(sock_path, token=CREDS.operator_token) as op:
                    rearm_res = op.rearm(
                        RearmRequest(
                            protocol_version="2.3",
                            expected_generation=closed.generation,
                            confirm=True,
                            target_id="orders-lab",
                            expected_episode_id=ep.episode_id,
                        )
                    )
                    assert rearm_res.episode_id != ep.episode_id
                assert coord.poll_once().opened_incident is None
                assert coord.poll_once().opened_incident is None
                interrupted = coord.poll_once()
                assert interrupted.opened_incident is not None
                assert len(handoffs) == 2
                state_reader = StoreReader(ctrl_conn)
                deadline = time.monotonic() + 12.0
                while state_reader.get_control_snapshot().state == "STOPPING":
                    assert time.monotonic() < deadline
                    time.sleep(0.2)
                assert state_reader.get_control_snapshot().state == "STOPPED"
                assert state_reader.get_incident(interrupted.opened_incident.id).state == "CANCELLED"
                assert state_reader.get_lease("orders-lab") is None
                assert not any(th.name == "opsguardian-lease-hb" and th.is_alive() for th in threading.enumerate())
                for _ in range(3):
                    assert coord.poll_once().opened_incident is None
    finally:
        if ctrl_conn is not None:
            ctrl_conn.close()
        _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env, check=False)
