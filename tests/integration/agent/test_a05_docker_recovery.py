"""A05 real-Docker TEST integration: dependency restart, rejected-candidate replan, and compound fault."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import time

import pytest

from lab.verifier.suite import compute_suite_sha256
from opsguardian.agent.controller import DeterministicTestProvider, IncidentController, ModelReply, TestIncidentController
from opsguardian.domain.context import ModelContext
from opsguardian.monitor import (
    GatewayProber,
    IncidentLifecycleCoordinator,
    MonitorConfig,
    MonitorLifecycleConfig,
)
from opsguardian.policy.engine import PolicyConfig
from opsguardian.store import StoreReader, connect_sqlite
from opsguardian.tools.registry import parse_model_proposal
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
    worker_token="a05-worker-secret-0001",
    operator_token="a05-operator-secret-0002",
    stop_relay_token="a05-relay-secret-0003",
)


def _run_cmd(argv: list[str], *, env: dict[str, str] | None = None, check: bool = True):
    res = subprocess.run(argv, capture_output=True, text=True, check=False, env=env)
    if check and res.returncode != 0:
        raise AssertionError(
            f"command failed ({res.returncode}): {' '.join(argv)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def _docker_available() -> bool:
    return shutil.which("docker") is not None and _run_cmd(["docker", "compose", "version"], check=False).returncode == 0


@pytest.mark.parametrize("scenario", ["dependency", "replan", "compound"])
def test_a05_docker_recovery_strategies(tmp_path: Path, scenario: str) -> None:
    assert _docker_available(), "Docker Compose required for A05 integration test"
    app_digest = _run_cmd(
        ["docker", "image", "inspect", "--format", "{{.Id}}", "opsguardian-lab-app:2.3.0"]
    ).stdout.strip()
    assert app_digest.startswith("sha256:")

    rt = tmp_path / "rt"
    for slot in ("A", "B"):
        (rt / "slots" / slot / "app").mkdir(parents=True, exist_ok=True)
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
            snap = request_operator_reset(sock_path, operator_token=CREDS.operator_token, expected_generation=0)
            assert snap.state == "RUNNING"

            prober = GatewayProber(
                MonitorConfig(gateway_base_url=f"http://127.0.0.1:{TEST_GATEWAY_PORT}", poll_interval_s=0.5),
                broker_socket_path=sock_path,
                worker_token=CREDS.worker_token,
            )
            policy = PolicyConfig(
                policy_version="1", expected_suite_sha256=SUITE_SHA, known_good_artifact=baseline_art
            )
            session_id = ctrl_conn.execute("SELECT session_id FROM usage_budget").fetchone()["session_id"]

            if scenario == "replan":
                class _WrongFirstProvider:
                    model_id = "TEST-replan-docker"

                    def __init__(self) -> None:
                        self.calls = 0

                    async def decide(self, context: ModelContext, timeout_s: float) -> ModelReply:
                        self.calls += 1
                        rev_ev = next(ev for ev in context.evidence if ev.kind == "revision")
                        if self.calls == 1:
                            return ModelReply(
                                parse_model_proposal(
                                    {
                                        "hypothesis": "Try adjusting timeout first.",
                                        "evidence_ids": [rev_ev.id],
                                        "uncertainty": "medium",
                                        "action": {"name": "stage_config", "arguments": {"key": "catalog_port", "value": 8002}},
                                        "expected_result": "Candidate passes verification.",
                                    }
                                ).wire_bytes(),
                                0, 0, 0,
                            )
                        return await DeterministicTestProvider().decide(context, timeout_s)

                worker: IncidentController = IncidentController(
                    ctrl_conn, sock_path, CREDS.worker_token, policy, session_id,
                    provider=_WrongFirstProvider(), mode="TEST", test_known_good=True,
                )
            else:
                worker = TestIncidentController(
                    ctrl_conn, sock_path, CREDS.worker_token, policy, session_id,
                    namespace=TEST_NAMESPACE, mode="TEST",
                    test_known_good=False,
                )

            coordinator = IncidentLifecycleCoordinator(
                ctrl_conn, prober, policy,
                MonitorLifecycleConfig(broker_socket_path=sock_path, require_bootstrap_check=False),
                worker_token=CREDS.worker_token, on_handoff=worker,
            )
            with acquire_controller_locks(cfg.runtime_dir):
                assert coordinator.poll_once().probe.sample.functional_ok
                fault_scenario = "regression" if scenario == "replan" else scenario
                fault = inject_fault_via_broker(
                    socket_path=sock_path, operator_token=CREDS.operator_token, scenario=fault_scenario,
                )
                assert fault.phase == "FINISHED"
                assert coordinator.poll_once().opened_incident is None
                assert coordinator.poll_once().opened_incident is None
                triggered = coordinator.poll_once()
                assert triggered.opened_incident is not None
                detail = StoreReader(ctrl_conn).get_incident_detail(triggered.opened_incident.id)
                if scenario == "compound":
                    assert detail.incident.state in ("ESCALATED", "FAILED_SAFE")
                    assert detail.incident.state != "RESOLVED"
                elif scenario == "dependency":
                    assert detail.incident.state == "RESOLVED"
                    assert detail.incident.recovery_mode == "dependency"
                    assert detail.incident.outcome == "recovered"
                    assert [d.action.name for d in detail.decisions] == ["restart_dependency"]
                    assert detail.incident.current_route.slot_epoch > fault.result.after.slot_epoch
                    assert detail.incident.current_route.route_epoch > fault.result.after.route_epoch
                    assert any(v.subject == "active" and v.passed for v in detail.verifications)
                    assert coordinator.poll_once().probe.sample.functional_ok
                else:
                    assert detail.incident.state == "RESOLVED"
                    assert detail.incident.outcome == "recovered"
                    assert [d.action.name for d in detail.decisions] == ["stage_config", "stage_known_good"]
                    assert any(a.operation == "discard_candidate" and a.phase == "FINISHED" for a in detail.actions)
                    assert any(v.subject == "candidate" and not v.passed for v in detail.verifications)
                    assert {v.subject for v in detail.verifications if v.passed} == {"candidate", "active"}
                    assert coordinator.poll_once().probe.sample.functional_ok
    finally:
        if ctrl_conn is not None:
            ctrl_conn.close()
        _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env)
