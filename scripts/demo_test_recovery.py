"""Single-command unattended TEST-mode recovery demonstration in opsguardian-test."""

from __future__ import annotations

import argparse
from contextlib import closing
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

from lab.verifier.suite import compute_suite_sha256
from opsguardian.agent.controller import TestIncidentController
from opsguardian.domain.api import TraceHeader
from opsguardian.monitor import (
    GatewayProber,
    IncidentLifecycleCoordinator,
    MonitorConfig,
    MonitorLifecycleConfig,
)
from opsguardian.policy.engine import PolicyConfig
from opsguardian.store import StoreReader, connect_sqlite
from runner.config import BrokerConfig
from runner.ipc.auth import BrokerCredentials
from runner.lab_ops import LabDockerOps, SubprocessTracker, _minimal_compose_env
from runner.locks import acquire_controller_locks
from runner.relay import StopRelay, StopRelayConfig
from scripts.bootstrap import bootstrap_namespace, build_baseline_artifact
from scripts.inject_fault import inject_fault_via_broker
from scripts.reset_lab import request_operator_reset
from scripts.run import BrokerRuntime

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILE = REPO_ROOT / "compose.yaml"
TEST_NAMESPACE = "opsguardian-test"
TEST_GATEWAY_PORT = 18081
TEST_NET_PREFIX = "172.30"


def _run_cmd(argv: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(argv, capture_output=True, text=True, check=False, env=env)
    if check and res.returncode != 0:
        raise RuntimeError(f"command failed ({res.returncode}): {' '.join(argv)}\n{res.stderr}")
    return res


def _quote_p100_2(port: int) -> dict:
    req = Request(
        f"http://127.0.0.1:{port}/quote",
        data=b'{"sku":"P100","quantity":2}',
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(req, timeout=3.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("dependency", "config"), default="dependency")
    parser.add_argument("--export-trace", type=Path, default=None)
    parser.add_argument("--stop-after", action="store_true", help="Issue authenticated STOP relay after recovery")
    args = parser.parse_args()

    existing_ps = _run_cmd(
        ["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={TEST_NAMESPACE}", "--format", "{{.Names}}"]
    ).stdout.strip()
    existing_net = _run_cmd(
        ["docker", "network", "ls", "--filter", f"label=com.docker.compose.project={TEST_NAMESPACE}", "--format", "{{.Name}}"]
    ).stdout.strip()
    if existing_ps or existing_net:
        raise RuntimeError(f"Refusing to collide with existing {TEST_NAMESPACE} Docker resources")

    app_digest = _run_cmd(
        ["docker", "image", "inspect", "--format", "{{.Id}}", "opsguardian-lab-app:2.3.0"]
    ).stdout.strip()
    suite_sha = compute_suite_sha256()
    baseline_art, _ = build_baseline_artifact(runtime_digest=app_digest)
    creds = BrokerCredentials(
        worker_token="demo-test-worker-0001",
        operator_token="demo-test-operator-0002",
        stop_relay_token="demo-test-relay-0003",
    )

    print(f"[DEMO mode=TEST namespace={TEST_NAMESPACE} provider=DeterministicTestProvider scenario={args.scenario}]")
    with tempfile.TemporaryDirectory(prefix="opsguardian-test-demo-") as tmp:
        rt = Path(tmp) / "rt"
        for slot in ("A", "B"):
            (rt / "slots" / slot / "app").mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / "lab/fixtures/config.json", rt / "slots" / slot / "config.json")
            shutil.copytree(REPO_ROOT / "lab/application", rt / "slots" / slot / "app", dirs_exist_ok=True)
        init_route, _ = bootstrap_namespace(
            runtime_dir=rt, runtime_digest=app_digest, session_cap_microusd=1_000_000, slot="A"
        )
        cfg = BrokerConfig(
            namespace=TEST_NAMESPACE,
            net_prefix=TEST_NET_PREFIX,
            gateway_port=TEST_GATEWAY_PORT,
            compose_file=COMPOSE_FILE,
            runtime_dir=rt,
            base_app_dir=REPO_ROOT / "lab/application",
            baseline_config_path=REPO_ROOT / "lab/fixtures/config.json",
            fault_fixtures_dir=REPO_ROOT / "lab/fault_fixtures",
            app_runtime_digest=app_digest,
            known_good_artifact=baseline_art,
            expected_suite_sha256=suite_sha,
        )
        lab = LabDockerOps(cfg, tracker=SubprocessTracker())
        compose_env = _minimal_compose_env(cfg)
        compose_base = ["docker", "compose", "-p", TEST_NAMESPACE, "-f", str(COMPOSE_FILE)]
        sock_path = rt / "b.sock"

        try:
            _run_cmd(compose_base + ["up", "-d", "--no-build", "--pull", "never"], env=compose_env)
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                probe = lab.probe_gateway()
                if probe.reachable and probe.ready_ok and probe.route == init_route:
                    break
                time.sleep(0.2)
            print("1. Baseline healthy:", json.dumps(_quote_p100_2(TEST_GATEWAY_PORT)), "route:", init_route.slot, f"ep={init_route.route_epoch}")

            with closing(connect_sqlite(cfg.db_path)) as ctrl_conn, BrokerRuntime(
                cfg,
                creds,
                socket_path=sock_path,
                expected_registry_hash=baseline_art.revision_id,
                watchdog_interval_s=0.5,
                lab=lab,
            ):
                snap = request_operator_reset(sock_path, operator_token=creds.operator_token, expected_generation=0)
                print(f"2. Control active: state={snap.state} generation={snap.generation}")
                prober = GatewayProber(
                    MonitorConfig(gateway_base_url=f"http://127.0.0.1:{TEST_GATEWAY_PORT}", poll_interval_s=0.5),
                    broker_socket_path=sock_path,
                    worker_token=creds.worker_token,
                )
                policy = PolicyConfig(
                    policy_version="1", expected_suite_sha256=suite_sha, known_good_artifact=baseline_art
                )
                session_id = ctrl_conn.execute("SELECT session_id FROM usage_budget").fetchone()["session_id"]
                worker = TestIncidentController(
                    ctrl_conn, sock_path, creds.worker_token, policy, session_id,
                    namespace=TEST_NAMESPACE, mode="TEST",
                )
                coordinator = IncidentLifecycleCoordinator(
                    ctrl_conn, prober, policy,
                    MonitorLifecycleConfig(broker_socket_path=sock_path, require_bootstrap_check=False),
                    worker_token=creds.worker_token, on_handoff=worker,
                )
                with acquire_controller_locks(cfg.runtime_dir):
                    fault = inject_fault_via_broker(
                        socket_path=sock_path, operator_token=creds.operator_token, scenario=args.scenario
                    )
                    print(f"3. Operator fault injected via broker: scenario={args.scenario} phase={fault.phase}")
                    opened_id = None
                    for sample_idx in range(1, 5):
                        res = coordinator.poll_once()
                        print(
                            f"   sample {sample_idx}: ready={res.probe.sample.ready_ok} "
                            f"functional={res.probe.sample.functional_ok} "
                            f"opened={res.opened_incident.id if res.opened_incident else None}"
                        )
                        if res.opened_incident is not None:
                            opened_id = res.opened_incident.id
                            break
                    if opened_id is None:
                        raise RuntimeError("monitor did not open incident")

                    reader = StoreReader(ctrl_conn)
                    detail = reader.get_incident_detail(opened_id)
                    print(
                        f"4. Incident terminal: id={detail.incident.id} state={detail.incident.state} "
                        f"outcome={detail.incident.outcome} mode={detail.incident.recovery_mode} "
                        f"route_epoch={detail.incident.current_route.route_epoch if detail.incident.current_route else None}"
                    )
                    print("   decisions:", [d.action.name for d in detail.decisions])
                    print("   verifications:", [(v.subject, v.passed, len(v.assertions)) for v in detail.verifications])
                    print("5. Restored active /quote:", json.dumps(_quote_p100_2(TEST_GATEWAY_PORT)))
                    print("   External provider spend: 0 (TEST deterministic provider, no network calls)")

                    if args.export_trace is not None:
                        events, last_seq = reader.list_incident_events(detail.incident.id, limit=500)
                        header = TraceHeader(
                            schema_version="2.3",
                            mode="TEST",
                            first_sequence=events[0].sequence,
                            last_sequence=last_seq,
                        )
                        trace_bytes = b"\n".join([header.wire_bytes(), *(e.wire_bytes() for e in events)]) + b"\n"
                        args.export_trace.parent.mkdir(parents=True, exist_ok=True)
                        args.export_trace.write_bytes(trace_bytes)
                        print(f"6. Exported sanitized trace: {args.export_trace} ({len(events)} events)")

                    if args.stop_after:
                        relay = StopRelay(StopRelayConfig(sock_path, creds.stop_relay_token))
                        _, stop_snap = relay.request_stop(wait_for_ack=True, wait_timeout_s=5.0)
                        print(f"7. Relay STOP result: state={stop_snap.state} ack_at={stop_snap.ack_at}")
        finally:
            _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env, check=False)
            print("8. Scoped Docker cleanup complete for", TEST_NAMESPACE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
