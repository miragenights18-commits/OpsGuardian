"""F03 deterministic TEST recovery through real Docker, broker, and verifier."""

from __future__ import annotations

from pathlib import Path
import asyncio
import os
import stat
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import shutil
import subprocess
import time

import pytest

from lab.verifier.suite import compute_suite_sha256
from opsguardian.api.app import create_test_app
from opsguardian.agent.attestation import FreeTierAttestation, key_fingerprint, save_attestation
from opsguardian.agent.controller import DeterministicTestProvider, IncidentController, TestIncidentController
from opsguardian.agent.interactions import COUNT_ENDPOINT, FixedTransport
from opsguardian.agent.gemini_response import MODEL_ID
from opsguardian.agent.live_provider import LiveJournal, LiveProvider
from opsguardian.domain.canonical import parse_json
from opsguardian.domain.context import ModelContext
from scripts.live_agent import _bootstrap
from opsguardian.domain.broker import StopRequest
from opsguardian.runner_client import RunnerClient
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


@pytest.fixture
def bootstrap_umask(scenario):
    if not scenario.startswith("wire"):
        yield
        return
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


def _assert_publication_modes(rt: Path) -> None:
    assert stat.S_IMODE(rt.stat().st_mode) == 0o700
    assert stat.S_IMODE((rt / "opsguardian.db").stat().st_mode) == 0o600
    assert stat.S_IMODE((rt / "route").stat().st_mode) == 0o711
    assert stat.S_IMODE((rt / "route/active_route.json").stat().st_mode) == 0o644
    for slot in ("A", "B"):
        root = rt / "slots" / slot
        assert stat.S_IMODE((root / "config.json").stat().st_mode) == 0o644
        assert stat.S_IMODE((root / "app/pricing.py").stat().st_mode) == 0o644
        assert stat.S_IMODE((root / "app/server.py").stat().st_mode) == 0o600


async def _verify_test_api(config, socket, incident_id):
    secret = "synthetic-local-api-login-fixture"
    relay = StopRelay(StopRelayConfig(socket, CREDS.stop_relay_token))
    app = create_test_app(config=config, port=8081, login_secret=secret, relay=relay)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8081") as client:
        headers = {"Origin": "http://127.0.0.1:8081"}
        auth = await client.post("/api/v1/session", headers=headers, json={"operator_secret": secret})
        assert auth.status_code == 200
        headers["X-CSRF-Token"] = auth.json()["csrf_token"]
        status = (await client.get("/api/v1/status")).json()
        assert status["mode"] == "TEST" and status["control"]["snapshot"]["state"] == "RUNNING"
        endpoint = f"/api/v1/incidents/{incident_id}"
        detail = (await client.get(endpoint)).json()
        assert detail["incident"]["state"] == "RESOLVED"
        assert {item["subject"] for item in detail["verifications"] if item["passed"]} == {"candidate", "active"}
        history = (await client.get(endpoint + "/events")).json()
        trace = await client.get(endpoint + "/trace")
        assert trace.status_code == 200 and history["items"]
        assert parse_json(trace.content.splitlines()[0])["mode"] == "TEST"
        response = await client.post("/api/v1/control/stop", headers=headers)
        assert response.status_code in (200, 202)
        assert response.json()["control"]["snapshot"]["state"] in ("STOPPING", "STOPPED")
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if (await asyncio.to_thread(relay.get_control)).state == "STOPPED":
                break
            await asyncio.sleep(0.1)
        else:
            pytest.fail("STOP did not reach authoritative STOPPED")


@pytest.mark.parametrize("scenario", ["config", "unsupported", "known-good", "stop", "wire", "wire-stop"])
def test_f03_deterministic_test_provider_handles_real_fault(tmp_path: Path, scenario: str, bootstrap_umask) -> None:
    assert _docker_available(), "Docker Compose required for A04b integration test"
    app_digest = _run_cmd(
        ["docker", "image", "inspect", "--format", "{{.Id}}", "opsguardian-lab-app:2.3.0"]
    ).stdout.strip()
    assert app_digest.startswith("sha256:")

    rt = tmp_path / "rt"
    if not scenario.startswith("wire"):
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
        if scenario.startswith("wire"):
            _bootstrap(cfg)
            _assert_publication_modes(rt)
            for slot in ("a", "b"):
                name = f"{TEST_NAMESPACE}-app-{slot}-1"
                assert _run_cmd([
                    "docker", "inspect", "--format",
                    "{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{range .Mounts}}{{.RW}} {{end}}", name,
                ]).stdout.split() == ["65532:65532", "true", "false", "false"]
                _run_cmd([
                    "docker", "exec", name, "python", "-c",
                    'import json, os, urllib.request; assert (os.getuid(), os.getgid()) == (65532, 65532); '
                    'req = urllib.request.Request("http://127.0.0.1:8000/quote", '
                    'b\'{"sku":"P100","quantity":2}\', {"Content-Type":"application/json"}); '
                    'assert json.load(urllib.request.urlopen(req, timeout=3))["total_cents"] == 2400',
                ])
            with connect_sqlite(cfg.db_path) as readback:
                init_route = StoreReader(readback).get_control_snapshot().route
        else:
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
            policy = PolicyConfig(
                policy_version="1", expected_suite_sha256=SUITE_SHA, known_good_artifact=baseline_art
            )
            session_id = ctrl_conn.execute("SELECT session_id FROM usage_budget").fetchone()["session_id"]
            worker = TestIncidentController(
                ctrl_conn, sock_path, CREDS.worker_token, policy, session_id,
                namespace=TEST_NAMESPACE, mode="TEST",
                test_known_good=scenario == "known-good",
            )
            provider_calls = []
            if scenario.startswith("wire"):
                key = "synthetic-injected-" + str(uuid4())
                now = datetime.now(timezone.utc)
                attestation = rt / "gemini-attestation.json"
                save_attestation(attestation, FreeTierAttestation(
                    project_number="123", session_id=session_id, model_id=MODEL_ID,
                    key_fingerprint=key_fingerprint(key), tier="standard-free", billing_disabled=True,
                    prepaid_credits=False,
                    quota_checked_at=now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                    expires_at=(now + timedelta(minutes=5)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                    quota_requests_per_minute=5, quota_input_tokens_per_minute=40_000, quota_requests_per_day=24,
                    remaining_generation_requests=12, remaining_count_requests=12,
                ))
                assert stat.S_IMODE(attestation.stat().st_mode) == 0o600

                async def offline_gemini(request):
                    provider_calls.append(str(request.url))
                    if str(request.url) == COUNT_ENDPOINT:
                        return httpx.Response(200, json={"totalTokens": 6_000})
                    if scenario == "wire-stop":
                        with RunnerClient(sock_path, token=CREDS.stop_relay_token) as relay:
                            relay.stop(StopRequest(protocol_version="2.3"))
                    prompt = parse_json(parse_json(request.content)["input"].encode())
                    try:
                        reply = await DeterministicTestProvider().decide(
                            ModelContext.model_validate(prompt["observations"]), 1
                        )
                    except ValueError as exc:
                        raise AssertionError("offline proposal fixture rejected the test context") from exc
                    return httpx.Response(200, json={
                        "model": MODEL_ID, "status": "completed",
                        "steps": [{"type": "model_output", "content": [{"type": "text", "text": reply.body.decode()}]}],
                        "usage": {"total_input_tokens": 7_000, "total_output_tokens": 80,
                                  "total_thought_tokens": 20, "total_tokens": 7_100},
                    })

                provider = LiveProvider(
                    journal=LiveJournal(rt / "gemini-live-journal.db", session_id),
                    project="123", key=key, attestation=attestation,
                    transport=FixedTransport(key, mock=httpx.MockTransport(offline_gemini)),
                )
                worker = IncidentController(
                    ctrl_conn, sock_path, CREDS.worker_token, policy, session_id,
                    provider=provider, mode="TEST-WIRE",
                )

            def handoff(active):
                if scenario == "stop":
                    with RunnerClient(sock_path, token=CREDS.stop_relay_token) as relay:
                        relay.stop(StopRequest(protocol_version="2.3"))
                worker(active)

            coordinator = IncidentLifecycleCoordinator(
                ctrl_conn, prober, policy,
                MonitorLifecycleConfig(broker_socket_path=sock_path, require_bootstrap_check=scenario.startswith("wire")),
                worker_token=CREDS.worker_token, on_handoff=handoff,
            )
            with acquire_controller_locks(cfg.runtime_dir):
                if scenario.startswith("wire"):
                    coordinator.verify_startup_baseline()
                assert coordinator.poll_once().probe.sample.functional_ok
                fault = inject_fault_via_broker(
                    socket_path=sock_path, operator_token=CREDS.operator_token,
                    scenario="regression" if scenario in {"unsupported", "known-good"} else "config",
                )
                assert fault.phase == "FINISHED"
                assert coordinator.poll_once().opened_incident is None
                assert coordinator.poll_once().opened_incident is None
                triggered = coordinator.poll_once()
                assert triggered.opened_incident is not None
                reader = StoreReader(ctrl_conn)
                detail = reader.get_incident_detail(triggered.opened_incident.id)
                if scenario in {"stop", "wire-stop"}:
                    until = time.monotonic() + 8.0
                    while detail.incident.terminal_at is None and time.monotonic() < until:
                        time.sleep(0.1)
                        detail = reader.get_incident_detail(triggered.opened_incident.id)
                    assert detail.incident.state == "CANCELLED"
                    assert detail.decisions == []
                    events, _ = reader.list_incident_events(detail.incident.id)
                    assert any(event.event_type == "MODEL_REQUESTED" for event in events) == (scenario == "wire-stop")
                    if scenario == "wire-stop":
                        assert len(provider_calls) == 2
                        budget = reader.get_budget_summary(session_id)
                        assert budget.reserved_microusd == 8_600 and budget.settled_microusd == 0
                    assert all(action.operation.startswith("inspect_") for action in detail.actions)
                elif scenario == "unsupported":
                    assert detail.incident.state == "ESCALATED"
                    assert [decision.action.name for decision in detail.decisions] == ["escalate"]
                    assert all(action.operation.startswith("inspect_") for action in detail.actions)
                else:
                    assert detail.incident.state == "RESOLVED"
                    assert detail.incident.outcome == "recovered"
                    if scenario == "known-good":
                        assert [d.action.name for d in detail.decisions] == ["stage_known_good"]
                    assert detail.incident.current_route.route_epoch > fault.result.after.route_epoch
                    assert [d.model_id for d in detail.decisions] == [
                        MODEL_ID if scenario == "wire" else "TEST-config-diff"
                    ]
                    if scenario == "wire":
                        _assert_publication_modes(rt)
                        assert len(provider_calls) == 2
                        assert reader.get_budget_summary(session_id).settled_microusd == 2_350
                    assert {v.subject for v in detail.verifications if v.passed} == {"candidate", "active"}
                    assert detail.report is not None and "no external calls" in detail.report.summary
                    assert coordinator.poll_once().probe.sample.functional_ok
                    if scenario == "known-good":
                        asyncio.run(_verify_test_api(cfg, sock_path, detail.incident.id))
    finally:
        if ctrl_conn is not None:
            ctrl_conn.close()
        _run_cmd(compose_base + ["down", "--remove-orphans"], env=compose_env)
