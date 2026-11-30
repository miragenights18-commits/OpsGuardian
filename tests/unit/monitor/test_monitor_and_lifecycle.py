"""Unit tests for A04a automatic monitor, bounded probes, episode suppression, and INVESTIGATING diagnostics."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Literal, get_args
from uuid import uuid4

import httpx
import pytest

from lab.application.config import LabConfig
from lab.verifier.suite import compute_suite_sha256
from opsguardian.domain.broker import ControlSnapshot, LeaseAcquireRequest, RearmRequest, Receipt, ResetRequest, StopRequest
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.records import (
    ArtifactRef,
    Assertion,
    AssertionId,
    BootstrapCheck,
    Evidence,
    MonitorSample,
    RouteRef,
    Slot,
)
from opsguardian.monitor import (
    GatewayProber,
    IncidentHandoff,
    IncidentLifecycleCoordinator,
    MonitorConfig,
    MonitorLifecycleConfig,
    MonitorScheduler,
    StartupNotReadyError,
)
from opsguardian.policy.engine import PolicyConfig
from opsguardian.runner_client import RunnerClient, RunnerTransportError
from opsguardian.store.broker import BrokerStore
from opsguardian.store.common import StoreReader, bootstrap_target_state
from opsguardian.store.controller import ControllerStore
from opsguardian.store.db import apply_migrations, connect_sqlite, utc_now
from runner.config import BrokerConfig
from runner.executor import BrokerExecutor
from runner.ipc.auth import BrokerCredentials
from runner.ipc.server import UdsBrokerServer
from runner.ipc.service import BrokerProtocolService
from runner.locks import LockError, acquire_controller_locks, maintenance_lock
from scripts.bootstrap import build_baseline_artifact

REPO_ROOT = Path(__file__).resolve().parents[3]
OCI_DIGEST = "sha256:" + "1" * 64
BASELINE_ARTIFACT, _ = build_baseline_artifact(runtime_digest=OCI_DIGEST)
SUITE_SHA = compute_suite_sha256()

CREDS = BrokerCredentials(
    worker_token="mon-worker-token-0001",
    operator_token="mon-operator-token-0002",
    stop_relay_token="mon-relay-token-0003",
)

T0 = "2026-11-28T18:00:00.000Z"


class _MonitorLabDouble:
    """Explicit TEST double for BrokerExecutor supporting read-only inspect_* operations."""

    is_test_double = True

    def __init__(self, route: RouteRef) -> None:
        self.route_file_value: RouteRef | None = route
        self.gateway_route: RouteRef | None = route
        self.sample_logs = "ERROR catalog timeout API_KEY=sk-secret12345678\n"

    def inspect_container(self, service: str):
        from runner.lab_ops import ContainerSnapshot

        return ContainerSnapshot(
            service=service,
            container_id=f"cid-{service}",
            running=True,
            status="running",
            started_at=T0,
            image_id=OCI_DIGEST,
            exit_code=0,
        )

    def read_logs(self, service: str, *, lines: int) -> str:
        del service, lines
        return self.sample_logs

    def read_slot_config(self, slot: Slot) -> LabConfig:
        return LabConfig(catalog_port=8001, request_timeout_ms=1000, catalog_host=f"catalog-{slot.lower()}")

    def read_slot_file(self, slot: Slot, kind: Literal["business", "config"]) -> str:
        if kind == "config":
            return json.dumps(self.read_slot_config(slot).canonical_config_dict())
        return (REPO_ROOT / "lab" / "application" / "pricing.py").read_text(encoding="utf-8")

    def read_route_file(self) -> RouteRef | None:
        return self.route_file_value

    def probe_gateway(self):
        from runner.lab_ops import GatewayProbe

        return GatewayProbe(
            reachable=True,
            health_ok=True,
            ready_ok=False,
            functional_ok=False,
            route=self.gateway_route,
            summary="gateway 503",
        )


def _setup_runtime_db(
    tmp_path: Path, *, initial_state: Literal["RUNNING", "STOPPED"] = "RUNNING", reconciled: bool = True
) -> tuple[BrokerConfig, sqlite3.Connection, sqlite3.Connection, RouteRef]:
    rt = tmp_path / "rt"
    rt.mkdir(parents=True, exist_ok=True)
    route = RouteRef(
        target_id="orders-lab",
        slot="A",
        revision_id=BASELINE_ARTIFACT.revision_id,
        slot_epoch=1,
        route_epoch=1,
    )
    cfg = BrokerConfig(
        compose_file=REPO_ROOT / "compose.yaml",
        runtime_dir=rt,
        base_app_dir=REPO_ROOT / "lab" / "application",
        baseline_config_path=REPO_ROOT / "lab" / "fixtures" / "config.json",
        fault_fixtures_dir=REPO_ROOT / "lab" / "fault_fixtures",
        app_runtime_digest=OCI_DIGEST,
        known_good_artifact=BASELINE_ARTIFACT,
        expected_suite_sha256=SUITE_SHA,
    )
    db_path = cfg.runtime_dir / "opsguardian.db"
    apply_migrations(db_path)
    broker_conn = connect_sqlite(db_path)
    ctrl_conn = connect_sqlite(db_path)
    bootstrap_target_state(
        broker_conn,
        registry_hash=BASELINE_ARTIFACT.revision_id,
        initial_route=route,
        session_id=str(uuid4()),
        session_cap_microusd=5_000_000,
        generation=1,
        initial_state=initial_state,
        now=T0,
    )
    if not reconciled:
        broker_conn.execute("UPDATE control_state SET reconciled = 0 WHERE id = 1")
        broker_conn.commit()
    return cfg, broker_conn, ctrl_conn, route


def _policy_cfg() -> PolicyConfig:
    return PolicyConfig(
        policy_version="1",
        expected_suite_sha256=SUITE_SHA,
        known_good_artifact=BASELINE_ARTIFACT,
    )


def _record_bootstrap_pass(broker_conn: sqlite3.Connection, route: RouteRef) -> None:
    now = utc_now()
    assertions = [
        Assertion(id=aid, passed=True, expected_summary="ok", observed_summary="ok")
        for aid in get_args(AssertionId)
    ]
    BrokerStore(broker_conn).record_bootstrap_check(
        BootstrapCheck(
            check_id=str(uuid4()),
            suite_sha256=SUITE_SHA,
            route=route,
            assertions=assertions,
            started_at=now,
            completed_at=now,
            passed=True,
            config_sha256=BASELINE_ARTIFACT.config_sha256,
        )
    )


def _mock_gateway_client(
    *,
    health_code: int = 200,
    health_body: Any = None,
    ready_code: int = 200,
    ready_body: Any = None,
    quote_code: int = 200,
    quote_body: Any = None,
    headers: dict[str, str] | None = None,
    raise_exc: Exception | None = None,
    oversized: bool = False,
) -> httpx.Client:
    def _handler(request: httpx.Request) -> httpx.Response:
        if raise_exc is not None:
            raise raise_exc
        if oversized:
            return httpx.Response(200, content=b"x" * 20_000, headers=headers)
        if request.url.path == "/health":
            if health_code in (301, 302, 307):
                return httpx.Response(health_code, headers={"Location": "http://example.com"})
            body = {"status": "ok"} if health_body is None else health_body
            return httpx.Response(health_code, json=body, headers=headers)
        if request.url.path == "/ready":
            body = {"status": "ok"} if ready_body is None else ready_body
            return httpx.Response(ready_code, json=body, headers=headers)
        if request.url.path == "/quote":
            body = {"sku": "P100", "quantity": 2, "total_cents": 2400} if quote_body is None else quote_body
            return httpx.Response(quote_code, json=body, headers=headers)
        return httpx.Response(404, json={"detail": "not found"})

    return httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=False, trust_env=False)


def test_monitor_config_bounds_and_loopback_validation() -> None:
    MonitorConfig(gateway_base_url="http://127.0.0.1:18081")
    MonitorConfig(gateway_base_url="http://localhost:18081")
    for bad in (
        "https://127.0.0.1:18081",
        "http://example.com:18081",
        "http://127.0.0.1:18081/quote",
        "http://user:pass@127.0.0.1:18081",
    ):
        with pytest.raises(ValueError):
            MonitorConfig(gateway_base_url=bad)


def test_f01_f02_healthy_baseline_and_transient_one_two_bad_samples(tmp_path: Path) -> None:
    cfg, b_conn, c_conn, route = _setup_runtime_db(tmp_path)
    try:
        sock = tmp_path / "b.sock"
        svc = BrokerProtocolService(b_conn, executor=BrokerExecutor(b_conn, cfg, _MonitorLabDouble(route)))  # type: ignore[arg-type]
        _record_bootstrap_pass(b_conn, route)
        state = {"ready_code": 200}

        def _dyn_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "ok"})
            if request.url.path == "/ready":
                code = state["ready_code"]
                return httpx.Response(code, json={"status": "ok" if code == 200 else "unavailable"})
            if request.url.path == "/quote":
                code = state["ready_code"]
                if code != 200:
                    return httpx.Response(503, json={"status": "unavailable"})
                return httpx.Response(200, json={"sku": "P100", "quantity": 2, "total_cents": 2400})
            return httpx.Response(404)

        http_cli = httpx.Client(transport=httpx.MockTransport(_dyn_handler), follow_redirects=False, trust_env=False)
        try:
            with UdsBrokerServer(sock, svc, CREDS):
                prober = GatewayProber(
                    MonitorConfig(poll_interval_s=0.05),
                    broker_socket_path=sock,
                    worker_token=CREDS.worker_token,
                    http_client=http_cli,
                )
                coord = IncidentLifecycleCoordinator(
                    c_conn,
                    prober,
                    _policy_cfg(),
                    MonitorLifecycleConfig(broker_socket_path=sock, heartbeat_interval_s=0.1),
                    worker_token=CREDS.worker_token,
                )
                coord.verify_startup_baseline()

                # F01: Healthy baseline -> failure_streak=0, no incident.
                r0 = coord.poll_once()
                assert r0.opened_incident is None and not r0.stale_sample
                assert r0.episode is not None and r0.episode.failure_streak == 0

                # F02: Two consecutive bad samples -> no incident, streak reaches 2, then healthy resets.
                state["ready_code"] = 503
                r1 = coord.poll_once()
                r2 = coord.poll_once()
                assert r1.opened_incident is None and r1.episode is not None and r1.episode.failure_streak == 1
                assert r2.opened_incident is None and r2.episode is not None and r2.episode.failure_streak == 2

                state["ready_code"] = 200
                r3 = coord.poll_once()
                assert r3.opened_incident is None and r3.episode is not None and r3.episode.failure_streak == 0
                assert StoreReader(c_conn).list_incidents(limit=10)[0] == []
        finally:
            http_cli.close()
    finally:
        c_conn.close()
        b_conn.close()


def test_semantic_quote_regression_opens_incident_and_runs_autonomous_investigating_diagnostics(
    tmp_path: Path,
) -> None:
    cfg, b_conn, c_conn, route = _setup_runtime_db(tmp_path)
    try:
        sock = tmp_path / "b.sock"
        svc = BrokerProtocolService(b_conn, executor=BrokerExecutor(b_conn, cfg, _MonitorLabDouble(route)))  # type: ignore[arg-type]
        _record_bootstrap_pass(b_conn, route)
        # Green /health and /ready (200), but semantic POST /quote returns wrong total_cents=2500!
        http_cli = _mock_gateway_client(
            health_code=200,
            ready_code=200,
            quote_code=200,
            quote_body={"sku": "P100", "quantity": 2, "total_cents": 2500},
        )
        handoffs: list[IncidentHandoff] = []
        try:
            with UdsBrokerServer(sock, svc, CREDS):
                prober = GatewayProber(
                    MonitorConfig(poll_interval_s=0.05),
                    broker_socket_path=sock,
                    worker_token=CREDS.worker_token,
                    http_client=http_cli,
                )
                coord = IncidentLifecycleCoordinator(
                    c_conn,
                    prober,
                    _policy_cfg(),
                    MonitorLifecycleConfig(
                        broker_socket_path=sock,
                        heartbeat_interval_s=0.1,
                    ),
                    worker_token=CREDS.worker_token,
                    on_handoff=handoffs.append,
                )
                assert coord.poll_once().opened_incident is None
                assert coord.poll_once().opened_incident is None
                res3 = coord.poll_once()

            assert res3.opened_incident is not None
            assert res3.probe.sample.process_ok is True
            assert res3.probe.sample.ready_ok is True
            assert res3.probe.sample.functional_ok is False
            assert len(handoffs) == 1

            inc = StoreReader(c_conn).get_incident(res3.opened_incident.id)
            assert handoffs[0].incident.state == "INVESTIGATING"
            assert inc.state == "ESCALATED"
            # ADR 0008 Option A: all 5 fixed initial diagnostics run without any fabricated Decision rows.
            assert c_conn.execute("SELECT COUNT(*) AS cnt FROM decisions").fetchone()["cnt"] == 0
            assert inc.decision_count == 0
            assert inc.controller_op_count == 5
            assert handoffs[0].diagnostics_blocked_reason is None
            assert len(handoffs[0].diagnostic_evidence_ids) == 5

            ev_rows = c_conn.execute(
                "SELECT kind, trust_label, excerpt, artifact_ref FROM evidence WHERE incident_id = ? ORDER BY rowid ASC",
                (inc.id,),
            ).fetchall()
            kinds = [r["kind"] for r in ev_rows]
            assert kinds == [
                "functional_probe",
                "health",
                "revision",
                "diff",
                "dependency_probe",
                "log_excerpt",
            ]
            by_kind = {r["kind"]: r for r in ev_rows}
            assert by_kind["functional_probe"]["trust_label"] == "TRUSTED_OBSERVATION"
            assert by_kind["health"]["trust_label"] == "TRUSTED_OBSERVATION"
            assert by_kind["revision"]["trust_label"] == "TRUSTED_OBSERVATION"
            assert by_kind["dependency_probe"]["trust_label"] == "TRUSTED_OBSERVATION"
            assert by_kind["diff"]["trust_label"] == "UNTRUSTED_CONTENT"
            assert by_kind["log_excerpt"]["trust_label"] == "UNTRUSTED_CONTENT"
            assert by_kind["log_excerpt"]["artifact_ref"] is not None
            assert "sk-secret12345678" not in by_kind["log_excerpt"]["excerpt"]
            assert "[REDACTED]" in by_kind["log_excerpt"]["excerpt"]

            # Cleanly stopped heartbeat & no leftover heartbeat thread running.
            assert not any(th.name == "opsguardian-lease-hb" and th.is_alive() for th in threading.enumerate())

            # F06: subsequent bad samples while incident active do NOT open parallel incidents.
            with UdsBrokerServer(sock, svc, CREDS):
                r4 = coord.poll_once()
                assert r4.opened_incident is None
                assert len(StoreReader(c_conn).list_incidents(limit=10)[0]) == 1
        finally:
            http_cli.close()
    finally:
        c_conn.close()
        b_conn.close()


def test_probe_distrusts_headers_redirects_oversized_and_unavailable_broker(tmp_path: Path) -> None:
    cfg, b_conn, c_conn, route = _setup_runtime_db(tmp_path)
    try:
        sock = tmp_path / "b.sock"
        svc = BrokerProtocolService(b_conn, executor=BrokerExecutor(b_conn, cfg, _MonitorLabDouble(route)))  # type: ignore[arg-type]

        # 1. Broker unavailable -> route_unknown=True, route=None, functional_ok=False, no invented route.
        prober_down = GatewayProber(
            MonitorConfig(),
            broker_socket_path=sock,
            worker_token=CREDS.worker_token,
            http_client=_mock_gateway_client(),
        )
        out_down = prober_down.probe_once()
        assert out_down.broker_reachable is False
        assert out_down.route_unknown is True
        assert out_down.sample.route is None and out_down.sample.functional_ok is False

        with UdsBrokerServer(sock, svc, CREDS):
            # 2. Forged conflicting gateway slot header rejected -> route_unknown=True, never healthy.
            bad_hdr_cli = _mock_gateway_client(
                headers={
                    "X-OpsGuardian-Target": "orders-lab",
                    "X-OpsGuardian-Slot": "B",
                    "X-OpsGuardian-Revision": BASELINE_ARTIFACT.revision_id,
                    "X-OpsGuardian-Slot-Epoch": "1",
                    "X-OpsGuardian-Route-Epoch": "99",
                }
            )
            out_hdr = GatewayProber(
                MonitorConfig(), broker_socket_path=sock, worker_token=CREDS.worker_token, http_client=bad_hdr_cli
            ).probe_once()
            bad_hdr_cli.close()
            assert out_hdr.route_unknown is True and out_hdr.sample.route is None and out_hdr.sample.functional_ok is False

            # 3. Redirect rejected + oversized body rejected + timeout caught safely.
            redir_cli = _mock_gateway_client(health_code=302)
            out_redir = GatewayProber(
                MonitorConfig(), broker_socket_path=sock, worker_token=CREDS.worker_token, http_client=redir_cli
            ).probe_once()
            redir_cli.close()
            assert out_redir.sample.process_ok is False and "redirect rejected" in out_redir.failure_summary

            big_cli = _mock_gateway_client(oversized=True)
            out_big = GatewayProber(
                MonitorConfig(), broker_socket_path=sock, worker_token=CREDS.worker_token, http_client=big_cli
            ).probe_once()
            big_cli.close()
            assert out_big.sample.process_ok is False and "byte limit" in out_big.failure_summary

            to_cli = _mock_gateway_client(raise_exc=httpx.ReadTimeout("timeout"))
            out_to = GatewayProber(
                MonitorConfig(), broker_socket_path=sock, worker_token=CREDS.worker_token, http_client=to_cli
            ).probe_once()
            to_cli.close()
            assert out_to.sample.process_ok is False and out_to.sample.ready_ok is False and out_to.sample.functional_ok is False

            # 4. Mid-cycle generation/route change caught by before/after control read -> route_unknown=True.
            calls = 0

            def _changing_ctrl() -> ControlSnapshot:
                nonlocal calls
                calls += 1
                gen = 1 if calls == 1 else 2
                return ControlSnapshot(
                    state="RUNNING",
                    generation=gen,
                    reconciled=True,
                    runner_ready=True,
                    route=route,
                )

            ok_cli = _mock_gateway_client()
            out_chg = GatewayProber(MonitorConfig(), control_reader=_changing_ctrl, http_client=ok_cli).probe_once()
            ok_cli.close()
            assert out_chg.route_unknown is True and out_chg.sample.route is None and out_chg.sample.generation == 1
    finally:
        c_conn.close()
        b_conn.close()


def test_stale_sample_pending_op_suppression_three_healthy_and_rearm_s41_f11(tmp_path: Path) -> None:
    cfg, b_conn, c_conn, route = _setup_runtime_db(tmp_path)
    try:
        ctrl = ControllerStore(c_conn)
        bs = BrokerStore(b_conn)

        # Unknown route sample (route=None) does NOT advance failure_streak or healthy_streak and never opens incident.
        for idx in range(4):
            ep_u, op_inc, st = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=str(uuid4()),
                    target_id="orders-lab",
                    generation=1,
                    observed_at=utc_now(),
                    route=None,
                    process_ok=True,
                    ready_ok=True,
                    functional_ok=False,
                )
            )
            assert op_inc is None and not st and ep_u.failure_streak == 0 and ep_u.healthy_streak == 0

        # Pending operator operation / pending route operation marks samples stale without altering streaks.
        bs.record_operator_intent(
            __import__("opsguardian.domain.broker", fromlist=["OperatorIntent"]).OperatorIntent(
                operation_id=str(uuid4()),
                expected_generation=1,
                expected_route=route,
                scenario="config",
                admitted_at=utc_now(),
            ),
            request_sha256="a" * 64,
        )
        ep_before = StoreReader(c_conn).get_episode("orders-lab")
        ep_after_op, _, is_stale = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=str(uuid4()),
                target_id="orders-lab",
                generation=1,
                observed_at=utc_now(),
                route=route,
                process_ok=False,
                ready_ok=False,
                functional_ok=False,
            ),
            trigger_evidence=Evidence(
                id=str(uuid4()),
                incident_id=str(uuid4()),
                kind="readiness",
                source_id="monitor",
                observed_at=utc_now(),
                route=route,
                trust_label="TRUSTED_OBSERVATION",
                excerpt="503",
                sha256=canonical_sha256("503"),
                truncated=False,
                redaction_count=0,
            ),
            fingerprint="b" * 64,
            deadline_at="2099-11-28T18:30:00.000Z",
        )
        assert is_stale is True and ep_after_op.failure_streak == ep_before.failure_streak

        # Clear pending operator op & open incident via 3 real known-route failures -> suppressed=1 persists across reconnect.
        b_conn.execute("UPDATE operator_operations SET phase = 'FINISHED'")
        b_conn.commit()
        inc_id = str(uuid4())
        for k in range(3):
            _, opened, _ = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=str(uuid4()),
                    target_id="orders-lab",
                    generation=1,
                    observed_at=utc_now(),
                    route=route,
                    process_ok=False,
                    ready_ok=False,
                    functional_ok=False,
                ),
                trigger_evidence=Evidence(
                    id=str(uuid4()),
                    incident_id=inc_id,
                    kind="readiness",
                    source_id="monitor",
                    observed_at=utc_now(),
                    route=route,
                    trust_label="TRUSTED_OBSERVATION",
                    excerpt="503",
                    sha256=canonical_sha256("503"),
                    truncated=False,
                    redaction_count=0,
                ) if k == 2 else None,
                incident_id=inc_id,
                fingerprint="c" * 64,
                deadline_at="2099-11-28T18:30:00.000Z",
            )
        assert opened is not None
        bs.terminalize_interrupted_incident(incident_id=inc_id, error_code="LEASE_LOST", reason="escalated")
        c_conn.close()
        c_conn = connect_sqlite(cfg.runtime_dir / "opsguardian.db")
        ctrl = ControllerStore(c_conn)
        assert StoreReader(c_conn).get_episode("orders-lab").suppressed is True

        # F11: Repeated outage while suppressed never opens another incident; 2 healthy samples stay suppressed.
        for _ in range(3):
            _, o2, _ = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=str(uuid4()),
                    target_id="orders-lab",
                    generation=1,
                    observed_at=utc_now(),
                    route=route,
                    process_ok=False,
                    ready_ok=False,
                    functional_ok=False,
                )
            )
            assert o2 is None
            assert StoreReader(c_conn).get_episode("orders-lab").suppressed is True

        # Healthy while STOPPED does not rearm!
        bs.request_stop(reason="pause")
        bs.ack_stop(expected_generation=2, reason="quiescent")
        for _ in range(4):
            ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=str(uuid4()),
                    target_id="orders-lab",
                    generation=2,
                    observed_at=utc_now(),
                    route=route,
                    process_ok=True,
                    ready_ok=True,
                    functional_ok=True,
                )
            )
        assert StoreReader(c_conn).get_episode("orders-lab").suppressed is True

        # Back to RUNNING: 2 healthy -> suppressed; 3rd healthy -> fresh unsuppressed episode_id!
        bs.reset_control(expected_generation=2, reason="resume")
        old_ep = StoreReader(c_conn).get_episode("orders-lab").episode_id
        for i in range(2):
            ep_h, _, _ = ctrl.record_monitor_sample(
                MonitorSample(
                    sample_id=str(uuid4()),
                    target_id="orders-lab",
                    generation=3,
                    observed_at=utc_now(),
                    route=route,
                    process_ok=True,
                    ready_ok=True,
                    functional_ok=True,
                )
            )
            assert ep_h.suppressed is True and ep_h.healthy_streak == i + 1
        ep_clear, _, _ = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=str(uuid4()),
                target_id="orders-lab",
                generation=3,
                observed_at=utc_now(),
                route=route,
                process_ok=True,
                ready_ok=True,
                functional_ok=True,
            )
        )
        assert ep_clear.suppressed is False and ep_clear.episode_id != old_ep
    finally:
        c_conn.close()
        b_conn.close()


def test_startup_no_resume_s38_lease_acquire_failure_stop_and_scheduler_locks(tmp_path: Path) -> None:
    cfg, b_conn, c_conn, route = _setup_runtime_db(tmp_path, initial_state="STOPPED")
    try:
        sock = tmp_path / "b.sock"
        lab = _MonitorLabDouble(route)
        svc = BrokerProtocolService(b_conn, executor=BrokerExecutor(b_conn, cfg, lab))  # type: ignore[arg-type]
        http_cli = _mock_gateway_client(health_code=200, ready_code=503, quote_code=503)
        try:
            with UdsBrokerServer(sock, svc, CREDS):
                prober = GatewayProber(
                    MonitorConfig(poll_interval_s=0.05),
                    broker_socket_path=sock,
                    worker_token=CREDS.worker_token,
                    http_client=http_cli,
                )
                coord = IncidentLifecycleCoordinator(
                    c_conn,
                    prober,
                    _policy_cfg(),
                    MonitorLifecycleConfig(broker_socket_path=sock, heartbeat_interval_s=0.1),
                    worker_token=CREDS.worker_token,
                )

                # Missing bootstrap check rejected cleanly.
                with pytest.raises(StartupNotReadyError, match="bootstrap"):
                    coord.verify_startup_baseline()

                _record_bootstrap_pass(b_conn, route)
                coord.verify_startup_baseline()

                # Read-only observation while STOPPED does NOT open incident.
                for _ in range(4):
                    res_stopped = coord.poll_once()
                    assert res_stopped.opened_incident is None

                # Activate RUNNING via operator reset and hold lease externally -> S38 acquire fails -> DETECTED closed ESCALATED!
                with RunnerClient(sock, token=CREDS.operator_token) as op:
                    op.reset(ResetRequest(protocol_version="2.3", expected_generation=1, confirm=True))

                # Start MonitorScheduler under lifetime controller locks -> blocks duplicate controller / exclusive maintenance.
                sched = MonitorScheduler(
                    coord,
                    poll_interval_s=5.0,
                    lock_context_factory=lambda: acquire_controller_locks(cfg.runtime_dir),
                )
                with sched:
                    with pytest.raises(LockError):
                        acquire_controller_locks(cfg.runtime_dir).__enter__()
                    with pytest.raises(LockError):
                        maintenance_lock(cfg.runtime_dir, exclusive=True).__enter__()

                # Also verify non-overlapping cycle lock guard raises on concurrent call.
                assert coord._cycle_lock.acquire(blocking=False) is True
                try:
                    with pytest.raises(RuntimeError, match="overlap"):
                        coord.poll_once()
                finally:
                    coord._cycle_lock.release()

                # S38: Force acquire_lease rejection via conflicting lease row before threshold -> closes DETECTED ESCALATED!
                # Reset cleanly after any samples and inject fake conflicting lease? Even cleaner: monkeypatch client/stop right before acquire!
                # Test direct _acquire_lease_after_detected failure path when broker is STOPPING at acquire time -> closed cleanly or fenced!
                # Scheduler start() ran initial sample(s); wait for lock release and reset streak/stop_event for clean STOP race test.
                coord.stop_event.clear()
                b_conn.execute("UPDATE monitor_episodes SET failure_streak = 0 WHERE target_id = 'orders-lab'")
                b_conn.commit()
                with RunnerClient(sock, token=CREDS.stop_relay_token) as relay:
                    assert coord.poll_once().opened_incident is None
                    assert coord.poll_once().opened_incident is None
                    # Request STOP right before 3rd sample -> 3rd sample discarded cleanly (zero orphan DETECTED).
                    relay.stop(StopRequest(protocol_version="2.3"))
                    res_stop_race = coord.poll_once()
                    assert res_stop_race.opened_incident is None
        finally:
            http_cli.close()
    finally:
        c_conn.close()
        b_conn.close()


def test_s38_failed_lease_closes_detected_incident_cleanly_and_restart_no_resume(tmp_path: Path) -> None:
    cfg, b_conn, c_conn, route = _setup_runtime_db(tmp_path)
    try:
        sock = tmp_path / "b.sock"
        svc = BrokerProtocolService(b_conn, executor=BrokerExecutor(b_conn, cfg, _MonitorLabDouble(route)))  # type: ignore[arg-type]
        _record_bootstrap_pass(b_conn, route)
        http_cli = _mock_gateway_client(health_code=200, ready_code=503, quote_code=503)
        try:
            with UdsBrokerServer(sock, svc, CREDS):
                prober = GatewayProber(
                    MonitorConfig(poll_interval_s=0.05),
                    broker_socket_path=sock,
                    worker_token=CREDS.worker_token,
                    http_client=http_cli,
                )
                coord = IncidentLifecycleCoordinator(
                    c_conn,
                    prober,
                    _policy_cfg(),
                    MonitorLifecycleConfig(broker_socket_path=sock, heartbeat_interval_s=0.1),
                    worker_token=CREDS.worker_token,
                )

                # Intercept acquire_lease cleanly via BrokerStore to return 409 (simulate race / lease denial after DETECTED).
                orig_acquire = BrokerProtocolService.acquire_lease

                def _fail_acquire(self, req):  # type: ignore[no-untyped-def]
                    from opsguardian.store.errors import ConflictError

                    raise ConflictError("simulated lease denial for S38")

                BrokerProtocolService.acquire_lease = _fail_acquire  # type: ignore[method-assign]
                try:
                    coord.poll_once()
                    coord.poll_once()
                    res3 = coord.poll_once()
                finally:
                    BrokerProtocolService.acquire_lease = orig_acquire  # type: ignore[method-assign]

                assert res3.opened_incident is not None and res3.handoff is None
                closed = StoreReader(c_conn).get_incident(res3.opened_incident.id)
                assert closed.state == "ESCALATED" and closed.error_code == "LEASE_LOST"
                assert StoreReader(c_conn).get_lease("orders-lab") is None

                # Verify controller startup refuses auto-resume if an open nonterminal incident exists in DB.
                # Rearm first via operator UDS and create an open incident without terminalizing.
                ep = StoreReader(c_conn).get_episode("orders-lab")
                with RunnerClient(sock, token=CREDS.operator_token) as op:
                    op.rearm(
                        RearmRequest(
                            protocol_version="2.3",
                            expected_generation=1,
                            confirm=True,
                            target_id="orders-lab",
                            expected_episode_id=ep.episode_id,
                        )
                    )
                coord.poll_once()
                coord.poll_once()
                # Simulate process loss just after the atomic trigger commit and before lease acquisition.
                probe = prober.probe_once()
                abandoned_id = str(uuid4())
                evidence, fingerprint, deadline = coord._build_trigger_evidence(probe, abandoned_id)
                _, abandoned, _ = coord.ctrl_store.record_monitor_sample(
                    probe.sample,
                    trigger_evidence=evidence,
                    incident_id=abandoned_id,
                    fingerprint=fingerprint,
                    deadline_at=deadline,
                )
                assert abandoned is not None and abandoned.state == "DETECTED"
                with pytest.raises(StartupNotReadyError, match="auto-resume"):
                    coord.verify_startup_baseline()
        finally:
            http_cli.close()
    finally:
        c_conn.close()
        b_conn.close()


@pytest.mark.parametrize("interruption", ["unknown_receipt", "stop"])
def test_diagnostic_stop_transport_loss_cycle_budget_and_handoff_ownership(
    tmp_path: Path, interruption: str
) -> None:
    cfg, b_conn, c_conn, route = _setup_runtime_db(tmp_path)
    try:
        sock = tmp_path / "b.sock"
        lab = _MonitorLabDouble(route)
        svc = BrokerProtocolService(b_conn, executor=BrokerExecutor(b_conn, cfg, lab))  # type: ignore[arg-type]
        _record_bootstrap_pass(b_conn, route)

        # 1. Cycle budget enforced during slow/dribbled response -> after_control & cycle terminate cleanly.
        tick = {"t": 0.0}

        def _advancing_clock() -> float:
            tick["t"] += 0.4
            return tick["t"]

        def _slow_stream(request: httpx.Request) -> httpx.Response:
            class _Chunks(httpx.SyncByteStream):
                def __iter__(self):
                    yield b'{"status":'
                    yield b'"ok"}'

            return httpx.Response(200, stream=_Chunks())

        slow_cli = httpx.Client(transport=httpx.MockTransport(_slow_stream), follow_redirects=False, trust_env=False)
        try:
            with UdsBrokerServer(sock, svc, CREDS):
                prober_slow = GatewayProber(
                    MonitorConfig(cycle_budget_s=0.6, request_timeout_s=0.5),
                    broker_socket_path=sock,
                    worker_token=CREDS.worker_token,
                    http_client=slow_cli,
                    clock=_advancing_clock,
                )
                out_budget = prober_slow.probe_once()
                assert out_budget.route_unknown is True and out_budget.sample.functional_ok is False
                assert "cycle budget exhausted" in out_budget.failure_summary
        finally:
            slow_cli.close()

        # 2. Failed on_handoff callback (or cancellation during handoff) releases unhanded lease cleanly!
        http_cli = _mock_gateway_client(health_code=200, ready_code=503, quote_code=503)
        try:
            def _failing_handoff(_handoff: IncidentHandoff) -> None:
                raise RuntimeError("simulated A04b handoff cancellation")

            with UdsBrokerServer(sock, svc, CREDS):
                prober = GatewayProber(
                    MonitorConfig(poll_interval_s=0.05),
                    broker_socket_path=sock,
                    worker_token=CREDS.worker_token,
                    http_client=http_cli,
                )
                coord = IncidentLifecycleCoordinator(
                    c_conn,
                    prober,
                    _policy_cfg(),
                    MonitorLifecycleConfig(
                        broker_socket_path=sock,
                        heartbeat_interval_s=0.08,
                    ),
                    worker_token=CREDS.worker_token,
                    on_handoff=_failing_handoff,
                )
                coord.poll_once()
                coord.poll_once()
                with pytest.raises(RuntimeError, match="simulated A04b"):
                    coord.poll_once()

                # Lease must NOT remain unrenewed after failed handoff!
                assert StoreReader(c_conn).get_lease("orders-lab") is None
                assert not any(th.name == "opsguardian-lease-hb" and th.is_alive() for th in threading.enumerate())

                # 3. A new incident after explicit rearm stops on an UNKNOWN receipt without a result.
                reader = StoreReader(c_conn)
                assert reader.get_active_incident() is None
                episode = reader.get_episode("orders-lab")
                with RunnerClient(sock, token=CREDS.operator_token) as operator:
                    operator.rearm(
                        RearmRequest(
                            protocol_version="2.3",
                            expected_generation=1,
                            confirm=True,
                            target_id="orders-lab",
                            expected_episode_id=episode.episode_id,
                        )
                    )
                inc_id = str(uuid4())
                for _ in range(3):
                    probe = prober.probe_once()
                    evidence, fingerprint, deadline = coord._build_trigger_evidence(probe, inc_id)
                    _, inc_open, _ = coord.ctrl_store.record_monitor_sample(
                        probe.sample,
                        trigger_evidence=evidence,
                        incident_id=inc_id,
                        fingerprint=fingerprint,
                        deadline_at=deadline,
                    )
                assert inc_open is not None
                with RunnerClient(sock, token=CREDS.worker_token) as worker:
                    l_rec = worker.acquire_lease(
                        LeaseAcquireRequest(
                            protocol_version="2.3",
                            incident_id=inc_open.id,
                            target_id="orders-lab",
                            generation=1,
                        )
                    )
                    lease_obj = StoreReader(c_conn).get_lease("orders-lab")
                    assert lease_obj is not None
                    coord.ctrl_store.transition_incident(
                        inc_open.id,
                        "INVESTIGATING",
                        expected_version=inc_open.version,
                        satisfied=frozenset({"durable_trigger_and_lease"}),
                    )
                    orig_dispatch = BrokerProtocolService.dispatch
                    calls = {"n": 0}

                    def _unknown_on_second(self_svc, env, *, safety=False):
                        calls["n"] += 1
                        if calls["n"] == 2:
                            if interruption == "unknown_receipt":
                                return 200, Receipt(action_id=env.action_id, phase="UNKNOWN")
                            with RunnerClient(sock, token=CREDS.stop_relay_token) as relay:
                                _, stopping = relay.stop(StopRequest(protocol_version="2.3"))
                            assert stopping.state == "STOPPING"
                        return orig_dispatch(self_svc, env, safety=safety)

                    dispatch = worker.dispatch

                    def lose_first_response(envelope, **kwargs):
                        response = dispatch(envelope, **kwargs)
                        if calls["n"] == 1:
                            raise RunnerTransportError("response lost after broker persisted receipt")
                        return response

                    worker.dispatch = lose_first_response
                    BrokerProtocolService.dispatch = _unknown_on_second  # type: ignore[method-assign]
                    try:
                        fenced = threading.Event()
                        refreshed_inc, ev_ids, _ = coord._collect_minimum_diagnostics(
                            client=worker,
                            incident=StoreReader(c_conn).get_incident(inc_open.id),
                            lease=lease_obj,
                            route=route,
                            fenced_event=fenced,
                        )
                    finally:
                        BrokerProtocolService.dispatch = orig_dispatch  # type: ignore[method-assign]
                    assert fenced.is_set() is True
                    assert len(ev_ids) == 1
                    assert refreshed_inc.controller_op_count == 2
                    assert calls["n"] == 2
                    if interruption == "stop":
                        assert StoreReader(c_conn).get_control_snapshot().generation == 2

                    # 4. Heartbeat thread stops & sets fenced_event on closure / 409 lease loss.
                    from opsguardian.monitor.lifecycle import _LeaseHeartbeatThread

                    hb = _LeaseHeartbeatThread(
                        socket_path=sock,
                        worker_token=CREDS.worker_token,
                        incident_id=inc_open.id,
                        lease_id=l_rec.lease_id,
                        generation=1,
                        interval_s=0.06,
                        initial_expires_at=l_rec.expires_at,
                        stop_event=threading.Event(),
                    )
                    hb.start()
                    try:
                        # Release lease out-of-band so next heartbeat hits 409 LEASE_LOST -> fenced_event set & thread exits.
                        BrokerStore(b_conn).release_lease(
                            incident_id=inc_open.id, lease_id=l_rec.lease_id, generation=1
                        )
                        deadline_hb = time.monotonic() + 2.0
                        while hb._thread.is_alive() and time.monotonic() < deadline_hb:
                            time.sleep(0.02)
                        assert hb.fenced_event.is_set() is True
                        assert not hb._thread.is_alive()
                    finally:
                        hb.stop()
        finally:
            http_cli.close()
    finally:
        c_conn.close()
        b_conn.close()


def test_gateway_probe_cancels_dribbling_body_at_request_deadline(monkeypatch) -> None:
    closed = False

    class DribblingBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(20):
                await asyncio.sleep(0.02)
                yield b"x"

        async def aclose(self):
            nonlocal closed
            closed = True

    original_client = httpx.AsyncClient

    def client_with_dribbling_body(**kwargs):
        return original_client(
            transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=DribblingBody())),
            **kwargs,
        )

    monkeypatch.setattr(httpx, "AsyncClient", client_with_dribbling_body)
    prober = GatewayProber(MonitorConfig(request_timeout_s=0.08))
    with pytest.raises(TimeoutError):
        asyncio.run(prober._request_with_deadline("GET", "/health", None, 0.08))
    assert closed
