import asyncio
from contextlib import closing
import json
import socket
import threading
import time
from uuid import uuid4

import httpx
import uvicorn

from opsguardian.api.app import create_test_app
from opsguardian.api.schema import OPENAPI_PATH, generate_openapi_bytes
from opsguardian.domain.records import Evidence, MonitorSample, RouteRef
from opsguardian.store import BrokerStore, ControllerStore, StoreReader, connect_sqlite
from opsguardian.store.audit import append_audit_event
from opsguardian.store.db import utc_now, write_tx
from runner.config import BrokerConfig
from runner.ipc.auth import BrokerCredentials
from runner.ipc.server import UdsBrokerServer
from runner.ipc.service import BrokerProtocolService
from runner.relay import StopRelay, StopRelayConfig
from scripts.bootstrap import REPO_ROOT, bootstrap_namespace, build_baseline_artifact

SECRET = "operator-login-fixture-only-00001"
CREDS = BrokerCredentials(
    worker_token="api-test-worker-token-0001",
    operator_token="api-test-operator-token-0002",
    stop_relay_token="api-test-relay-token-0003",
)


def _setup_runtime(tmp_path):
    image = "sha256:" + "a" * 64
    artifact, _ = build_baseline_artifact(runtime_digest=image)
    config = BrokerConfig(
        runtime_dir=tmp_path,
        compose_file=REPO_ROOT / "compose.yaml",
        base_app_dir=tmp_path,
        baseline_config_path=REPO_ROOT / "lab/fixtures/config.json",
        fault_fixtures_dir=tmp_path,
        app_runtime_digest=image,
        known_good_artifact=artifact,
    )
    route, _ = bootstrap_namespace(runtime_dir=tmp_path, runtime_digest=image)
    return config, artifact, route


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_session_shapes_no_store_and_no_credentials(tmp_path):
    config, _, _ = _setup_runtime(tmp_path)
    with closing(connect_sqlite(config.db_path)) as conn, write_tx(conn):
        append_audit_event(
            conn,
            timestamp=utc_now(),
            generation=0,
            event_type="BOOTSTRAP_CHECK",
            actor="broker",
            summary="Synthetic replay fixture",
            sanitized_details={"check_id": str(uuid4()), "passed": True},
        )
    app = create_test_app(
        config=config,
        port=8081,
        login_secret=SECRET,
        relay=StopRelay(StopRelayConfig(tmp_path / "unavailable.sock", "synthetic-stop-token-only")),
    )

    async def exercise():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8081") as client:
            origin = {"Origin": "http://127.0.0.1:8081"}
            assert (await client.get("/healthz")).json() == {
                "schema_version": "2.3",
                "process_ok": True,
                "runner_reachable": False,
            }
            assert (await client.get("/healthz", headers={"Host": "outside.invalid"})).status_code == 403
            assert (await client.get("/api/v1/status")).status_code == 401
            assert (await client.post("/api/v1/session", json={"operator_secret": SECRET})).status_code == 403
            response = await client.post("/api/v1/session", json={"operator_secret": SECRET}, headers=origin)
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            assert "httponly" in response.headers["set-cookie"].lower()
            assert "samesite=strict" in response.headers["set-cookie"].lower()
            assert SECRET not in response.text
            csrf = response.json()["csrf_token"]
            status = (await client.get("/api/v1/status")).json()
            assert status["mode"] == "TEST" and status["runner_reachable"] is False
            assert status["control"]["kind"] == "unavailable" and "snapshot" not in status["control"]
            assert (await client.get("/api/v1/incidents")).json()["items"] == []
            assert (await client.get("/api/v1/incidents?limit=01")).status_code == 422
            disconnected = asyncio.Event()
            sent_request = False
            chunks = []

            async def receive():
                nonlocal sent_request
                if not sent_request:
                    sent_request = True
                    return {"type": "http.request", "body": b"", "more_body": False}
                await disconnected.wait()
                return {"type": "http.disconnect"}

            async def send(message):
                if message["type"] == "http.response.body" and message.get("body"):
                    chunks.append(message["body"])
                    disconnected.set()

            stream = asyncio.create_task(
                app(
                    {
                        "type": "http",
                        "asgi": {"version": "3.0", "spec_version": "2.3"},
                        "http_version": "1.1",
                        "scheme": "http",
                        "method": "GET",
                        "path": "/api/v1/events",
                        "query_string": b"after=999",
                        "headers": [
                            (b"host", b"127.0.0.1:8081"),
                            (b"cookie", ("opsguardian_session=" + client.cookies["opsguardian_session"]).encode()),
                            (b"last-event-id", b"0"),
                        ],
                    },
                    receive,
                    send,
                )
            )
            try:
                await asyncio.wait_for(disconnected.wait(), timeout=3)
            finally:
                stream.cancel()
                await asyncio.gather(stream, return_exceptions=True)
            frame = chunks[0].splitlines()
            assert frame[:2] == [b"event: audit", b"id: 1"]
            assert json.loads(frame[2].removeprefix(b"data: "))["schema_version"] == "2.3"
            assert (await client.post("/api/v1/control/stop", headers=origin)).status_code == 403
            assert (await client.post("/api/v1/control/stop", headers={**origin, "X-CSRF-Token": csrf})).status_code == 503
            assert (await client.post("/api/v1/session/logout", headers={**origin, "X-CSRF-Token": csrf})).status_code == 200
            assert (await client.get("/api/v1/session")).status_code == 401

    asyncio.run(exercise())


def test_public_unavailable_observation_never_fabricates_state(tmp_path):
    config, _, _ = _setup_runtime(tmp_path)
    app = create_test_app(
        config=config,
        port=8081,
        login_secret=SECRET,
        relay=StopRelay(StopRelayConfig(tmp_path / "missing.sock", "synthetic-stop-token-only")),
    )

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8081") as client:
            origin = {"Origin": "http://127.0.0.1:8081"}
            auth = await client.post("/api/v1/session", json={"operator_secret": SECRET}, headers=origin)
            csrf = auth.json()["csrf_token"]
            health = await client.get("/healthz")
            assert health.status_code == 200
            assert health.json()["runner_reachable"] is False

            status = await client.get("/api/v1/status")
            assert status.status_code == 200
            body = status.json()
            assert body["runner_reachable"] is False
            assert body["control"]["kind"] == "unavailable"
            assert body["control"]["error_code"] == "TRANSPORT"
            assert "snapshot" not in body["control"]
            assert body["target"] == {"target_id": "orders-lab"}

            stop = await client.post("/api/v1/control/stop", headers={**origin, "X-CSRF-Token": csrf})
            assert stop.status_code == 503
            assert stop.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"

    asyncio.run(exercise())


def test_versioned_sse_replay_and_trace_header(tmp_path):
    config, _, route = _setup_runtime(tmp_path)
    inc_id = str(uuid4())
    ev_id = str(uuid4())
    with closing(connect_sqlite(config.db_path)) as conn:
        BrokerStore(conn).reset_control(expected_generation=0, now=utc_now())
        ctrl = ControllerStore(conn)
        now = utc_now()
        _, inc, _ = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=str(uuid4()),
                target_id="orders-lab",
                generation=1,
                observed_at=now,
                route=route,
                process_ok=True,
                ready_ok=True,
                functional_ok=False,
            ),
            failure_threshold=1,
            incident_id=inc_id,
            fingerprint="b" * 64,
            deadline_at="2099-11-30T15:00:00.000Z",
            trigger_evidence=Evidence(
                id=ev_id,
                incident_id=inc_id,
                kind="functional_probe",
                source_id="monitor",
                observed_at=now,
                route=route,
                trust_label="TRUSTED_OBSERVATION",
                excerpt="<script>alert('x')</script> quote mismatch",
                sha256="c" * 64,
                truncated=False,
                redaction_count=0,
            ),
        )
        assert inc is not None
        with write_tx(conn):
            append_audit_event(
                conn,
                timestamp=utc_now(),
                incident_id=inc_id,
                generation=1,
                event_type="STATE_CHANGED",
                actor="controller",
                state_from="DETECTED",
                state_to="INVESTIGATING",
                summary="Investigating",
                sanitized_details={},
            )

    app = create_test_app(
        config=config,
        port=8081,
        login_secret=SECRET,
        relay=StopRelay(StopRelayConfig(tmp_path / "missing.sock", "synthetic-stop-token-only")),
        session_ttl_s=0.35,
    )

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8081") as client:
            origin = {"Origin": "http://127.0.0.1:8081"}
            auth = await client.post("/api/v1/session", json={"operator_secret": SECRET}, headers=origin)
            assert auth.status_code == 200
            cookie = client.cookies["opsguardian_session"]

            detail = await client.get(f"/api/v1/incidents/{inc_id}")
            assert detail.status_code == 200
            assert detail.headers["content-type"] == "application/json"
            assert detail.json()["evidence"][0]["excerpt"].startswith("<script>")

            trace = await client.get(f"/api/v1/incidents/{inc_id}/trace")
            assert trace.status_code == 200
            assert trace.headers["cache-control"] == "no-store"
            lines = trace.content.splitlines()
            header = json.loads(lines[0])
            assert header["schema_version"] == "2.3"
            assert header["mode"] == "TEST"
            seqs = [json.loads(line)["sequence"] for line in lines[1:]]
            assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs) and len(seqs) >= 2
            assert header["first_sequence"] == seqs[0]
            assert header["last_sequence"] == seqs[-1]

            # Invalid cursor / Last-Event-ID return 422 JSON before streaming.
            assert (await client.get("/api/v1/events?after=-1")).status_code == 422
            assert (await client.get("/api/v1/events?after=01")).status_code == 422
            assert (await client.get("/api/v1/events", headers={"Last-Event-ID": "bad"})).status_code == 422
            assert (await client.get("/api/v1/events?after=0&extra=1")).status_code == 422

            # Replay via Last-Event-ID skips seqs[0] and streams remaining events, then closes on session expiry.
            frames: list[bytes] = []
            headers_sent: list[dict] = []
            sent_req = False

            async def receive():
                nonlocal sent_req
                if not sent_req:
                    sent_req = True
                    return {"type": "http.request", "body": b"", "more_body": False}
                await asyncio.sleep(2.0)
                return {"type": "http.disconnect"}

            async def send(message):
                if message["type"] == "http.response.start":
                    headers_sent.append(message)
                elif message["type"] == "http.response.body" and message.get("body"):
                    frames.append(message["body"])

            await asyncio.wait_for(
                app(
                    {
                        "type": "http",
                        "asgi": {"version": "3.0", "spec_version": "2.3"},
                        "http_version": "1.1",
                        "scheme": "http",
                        "method": "GET",
                        "path": "/api/v1/events",
                        "query_string": b"after=0",
                        "headers": [
                            (b"host", b"127.0.0.1:8081"),
                            (b"cookie", f"opsguardian_session={cookie}".encode()),
                            (b"last-event-id", str(seqs[0]).encode()),
                        ],
                    },
                    receive,
                    send,
                ),
                timeout=3.0,
            )
            assert headers_sent and headers_sent[0]["status"] == 200
            emitted_ids = [
                int(line.split(b": ", 1)[1])
                for chunk in frames
                for line in chunk.splitlines()
                if line.startswith(b"id: ")
            ]
            assert emitted_ids == seqs[1:]

    asyncio.run(exercise())


def test_authenticated_public_stop_reset_and_rearm_via_uds_broker(tmp_path):
    config, _, route = _setup_runtime(tmp_path)
    sock_path = tmp_path / "b.sock"
    with closing(connect_sqlite(config.db_path)) as conn:
        service = BrokerProtocolService(conn, allow_test_executor=True)
        with UdsBrokerServer(sock_path, service, CREDS):
            app = create_test_app(
                config=config,
                port=8081,
                login_secret=SECRET,
                relay=StopRelay(StopRelayConfig(sock_path, CREDS.stop_relay_token)),
                operator_token=CREDS.operator_token,
                socket_path=sock_path,
            )

            async def exercise():
                origin = {"Origin": "http://127.0.0.1:8081"}
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8081"
                ) as client:
                    auth = await client.post("/api/v1/session", json={"operator_secret": SECRET}, headers=origin)
                    csrf = auth.json()["csrf_token"]
                    headers = {**origin, "X-CSRF-Token": csrf}

                    # Initial state is STOPPED gen=0. Wrong generation reset -> 409 STALE_GENERATION.
                    bad_reset = await client.post(
                        "/api/v1/control/reset",
                        headers=headers,
                        json={"expected_generation": 9, "confirm": True},
                    )
                    assert bad_reset.status_code == 409
                    assert bad_reset.json()["error"]["code"] == "STALE_GENERATION"

                    # Valid reset -> 200 RUNNING gen=1.
                    good_reset = await client.post(
                        "/api/v1/control/reset",
                        headers=headers,
                        json={"expected_generation": 0, "confirm": True},
                    )
                    assert good_reset.status_code == 200
                    assert good_reset.json()["control"]["snapshot"]["state"] == "RUNNING"
                    assert good_reset.json()["control"]["snapshot"]["generation"] == 1

                    # Open and close an incident as ESCALATED (suppressed) to verify rearm.
                    ctrl = ControllerStore(conn)
                    broker = BrokerStore(conn)
                    reader = StoreReader(conn)
                    ep = reader.get_episode("orders-lab")
                    inc_id = str(uuid4())
                    ev_id = str(uuid4())
                    now = utc_now()
                    _, inc, _ = ctrl.record_monitor_sample(
                        MonitorSample(
                            sample_id=str(uuid4()),
                            target_id="orders-lab",
                            generation=1,
                            observed_at=now,
                            route=route,
                            process_ok=True,
                            ready_ok=True,
                            functional_ok=False,
                        ),
                        failure_threshold=1,
                        incident_id=inc_id,
                        fingerprint="d" * 64,
                        deadline_at="2099-11-30T15:00:00.000Z",
                        trigger_evidence=Evidence(
                            id=ev_id,
                            incident_id=inc_id,
                            kind="functional_probe",
                            source_id="monitor",
                            observed_at=now,
                            route=route,
                            trust_label="TRUSTED_OBSERVATION",
                            excerpt="quote mismatch",
                            sha256="e" * 64,
                            truncated=False,
                            redaction_count=0,
                        ),
                    )
                    assert inc is not None
                    lease = broker.acquire_lease(
                        incident_id=inc.id,
                        target_id="orders-lab",
                        generation=1,
                        expires_at="2099-11-30T15:00:00.000Z",
                        safety_deadline_at="2099-11-30T15:01:30.000Z",
                        now=utc_now(),
                    )
                    inc = ctrl.transition_incident(
                        inc.id,
                        "INVESTIGATING",
                        expected_version=inc.version,
                        satisfied=frozenset({"durable_trigger_and_lease"}),
                        now=utc_now(),
                    )
                    broker.close_incident(
                        incident_id=inc.id,
                        expected_incident_version=inc.version,
                        generation=1,
                        lease_id=lease.lease_id,
                        terminal_state="ESCALATED",
                        outcome="escalated",
                        satisfied=frozenset({"known_state_no_safe_plan_or_budget"}),
                        now=utc_now(),
                    )

                    # Wrong episode_id rearm -> 409; valid rearm -> 200 with new episode_id.
                    bad_rearm = await client.post(
                        "/api/v1/control/rearm",
                        headers=headers,
                        json={
                            "expected_generation": 1,
                            "confirm": True,
                            "target_id": "orders-lab",
                            "expected_episode_id": str(uuid4()),
                        },
                    )
                    assert bad_rearm.status_code == 409

                    good_rearm = await client.post(
                        "/api/v1/control/rearm",
                        headers=headers,
                        json={
                            "expected_generation": 1,
                            "confirm": True,
                            "target_id": "orders-lab",
                            "expected_episode_id": ep.episode_id,
                        },
                    )
                    assert good_rearm.status_code == 200
                    assert good_rearm.json()["episode_id"] != ep.episode_id

                    # Authenticated public STOP delegates exclusively via stop_relay.
                    stop = await client.post("/api/v1/control/stop", headers=headers)
                    assert stop.status_code in (200, 202)
                    assert stop.json()["control"]["snapshot"]["state"] in ("STOPPING", "STOPPED")
                    assert CREDS.stop_relay_token not in stop.text
                    assert CREDS.operator_token not in stop.text
                    assert CREDS.worker_token not in stop.text

            asyncio.run(exercise())


def test_auth_rate_limit_origin_host_and_openapi_determinism(tmp_path):
    from scripts.generate_ts_types import TS_OUT_PATH, generate_ts_source

    config, _, _ = _setup_runtime(tmp_path)
    app = create_test_app(
        config=config,
        port=8081,
        login_secret=SECRET,
        relay=StopRelay(StopRelayConfig(tmp_path / "missing.sock", "synthetic-stop-token-only")),
    )
    assert OPENAPI_PATH.read_bytes() == generate_openapi_bytes()
    assert TS_OUT_PATH.read_text(encoding="utf-8") == generate_ts_source()

    async def exercise():
        origin = {"Origin": "http://127.0.0.1:8081"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8081") as client:
            for _ in range(8):
                bad = await client.post("/api/v1/session", json={"operator_secret": "wrong-secret"}, headers=origin)
                assert bad.status_code == 401
                assert bad.json()["error"]["code"] == "AUTH_REQUIRED"
            # 9th attempt is rate-limited even with the real secret.
            limited = await client.post("/api/v1/session", json={"operator_secret": SECRET}, headers=origin)
            assert limited.status_code == 401

    asyncio.run(exercise())


def test_real_uvicorn_loopback_and_static_shell(tmp_path):
    config, _, _ = _setup_runtime(tmp_path)
    dist_dir = REPO_ROOT / "dashboard" / "dist"
    assert (dist_dir / "index.html").is_file()
    assets = list((dist_dir / "assets").glob("*.js"))
    assert assets, "expected built Vite JS bundle in dashboard/dist/assets"
    bundle_text = assets[0].read_text(encoding="utf-8")
    assert SECRET not in bundle_text
    app_src = (REPO_ROOT / "dashboard" / "src" / "App.tsx").read_text(encoding="utf-8")
    assert "dangerouslySetInnerHTML" not in app_src
    assert "innerHTML" not in app_src
    assert "localStorage" not in app_src
    assert "sessionStorage" not in app_src
    port = _free_loopback_port()
    app = create_test_app(
        config=config,
        port=port,
        login_secret=SECRET,
        relay=StopRelay(StopRelayConfig(tmp_path / "missing.sock", "synthetic-stop-token-only")),
        static_dir=dist_dir,
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5.0
        base = f"http://127.0.0.1:{port}"
        while time.monotonic() < deadline:
            try:
                resp = httpx.get(f"{base}/healthz", timeout=0.5)
                if resp.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.05)
        else:
            raise AssertionError("uvicorn test server did not bind loopback port")

        index = httpx.get(f"{base}/", timeout=2.0)
        assert index.status_code == 200 and "OpsGuardian Operator Console" in index.text
        assert httpx.get(f"{base}/assets/{assets[0].name}", timeout=2.0).status_code == 200
        assert httpx.get(f"{base}/assets/../index.html", timeout=2.0).status_code == 404

        with httpx.Client(base_url=base, timeout=2.0) as client:
            auth = client.post("/api/v1/session", headers={"Origin": base}, json={"operator_secret": SECRET})
            assert auth.status_code == 200
            status = client.get("/api/v1/status")
            assert status.status_code == 200 and status.json()["mode"] == "TEST"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
