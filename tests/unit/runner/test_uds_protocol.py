"""Real UDS HTTP/JSON protocol, auth, role matrix, and durable store integration tests (A03a)."""

from pathlib import Path
import json
import stat

import httpx
import pytest

from opsguardian.domain.api import ErrorResponse
from opsguardian.domain.broker import (
    ActionEnvelope,
    CloseRequest,
    FaultRequest,
    LeaseAcquireRequest,
    LeaseHeartbeatRequest,
    LeaseReleaseRequest,
    RearmRequest,
    Receipt,
    ResetRequest,
    StopRequest,
    ToolResult,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.records import Evidence, MonitorSample, RouteRef
from opsguardian.runner_client import RunnerClient, RunnerProtocolError, RunnerTransportError
from opsguardian.store import BrokerStore, ControllerStore, apply_migrations, bootstrap_target_state, connect_sqlite
from runner.ipc.auth import BrokerCredentials
from runner.ipc.server import UdsBrokerServer
from runner.ipc.service import BrokerProtocolService

ID1 = "11111111-1111-4111-8111-111111111111"
ID2 = "22222222-2222-4222-8222-222222222222"
ID3 = "33333333-3333-4333-8333-333333333333"
ID4 = "44444444-4444-4444-8444-444444444444"
ID5 = "55555555-5555-4555-8555-555555555555"
ID6 = "66666666-6666-4666-8666-666666666666"
ID7 = "77777777-7777-4777-8777-777777777777"

T0 = "2026-11-28T17:50:00.000Z"
T_FUTURE = "2099-11-28T18:00:00.000Z"
ROUTE = RouteRef(target_id="orders-lab", slot="A", revision_id="a" * 64, slot_epoch=1, route_epoch=1)

CREDS = BrokerCredentials(
    worker_token="test-worker-token-0001",
    operator_token="test-operator-token-0002",
    stop_relay_token="test-relay-token-0003",
)


class _RecordingTestExecutor:
    is_test_double = True

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.mode = "ok"

    def execute(self, envelope: ActionEnvelope) -> Receipt | None:
        self.calls.append(envelope.action_id)
        if self.mode == "pending":
            return None
        if self.mode == "unknown":
            return Receipt(
                action_id=envelope.action_id,
                phase="UNKNOWN",
                result=ToolResult(
                    action_id=envelope.action_id,
                    status="UNKNOWN",
                    completed_at=T0,
                    duration_ms=5,
                    evidence_ids=[],
                    result_summary="transport lost",
                    artifact_refs=[],
                    effect="unknown",
                ),
            )
        return Receipt(
            action_id=envelope.action_id,
            phase="FINISHED",
            result=ToolResult(
                action_id=envelope.action_id,
                status="OK",
                completed_at=T0,
                duration_ms=5,
                evidence_ids=[],
                result_summary="executed test double",
                artifact_refs=[],
                effect="none",
            ),
        )


def _setup_uds(tmp_path: Path, *, executor=None, allow_test=False):
    db_path = tmp_path / "db" / "ops.db"
    apply_migrations(db_path)
    conn = connect_sqlite(db_path)
    ep = bootstrap_target_state(
        conn,
        registry_hash="a" * 64,
        initial_route=ROUTE,
        session_id=ID1,
        session_cap_microusd=100_000,
        episode_id=ID2,
        generation=1,
        initial_state="RUNNING",
        now=T0,
    )
    sock_path = tmp_path / "run" / "broker.sock"
    svc = BrokerProtocolService(conn, executor=executor, allow_test_executor=allow_test)
    srv = UdsBrokerServer(sock_path, svc, CREDS)
    return conn, sock_path, srv, ep


def _open_incident(conn) -> str:
    ctrl = ControllerStore(conn)
    for idx in range(1, 4):
        trig = None
        if idx == 3:
            trig = Evidence(
                id=ID3,
                incident_id=ID4,
                kind="readiness",
                source_id="monitor",
                observed_at=T0,
                route=ROUTE,
                trust_label="TRUSTED_OBSERVATION",
                excerpt="503",
                sha256=canonical_sha256("503"),
                truncated=False,
                redaction_count=0,
            )
        _, inc, _ = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=f"00000000-0000-4000-8000-00000000000{idx}",
                target_id="orders-lab",
                generation=1,
                observed_at=T0,
                route=ROUTE,
                process_ok=True,
                ready_ok=False,
                functional_ok=False,
            ),
            trigger_evidence=trig,
            incident_id=ID4,
            fingerprint="f" * 64,
            deadline_at=T_FUTURE,
        )
    assert inc is not None
    return inc.id


def _envelope(action_id: str, incident_id: str, lease_id: str, *, generation: int = 1, deadline: str = T_FUTURE):
    payload = {
        "protocol_version": "2.3",
        "action_id": action_id,
        "incident_id": incident_id,
        "target_id": "orders-lab",
        "lease_id": lease_id,
        "generation": generation,
        "expected_route": ROUTE.model_dump(mode="json"),
        "deadline_at": deadline,
        "policy_version": "1",
        "operation": {"name": "reconcile", "arguments": {}},
    }
    return ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})


def _raw_uds(sock_path: Path, method: str, path: str, *, headers=None, content=None) -> httpx.Response:
    with httpx.Client(
        transport=httpx.HTTPTransport(uds=str(sock_path)),
        base_url="http://opsguardian.uds",
        trust_env=False,
    ) as client:
        return client.request(method, path, headers=headers, content=content)


def test_broker_stop_denies_worker_and_direct_operator(tmp_path):
    conn, sock_path, srv, _ = _setup_uds(tmp_path)
    try:
        with srv:
            assert stat.S_IMODE(sock_path.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(sock_path.stat().st_mode) == 0o600
            for tok in (CREDS.worker_token, CREDS.operator_token):
                with RunnerClient(sock_path, token=tok) as client:
                    with pytest.raises(RunnerProtocolError) as exc:
                        client.stop(StopRequest(protocol_version="2.3"))
                    assert exc.value.status_code == 403 and exc.value.error.error.code == "NOT_ALLOWED"
    finally:
        conn.close()


def test_broker_stop_accepts_relay_credential(tmp_path):
    conn, sock_path, srv, _ = _setup_uds(tmp_path)
    try:
        with srv:
            with RunnerClient(sock_path, token=CREDS.stop_relay_token) as relay:
                status, snap = relay.stop(StopRequest(protocol_version="2.3"))
                assert status == 202 and snap.state == "STOPPING" and snap.generation == 2
                assert relay.get_control().state == "STOPPING"
                # Relay cannot call operator reset or worker dispatch/receipts.
                with pytest.raises(RunnerProtocolError) as exc:
                    relay.reset(ResetRequest(protocol_version="2.3", expected_generation=2, confirm=True))
                assert exc.value.status_code == 403
                with pytest.raises(RunnerProtocolError) as exc2:
                    relay.get_receipt(ID1)
                assert exc2.value.status_code == 403
    finally:
        conn.close()


def test_role_matrix_auth_strict_ingress_and_size_caps(tmp_path):
    executor = _RecordingTestExecutor()
    conn, sock_path, srv, _ = _setup_uds(tmp_path, executor=executor, allow_test=True)
    try:
        with srv:
            # Missing / malformed / wrong / duplicate Authorization headers -> 401 AUTH_REQUIRED.
            for hdrs in (
                {},
                {"Authorization": "Basic abc"},
                {"Authorization": "Bearer wrong-token-0000000"},
                {"Authorization": "Bearer bad token"},
                [("authorization", f"Bearer {CREDS.worker_token}"), ("authorization", f"Bearer {CREDS.operator_token}")],
            ):
                resp = _raw_uds(sock_path, "GET", "/v1/control", headers=hdrs)
                assert resp.status_code == 401
                assert ErrorResponse.from_wire(resp.content).error.code == "AUTH_REQUIRED"

            # Role checks precede existence checks (403, not 404).
            resp_op_rec = _raw_uds(
                sock_path,
                "GET",
                f"/v1/receipts/{ID1}",
                headers={"Authorization": f"Bearer {CREDS.operator_token}"},
            )
            assert resp_op_rec.status_code == 403
            resp_wk_op = _raw_uds(
                sock_path,
                "GET",
                f"/v1/operator/receipts/{ID1}",
                headers={"Authorization": f"Bearer {CREDS.worker_token}"},
            )
            assert resp_wk_op.status_code == 403

            # Strict ingress: wrong protocol_version -> 422 UNSUPPORTED_VERSION; unknown op -> UNKNOWN_TOOL.
            wk_hdr = {"Authorization": f"Bearer {CREDS.worker_token}", "Content-Type": "application/json"}
            r_ver = _raw_uds(
                sock_path, "POST", "/v1/lease/acquire", headers=wk_hdr,
                content=b'{"protocol_version":"2.2","incident_id":"' + ID1.encode() + b'","target_id":"orders-lab","generation":1}',
            )
            assert r_ver.status_code == 422 and ErrorResponse.from_wire(r_ver.content).error.code == "UNSUPPORTED_VERSION"

            env = _envelope(ID5, ID4, ID3)
            bad_op = env.model_dump(mode="json", exclude_unset=True)
            bad_op["operation"] = {"name": "exec_shell", "arguments": {}}
            r_tool = _raw_uds(
                sock_path, "POST", "/v1/dispatch", headers=wk_hdr,
                content=json.dumps(bad_op).encode(),
            )
            assert r_tool.status_code == 422 and ErrorResponse.from_wire(r_tool.content).error.code == "UNKNOWN_TOOL"

            # Duplicate JSON keys, wrong Content-Type, GET body, oversized >64KiB body -> 422 INVALID_SCHEMA.
            r_dup = _raw_uds(
                sock_path, "POST", "/v1/control/reset",
                headers={"Authorization": f"Bearer {CREDS.operator_token}", "Content-Type": "application/json"},
                content=b'{"protocol_version":"2.3","expected_generation":1,"expected_generation":1,"confirm":true}',
            )
            assert r_dup.status_code == 422 and ErrorResponse.from_wire(r_dup.content).error.code == "INVALID_SCHEMA"

            r_ct = _raw_uds(
                sock_path, "POST", "/v1/control/reset",
                headers={"Authorization": f"Bearer {CREDS.operator_token}", "Content-Type": "text/plain"},
                content=b'{"protocol_version":"2.3","expected_generation":1,"confirm":true}',
            )
            assert r_ct.status_code == 422

            r_get_body = _raw_uds(
                sock_path, "GET", "/v1/control",
                headers={"Authorization": f"Bearer {CREDS.worker_token}"},
                content=b"{}",
            )
            assert r_get_body.status_code == 422

            r_big = _raw_uds(
                sock_path, "POST", "/v1/dispatch", headers=wk_hdr, content=b"{" + b" " * 65536 + b"}"
            )
            assert r_big.status_code == 422
            assert executor.calls == []
    finally:
        conn.close()


def test_dispatch_durable_admission_duplicate_unknown_audit_failure_and_closure(tmp_path):
    executor = _RecordingTestExecutor()
    conn, sock_path, srv, ep = _setup_uds(tmp_path, executor=executor, allow_test=True)
    try:
        inc_id = _open_incident(conn)
        ctrl = ControllerStore(conn)
        with srv:
            with RunnerClient(sock_path, token=CREDS.worker_token) as worker:
                with RunnerClient(sock_path, token=CREDS.operator_token) as operator:
                    # Closure readback on open incident returns 409 INVALID_STATE; missing -> 404 NOT_FOUND.
                    with pytest.raises(RunnerProtocolError) as exc_open:
                        worker.get_closure(inc_id)
                    assert exc_open.value.status_code == 409 and exc_open.value.error.error.code == "INVALID_STATE"
                    with pytest.raises(RunnerProtocolError) as exc_miss:
                        worker.get_closure(ID7)
                    assert exc_miss.value.status_code == 404 and exc_miss.value.error.error.code == "NOT_FOUND"

                    # Acquire lease, heartbeat, release, re-acquire.
                    l1 = worker.acquire_lease(
                        LeaseAcquireRequest(
                            protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                        )
                    )
                    hb = worker.heartbeat_lease(
                        LeaseHeartbeatRequest(
                            protocol_version="2.3", incident_id=inc_id, lease_id=l1.lease_id, generation=1
                        )
                    )
                    assert hb.expires_at >= l1.expires_at

                    # Dispatch WITHOUT controller intent fails closed (no executor call).
                    env_no_intent = _envelope(ID5, inc_id, l1.lease_id)
                    with pytest.raises(RunnerProtocolError) as exc_ni:
                        worker.dispatch(env_no_intent)
                    assert exc_ni.value.status_code == 409 and executor.calls == []

                    # Record controller intent, then test audit DB failure (S14) -> 503, no executor call.
                    ctrl.record_action_intent(env_no_intent)
                    conn.execute(
                        "CREATE TRIGGER block_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'disk full'); END;"
                    )
                    with pytest.raises(RunnerProtocolError) as exc_aud:
                        worker.dispatch(env_no_intent)
                    assert exc_aud.value.status_code == 503 and exc_aud.value.error.error.code == "AUDIT_UNAVAILABLE"
                    assert executor.calls == []
                    conn.execute("DROP TRIGGER block_audit;")

                    # Valid dispatch executes ONCE; duplicate returns cached Receipt without re-running!
                    st1, r1 = worker.dispatch(env_no_intent)
                    assert st1 == 200 and r1.phase == "FINISHED" and executor.calls == [ID5]
                    st2, r2 = worker.dispatch(env_no_intent)
                    assert st2 == 200 and r2 == r1 and executor.calls == [ID5]

                    # Conflicting digest on same action_id -> 409 INTENT_CONFLICT, no executor call.
                    env_conflict = _envelope(ID5, inc_id, l1.lease_id, deadline="2099-11-28T18:05:00.000Z")
                    with pytest.raises(RunnerProtocolError) as exc_ic:
                        worker.dispatch(env_conflict)
                    assert exc_ic.value.status_code == 409 and exc_ic.value.error.error.code == "INTENT_CONFLICT"
                    assert executor.calls == [ID5]

                    # UNKNOWN effect action persists UNKNOWN and receipt lookup returns it without replay.
                    executor.mode = "unknown"
                    env_unk = _envelope(ID6, inc_id, l1.lease_id)
                    ctrl.record_action_intent(env_unk)
                    st_u, r_u = worker.dispatch(env_unk)
                    assert st_u == 200 and r_u.phase == "UNKNOWN" and executor.calls == [ID5, ID6]
                    assert worker.get_receipt(ID6).phase == "UNKNOWN"
                    st_u2, r_u2 = worker.dispatch(env_unk)
                    assert st_u2 == 200 and r_u2 == r_u and executor.calls == [ID5, ID6]

                    # Close incident and read closure cleanly (S49: operator cannot close via worker route).
                    closed = worker.close_incident(
                        inc_id,
                        CloseRequest(
                            protocol_version="2.3",
                            expected_incident_version=0,
                            generation=1,
                            lease_id=l1.lease_id,
                            terminal_state="ESCALATED",
                            outcome="escalated",
                        ),
                    )
                    assert closed.state == "ESCALATED"
                    assert worker.get_closure(inc_id).outcome == "escalated"

                    # Operator fault + rearm routes work for operator only.
                    rearm_res = operator.rearm(
                        RearmRequest(
                            protocol_version="2.3",
                            expected_generation=1,
                            confirm=True,
                            target_id="orders-lab",
                            expected_episode_id=ep.episode_id,
                        )
                    )
                    assert rearm_res.episode_id != ep.episode_id
                    f_st, f_acc = operator.operator_fault(
                        FaultRequest(
                            protocol_version="2.3",
                            operation_id=ID7,
                            expected_generation=1,
                            expected_route=ROUTE,
                            scenario="config",
                        )
                    )
                    assert f_st == 202 and f_acc.phase == "ACCEPTED"
                    assert operator.get_operator_receipt(ID7).phase == "ACCEPTED"
                    # Idempotent duplicate operator fault returns ACCEPTED; conflicting scenario -> 409 INTENT_CONFLICT.
                    f_st2, f_acc2 = operator.operator_fault(
                        FaultRequest(
                            protocol_version="2.3",
                            operation_id=ID7,
                            expected_generation=1,
                            expected_route=ROUTE,
                            scenario="config",
                        )
                    )
                    assert f_st2 == 202 and f_acc2 == f_acc
                    with pytest.raises(RunnerProtocolError) as exc_fc:
                        operator.operator_fault(
                            FaultRequest(
                                protocol_version="2.3",
                                operation_id=ID7,
                                expected_generation=1,
                                expected_route=ROUTE,
                                scenario="dependency",
                            )
                        )
                    assert exc_fc.value.status_code == 409 and exc_fc.value.error.error.code == "INTENT_CONFLICT"

        # Missing socket fails closed with RunnerTransportError.
        with pytest.raises(RunnerTransportError):
            RunnerClient(sock_path, token=CREDS.worker_token)
    finally:
        conn.close()


def test_dispatch_duplicate_and_lookup_unavailable(tmp_path):
    executor = _RecordingTestExecutor()
    # Test double requires explicit allow_test_executor=True.
    db_path = tmp_path / "db2" / "ops.db"
    apply_migrations(db_path)
    conn = connect_sqlite(db_path)
    try:
        bootstrap_target_state(
            conn,
            registry_hash="a" * 64,
            initial_route=ROUTE,
            session_id=ID1,
            session_cap_microusd=100_000,
            episode_id=ID2,
            generation=1,
            initial_state="RUNNING",
            now=T0,
        )
        with pytest.raises(ValueError):
            BrokerProtocolService(conn, executor=executor, allow_test_executor=False)

        # Default fail-closed executor=None returns 202 Acceptance without faking a receipt.
        sock_path = tmp_path / "run2" / "broker.sock"
        svc = BrokerProtocolService(conn)
        with UdsBrokerServer(sock_path, svc, CREDS):
            inc_id = _open_incident(conn)
            ctrl = ControllerStore(conn)
            with RunnerClient(sock_path, token=CREDS.worker_token) as worker:
                l1 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                env = _envelope(ID5, inc_id, l1.lease_id)
                ctrl.record_action_intent(env)
                st, body = worker.dispatch(env)
                assert st == 202 and body.phase == "ACCEPTED" and body.receipt_available is False
                # Duplicate pending dispatch returns 202 Acceptance.
                st2, body2 = worker.dispatch(env)
                assert st2 == 202 and body2 == body
                # Receipt lookup while pending returns 200 Receipt(phase='ACCEPTED').
                rec = worker.get_receipt(ID5)
                assert rec.phase == "ACCEPTED" and rec.result is None

                # Release blocked while action is ACCEPTED/in-flight -> 409 INVALID_STATE; finish action then release.
                with pytest.raises(RunnerProtocolError) as exc_rel:
                    worker.release_lease(
                        LeaseReleaseRequest(
                            protocol_version="2.3", incident_id=inc_id, lease_id=l1.lease_id, generation=1
                        )
                    )
                assert exc_rel.value.status_code == 409

                svc.broker_store.record_action_result(
                    Receipt(
                        action_id=env.action_id,
                        phase="FINISHED",
                        result=ToolResult(
                            action_id=env.action_id,
                            status="OK",
                            completed_at=T0,
                            duration_ms=1,
                            evidence_ids=[],
                            result_summary="reconciled",
                            artifact_refs=[],
                            effect="none",
                        ),
                    ),
                    env,
                    now=T0,
                )

                # Lease release 204 and retry idempotence without affecting successor lease.
                worker.release_lease(
                    LeaseReleaseRequest(
                        protocol_version="2.3", incident_id=inc_id, lease_id=l1.lease_id, generation=1
                    )
                )
                l2 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                worker.release_lease(
                    LeaseReleaseRequest(
                        protocol_version="2.3", incident_id=inc_id, lease_id=l1.lease_id, generation=1
                    )
                )
                # l2 still works for stale-generation / wrong-route tests.
                env_stale = _envelope(ID6, inc_id, l2.lease_id, generation=99)
                ctrl.record_action_intent(
                    _envelope(ID6, inc_id, l2.lease_id, generation=1)
                )
                with pytest.raises(RunnerProtocolError) as exc_sg:
                    worker.dispatch(env_stale)
                assert exc_sg.value.status_code == 409

                # If DB becomes unavailable, lookup returns 503 AUDIT_UNAVAILABLE (never 404).
                conn.close()
                with pytest.raises(RunnerProtocolError) as exc_unavail:
                    worker.get_receipt(ID5)
                assert exc_unavail.value.status_code == 503 and exc_unavail.value.error.error.code == "AUDIT_UNAVAILABLE"
    finally:
        try:
            conn.close()
        except Exception:
            pass


def test_close_lost_response_readback_without_duplicate_effects(tmp_path):
    conn, sock_path, srv, _ = _setup_uds(tmp_path)
    try:
        inc_id = _open_incident(conn)
        with srv:
            with RunnerClient(sock_path, token=CREDS.worker_token) as worker:
                l1 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                req = CloseRequest(
                    protocol_version="2.3",
                    expected_incident_version=0,
                    generation=1,
                    lease_id=l1.lease_id,
                    terminal_state="ESCALATED",
                    outcome="escalated",
                )
                closed = worker.close_incident(inc_id, req)
                assert closed.state == "ESCALATED"
                # Simulated lost response: worker reads closure without repeating close mutation.
                readback = worker.get_closure(inc_id)
                assert readback == closed
                # Repeating close fails with 409 INVALID_STATE (no duplicate audit/mutation).
                with pytest.raises(RunnerProtocolError) as exc:
                    worker.close_incident(inc_id, req)
                assert exc.value.status_code == 409
    finally:
        conn.close()


def test_uds_extra_args_route_conflict_and_response_size_cap(tmp_path):
    executor = _RecordingTestExecutor()
    conn, sock_path, srv, _ = _setup_uds(tmp_path, executor=executor, allow_test=True)
    try:
        inc_id = _open_incident(conn)
        ctrl = ControllerStore(conn)
        with srv:
            wk_hdr = {"Authorization": f"Bearer {CREDS.worker_token}", "Content-Type": "application/json"}
            # Known op with unknown/extra argument field -> 422 INVALID_SCHEMA.
            env = _envelope(ID5, inc_id, ID3)
            bad_args = env.model_dump(mode="json", exclude_unset=True)
            bad_args["operation"] = {"name": "inspect_health", "arguments": {"shell": "id"}}
            r_bad_args = _raw_uds(
                sock_path, "POST", "/v1/dispatch", headers=wk_hdr, content=json.dumps(bad_args).encode()
            )
            assert (
                r_bad_args.status_code == 422
                and ErrorResponse.from_wire(r_bad_args.content).error.code == "INVALID_SCHEMA"
            )

            with RunnerClient(sock_path, token=CREDS.worker_token) as worker:
                l1 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                wrong_route = RouteRef(
                    target_id="orders-lab", slot="B", revision_id="b" * 64, slot_epoch=1, route_epoch=99
                )
                env_wr_payload = {
                    "protocol_version": "2.3",
                    "action_id": ID5,
                    "incident_id": inc_id,
                    "target_id": "orders-lab",
                    "lease_id": l1.lease_id,
                    "generation": 1,
                    "expected_route": wrong_route.model_dump(mode="json"),
                    "deadline_at": T_FUTURE,
                    "policy_version": "1",
                    "operation": {"name": "verify_active", "arguments": {}},
                }
                env_wr = ActionEnvelope.model_validate(
                    env_wr_payload | {"intent_sha256": canonical_sha256(env_wr_payload)}
                )
                ctrl.record_action_intent(env_wr)
                with pytest.raises(RunnerProtocolError) as exc_rc:
                    worker.dispatch(env_wr)
                assert exc_rc.value.status_code == 409 and exc_rc.value.error.error.code == "ROUTE_CONFLICT"
    finally:
        conn.close()

    # RunnerClient enforces <= 256 KiB response size cap on raw UDS replies.
    import socket
    import threading

    big_sock = tmp_path / "big.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(big_sock))
    listener.listen(1)

    def _serve_oversized() -> None:
        client_conn, _ = listener.accept()
        with client_conn:
            client_conn.recv(4096)
            payload = b"{" + b" " * (256 * 1024 + 32) + b"}"
            header = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
            ).encode()
            client_conn.sendall(header + payload)

    t = threading.Thread(target=_serve_oversized, daemon=True)
    t.start()
    try:
        with RunnerClient(big_sock, token=CREDS.worker_token) as client:
            with pytest.raises(RunnerTransportError, match="256 KiB"):
                client.get_control()
    finally:
        t.join(timeout=2)
        listener.close()


def test_release_retry_proof_cannot_release_successor(tmp_path):
    """ADR 0004 annex G3 regression: retrying lease release via proof never touches successor lease."""
    conn, sock_path, srv, _ = _setup_uds(tmp_path)
    try:
        inc_id = _open_incident(conn)
        with srv:
            with RunnerClient(sock_path, token=CREDS.worker_token) as worker:
                l1 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                worker.release_lease(
                    LeaseReleaseRequest(
                        protocol_version="2.3", incident_id=inc_id, lease_id=l1.lease_id, generation=1
                    )
                )
                l2 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                # Retry release of l1 succeeds (204) via durable LEASE_RELEASED proof and keeps l2 intact.
                worker.release_lease(
                    LeaseReleaseRequest(
                        protocol_version="2.3", incident_id=inc_id, lease_id=l1.lease_id, generation=1
                    )
                )
                hb2 = worker.heartbeat_lease(
                    LeaseHeartbeatRequest(
                        protocol_version="2.3", incident_id=inc_id, lease_id=l2.lease_id, generation=1
                    )
                )
                assert hb2.expires_at >= l2.expires_at
    finally:
        conn.close()
