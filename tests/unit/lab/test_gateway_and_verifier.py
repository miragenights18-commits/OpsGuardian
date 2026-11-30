"""Unit tests for trusted gateway, independent verifier, and bootstrap lock."""

from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import pytest

from lab.application.config import load_lab_config
from lab.application.server import QuoteAppServer
from lab.dependency.server import CatalogServer
from lab.fixtures.artifacts import compute_config_sha256, compute_revision_id, compute_source_sha256
from lab.gateway.server import GatewayServer
from lab.verifier.suite import (
    REQUIRED_ASSERTION_IDS,
    compute_suite_sha256,
    run_suite,
    validate_verifier_output,
)
from opsguardian.domain.records import RouteRef
from scripts.bootstrap import (
    REPO_ROOT,
    bootstrap_namespace,
    exclusive_maintenance_lock,
    write_route_pointer_atomic,
)


def _route(slot: str, route_epoch: int, rev: str) -> RouteRef:
    return RouteRef(
        target_id="orders-lab",
        slot=slot,  # type: ignore[arg-type]
        revision_id=rev,
        slot_epoch=1,
        route_epoch=route_epoch,
    )


def test_route_publication_refuses_symlinked_mount_root(tmp_path):
    other = tmp_path / "private"
    other.mkdir(mode=0o700)
    route_dir = tmp_path / "route"
    route_dir.symlink_to(other, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        write_route_pointer_atomic(route_dir / "active_route.json", _route("A", 1, "a" * 64))
    assert list(other.iterdir()) == []
    assert other.stat().st_mode & 0o777 == 0o700


def _req(port: int, method: str, path: str, body: bytes | None = None):
    conn = HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def test_gateway_routing_fail_closed_header_stripping_and_restrictions(tmp_path):
    cfg = load_lab_config(REPO_ROOT / "lab" / "fixtures" / "config.json")
    rev = compute_revision_id(
        source_sha256=compute_source_sha256(REPO_ROOT / "lab" / "application"),
        config_sha256=compute_config_sha256(cfg),
        runtime_digest="sha256:" + "a" * 64,
    )
    route_file = tmp_path / "route" / "active_route.json"
    route_a = _route("A", 1, rev)
    route_b = _route("B", 2, rev)

    # Spoofing/redirecting fake slot server to verify header stripping and 3xx rejection.
    class SpoofHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/products":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-OpsGuardian-Slot", "B")
            self.send_header("X-OpsGuardian-Route-Epoch", "999")
            self.end_headers()
            self.wfile.write(body)

    spoof_srv = ThreadingHTTPServer(("127.0.0.1", 0), SpoofHandler)
    spoof_thread = threading.Thread(target=spoof_srv.serve_forever, daemon=True)
    spoof_thread.start()

    try:
        with CatalogServer(host="127.0.0.1", port=8001):
            with QuoteAppServer(cfg, host="127.0.0.1", port=0) as app_b:
                with GatewayServer(
                    bind_host="127.0.0.1",
                    bind_port=0,
                    route_file=route_file,
                    slot_targets={
                        "A": ("127.0.0.1", spoof_srv.server_address[1]),
                        "B": ("127.0.0.1", app_b.port),
                    },
                ) as gw:
                    # 1) Missing route file fails closed (503).
                    status, _, _ = _req(gw.port, "GET", "/health")
                    assert status == 503

                    # 2) Malformed route file fails closed (503).
                    route_file.parent.mkdir(parents=True, exist_ok=True)
                    route_file.write_text('{"slot":"C"}', encoding="utf-8")
                    assert _req(gw.port, "GET", "/health")[0] == 503

                    # 3) Valid route A strips spoofed X-OpsGuardian-* headers and rejects 302 redirects.
                    write_route_pointer_atomic(route_file, route_a)
                    st, hdrs, body = _req(gw.port, "GET", "/health")
                    assert st == 200 and body == {"status": "ok"}
                    assert hdrs["X-OpsGuardian-Slot"] == "A"
                    assert hdrs["X-OpsGuardian-Route-Epoch"] == "1"
                    assert _req(gw.port, "GET", "/products")[0] == 502

                    # 4) Atomic route switch to B immediately serves slot B.
                    write_route_pointer_atomic(route_file, route_b)
                    st, hdrs, body = _req(
                        gw.port, "POST", "/quote", b'{"sku":"P100","quantity":2}'
                    )
                    assert st == 200 and body == {"sku": "P100", "quantity": 2, "total_cents": 2400}
                    assert hdrs["X-OpsGuardian-Slot"] == "B"
                    assert hdrs["X-OpsGuardian-Route-Epoch"] == "2"

                    # 5) Unsupported paths, query strings, methods, and oversized bodies denied.
                    assert _req(gw.port, "GET", "/admin")[0] == 404
                    assert _req(gw.port, "GET", "/health?next=http://evil")[0] == 404
                    assert _req(gw.port, "PUT", "/quote", b'{"sku":"P100","quantity":1}')[0] == 405
                    assert _req(gw.port, "POST", "/quote", b"x" * 5000)[0] == 422
    finally:
        spoof_srv.shutdown()
        spoof_srv.server_close()
        spoof_thread.join(timeout=2.0)


def test_verifier_14_assertions_digest_completeness_and_mid_suite_route_change(tmp_path):
    cfg = load_lab_config(REPO_ROOT / "lab" / "fixtures" / "config.json")
    rev = compute_revision_id(
        source_sha256=compute_source_sha256(REPO_ROOT / "lab" / "application"),
        config_sha256=compute_config_sha256(cfg),
        runtime_digest="sha256:" + "a" * 64,
    )
    route_file = tmp_path / "route" / "active_route.json"
    route_a = _route("A", 1, rev)
    route_b = _route("B", 2, rev)
    write_route_pointer_atomic(route_file, route_a)

    with CatalogServer(host="127.0.0.1", port=8001):
        with QuoteAppServer(cfg, host="127.0.0.1", port=0) as app_a:
            # Candidate verification against direct app_a.
            cand_out = run_suite(
                base_url=f"http://127.0.0.1:{app_a.port}",
                subject="candidate",
                stability_interval_s=0.05,
            )
            assert cand_out["passed"] is True
            assert [a["id"] for a in cand_out["assertions"]] == list(REQUIRED_ASSERTION_IDS)
            validate_verifier_output(
                json.dumps(cand_out).encode("utf-8"),
                expected_suite_sha256=compute_suite_sha256(),
                expected_subject="candidate",
            )

            # Active verification through gateway.
            with GatewayServer(
                bind_host="127.0.0.1",
                bind_port=0,
                route_file=route_file,
                slot_targets={"A": ("127.0.0.1", app_a.port), "B": ("127.0.0.1", app_a.port)},
            ) as gw:
                act_out = run_suite(
                    base_url=f"http://127.0.0.1:{gw.port}",
                    subject="active",
                    expected_route=route_a,
                    stability_interval_s=0.05,
                )
                assert act_out["passed"] is True
                validate_verifier_output(
                    json.dumps(act_out).encode("utf-8"),
                    expected_suite_sha256=compute_suite_sha256(),
                    expected_subject="active",
                    expected_route=route_a,
                )

                # S26 / S43: missing assertion, duplicate assertion, wrong suite digest, mid-suite route change.
                for mut in (
                    {"suite_sha256": "0" * 64},
                    {"assertions": act_out["assertions"][:-1]},
                    {"assertions": act_out["assertions"][:-1] + [act_out["assertions"][0]]},
                    {"stability_samples": 2},
                    {"observed_route_after": route_b.model_dump(mode="json")},
                ):
                    with pytest.raises(ValueError):
                        validate_verifier_output(
                            json.dumps(act_out | mut).encode("utf-8"),
                            expected_suite_sha256=compute_suite_sha256(),
                            expected_subject="active",
                            expected_route=route_a,
                        )

                # Bootstrap check persists cleanly under exclusive maintenance lock.
                rt_dir = tmp_path / "rt"
                _, bcheck = bootstrap_namespace(
                    runtime_dir=rt_dir,
                    runtime_digest="sha256:" + "a" * 64,
                    verifier_output=act_out,
                )
                assert bcheck is not None and bcheck.passed is True
                with exclusive_maintenance_lock(rt_dir / "maintenance.lock"):
                    with pytest.raises(RuntimeError):
                        with exclusive_maintenance_lock(rt_dir / "maintenance.lock"):
                            pass

                # S39: Failed fresh bootstrap stays STOPPED with no fake incident; existing DB retains state on restart.
                from opsguardian.store import StoreReader, connect_sqlite
                rt_fail = tmp_path / "rt_fail"
                failed_out = act_out | {"passed": False, "error_code": "VERIFY_FAILED"}
                _, fcheck = bootstrap_namespace(
                    runtime_dir=rt_fail,
                    runtime_digest="sha256:" + "a" * 64,
                    verifier_output=failed_out,
                )
                assert fcheck is not None and fcheck.passed is False
                conn = connect_sqlite(rt_fail / "opsguardian.db")
                try:
                    reader = StoreReader(conn)
                    assert reader.get_control_snapshot().state == "STOPPED"
                    assert reader.get_active_incident() is None
                finally:
                    conn.close()
                # Re-running bootstrap_namespace on existing DB preserves prior records without wiping.
                _, fcheck2 = bootstrap_namespace(
                    runtime_dir=rt_fail,
                    runtime_digest="sha256:" + "a" * 64,
                    verifier_output=act_out,
                )
                assert fcheck2 is not None and fcheck2.passed is True

                # Real run_suite fails if route changes mid-suite.
                def _flip_route():
                    import time
                    time.sleep(0.03)
                    write_route_pointer_atomic(route_file, route_b)

                t = threading.Thread(target=_flip_route, daemon=True)
                t.start()
                mid_out = run_suite(
                    base_url=f"http://127.0.0.1:{gw.port}",
                    subject="active",
                    expected_route=route_a,
                    stability_interval_s=0.05,
                )
                t.join(timeout=2.0)
                assert mid_out["passed"] is False
                assert mid_out["error_code"] == "ROUTE_CONFLICT"
