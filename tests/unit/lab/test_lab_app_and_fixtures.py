"""Unit and local HTTP integration tests for A02a lab application and fault fixtures."""

from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import pytest

from lab.application.config import LabConfig, load_lab_config
from lab.application.server import QuoteAppServer
from lab.dependency.server import CatalogServer
from lab.fixtures.artifacts import (
    compute_config_sha256,
    compute_revision_id,
    compute_source_sha256,
    load_and_hash_config,
    stage_app_snapshot,
)
from opsguardian.domain.records import ArtifactRef

REPO_ROOT = Path(__file__).resolve().parents[3]
LAB_APP_DIR = REPO_ROOT / "lab" / "application"
BASELINE_CONFIG_PATH = REPO_ROOT / "lab" / "fixtures" / "config.json"
MISMATCH_CONFIG_PATH = REPO_ROOT / "lab" / "fault_fixtures" / "config_mismatch" / "config.json"
REGRESSION_PRICING_PATH = REPO_ROOT / "lab" / "fault_fixtures" / "regression_source" / "pricing.py"
STOPPED_DEP_SCENARIO_PATH = REPO_ROOT / "lab" / "fault_fixtures" / "stopped_dependency.json"


def _http_request(
    port: int, method: str, path: str, body: bytes | None = None
) -> tuple[int, dict[str, object]]:
    conn = HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_baseline_catalog_and_quote_app_contract():
    cfg = load_lab_config(BASELINE_CONFIG_PATH)
    assert cfg.catalog_port == 8001 and cfg.request_timeout_ms == 1000

    with CatalogServer(host="127.0.0.1", port=cfg.catalog_port):
        with QuoteAppServer(cfg, host="127.0.0.1", port=0) as app:
            status, body = _http_request(app.port, "GET", "/health")
            assert status == 200 and body == {"status": "ok"}

            status, body = _http_request(app.port, "GET", "/ready")
            assert status == 200 and body == {"status": "ok"}

            status, body = _http_request(app.port, "GET", "/products")
            assert status == 200 and body == {
                "products": [
                    {"sku": "P100", "unit_price_cents": 1200},
                    {"sku": "P200", "unit_price_cents": 2500},
                ]
            }

            # Exact quote math and boundary quantities 1..10.
            for sku, qty, expected_total in (
                ("P100", 1, 1200),
                ("P100", 2, 2400),
                ("P100", 10, 12000),
                ("P200", 1, 2500),
                ("P200", 3, 7500),
                ("P200", 10, 25000),
            ):
                status, body = _http_request(
                    app.port, "POST", "/quote", json.dumps({"sku": sku, "quantity": qty}).encode()
                )
                assert status == 200
                assert body == {"sku": sku, "quantity": qty, "total_cents": expected_total}

            # Unknown SKU -> 404.
            for bad_sku in ("P999", "../etc/passwd"):
                status, body = _http_request(
                    app.port,
                    "POST",
                    "/quote",
                    json.dumps({"sku": bad_sku, "quantity": 1}).encode(),
                )
                assert status == 404 and isinstance(body.get("error"), str)

            # Strict integer validation, range 1..10, closed fields, duplicate keys -> 422.
            for raw_payload in (
                b'{"sku":"P100","quantity":0}',
                b'{"sku":"P100","quantity":11}',
                b'{"sku":"P100","quantity":true}',
                b'{"sku":"P100","quantity":false}',
                b'{"sku":"P100","quantity":2.0}',
                b'{"sku":"P100","quantity":"2"}',
                b'{"sku":"P100","quantity":null}',
                b'{"sku":"P100","quantity":NaN}',
                b'{"sku":"P100","quantity":Infinity}',
                b'{"sku":"P100"}',
                b'{"sku":"P100","quantity":2,"extra":1}',
                b'{"sku":"P100","quantity":2,"quantity":3}',
                b'{"sku":"","quantity":2}',
                b"{bad json",
                b"\xff\xfe",
                b'{"sku":"' + b"A" * 4100 + b'","quantity":1}',
            ):
                status, body = _http_request(app.port, "POST", "/quote", raw_payload)
                assert status == 422 and isinstance(body.get("error"), str)

            # Unsupported paths and missing/empty bodies fail safely with bounded JSON.
            assert _http_request(app.port, "GET", "/nonexistent")[0] == 404
            assert _http_request(app.port, "POST", "/health", b"{}")[0] == 404
            assert _http_request(app.port, "POST", "/quote", b"")[0] == 422


def test_catalog_dependency_direct_endpoints_and_config_loader(tmp_path):
    with CatalogServer(host="127.0.0.1", port=0) as cat:
        assert _http_request(cat.port, "GET", "/health") == (200, {"status": "ok"})
        assert _http_request(cat.port, "GET", "/products") == (
            200,
            {"products": [{"sku": "P100", "unit_price_cents": 1200}, {"sku": "P200", "unit_price_cents": 2500}]},
        )
        assert _http_request(cat.port, "GET", "/products/P100") == (200, {"sku": "P100", "unit_price_cents": 1200})
        assert _http_request(cat.port, "GET", "/products/P200") == (200, {"sku": "P200", "unit_price_cents": 2500})
        assert _http_request(cat.port, "GET", "/products/P999")[0] == 404
        assert _http_request(cat.port, "GET", "/products/P100/extra")[0] == 404
        assert _http_request(cat.port, "GET", "/unknown")[0] == 404

    for bad_json in (
        b'{"catalog_port":8001,"request_timeout_ms":1000,"extra":1}',
        b'{"catalog_port":8001,"catalog_port":8002,"request_timeout_ms":1000}',
        b'{"catalog_port":8003,"request_timeout_ms":1000}',
    ):
        p = tmp_path / "bad_cfg.json"
        p.write_bytes(bad_json)
        with pytest.raises(ValueError):
            load_lab_config(p)


def test_stopped_dependency_and_config_port_mismatch_symptoms():
    scenario = json.loads(STOPPED_DEP_SCENARIO_PATH.read_text(encoding="utf-8"))
    assert scenario["scenario"] == "dependency" and scenario["dependency_running"] is False

    baseline_cfg = load_lab_config(BASELINE_CONFIG_PATH)
    # 1) Stopped dependency on port 8001: /health 200, /ready /products /quote 503.
    with QuoteAppServer(baseline_cfg, host="127.0.0.1", port=0) as app:
        assert _http_request(app.port, "GET", "/health")[0] == 200
        status, body = _http_request(app.port, "GET", "/ready")
        assert status == 503 and body == {"status": "unavailable"}
        assert _http_request(app.port, "GET", "/products")[0] == 503
        assert (
            _http_request(app.port, "POST", "/quote", b'{"sku":"P100","quantity":2}')[0] == 503
        )

    # 2) Config mismatch (dependency on 8001, app configured for 8002): real 503 on /ready and /quote.
    mismatch_cfg = load_lab_config(MISMATCH_CONFIG_PATH)
    assert mismatch_cfg.catalog_port == 8002
    with CatalogServer(host="127.0.0.1", port=8001):
        with QuoteAppServer(mismatch_cfg, host="127.0.0.1", port=0) as app_bad:
            assert _http_request(app_bad.port, "GET", "/health") == (200, {"status": "ok"})
            assert _http_request(app_bad.port, "GET", "/ready") == (503, {"status": "unavailable"})
            assert (
                _http_request(app_bad.port, "POST", "/quote", b'{"sku":"P100","quantity":2}')[0]
                == 503
            )


def test_business_logic_regression_snapshot_healthy_process_wrong_quote(tmp_path):
    staged_pkg = stage_app_snapshot(
        LAB_APP_DIR,
        tmp_path / "staged_app",
        override_files={"pricing.py": REGRESSION_PRICING_PATH},
    )
    app_port = _free_loopback_port()
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL")}
    env["PYTHONPATH"] = str(tmp_path)

    with CatalogServer(host="127.0.0.1", port=8001):
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "staged_app.server",
                "--host",
                "127.0.0.1",
                "--port",
                str(app_port),
                "--config",
                str(BASELINE_CONFIG_PATH),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f"staged app exited early: {proc.stderr.read().decode()}")
                try:
                    status, body = _http_request(app_port, "GET", "/health")
                    if status == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise TimeoutError("staged regression app failed to start within 5s")

            assert (status, body) == (200, {"status": "ok"})
            assert _http_request(app_port, "GET", "/ready") == (200, {"status": "ok"})
            assert _http_request(app_port, "GET", "/products")[0] == 200

            q_status, q_body = _http_request(
                app_port, "POST", "/quote", b'{"sku":"P100","quantity":2}'
            )
            assert q_status == 200
            assert q_body["total_cents"] != 2400

            q1_status, q1_body = _http_request(
                app_port, "POST", "/quote", b'{"sku":"P100","quantity":1}'
            )
            assert q1_status == 200
            assert q1_body["total_cents"] != 1200
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
    assert staged_pkg.is_dir()


def test_config_bounds_artifact_digests_and_no_fault_hints(tmp_path):
    # Strict config bounds & host allowlist.
    for kwargs in (
        {"catalog_port": 8003, "request_timeout_ms": 1000},
        {"catalog_port": True, "request_timeout_ms": 1000},
        {"catalog_port": "8001", "request_timeout_ms": 1000},
        {"catalog_port": 8001, "request_timeout_ms": 199},
        {"catalog_port": 8001, "request_timeout_ms": 3001},
        {"catalog_port": 8001, "request_timeout_ms": True},
        {"catalog_port": 8001, "request_timeout_ms": 1000, "catalog_host": "evil.invalid"},
    ):
        with pytest.raises(ValueError):
            LabConfig(**kwargs)  # type: ignore[arg-type]

    base_cfg, base_cfg_sha = load_and_hash_config(BASELINE_CONFIG_PATH)
    bad_cfg, bad_cfg_sha = load_and_hash_config(MISMATCH_CONFIG_PATH)
    assert base_cfg != bad_cfg and base_cfg_sha != bad_cfg_sha

    base_snap = stage_app_snapshot(LAB_APP_DIR, tmp_path / "base_snap")
    reg_snap = stage_app_snapshot(
        LAB_APP_DIR, tmp_path / "reg_snap", override_files={"pricing.py": REGRESSION_PRICING_PATH}
    )
    base_src_sha = compute_source_sha256(base_snap)
    reg_src_sha = compute_source_sha256(reg_snap)
    assert base_src_sha != reg_src_sha

    # Symlink and unexpected file rejection.
    bad_snap = stage_app_snapshot(LAB_APP_DIR, tmp_path / "bad_snap")
    (bad_snap / "unexpected.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        compute_source_sha256(bad_snap)

    sym_snap = stage_app_snapshot(LAB_APP_DIR, tmp_path / "sym_snap")
    (sym_snap / "pricing.py").unlink()
    (sym_snap / "pricing.py").symlink_to(REGRESSION_PRICING_PATH)
    with pytest.raises(ValueError):
        compute_source_sha256(sym_snap)

    # Refuses missing/placeholder runtime digest; matches domain ArtifactRef when given real digest.
    for fake_digest in ("", "latest", "sha256:short"):
        with pytest.raises(ValueError):
            compute_revision_id(
                source_sha256=base_src_sha, config_sha256=base_cfg_sha, runtime_digest=fake_digest
            )
    real_digest_example = "sha256:" + "a" * 64
    rev = compute_revision_id(
        source_sha256=base_src_sha, config_sha256=base_cfg_sha, runtime_digest=real_digest_example
    )
    ref = ArtifactRef(
        revision_id=rev,
        source_sha256=base_src_sha,
        config_sha256=base_cfg_sha,
        runtime_digest=real_digest_example,
        registry_id="orders-lab-baseline",
    )
    assert ref.revision_id == rev

    # Runtime lab app and dependency contain no fault labels or controller/model imports.
    for src in list(LAB_APP_DIR.glob("*.py")) + list((REPO_ROOT / "lab" / "dependency").glob("*.py")):
        text = src.read_text(encoding="utf-8")
        for forbidden in ("config_mismatch", "regression_source", "stopped_dependency", "opsguardian.agent", "opsguardian.store"):
            assert forbidden not in text


def test_bounded_dependency_timeout_returns_503():
    # Minimal silent TCP listener on 8002 to verify request_timeout_ms=200 bounds /ready and /quote.
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 8002))
    srv.listen(4)
    stop_ev = threading.Event()
    conns: list[socket.socket] = []

    def accept_loop() -> None:
        srv.settimeout(0.1)
        while not stop_ev.is_set():
            try:
                c, _ = srv.accept()
                conns.append(c)
            except TimeoutError:
                continue
            except OSError:
                break

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    try:
        cfg = LabConfig(catalog_port=8002, request_timeout_ms=200)
        with QuoteAppServer(cfg, host="127.0.0.1", port=0) as app:
            started = time.monotonic()
            status, body = _http_request(app.port, "GET", "/ready")
            elapsed = time.monotonic() - started
            assert status == 503 and body == {"status": "unavailable"}
            assert elapsed < 1.5
            q_status, _ = _http_request(
                app.port, "POST", "/quote", b'{"sku":"P100","quantity":1}'
            )
            assert q_status == 503
    finally:
        stop_ev.set()
        for c in conns:
            c.close()
        srv.close()
        t.join(timeout=2.0)
