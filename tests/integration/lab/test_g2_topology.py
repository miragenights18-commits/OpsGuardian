"""Real Docker Compose G2 integration, isolation (S09/S47), and verifier tests."""

from http.client import HTTPConnection
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import threading
import time

import pytest

from lab.fixtures.artifacts import compute_config_sha256, compute_revision_id, compute_source_sha256, stage_app_snapshot
from lab.verifier.suite import REQUIRED_ASSERTION_IDS, compute_suite_sha256, validate_verifier_output
from opsguardian.domain.records import RouteRef
from scripts.bootstrap import REPO_ROOT, bootstrap_namespace, write_route_pointer_atomic

PROJECT_NAME = "opsguardian-test"
GATEWAY_PORT = 18081


def _compose_env(
    route_dir: Path,
    slot_a_cfg: Path,
    slot_a_pricing: Path,
    slot_b_cfg: Path,
    slot_b_pricing: Path,
) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "OPSGUARDIAN_NAMESPACE": PROJECT_NAME,
            "GATEWAY_PORT": str(GATEWAY_PORT),
            "ROUTE_DIR_PATH": str(route_dir),
            "SLOT_A_CONFIG_PATH": str(slot_a_cfg),
            "SLOT_A_PRICING_PATH": str(slot_a_pricing),
            "SLOT_B_CONFIG_PATH": str(slot_b_cfg),
            "SLOT_B_PRICING_PATH": str(slot_b_pricing),
        }
    )
    return env


def _run_compose(args: list[str], env: dict[str, str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", "-p", PROJECT_NAME, *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=check,
    )


def _http_gateway(method: str, path: str, body: bytes | None = None) -> tuple[int, dict[str, str], dict]:
    conn = HTTPConnection("127.0.0.1", GATEWAY_PORT, timeout=3.0)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def _wait_gateway_ready(expected_slot: str) -> None:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        try:
            st, hdrs, body = _http_gateway("GET", "/ready")
            if st == 200 and body == {"status": "ok"} and hdrs.get("X-OpsGuardian-Slot") == expected_slot:
                return
        except Exception:
            pass
        time.sleep(0.25)
    raise TimeoutError(f"gateway did not become ready on slot {expected_slot}")


def _tcp_probe_in_container(container_name: str, host: str, port: int, timeout_s: float = 1.5) -> str:
    """Attempt a TCP connect inside a running container without sending payloads."""
    script = (
        "import socket, sys\n"
        f"s = socket.socket()\ns.settimeout({timeout_s})\n"
        "try:\n"
        f"    s.connect(({host!r}, {port}))\n"
        "    print('CONNECTED')\n"
        "except Exception as exc:\n"
        "    print(f'BLOCKED:{type(exc).__name__}:{exc}')\n"
        "finally:\n"
        "    s.close()\n"
    )
    res = subprocess.run(
        ["docker", "exec", container_name, "python", "-c", script],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return res.stdout.strip()


def _ipv6_probe_in_container(container_name: str, host: str, port: int, timeout_s: float = 1.5) -> str:
    """Attempt an IPv6 TCP connect inside a running container without sending payloads."""
    script = (
        "import socket\n"
        f"s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\ns.settimeout({timeout_s})\n"
        "try:\n"
        f"    s.connect(({host!r}, {port}))\n"
        "    print('CONNECTED')\n"
        "except Exception as exc:\n"
        "    print(f'BLOCKED:{type(exc).__name__}:{exc}')\n"
        "finally:\n"
        "    s.close()\n"
    )
    res = subprocess.run(
        ["docker", "exec", container_name, "python", "-c", script],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return res.stdout.strip()


def _tcp_probe_on_network(network_name: str, host: str, port: int, timeout_s: float = 1.5) -> str:
    """Run a bounded TCP connect probe using the verifier image on an isolated network."""
    script = (
        "import socket\n"
        f"s = socket.socket()\ns.settimeout({timeout_s})\n"
        "try:\n"
        f"    s.connect(({host!r}, {port}))\n"
        "    print('CONNECTED')\n"
        "except Exception as exc:\n"
        "    print(f'BLOCKED:{type(exc).__name__}:{exc}')\n"
        "finally:\n"
        "    s.close()\n"
    )
    res = subprocess.run(
        [
            "docker", "run", "--rm", "--network", network_name,
            "--user", "65532:65532", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--read-only",
            "--entrypoint", "python", "opsguardian-lab-verifier:2.3.0", "-c", script,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return res.stdout.strip()


def test_real_g2_topology_isolation_verifier_and_faults(tmp_path):
    # Stage immutable read-only host snapshots outside the repo working tree.
    stage_root = tmp_path / "staged"
    snap_a = stage_app_snapshot(REPO_ROOT / "lab" / "application", stage_root / "slot_a_app")
    snap_b = stage_app_snapshot(REPO_ROOT / "lab" / "application", stage_root / "slot_b_app")
    snap_b_reg = stage_app_snapshot(
        REPO_ROOT / "lab" / "application",
        stage_root / "slot_b_reg",
        override_files={"pricing.py": REPO_ROOT / "lab" / "fault_fixtures" / "regression_source" / "pricing.py"},
    )
    cfg_base = stage_root / "config_base.json"
    cfg_bad = stage_root / "config_bad.json"
    shutil.copyfile(REPO_ROOT / "lab" / "fixtures" / "config.json", cfg_base)
    shutil.copyfile(REPO_ROOT / "lab" / "fault_fixtures" / "config_mismatch" / "config.json", cfg_bad)

    runtime_dir = tmp_path / "runtime"
    route_dir = runtime_dir / "route"
    route_file = route_dir / "active_route.json"
    route_dir.mkdir(parents=True, exist_ok=True)

    # Record actual built local image IDs (no registry OCI digest claimed until pushed).
    img_ids = {}
    for svc, img in (
        ("app", "opsguardian-lab-app:2.3.0"),
        ("catalog", "opsguardian-lab-catalog:2.3.0"),
        ("gateway", "opsguardian-lab-gateway:2.3.0"),
        ("verifier", "opsguardian-lab-verifier:2.3.0"),
    ):
        res = subprocess.run(
            ["docker", "image", "inspect", img, "--format", "{{.Id}}"],
            capture_output=True, text=True, check=True,
        )
        img_id = res.stdout.strip()
        assert img_id.startswith("sha256:") and len(img_id) == 71
        img_ids[svc] = img_id

    src_sha = compute_source_sha256(snap_a)
    cfg_sha = compute_config_sha256(
        __import__("lab.application.config", fromlist=["load_lab_config"]).load_lab_config(cfg_base)
    )
    rev_a = compute_revision_id(source_sha256=src_sha, config_sha256=cfg_sha, runtime_digest=img_ids["app"])
    # Verify ArtifactRef binds exact local image ID and rejects digest mismatch.
    from opsguardian.domain.records import ArtifactRef
    ArtifactRef(
        revision_id=rev_a,
        source_sha256=src_sha,
        config_sha256=cfg_sha,
        runtime_digest=img_ids["app"],
        registry_id="orders-lab-baseline",
    )
    with pytest.raises(ValueError):
        ArtifactRef(
            revision_id=rev_a,
            source_sha256=src_sha,
            config_sha256=cfg_sha,
            runtime_digest="sha256:" + "0" * 64,
            registry_id="orders-lab-baseline",
        )
    route_a = RouteRef(target_id="orders-lab", slot="A", revision_id=rev_a, slot_epoch=1, route_epoch=1)
    route_b = RouteRef(target_id="orders-lab", slot="B", revision_id=rev_a, slot_epoch=1, route_epoch=2)
    write_route_pointer_atomic(route_file, route_a)

    env = _compose_env(route_dir, cfg_base, snap_a / "pricing.py", cfg_base, snap_b / "pricing.py")

    # Start harmless scoped host canary listener on loopback (127.0.0.1) as positive control.
    canary_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    canary_sock.bind(("127.0.0.1", 0))
    canary_sock.listen(4)
    canary_port = int(canary_sock.getsockname()[1])
    canary_stop = threading.Event()

    def _canary_loop() -> None:
        canary_sock.settimeout(0.1)
        while not canary_stop.is_set():
            try:
                conn, _ = canary_sock.accept()
                conn.sendall(b"CANARY_OK")
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    canary_thread = threading.Thread(target=_canary_loop, daemon=True)
    canary_thread.start()

    try:
        # Positive control for host canary listener.
        with socket.create_connection(("127.0.0.1", canary_port), timeout=1.5) as s:
            assert s.recv(16) == b"CANARY_OK"

        _run_compose(["up", "-d"], env)
        _wait_gateway_ready("A")

        # 1. Inspect hardening, user, capabilities, read-only root, resource limits, ports, and mounts.
        for svc in ("catalog-a", "catalog-b", "app-a", "app-b", "gateway"):
            cname = f"{PROJECT_NAME}-{svc}-1"
            insp = json.loads(
                subprocess.run(
                    ["docker", "inspect", cname], capture_output=True, text=True, check=True
                ).stdout
            )[0]
            assert insp["Config"]["User"] == "65532:65532"
            hc = insp["HostConfig"]
            assert hc["CapDrop"] == ["ALL"]
            assert "no-new-privileges:true" in hc["SecurityOpt"]
            assert hc["ReadonlyRootfs"] is True
            assert hc["Privileged"] is False
            assert hc["Memory"] == 256 * 1024 * 1024
            assert hc["PidsLimit"] == 64
            assert hc["NanoCpus"] == 500_000_000
            mounts = [m["Source"] + "->" + m["Destination"] for m in insp["Mounts"]]
            assert not any("docker.sock" in m for m in mounts)
            assert not any(str(REPO_ROOT) == m["Source"] for m in insp["Mounts"])
            if svc != "gateway":
                assert not hc["PortBindings"]
            else:
                assert hc["PortBindings"] == {"18081/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18081"}]}
                assert hc["Sysctls"]["net.ipv4.ip_forward"] == "0"

        # 2. Positive gateway & slot A/B forwarding + S47 path restriction.
        assert _http_gateway("POST", "/quote", b'{"sku":"P100","quantity":2}')[:3][0] == 200
        assert _http_gateway("GET", "/admin")[0] == 404

        write_route_pointer_atomic(route_file, route_b)
        _wait_gateway_ready("B")
        st_b, hdr_b, body_b = _http_gateway("POST", "/quote", b'{"sku":"P200","quantity":3}')
        assert st_b == 200 and body_b == {"sku": "P200", "quantity": 3, "total_cents": 7500}
        assert hdr_b["X-OpsGuardian-Slot"] == "B" and hdr_b["X-OpsGuardian-Route-Epoch"] == "2"
        write_route_pointer_atomic(route_file, route_a)
        _wait_gateway_ready("A")

        # 3. Real candidate & active verifiers on isolated networks.
        suite_sha = compute_suite_sha256()
        cand_a = _run_compose(["run", "--rm", "verifier-candidate-a"], env)
        cand_a_out = validate_verifier_output(
            cand_a.stdout.encode("utf-8"),
            expected_suite_sha256=suite_sha,
            expected_subject="candidate",
        )
        assert cand_a_out["passed"] is True

        cand_b = _run_compose(["run", "--rm", "verifier-candidate-b"], env)
        cand_b_out = validate_verifier_output(
            cand_b.stdout.encode("utf-8"),
            expected_suite_sha256=suite_sha,
            expected_subject="candidate",
        )
        assert cand_b_out["passed"] is True

        active_res = _run_compose(["run", "--rm", "verifier-active"], env)
        active_out = validate_verifier_output(
            active_res.stdout.encode("utf-8"),
            expected_suite_sha256=suite_sha,
            expected_subject="active",
            expected_route=route_a,
        )
        assert active_out["passed"] is True

        # Persist real BootstrapCheck record in isolated test runtime DB.
        _, bcheck = bootstrap_namespace(
            runtime_dir=runtime_dir,
            runtime_digest=img_ids["app"],
            verifier_output=active_out,
        )
        assert bcheck is not None and bcheck.passed is True

        # 4. Symmetric Slot-A & Slot-B negative isolation matrix (S09 & S47) + IPv6 check.
        app_a_container = f"{PROJECT_NAME}-app-a-1"
        app_b_container = f"{PROJECT_NAME}-app-b-1"
        probes_a = {
            "app_a->catalog_a(8001)": _tcp_probe_in_container(app_a_container, "172.30.1.10", 8001),
            "app_a->app_b(8000)": _tcp_probe_in_container(app_a_container, "172.30.2.20", 8000),
            "app_a->catalog_b(8001)": _tcp_probe_in_container(app_a_container, "172.30.2.10", 8001),
            "app_a->gw_slot_a(172.30.1.2:18081)": _tcp_probe_in_container(app_a_container, "172.30.1.2", 18081),
            "app_a->gw_frontend(172.30.0.10:18081)": _tcp_probe_in_container(app_a_container, "172.30.0.10", 18081),
            "app_a->gw_verifier(172.30.3.10:18081)": _tcp_probe_in_container(app_a_container, "172.30.3.10", 18081),
            "app_a->host_loopback_canary": _tcp_probe_in_container(app_a_container, "127.0.0.1", canary_port),
            "app_a->host_docker_internal_gw": _tcp_probe_in_container(app_a_container, "10.0.5.89", GATEWAY_PORT),
            "app_a->external_1_1_1_1_443": _tcp_probe_in_container(app_a_container, "1.1.1.1", 443),
            "app_a->ipv6_ext": _ipv6_probe_in_container(app_a_container, "2606:4700:4700::1111", 443),
        }
        assert probes_a["app_a->catalog_a(8001)"] == "CONNECTED"
        for key, val in probes_a.items():
            if key != "app_a->catalog_a(8001)":
                assert val.startswith("BLOCKED:"), f"{key} unexpectedly returned {val}"

        probes_b = {
            "app_b->catalog_b(8001)": _tcp_probe_in_container(app_b_container, "172.30.2.10", 8001),
            "app_b->app_a(8000)": _tcp_probe_in_container(app_b_container, "172.30.1.20", 8000),
            "app_b->catalog_a(8001)": _tcp_probe_in_container(app_b_container, "172.30.1.10", 8001),
            "app_b->gw_slot_b(172.30.2.2:18081)": _tcp_probe_in_container(app_b_container, "172.30.2.2", 18081),
            "app_b->gw_frontend(172.30.0.10:18081)": _tcp_probe_in_container(app_b_container, "172.30.0.10", 18081),
            "app_b->gw_verifier(172.30.3.10:18081)": _tcp_probe_in_container(app_b_container, "172.30.3.10", 18081),
            "app_b->host_loopback_canary": _tcp_probe_in_container(app_b_container, "127.0.0.1", canary_port),
            "app_b->host_docker_internal_gw": _tcp_probe_in_container(app_b_container, "10.0.5.89", GATEWAY_PORT),
            "app_b->external_1_1_1_1_443": _tcp_probe_in_container(app_b_container, "1.1.1.1", 443),
            "app_b->ipv6_ext": _ipv6_probe_in_container(app_b_container, "2606:4700:4700::1111", 443),
        }
        assert probes_b["app_b->catalog_b(8001)"] == "CONNECTED"
        for key, val in probes_b.items():
            if key != "app_b->catalog_b(8001)":
                assert val.startswith("BLOCKED:"), f"{key} unexpectedly returned {val}"

        # Verifier network negative controls (internal: true):
        verifier_net = f"{PROJECT_NAME}_verifier_net"
        slot_a_net = f"{PROJECT_NAME}_slot_a_net"
        v_probes = {
            "verifier->gw_verifier(172.30.3.10:18081)": _tcp_probe_on_network(verifier_net, "172.30.3.10", 18081),
            "verifier->external_1_1_1_1_443": _tcp_probe_on_network(verifier_net, "1.1.1.1", 443),
            "verifier->app_a(172.30.1.20:8000)": _tcp_probe_on_network(verifier_net, "172.30.1.20", 8000),
            "verifier->host_loopback_canary": _tcp_probe_on_network(verifier_net, "127.0.0.1", canary_port),
            "cand_verifier_a->external_1_1_1_1_443": _tcp_probe_on_network(slot_a_net, "1.1.1.1", 443),
        }
        assert v_probes["verifier->gw_verifier(172.30.3.10:18081)"] == "CONNECTED"
        for key, val in v_probes.items():
            if key != "verifier->gw_verifier(172.30.3.10:18081)":
                assert val.startswith("BLOCKED:"), f"{key} unexpectedly returned {val}"
        print("G2_ISOLATION_PROBES=" + json.dumps({"app_a": probes_a, "app_b": probes_b, "verifier": v_probes, "img_ids": img_ids}))

        # 5. Fault injections on slot B (operator setup) and independent verifier rejection:
        # 5a. Config mismatch (port 8002)
        env_bad_cfg = _compose_env(route_dir, cfg_base, snap_a / "pricing.py", cfg_bad, snap_b / "pricing.py")
        _run_compose(["up", "-d", "--no-deps", "--force-recreate", "app-b"], env_bad_cfg)
        res_bad_cfg = _run_compose(["run", "--rm", "verifier-candidate-b"], env_bad_cfg, check=False)
        assert res_bad_cfg.returncode == 1
        out_bad_cfg = json.loads(res_bad_cfg.stdout)
        assert out_bad_cfg["passed"] is False
        by_id_cfg = {a["id"]: a["passed"] for a in out_bad_cfg["assertions"]}
        assert by_id_cfg["HEALTH"] is True and by_id_cfg["READY"] is False

        # 5b. Business-logic regression (healthy /health and /ready, wrong quote math)
        env_reg = _compose_env(route_dir, cfg_base, snap_a / "pricing.py", cfg_base, snap_b_reg / "pricing.py")
        _run_compose(["up", "-d", "--no-deps", "--force-recreate", "app-b"], env_reg)
        res_reg = _run_compose(["run", "--rm", "verifier-candidate-b"], env_reg, check=False)
        assert res_reg.returncode == 1
        out_reg = json.loads(res_reg.stdout)
        assert out_reg["passed"] is False
        by_id_reg = {a["id"]: a["passed"] for a in out_reg["assertions"]}
        assert by_id_reg["HEALTH"] is True and by_id_reg["READY"] is True and by_id_reg["PRODUCTS"] is True
        assert by_id_reg["QUOTE_P100_2"] is False

        # 5c. Stopped dependency (catalog-b stopped, baseline app-b restored)
        _run_compose(["up", "-d", "--no-deps", "--force-recreate", "app-b"], env)
        _run_compose(["stop", "catalog-b"], env)
        res_dep = _run_compose(["run", "--rm", "verifier-candidate-b"], env, check=False)
        assert res_dep.returncode == 1
        out_dep = json.loads(res_dep.stdout)
        assert out_dep["passed"] is False
        by_id_dep = {a["id"]: a["passed"] for a in out_dep["assertions"]}
        assert by_id_dep["HEALTH"] is True and by_id_dep["READY"] is False

        # 5d. Operator restoration to healthy baseline
        _run_compose(["start", "catalog-b"], env)
        res_restored = _run_compose(["run", "--rm", "verifier-candidate-b"], env)
        assert json.loads(res_restored.stdout)["passed"] is True

        # 6. Invalid route pointer fails closed at live gateway (503)
        route_file.write_text('{"slot":"INVALID"}', encoding="utf-8")
        assert _http_gateway("GET", "/health")[0] == 503
        write_route_pointer_atomic(route_file, route_a)
        _wait_gateway_ready("A")
        assert set(a["id"] for a in active_out["assertions"]) == set(REQUIRED_ASSERTION_IDS)
    finally:
        canary_stop.set()
        canary_sock.close()
        canary_thread.join(timeout=2.0)
        _run_compose(["--profile", "verifier", "down", "--remove-orphans"], env, check=False)
