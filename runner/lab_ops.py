"""Bounded fixed-scope Docker Compose and gateway HTTP operations for the broker (A03b)."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time
from typing import Any, Literal, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from lab.application.config import LabConfig, load_lab_config
from lab.fixtures.artifacts import (
    EXPECTED_APP_FILES,
    compute_config_sha256,
    compute_revision_id,
    compute_source_sha256,
    stage_app_snapshot,
)
from opsguardian.domain.records import ArtifactRef, RouteRef
from opsguardian.domain.wire import Slot
from scripts.bootstrap import write_route_pointer_atomic

from runner.config import BrokerConfig, ensure_safe_subpath, write_bytes_atomic

_ALLOWED_SERVICES = frozenset({"catalog-a", "catalog-b", "app-a", "app-b", "gateway"})
_MIN_ENV_KEYS = ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = build_opener(ProxyHandler({}), _NoRedirect)


@dataclass(frozen=True)
class ContainerSnapshot:
    """Observed Docker container identity and runtime state."""

    service: str
    container_id: str | None
    running: bool
    status: str
    started_at: str | None
    image_id: str | None
    exit_code: int | None


@dataclass(frozen=True)
class GatewayProbe:
    """Bounded loopback gateway probe and observed route headers."""

    reachable: bool
    health_ok: bool
    ready_ok: bool
    functional_ok: bool
    route: RouteRef | None
    summary: str


class LabOperations(Protocol):
    """Typed boundary for lab container, artifact, route pointer, and verifier ops."""

    def inspect_container(self, service: str) -> ContainerSnapshot: ...
    def recreate_service(self, service: str, *, wait_running: bool = True) -> ContainerSnapshot: ...
    def stop_service(self, service: str) -> ContainerSnapshot: ...
    def read_logs(self, service: str, *, lines: int) -> str: ...
    def stage_slot(
        self,
        slot: Slot,
        *,
        config_obj: LabConfig,
        pricing_src: Path | None = None,
        registry_id: str = "orders-lab-baseline",
    ) -> ArtifactRef: ...
    def verify_slot_artifact(self, slot: Slot, artifact: ArtifactRef) -> bool: ...
    def read_slot_config(self, slot: Slot) -> LabConfig: ...
    def read_slot_file(self, slot: Slot, kind: Literal["business", "config"]) -> str: ...
    def read_route_file(self) -> RouteRef | None: ...
    def write_route_file(self, route: RouteRef) -> None: ...
    def probe_gateway(self) -> GatewayProbe: ...
    def run_verifier(
        self,
        *,
        subject: Literal["candidate", "active"],
        slot: Slot | None = None,
        expected_route: RouteRef | None = None,
    ) -> tuple[int, str, bool]: ...


def _minimal_compose_env(config: BrokerConfig) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _MIN_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env.update(
        {
            "OPSGUARDIAN_NAMESPACE": config.namespace,
            "OPSGUARDIAN_NET_PREFIX": config.net_prefix,
            "GATEWAY_PORT": str(config.gateway_port),
            "ROUTE_DIR_PATH": str(config.route_dir),
            "SLOT_A_CONFIG_PATH": str(config.slot_config_path("A")),
            "SLOT_A_PRICING_PATH": str(config.slot_pricing_path("A")),
            "SLOT_B_CONFIG_PATH": str(config.slot_config_path("B")),
            "SLOT_B_PRICING_PATH": str(config.slot_pricing_path("B")),
        }
    )
    return env


def _run_bounded(
    argv: list[str], *, env: dict[str, str], timeout_s: float
) -> tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        shell=False,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        return proc.returncode or 0, stdout, stderr, False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate()
        return -1, stdout or "", stderr or "command timed out", True


def _route_from_headers(headers: Any) -> RouteRef | None:
    vals = (
        headers.get("X-OpsGuardian-Target"),
        headers.get("X-OpsGuardian-Slot"),
        headers.get("X-OpsGuardian-Revision"),
        headers.get("X-OpsGuardian-Slot-Epoch"),
        headers.get("X-OpsGuardian-Route-Epoch"),
    )
    if not all(vals):
        return None
    try:
        return RouteRef(
            target_id=vals[0],
            slot=vals[1],
            revision_id=vals[2],
            slot_epoch=int(vals[3]),
            route_epoch=int(vals[4]),
        )
    except Exception:
        return None


class LabDockerOps:
    """Real Compose-backed lab operations constrained to fixed namespace resources."""

    def __init__(self, config: BrokerConfig) -> None:
        self.config = config
        self._compose_base = [
            "docker",
            "compose",
            "-p",
            config.namespace,
            "-f",
            str(config.compose_file),
        ]

    def _docker_env(self) -> dict[str, str]:
        return _minimal_compose_env(self.config)

    def _validate_service(self, service: str) -> str:
        if service not in _ALLOWED_SERVICES:
            raise ValueError(f"disallowed compose service: {service}")
        return service

    def inspect_container(self, service: str) -> ContainerSnapshot:
        svc = self._validate_service(service)
        env = self._docker_env()
        rc, out, _, _ = _run_bounded(
            self._compose_base + ["ps", "-a", "-q", svc],
            env=env,
            timeout_s=min(10.0, self.config.docker_timeout_s),
        )
        container_id = out.strip().splitlines()[0].strip() if rc == 0 and out.strip() else None
        if not container_id:
            return ContainerSnapshot(
                service=svc,
                container_id=None,
                running=False,
                status="missing",
                started_at=None,
                image_id=None,
                exit_code=None,
            )
        rc2, out2, _, _ = _run_bounded(
            ["docker", "inspect", container_id],
            env=env,
            timeout_s=min(10.0, self.config.docker_timeout_s),
        )
        if rc2 != 0 or not out2.strip():
            return ContainerSnapshot(
                service=svc,
                container_id=container_id,
                running=False,
                status="inspect_failed",
                started_at=None,
                image_id=None,
                exit_code=None,
            )
        info = json.loads(out2)[0]
        state = info.get("State", {})
        return ContainerSnapshot(
            service=svc,
            container_id=info.get("Id", container_id),
            running=bool(state.get("Running")),
            status=str(state.get("Status", "unknown")),
            started_at=state.get("StartedAt"),
            image_id=info.get("Image"),
            exit_code=state.get("ExitCode"),
        )

    def recreate_service(self, service: str, *, wait_running: bool = True) -> ContainerSnapshot:
        svc = self._validate_service(service)
        rc, _, err, timed_out = _run_bounded(
            self._compose_base + ["up", "-d", "--no-deps", "--force-recreate", svc],
            env=self._docker_env(),
            timeout_s=self.config.docker_timeout_s,
        )
        if timed_out or rc != 0:
            raise RuntimeError(f"compose recreate failed for {svc} (rc={rc}): {err.strip()}")
        if not wait_running:
            return self.inspect_container(svc)
        deadline = time.monotonic() + min(12.0, self.config.docker_timeout_s)
        while time.monotonic() < deadline:
            snap = self.inspect_container(svc)
            if snap.running:
                time.sleep(0.35)
                snap2 = self.inspect_container(svc)
                if snap2.running:
                    return snap2
            time.sleep(0.2)
        raise RuntimeError(f"service {svc} did not stabilize in running state")

    def stop_service(self, service: str) -> ContainerSnapshot:
        svc = self._validate_service(service)
        rc, _, err, timed_out = _run_bounded(
            self._compose_base + ["stop", "-t", "2", svc],
            env=self._docker_env(),
            timeout_s=self.config.docker_timeout_s,
        )
        if timed_out or rc != 0:
            raise RuntimeError(f"compose stop failed for {svc} (rc={rc}): {err.strip()}")
        return self.inspect_container(svc)

    def read_logs(self, service: str, *, lines: int) -> str:
        svc = self._validate_service(service)
        if not 1 <= lines <= 100:
            raise ValueError("lines must be in 1..100")
        rc, out, err, timed_out = _run_bounded(
            self._compose_base + ["logs", "--no-color", "--tail", str(lines), svc],
            env=self._docker_env(),
            timeout_s=min(10.0, self.config.docker_timeout_s),
        )
        if timed_out:
            return f"[log tail timed out for {svc}]"
        if rc != 0:
            return f"[log read failed rc={rc}] {err}"
        return out

    def stage_slot(
        self,
        slot: Slot,
        *,
        config_obj: LabConfig,
        pricing_src: Path | None = None,
        registry_id: str = "orders-lab-baseline",
    ) -> ArtifactRef:
        slot_root = self.config.slots_dir / slot
        slot_root.mkdir(parents=True, exist_ok=True)
        ensure_safe_subpath(self.config.runtime_dir, slot_root)
        cfg_path = self.config.slot_config_path(slot)
        app_dir = self.config.slot_app_dir(slot)
        ensure_safe_subpath(self.config.runtime_dir, cfg_path)
        ensure_safe_subpath(self.config.runtime_dir, app_dir)

        overrides: dict[str, Path] | None = None
        if pricing_src is not None:
            if pricing_src.is_symlink() or not pricing_src.is_file():
                raise ValueError(f"invalid pricing source file: {pricing_src}")
            overrides = {"pricing.py": pricing_src}

        stage_tmp = slot_root / ".staging_app"
        if stage_tmp.exists():
            shutil.rmtree(stage_tmp)
        stage_app_snapshot(self.config.base_app_dir, stage_tmp, override_files=overrides)
        source_sha = compute_source_sha256(stage_tmp, allowed_files=EXPECTED_APP_FILES)
        if app_dir.exists():
            shutil.rmtree(app_dir)
        stage_tmp.replace(app_dir)

        cfg_bytes = json.dumps(
            config_obj.canonical_config_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8") + b"\n"
        write_bytes_atomic(cfg_path, cfg_bytes, mode=0o644)
        _, config_sha = load_lab_config(cfg_path), compute_config_sha256(config_obj)
        rev_id = compute_revision_id(
            source_sha256=source_sha,
            config_sha256=config_sha,
            runtime_digest=self.config.app_runtime_digest,
        )
        return ArtifactRef(
            revision_id=rev_id,
            source_sha256=source_sha,
            config_sha256=config_sha,
            runtime_digest=self.config.app_runtime_digest,
            registry_id=registry_id,
        )

    def verify_slot_artifact(self, slot: Slot, artifact: ArtifactRef) -> bool:
        if artifact.runtime_digest != self.config.app_runtime_digest:
            return False
        cfg_path = self.config.slot_config_path(slot)
        app_dir = self.config.slot_app_dir(slot)
        try:
            ensure_safe_subpath(self.config.runtime_dir, cfg_path)
            ensure_safe_subpath(self.config.runtime_dir, app_dir)
            cfg = load_lab_config(cfg_path)
            cfg_sha = compute_config_sha256(cfg)
            src_sha = compute_source_sha256(app_dir, allowed_files=EXPECTED_APP_FILES)
            rev = compute_revision_id(
                source_sha256=src_sha,
                config_sha256=cfg_sha,
                runtime_digest=artifact.runtime_digest,
            )
            return rev == artifact.revision_id and src_sha == artifact.source_sha256 and cfg_sha == artifact.config_sha256
        except Exception:
            return False

    def read_slot_config(self, slot: Slot) -> LabConfig:
        cfg_path = self.config.slot_config_path(slot)
        ensure_safe_subpath(self.config.runtime_dir, cfg_path)
        return load_lab_config(cfg_path, catalog_host=f"catalog-{slot.lower()}")

    def read_slot_file(self, slot: Slot, kind: Literal["business", "config"]) -> str:
        path = self.config.slot_pricing_path(slot) if kind == "business" else self.config.slot_config_path(slot)
        ensure_safe_subpath(self.config.runtime_dir, path)
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"invalid slot file: {path}")
        return path.read_text(encoding="utf-8")

    def read_route_file(self) -> RouteRef | None:
        rf = self.config.route_file
        if not rf.exists():
            return None
        ensure_safe_subpath(self.config.runtime_dir, rf)
        return RouteRef.from_wire(rf.read_bytes())

    def write_route_file(self, route: RouteRef) -> None:
        ensure_safe_subpath(self.config.runtime_dir, self.config.route_file)
        write_route_pointer_atomic(self.config.route_file, route)

    def _http_gateway(
        self, method: str, path: str, body: bytes | None = None
    ) -> tuple[int, dict[str, Any] | None, RouteRef | None]:
        url = f"{self.config.gateway_url}{path}"
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = Request(url, data=body, headers=headers, method=method)
        try:
            with _OPENER.open(req, timeout=self.config.gateway_timeout_s) as resp:
                raw = resp.read(65536)
                parsed = json.loads(raw.decode("utf-8")) if raw else None
                return resp.status, parsed, _route_from_headers(resp.headers)
        except HTTPError as exc:
            raw = exc.read(65536)
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else None
            except Exception:
                parsed = None
            return exc.code, parsed, _route_from_headers(exc.headers)

    def probe_gateway(self) -> GatewayProbe:
        try:
            h_code, h_body, h_route = self._http_gateway("GET", "/health")
            r_code, r_body, r_route = self._http_gateway("GET", "/ready")
            q_code, q_body, q_route = self._http_gateway(
                "POST", "/quote", b'{"sku":"P100","quantity":2}'
            )
            route = h_route or r_route or q_route
            health_ok = h_code == 200 and isinstance(h_body, dict) and h_body.get("status") == "ok"
            ready_ok = r_code == 200 and isinstance(r_body, dict) and r_body.get("status") == "ok"
            func_ok = (
                q_code == 200
                and isinstance(q_body, dict)
                and q_body.get("total_cents") == 2400
                and q_body.get("unit_price_cents") == 1200
            )
            return GatewayProbe(
                reachable=True,
                health_ok=health_ok,
                ready_ok=ready_ok,
                functional_ok=func_ok,
                route=route,
                summary=f"gateway health={h_code} ready={r_code} quote_p100_2={q_code}",
            )
        except (URLError, TimeoutError, ValueError, OSError) as exc:
            return GatewayProbe(
                reachable=False,
                health_ok=False,
                ready_ok=False,
                functional_ok=False,
                route=None,
                summary=f"gateway unreachable: {type(exc).__name__}",
            )

    def run_verifier(
        self,
        *,
        subject: Literal["candidate", "active"],
        slot: Slot | None = None,
        expected_route: RouteRef | None = None,
    ) -> tuple[int, str, bool]:
        if subject == "candidate":
            if slot not in ("A", "B"):
                raise ValueError("candidate verification requires slot A or B")
            svc = f"verifier-candidate-{slot.lower()}"
            cmd = self._compose_base + [
                "run",
                "--rm",
                "--no-deps",
                svc,
                "--url",
                f"http://app-{slot.lower()}:8000",
                "--subject",
                "candidate",
            ]
        else:
            if expected_route is None:
                raise ValueError("active verification requires expected_route")
            cmd = self._compose_base + [
                "run",
                "--rm",
                "--no-deps",
                "verifier-active",
                "--url",
                f"http://{self.config.net_prefix}.3.10:{self.config.gateway_port}",
                "--subject",
                "active",
                "--expected-route-json",
                expected_route.wire_bytes().decode("utf-8"),
            ]
        rc, out, err, timed_out = _run_bounded(
            cmd, env=self._docker_env(), timeout_s=self.config.verify_timeout_s
        )
        return rc, out if out.strip() else err, timed_out
