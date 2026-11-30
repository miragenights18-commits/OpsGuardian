"""Fixed bounded gateway health, readiness, and semantic quote probes (CONTRACTS §10.3)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import time
from typing import Literal
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator

from opsguardian.domain.broker import ControlSnapshot
from opsguardian.domain.canonical import parse_json
from opsguardian.domain.records import MonitorSample, RouteRef
from opsguardian.domain.wire import Target
from opsguardian.runner_client import RunnerClient, RunnerProtocolError, RunnerTransportError
from opsguardian.store.db import utc_now

_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class _StatusBody(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    status: str


class _QuoteBody(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    sku: Literal["P100", "P200"]
    quantity: StrictInt
    total_cents: StrictInt


class MonitorConfig(BaseModel):
    """Strict validated monitor probe and episode parameters."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_id: Target = "orders-lab"
    gateway_base_url: str = "http://127.0.0.1:18081"
    poll_interval_s: float = Field(default=5.0, gt=0.0, le=60.0)
    request_timeout_s: float = Field(default=2.0, gt=0.05, le=5.0)
    cycle_budget_s: float = Field(default=7.0, gt=0.05, le=15.0)
    failure_threshold: int = Field(default=3, ge=1, le=10)
    healthy_threshold: int = Field(default=3, ge=1, le=10)
    incident_timeout_s: int = Field(default=300, ge=10, le=3600)
    max_response_bytes: int = Field(default=16384, ge=256, le=65536)
    read_only_when_stopped: bool = True

    @field_validator("gateway_base_url")
    @classmethod
    def _validate_loopback_http(cls, value: str) -> str:
        parsed = urlparse(value)
        if parsed.scheme != "http":
            raise ValueError("gateway_base_url must use http scheme")
        if parsed.username or parsed.password:
            raise ValueError("gateway_base_url must not contain credentials")
        if parsed.hostname not in _ALLOWED_LOOPBACK_HOSTS:
            raise ValueError(f"gateway_base_url host must be loopback, got {parsed.hostname!r}")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("gateway_base_url must not specify path, query, or fragment")
        return value.rstrip("/")


@dataclass(frozen=True)
class ProbeOutcome:
    """Bounded monitor probe cycle observation plus broker route/control readback."""

    sample: MonitorSample
    before_control: ControlSnapshot | None
    after_control: ControlSnapshot | None
    broker_reachable: bool
    route_unknown: bool
    failure_summary: str
    status_codes: dict[str, int]
    duration_ms: int


def _header_route(headers: httpx.Headers) -> tuple[bool, RouteRef | None]:
    keys = (
        "X-OpsGuardian-Target",
        "X-OpsGuardian-Slot",
        "X-OpsGuardian-Revision",
        "X-OpsGuardian-Slot-Epoch",
        "X-OpsGuardian-Route-Epoch",
    )
    vals = [headers.get(k) for k in keys]
    if not any(vals):
        return False, None
    if not all(vals):
        return True, None
    try:
        route = RouteRef(
            target_id=vals[0],  # type: ignore[arg-type]
            slot=vals[1],  # type: ignore[arg-type]
            revision_id=vals[2],  # type: ignore[arg-type]
            slot_epoch=int(vals[3]),  # type: ignore[arg-type]
            route_epoch=int(vals[4]),  # type: ignore[arg-type]
        )
        return True, route
    except Exception:
        return True, None


class GatewayProber:
    """Non-redirecting loopback prober for /health, /ready, and semantic POST /quote."""

    def __init__(
        self,
        config: MonitorConfig,
        *,
        broker_socket_path: Path | None = None,
        worker_token: str | None = None,
        control_reader: Callable[[], ControlSnapshot | None] | None = None,
        http_client: httpx.Client | None = None,
        clock: Callable[[], float] | None = None,
        utc_clock: Callable[[], str] | None = None,
    ) -> None:
        self.config = config
        self.broker_socket_path = broker_socket_path
        self.worker_token = worker_token
        self._control_reader = control_reader
        self._external_client = http_client
        self._mono = clock or time.monotonic
        self._utc = utc_clock or utc_now

    def _read_control(self, *, deadline_mono: float | None = None) -> tuple[bool, ControlSnapshot | None]:
        timeout_s = min(self.config.request_timeout_s, 1.5)
        if deadline_mono is not None:
            remaining = deadline_mono - self._mono()
            if remaining <= 0.05:
                return False, None
            timeout_s = min(timeout_s, remaining)
        if self._control_reader is not None:
            try:
                snap = self._control_reader()
                return (snap is not None), snap
            except Exception:
                return False, None
        if self.broker_socket_path is None or self.worker_token is None:
            return False, None
        try:
            snapshot = asyncio.run(
                RunnerClient.read_control_with_deadline(
                    self.broker_socket_path, token=self.worker_token, timeout_s=timeout_s
                )
            )
            return True, snapshot
        except (RunnerTransportError, RunnerProtocolError, OSError, ValueError):
            return False, None

    async def _request_with_deadline(
        self, method: str, path: str, json_body: dict[str, object] | None, timeout: float
    ) -> tuple[int, httpx.Headers, bytes]:
        async with asyncio.timeout(timeout):
            async with httpx.AsyncClient(follow_redirects=False, trust_env=False) as client:
                async with client.stream(
                    method,
                    f"{self.config.gateway_base_url}{path}",
                    json=json_body,
                    headers={"Accept-Encoding": "identity"},
                    timeout=timeout,
                ) as response:
                    body = bytearray()
                    if not 300 <= response.status_code < 400:
                        async for chunk in response.aiter_raw():
                            if len(body) + len(chunk) > self.config.max_response_bytes:
                                raise ValueError("body exceeds byte limit")
                            body.extend(chunk)
                    return response.status_code, response.headers, bytes(body)

    def _bounded_request(
        self,
        client: httpx.Client | None,
        method: str,
        path: str,
        *,
        deadline_mono: float,
        json_body: dict[str, object] | None = None,
    ) -> tuple[int | None, object | None, httpx.Headers | None, str | None]:
        remaining = deadline_mono - self._mono()
        if remaining <= 0.0:
            return None, None, None, f"{method} {path}: cycle budget exhausted"
        timeout = min(self.config.request_timeout_s, remaining)
        try:
            if client is None:
                status, headers, raw = asyncio.run(self._request_with_deadline(method, path, json_body, timeout))
                if 300 <= status < 400:
                    return status, None, headers, f"{method} {path}: redirect rejected"
                return status, parse_json(raw) if raw else None, headers, None
            with client.stream(
                method,
                f"{self.config.gateway_base_url}{path}",
                json=json_body,
                timeout=timeout,
            ) as resp:
                if 300 <= resp.status_code < 400:
                    return resp.status_code, None, resp.headers, f"{method} {path}: redirect rejected"
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    if self._mono() > deadline_mono:
                        return resp.status_code, None, resp.headers, f"{method} {path}: cycle budget exhausted"
                    total += len(chunk)
                    if total > self.config.max_response_bytes:
                        return resp.status_code, None, resp.headers, f"{method} {path}: body exceeds byte limit"
                    chunks.append(chunk)
                raw = b"".join(chunks)
                parsed = parse_json(raw) if raw else None
                return resp.status_code, parsed, resp.headers, None
        except Exception as exc:
            return None, None, None, f"{method} {path}: {type(exc).__name__}"

    def _evaluate_probe_responses(
        self, client: httpx.Client | None, *, deadline_mono: float, authoritative_route: RouteRef | None
    ) -> tuple[bool, bool, bool, bool, dict[str, int], list[str]]:
        status_codes: dict[str, int] = {}
        reasons: list[str] = []
        header_disagreement = False

        # 1. Process health
        h_code, h_body, h_hdr, h_err = self._bounded_request(client, "GET", "/health", deadline_mono=deadline_mono)
        if h_code is not None:
            status_codes["health"] = h_code
        process_ok = False
        if h_err is not None:
            reasons.append(h_err)
        elif h_code != 200:
            reasons.append(f"GET /health HTTP {h_code}")
        else:
            try:
                parsed_h = _StatusBody.model_validate(h_body)
                process_ok = parsed_h.status == "ok"
                if not process_ok:
                    reasons.append("GET /health unexpected status")
            except Exception:
                reasons.append("GET /health invalid JSON schema")

        # 2. Readiness
        r_code, r_body, r_hdr, r_err = self._bounded_request(client, "GET", "/ready", deadline_mono=deadline_mono)
        if r_code is not None:
            status_codes["ready"] = r_code
        ready_ok = False
        if r_err is not None:
            reasons.append(r_err)
        elif r_code != 200:
            reasons.append(f"GET /ready HTTP {r_code}")
        else:
            try:
                parsed_r = _StatusBody.model_validate(r_body)
                ready_ok = parsed_r.status == "ok"
                if not ready_ok:
                    reasons.append("GET /ready unexpected status")
            except Exception:
                reasons.append("GET /ready invalid JSON schema")

        # 3. Semantic quote P100 x 2 = 2400 cents (cannot be concealed by green health/ready)
        q_code, q_body, q_hdr, q_err = self._bounded_request(
            client,
            "POST",
            "/quote",
            deadline_mono=deadline_mono,
            json_body={"sku": "P100", "quantity": 2},
        )
        if q_code is not None:
            status_codes["quote"] = q_code
        functional_ok = False
        if q_err is not None:
            reasons.append(q_err)
        elif q_code != 200:
            reasons.append(f"POST /quote HTTP {q_code}")
        else:
            try:
                parsed_q = _QuoteBody.model_validate(q_body)
                if parsed_q.sku == "P100" and parsed_q.quantity == 2 and parsed_q.total_cents == 2400:
                    functional_ok = True
                else:
                    reasons.append(
                        f"semantic quote mismatch sku={parsed_q.sku} qty={parsed_q.quantity} total={parsed_q.total_cents}"
                    )
            except Exception:
                reasons.append("POST /quote invalid JSON schema")

        # Check optional gateway route headers strictly against broker truth without trusting headers as authority.
        for hdrs in (h_hdr, r_hdr, q_hdr):
            if hdrs is None:
                continue
            has_any, hdr_route = _header_route(hdrs)
            if has_any and authoritative_route is not None and hdr_route != authoritative_route:
                header_disagreement = True
                reasons.append("gateway route header disagrees with broker control route")
                break

        return process_ok, ready_ok, functional_ok, header_disagreement, status_codes, reasons

    def probe_once(self, *, now: str | None = None) -> ProbeOutcome:
        """Execute one bounded monitor observation cycle with before/after broker control reads."""
        t0 = self._mono()
        deadline_mono = t0 + self.config.cycle_budget_s
        stamp = now or self._utc()

        before_ok, before_ctrl = self._read_control(deadline_mono=deadline_mono)
        process_ok, ready_ok, functional_ok, header_mismatch, status_codes, reasons = (
            self._evaluate_probe_responses(
                self._external_client,
                deadline_mono=deadline_mono,
                authoritative_route=before_ctrl.route if before_ctrl else None,
            )
        )

        after_ok, after_ctrl = self._read_control(deadline_mono=deadline_mono)
        broker_reachable = before_ok and after_ok

        route_unknown = False
        sample_route: RouteRef | None = None
        sample_gen = 0
        if before_ctrl is None or after_ctrl is None:
            route_unknown = True
            sample_gen = after_ctrl.generation if after_ctrl is not None else (before_ctrl.generation if before_ctrl else 0)
            reasons.append("broker control route unavailable")
        elif (
            before_ctrl.generation != after_ctrl.generation
            or before_ctrl.route != after_ctrl.route
            or before_ctrl.state != after_ctrl.state
        ):
            route_unknown = True
            sample_gen = before_ctrl.generation
            reasons.append("control generation, state, or route changed during probe cycle")
        elif (
            after_ctrl.route is None
            or not before_ctrl.reconciled
            or not before_ctrl.runner_ready
            or not after_ctrl.reconciled
            or not after_ctrl.runner_ready
            or after_ctrl.state == "RECOVERY_REQUIRED"
        ):
            route_unknown = True
            sample_gen = after_ctrl.generation
            reasons.append("broker control route absent or runner not ready")
        elif self._mono() >= deadline_mono:
            route_unknown = True
            sample_gen = after_ctrl.generation
            reasons.append("cycle budget exhausted")
        elif header_mismatch:
            route_unknown = True
            sample_gen = after_ctrl.generation
        else:
            sample_route = after_ctrl.route
            sample_gen = after_ctrl.generation

        if route_unknown:
            # Unknown or mismatched route observations are never treated as functional pass.
            functional_ok = False

        sample = MonitorSample(
            sample_id=str(uuid4()),
            target_id=self.config.target_id,
            generation=sample_gen,
            observed_at=stamp,
            route=sample_route,
            process_ok=process_ok,
            ready_ok=ready_ok,
            functional_ok=functional_ok,
        )
        duration_ms = max(0, int((self._mono() - t0) * 1000))
        summary = "; ".join(reasons) if reasons else "healthy probe cycle"
        return ProbeOutcome(
            sample=sample,
            before_control=before_ctrl,
            after_control=after_ctrl,
            broker_reachable=broker_reachable,
            route_unknown=route_unknown,
            failure_summary=summary,
            status_codes=status_codes,
            duration_ms=duration_ms,
        )
