"""Typed HTTPX Unix-domain socket client (no TCP fallback, proxy inheritance, or blind retries)."""

import asyncio
from datetime import datetime, timezone
from pathlib import Path
import stat
from typing import TypeVar

import httpx

from opsguardian.domain.api import (
    AvailableControl,
    ControlObservation,
    ErrorResponse,
    HealthResponse,
    UnavailableControl,
)
from opsguardian.domain.broker import (
    Acceptance,
    ActionEnvelope,
    CloseRequest,
    ControlSnapshot,
    FaultRequest,
    LeaseAcquireRequest,
    LeaseAcquireResponse,
    LeaseHeartbeatRequest,
    LeaseHeartbeatResponse,
    LeaseReleaseRequest,
    OperatorAcceptance,
    OperatorReceipt,
    RearmRequest,
    RearmResponse,
    Receipt,
    ResetRequest,
    StopRequest,
)
from opsguardian.domain.records import Incident
from opsguardian.domain.wire import Record

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
_T = TypeVar("_T", bound=Record)


class RunnerTransportError(Exception):
    """Raised on UDS socket, timeout, or oversized/malformed transport failures."""


class RunnerProtocolError(Exception):
    """Raised when the broker returns a typed ErrorResponse (4xx/5xx)."""

    def __init__(self, status_code: int, error: ErrorResponse) -> None:
        super().__init__(f"{status_code} {error.error.code}: {error.error.message}")
        self.status_code = status_code
        self.error = error


class RunnerClient:
    """Synchronous HTTPX UDS client for typed /v1 broker calls."""

    def __init__(
        self,
        socket_path: str | Path,
        *,
        token: str,
        timeout_s: float = 5.0,
    ) -> None:
        path = Path(socket_path)
        if not path.exists() or not stat.S_ISSOCK(path.stat().st_mode):
            raise RunnerTransportError(f"broker UDS socket missing or not a socket: {path}")
        if not token or any(ch.isspace() for ch in token):
            raise ValueError("invalid bearer token")
        self._socket_path = path
        self._token = token
        self._client = httpx.Client(
            transport=httpx.HTTPTransport(uds=str(path)),
            base_url="http://opsguardian.uds",
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(timeout_s, connect=min(2.0, timeout_s)),
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "RunnerClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _request(
        self, method: str, path: str, body: bytes | None = None, *, timeout_s: float | None = None
    ) -> tuple[int, bytes]:
        headers: dict[str, str] = {"Authorization": f"Bearer {self._token}"}
        if body is not None:
            if len(body) > MAX_REQUEST_BYTES:
                raise RunnerTransportError("request exceeds 64 KiB cap")
            headers["Content-Type"] = "application/json"
        try:
            options = {"timeout": timeout_s} if timeout_s is not None else {}
            with self._client.stream(method, path, content=body, headers=headers, **options) as resp:
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        raise RunnerTransportError("broker response exceeds 256 KiB cap")
                    chunks.append(chunk)
                raw = b"".join(chunks)
                status_code = resp.status_code
        except httpx.HTTPError as exc:
            raise RunnerTransportError(f"broker UDS transport failure: {exc}") from exc
        if status_code >= 400:
            try:
                err = ErrorResponse.from_wire(raw)
            except Exception as exc:
                raise RunnerTransportError(
                    f"malformed error body from broker ({status_code})"
                ) from exc
            raise RunnerProtocolError(status_code, err)
        return status_code, raw

    @staticmethod
    def _parse(model: type[_T], raw: bytes) -> _T:
        try:
            return model.from_wire(raw)
        except Exception as exc:
            raise RunnerTransportError(f"malformed broker response for {model.__name__}: {exc}") from exc

    def dispatch(
        self, envelope: ActionEnvelope, *, timeout_s: float | None = None
    ) -> tuple[int, Acceptance | Receipt]:
        status, raw = self._request("POST", "/v1/dispatch", envelope.wire_bytes(), timeout_s=timeout_s)
        if status == 202:
            return 202, self._parse(Acceptance, raw)
        if status == 200:
            return 200, self._parse(Receipt, raw)
        raise RunnerTransportError(f"unexpected dispatch status: {status}")

    def get_receipt(self, action_id: str, *, timeout_s: float | None = None) -> Receipt:
        _, raw = self._request("GET", f"/v1/receipts/{action_id}", timeout_s=timeout_s)
        return self._parse(Receipt, raw)

    @staticmethod
    async def read_control_with_deadline(
        socket_path: Path, *, token: str, timeout_s: float
    ) -> ControlSnapshot:
        """Read monitor control state under a wall-clock deadline."""
        try:
            async with asyncio.timeout(timeout_s):
                transport = httpx.AsyncHTTPTransport(uds=str(socket_path))
                async with httpx.AsyncClient(
                    transport=transport, trust_env=False, follow_redirects=False, timeout=timeout_s
                ) as client:
                    async with client.stream(
                        "GET", "http://opsguardian.uds/v1/control",
                        headers={"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"},
                    ) as response:
                        response.raise_for_status()
                        body = bytearray()
                        async for chunk in response.aiter_raw():
                            if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                                raise RunnerTransportError("broker control response exceeds 256 KiB cap")
                            body.extend(chunk)
                        return RunnerClient._parse(ControlSnapshot, bytes(body))
        except (httpx.HTTPError, TimeoutError) as exc:
            raise RunnerTransportError("broker control observation unavailable") from exc

    def get_control(self) -> ControlSnapshot:
        _, raw = self._request("GET", "/v1/control")
        return self._parse(ControlSnapshot, raw)

    def stop(self, req: StopRequest) -> tuple[int, ControlSnapshot]:
        status, raw = self._request("POST", "/v1/control/stop", req.wire_bytes())
        return status, self._parse(ControlSnapshot, raw)

    def reset(self, req: ResetRequest) -> ControlSnapshot:
        _, raw = self._request("POST", "/v1/control/reset", req.wire_bytes())
        return self._parse(ControlSnapshot, raw)

    def rearm(self, req: RearmRequest) -> RearmResponse:
        _, raw = self._request("POST", "/v1/control/rearm", req.wire_bytes())
        return self._parse(RearmResponse, raw)

    def acquire_lease(self, req: LeaseAcquireRequest) -> LeaseAcquireResponse:
        _, raw = self._request("POST", "/v1/lease/acquire", req.wire_bytes())
        return self._parse(LeaseAcquireResponse, raw)

    def heartbeat_lease(self, req: LeaseHeartbeatRequest) -> LeaseHeartbeatResponse:
        _, raw = self._request("POST", "/v1/lease/heartbeat", req.wire_bytes())
        return self._parse(LeaseHeartbeatResponse, raw)

    def release_lease(self, req: LeaseReleaseRequest) -> None:
        self._request("POST", "/v1/lease/release", req.wire_bytes())

    def close_incident(self, incident_id: str, req: CloseRequest) -> Incident:
        _, raw = self._request("POST", f"/v1/incidents/{incident_id}/close", req.wire_bytes())
        return self._parse(Incident, raw)

    def get_closure(self, incident_id: str) -> Incident:
        _, raw = self._request("GET", f"/v1/incidents/{incident_id}/closure")
        return self._parse(Incident, raw)

    def operator_fault(self, req: FaultRequest) -> tuple[int, OperatorAcceptance | OperatorReceipt]:
        status, raw = self._request("POST", "/v1/operator/fault", req.wire_bytes())
        if status == 202:
            return 202, self._parse(OperatorAcceptance, raw)
        if status == 200:
            return 200, self._parse(OperatorReceipt, raw)
        raise RunnerTransportError(f"unexpected operator fault status: {status}")

    def get_operator_receipt(self, operation_id: str) -> OperatorReceipt:
        _, raw = self._request("GET", f"/v1/operator/receipts/{operation_id}")
        return self._parse(OperatorReceipt, raw)


def _utc_now_str() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def observe_runner_health_and_control(
    socket_path: str | Path,
    *,
    token: str,
    timeout_s: float = 1.0,
) -> tuple[HealthResponse, ControlObservation]:
    """Perform a bounded UDS reachability check using shared v2.3 healthz/control DTOs."""
    observed_at = _utc_now_str()
    try:
        with RunnerClient(socket_path, token=token, timeout_s=timeout_s) as client:
            snap = client.get_control()
        return (
            HealthResponse(schema_version="2.3", process_ok=True, runner_reachable=True),
            AvailableControl(kind="available", observed_at=observed_at, snapshot=snap),
        )
    except (RunnerTransportError, RunnerProtocolError, OSError, ValueError):
        return (
            HealthResponse(schema_version="2.3", process_ok=True, runner_reachable=False),
            UnavailableControl(kind="unavailable", observed_at=observed_at, error_code="TRANSPORT"),
        )
