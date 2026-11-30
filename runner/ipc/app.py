"""FastAPI UDS HTTP/JSON application for the trusted broker protocol (A03a)."""

import re
from typing import Any, get_args
from uuid import uuid4

import anyio
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from opsguardian.domain.broker import (
    ActionEnvelope,
    CloseRequest,
    FaultRequest,
    LeaseAcquireRequest,
    LeaseHeartbeatRequest,
    LeaseReleaseRequest,
    OperationName,
    RearmRequest,
    ResetRequest,
    StopRequest,
)
from opsguardian.domain.canonical import canonical_json, parse_json
from opsguardian.domain.records import ErrorCode
from opsguardian.domain.wire import WIRE_VERSION
from opsguardian.store import (
    AuditUnavailableError,
    BudgetExceededError,
    ConflictError,
    DeadlineError,
    IntentConflictError,
    InvalidStateError,
    LeaseLostError,
    NotFoundError,
    RouteConflictError,
    SchemaMismatchError,
    StaleGenerationError,
    StaleReceiptError,
    StoreError,
    UnknownEffectError,
)

from .auth import AuthError, BrokerCredentials, Role, require_role
from .service import BrokerProtocolService

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

_WORKER_ONLY: frozenset[Role] = frozenset({"worker"})
_OPERATOR_ONLY: frozenset[Role] = frozenset({"operator"})
_RELAY_ONLY: frozenset[Role] = frozenset({"stop_relay"})
_CONTROL_READ: frozenset[Role] = frozenset({"worker", "operator", "stop_relay"})


def _error_response(status_code: int, code: ErrorCode, message: str) -> JSONResponse:
    bounded = message.encode("utf-8")[:300].decode("utf-8", errors="ignore")
    body = canonical_json(
        {
            "error": {
                "code": code,
                "message": bounded,
                "request_id": str(uuid4()),
            }
        }
    )
    return Response(content=body, status_code=status_code, media_type="application/json")


def _json_response(status_code: int, model: Any) -> Response:
    payload = model.wire_bytes()
    if len(payload) > MAX_RESPONSE_BYTES:
        return _error_response(500, "INTERNAL_ERROR", "response exceeds broker transport cap")
    return Response(content=payload, status_code=status_code, media_type="application/json")


def _validate_uuid_param(value: str, name: str) -> None:
    if not _UUID_RE.fullmatch(value):
        raise ValueError(f"invalid {name} UUID")


async def _read_bounded_json(request: Request) -> Any:
    ctype = request.headers.get("content-type", "")
    media = ctype.split(";", 1)[0].strip().lower()
    if media != "application/json":
        raise ValueError("Content-Type must be application/json")
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        if not raw_len.isdigit() or int(raw_len) > MAX_REQUEST_BYTES:
            raise ValueError("request body exceeds 64 KiB cap")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > MAX_REQUEST_BYTES:
            raise ValueError("request body exceeds 64 KiB cap")
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw:
        raise ValueError("empty JSON body")
    parsed = parse_json(raw)
    if isinstance(parsed, dict) and "protocol_version" in parsed:
        pv = parsed["protocol_version"]
        if isinstance(pv, str) and pv != WIRE_VERSION:
            raise _UnsupportedVersionError("unsupported protocol_version")
    return parsed


class _UnsupportedVersionError(Exception):
    pass


def _reject_get_body(request: Request) -> None:
    raw_len = request.headers.get("content-length")
    if raw_len is not None and raw_len != "0":
        raise ValueError("GET request cannot carry a body")
    if "transfer-encoding" in request.headers:
        raise ValueError("GET request cannot carry chunked body")


def _map_store_error(exc: StoreError) -> JSONResponse:
    if isinstance(exc, (AuditUnavailableError, SchemaMismatchError)):
        return _error_response(503, "AUDIT_UNAVAILABLE", "authoritative storage unavailable")
    if isinstance(exc, NotFoundError):
        return _error_response(404, "NOT_FOUND", "record not found")
    if isinstance(exc, IntentConflictError):
        return _error_response(409, "INTENT_CONFLICT", str(exc))
    if isinstance(exc, StaleGenerationError):
        return _error_response(409, "STALE_GENERATION", str(exc))
    if isinstance(exc, LeaseLostError):
        return _error_response(409, "LEASE_LOST", str(exc))
    if isinstance(exc, RouteConflictError):
        return _error_response(409, "ROUTE_CONFLICT", str(exc))
    if isinstance(exc, StaleReceiptError):
        return _error_response(409, "STALE_RECEIPT", str(exc))
    if isinstance(exc, BudgetExceededError):
        return _error_response(409, "BUDGET_EXCEEDED", str(exc))
    if isinstance(exc, DeadlineError):
        return _error_response(409, "DEADLINE", str(exc))
    if isinstance(exc, UnknownEffectError):
        return _error_response(409, "UNKNOWN_EFFECT", str(exc))
    if isinstance(exc, (InvalidStateError, ConflictError)):
        return _error_response(409, "INVALID_STATE", str(exc))
    return _error_response(500, "INTERNAL_ERROR", "internal broker error")


_KNOWN_OPERATION_NAMES = frozenset(get_args(OperationName))


def _map_validation_error(exc: Exception, *, parsed: Any = None) -> JSONResponse:
    if isinstance(exc, _UnsupportedVersionError):
        return _error_response(422, "UNSUPPORTED_VERSION", "unsupported protocol version")
    if isinstance(exc, ValidationError) and isinstance(parsed, dict):
        op = parsed.get("operation")
        if isinstance(op, dict) and isinstance(op.get("name"), str) and op["name"] not in _KNOWN_OPERATION_NAMES:
            return _error_response(422, "UNKNOWN_TOOL", "unknown broker operation")
    return _error_response(422, "INVALID_SCHEMA", "invalid broker request schema")


def create_broker_app(service: BrokerProtocolService, credentials: BrokerCredentials) -> FastAPI:
    """Build the FastAPI UDS broker protocol application."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    # Long broker operations use the default worker pool. Keep each safety path
    # independently schedulable while that pool is busy.
    heartbeat_workers = anyio.CapacityLimiter(1)
    stop_workers = anyio.CapacityLimiter(1)

    def _auth(request: Request, allowed: frozenset[Role]) -> Role:
        auth_headers = request.headers.getlist("authorization")
        return require_role(auth_headers, credentials, allowed)

    @app.exception_handler(AuthError)
    async def _on_auth_error(_request: Request, exc: AuthError) -> Response:
        return _error_response(exc.status_code, exc.code, exc.message)  # type: ignore[arg-type]

    @app.exception_handler(StoreError)
    async def _on_store_error(_request: Request, exc: StoreError) -> Response:
        return _map_store_error(exc)

    @app.exception_handler(Exception)
    async def _on_unhandled(_request: Request, _exc: Exception) -> Response:
        return _error_response(500, "INTERNAL_ERROR", "internal broker error")

    @app.post("/v1/dispatch")
    async def dispatch(request: Request) -> Response:
        _auth(request, _WORKER_ONLY)
        parsed = None
        try:
            parsed = await _read_bounded_json(request)
            envelope = ActionEnvelope.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc, parsed=parsed)
        try:
            status_code, body = await anyio.to_thread.run_sync(service.dispatch, envelope)
        except NotFoundError as exc:
            return _error_response(409, "INVALID_STATE", str(exc))
        return _json_response(status_code, body)

    @app.get("/v1/receipts/{action_id}")
    async def get_receipt(action_id: str, request: Request) -> Response:
        _auth(request, _WORKER_ONLY)
        try:
            _validate_uuid_param(action_id, "action_id")
            _reject_get_body(request)
        except ValueError as exc:
            return _error_response(422, "INVALID_SCHEMA", str(exc))
        receipt = await anyio.to_thread.run_sync(service.get_receipt, action_id)
        return _json_response(200, receipt)

    @app.get("/v1/control")
    async def get_control(request: Request) -> Response:
        _auth(request, _CONTROL_READ)
        try:
            _reject_get_body(request)
        except ValueError as exc:
            return _error_response(422, "INVALID_SCHEMA", str(exc))
        ctrl = await anyio.to_thread.run_sync(service.get_control)
        return _json_response(200, ctrl)

    @app.post("/v1/control/stop")
    async def control_stop(request: Request) -> Response:
        _auth(request, _RELAY_ONLY)
        try:
            parsed = await _read_bounded_json(request)
            req = StopRequest.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc)
        status_code, snap = await anyio.to_thread.run_sync(service.stop, req, limiter=stop_workers)
        return _json_response(status_code, snap)

    @app.post("/v1/control/reset")
    async def control_reset(request: Request) -> Response:
        _auth(request, _OPERATOR_ONLY)
        try:
            parsed = await _read_bounded_json(request)
            req = ResetRequest.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc)
        snap = await anyio.to_thread.run_sync(service.reset, req)
        return _json_response(200, snap)

    @app.post("/v1/control/rearm")
    async def control_rearm(request: Request) -> Response:
        _auth(request, _OPERATOR_ONLY)
        try:
            parsed = await _read_bounded_json(request)
            req = RearmRequest.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc)
        res = await anyio.to_thread.run_sync(service.rearm, req)
        return _json_response(200, res)

    @app.post("/v1/lease/acquire")
    async def lease_acquire(request: Request) -> Response:
        _auth(request, _WORKER_ONLY)
        try:
            parsed = await _read_bounded_json(request)
            req = LeaseAcquireRequest.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc)
        lease_res = await anyio.to_thread.run_sync(service.acquire_lease, req)
        return _json_response(200, lease_res)

    @app.post("/v1/lease/heartbeat")
    async def lease_heartbeat(request: Request) -> Response:
        _auth(request, _WORKER_ONLY)
        try:
            parsed = await _read_bounded_json(request)
            req = LeaseHeartbeatRequest.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc)
        hb_res = await anyio.to_thread.run_sync(service.heartbeat_lease, req, limiter=heartbeat_workers)
        return _json_response(200, hb_res)

    @app.post("/v1/lease/release")
    async def lease_release(request: Request) -> Response:
        _auth(request, _WORKER_ONLY)
        try:
            parsed = await _read_bounded_json(request)
            req = LeaseReleaseRequest.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc)
        await anyio.to_thread.run_sync(service.release_lease, req)
        return Response(status_code=204)

    @app.post("/v1/incidents/{incident_id}/close")
    async def incident_close(incident_id: str, request: Request) -> Response:
        _auth(request, _WORKER_ONLY)
        try:
            _validate_uuid_param(incident_id, "incident_id")
            parsed = await _read_bounded_json(request)
            req = CloseRequest.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc)
        inc_res = await anyio.to_thread.run_sync(service.close_incident, incident_id, req)
        return _json_response(200, inc_res)

    @app.get("/v1/incidents/{incident_id}/closure")
    async def incident_closure(incident_id: str, request: Request) -> Response:
        _auth(request, _WORKER_ONLY)
        try:
            _validate_uuid_param(incident_id, "incident_id")
            _reject_get_body(request)
        except ValueError as exc:
            return _error_response(422, "INVALID_SCHEMA", str(exc))
        inc_res = await anyio.to_thread.run_sync(service.get_closure, incident_id)
        return _json_response(200, inc_res)

    @app.post("/v1/operator/fault")
    async def operator_fault(request: Request) -> Response:
        _auth(request, _OPERATOR_ONLY)
        try:
            parsed = await _read_bounded_json(request)
            req = FaultRequest.model_validate(parsed)
        except Exception as exc:
            return _map_validation_error(exc)
        status_code, body = await anyio.to_thread.run_sync(service.operator_fault, req)
        return _json_response(status_code, body)

    @app.get("/v1/operator/receipts/{operation_id}")
    async def operator_receipt(operation_id: str, request: Request) -> Response:
        _auth(request, _OPERATOR_ONLY)
        try:
            _validate_uuid_param(operation_id, "operation_id")
            _reject_get_body(request)
        except ValueError as exc:
            return _error_response(422, "INVALID_SCHEMA", str(exc))
        op_rec = await anyio.to_thread.run_sync(service.get_operator_receipt, operation_id)
        return _json_response(200, op_rec)

    return app
