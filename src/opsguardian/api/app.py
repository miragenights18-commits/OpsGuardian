"""TEST operator API with session-protected, read-only durable history and scoped control relays."""

import asyncio
from collections import deque
from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
import time
from typing import TypeVar
from uuid import uuid4

from fastapi import FastAPI, Request
from pydantic import TypeAdapter
from starlette.concurrency import run_in_threadpool
from starlette.responses import FileResponse, Response, StreamingResponse

from opsguardian.domain.api import (
    AuditStreamData,
    AvailableControl,
    Budget,
    Error,
    ErrorResponse,
    EventsResponse,
    HealthResponse,
    IncidentDetailResponse,
    IncidentsResponse,
    LogoutResponse,
    PublicControlResponse,
    PublicRearmRequest,
    PublicRearmResponse,
    PublicResetRequest,
    SessionRequest,
    SessionResponse,
    StatusResponse,
    TargetObservation,
    TraceHeader,
    query_uint,
)
from opsguardian.domain.broker import RearmRequest, ResetRequest
from opsguardian.domain.records import RouteRef
from opsguardian.domain.wire import Record, UUID
from opsguardian.runner_client import RunnerClient, RunnerProtocolError, RunnerTransportError
from opsguardian.store import StoreReader
from opsguardian.store.db import read_tx, utc_now
from opsguardian.store.errors import NotFoundError, StoreError
from runner.config import BrokerConfig
from runner.relay import StopRelay

_COOKIE = "opsguardian_session"
_NO_STORE = {"Cache-Control": "no-store"}
_UUID = TypeAdapter(UUID)
_MAX_BODY_BYTES = 65_536
_T = TypeVar("_T", bound=Record)


def _json(record: Record, status: int = 200) -> Response:
    return Response(record.wire_bytes(), status, headers=_NO_STORE, media_type="application/json")


def _failure(status: int, code: str, message: str) -> Response:
    bounded = message.encode("utf-8")[:300].decode("utf-8", errors="ignore") or "error"
    return _json(ErrorResponse(error=Error(code=code, message=bounded, request_id=str(uuid4()))), status)


async def _read_bounded_model(request: Request, model_cls: type[_T]) -> _T:
    ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if ctype != "application/json":
        raise ValueError("Expected application/json body")
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        if not raw_len.isdigit() or int(raw_len) > _MAX_BODY_BYTES:
            raise ValueError("Request body too large")
    raw = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(raw) + len(chunk) > _MAX_BODY_BYTES:
            raise ValueError("Request body too large")
        raw.extend(chunk)
    return model_cls.from_wire(bytes(raw))


async def _require_empty_body(request: Request) -> None:
    raw_len = request.headers.get("content-length")
    if raw_len is not None and raw_len != "0":
        raise ValueError("Endpoint requires an empty body")
    async for chunk in request.stream():
        if chunk:
            raise ValueError("Endpoint requires an empty body")


def create_test_app(
    *,
    config: BrokerConfig,
    port: int,
    login_secret: str,
    relay: StopRelay,
    operator_token: str | None = None,
    socket_path: Path | None = None,
    static_dir: Path | None = None,
    session_ttl_s: float = 8 * 3600,
) -> FastAPI:
    db_path = config.db_path
    if (
        config.namespace != "opsguardian-test"
        or not db_path.is_absolute()
        or not 1024 <= port <= 65535
        or len(login_secret) < 24
        or session_ttl_s <= 0
    ):
        raise ValueError("TEST API requires an absolute DB path, local port and high-entropy login secret")
    if operator_token is not None and (not operator_token or any(ch.isspace() for ch in operator_token)):
        raise ValueError("invalid operator bearer token")
    broker_socket = socket_path if socket_path is not None else getattr(getattr(relay, "_config", None), "socket_path", None)
    resolved_static = static_dir.resolve() if static_dir is not None else None

    host = f"127.0.0.1:{port}"
    origin = f"http://{host}"
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    sessions: dict[str, tuple[float, str]] = {}
    attempts: deque[float] = deque()

    def read_history(operation):
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=1)) as conn:
            conn.row_factory = sqlite3.Row
            return operation(StoreReader(conn))

    def operator_reset(expected_generation: int):
        assert broker_socket is not None and operator_token is not None
        with RunnerClient(broker_socket, token=operator_token, timeout_s=5.0) as client:
            return client.reset(ResetRequest(protocol_version="2.3", expected_generation=expected_generation, confirm=True))

    def operator_rearm(req: PublicRearmRequest):
        assert broker_socket is not None and operator_token is not None
        with RunnerClient(broker_socket, token=operator_token, timeout_s=5.0) as client:
            return client.rearm(
                RearmRequest(
                    protocol_version="2.3",
                    expected_generation=req.expected_generation,
                    confirm=True,
                    target_id=req.target_id,
                    expected_episode_id=req.expected_episode_id,
                )
            )

    @app.middleware("http")
    async def authority(request: Request, call_next):
        if request.headers.getlist("host") != [host]:
            return _failure(403, "NOT_ALLOWED", "Host refused")
        login = request.method == "POST" and request.url.path == "/api/v1/session"
        if request.method == "POST" and request.headers.getlist("origin") != [origin]:
            return _failure(403, "NOT_ALLOWED", "Origin refused")
        if request.url.path.startswith("/api/v1/") and not login:
            sid = request.cookies.get(_COOKIE, "")
            session = sessions.get(sid)
            if session is None or session[0] <= time.monotonic():
                sessions.pop(sid, None)
                return _failure(401, "AUTH_REQUIRED", "Authentication required")
            request.state.sid, request.state.csrf = sid, session[1]
            if request.method == "POST":
                tokens = request.headers.getlist("x-csrf-token")
                if len(tokens) != 1 or not secrets.compare_digest(tokens[0].encode(), session[1].encode()):
                    return _failure(403, "NOT_ALLOWED", "CSRF token refused")
        try:
            response = await call_next(request)
        except NotFoundError:
            return _failure(404, "NOT_FOUND", "Record not found")
        except RunnerProtocolError as exc:
            if 400 <= exc.status_code < 500:
                return _failure(exc.status_code, exc.error.error.code, exc.error.error.message)
            return _failure(503, "DEPENDENCY_UNAVAILABLE", "Broker observation unavailable")
        except RunnerTransportError:
            return _failure(503, "DEPENDENCY_UNAVAILABLE", "Broker observation unavailable")
        except (sqlite3.Error, StoreError):
            return _failure(503, "AUDIT_UNAVAILABLE", "History unavailable")
        except ValueError:
            return _failure(422, "INVALID_SCHEMA", "Invalid request data")
        if response.status_code in (404, 405):
            return _failure(404, "NOT_FOUND", "Endpoint not available")
        return response

    @app.get("/healthz", response_model=HealthResponse)
    async def health():
        observed, _ = await run_in_threadpool(relay.observe_health_and_control)
        return _json(HealthResponse(schema_version="2.3", process_ok=True, runner_reachable=observed.runner_reachable))

    @app.post("/api/v1/session", response_model=SessionResponse)
    async def login(request: Request):
        credentials = await _read_bounded_model(request, SessionRequest)
        now = time.monotonic()
        while attempts and attempts[0] <= now - 60:
            attempts.popleft()
        if len(attempts) >= 8:
            return _failure(401, "AUTH_REQUIRED", "Authentication refused")
        if not secrets.compare_digest(credentials.operator_secret.encode(), login_secret.encode()):
            attempts.append(now)
            return _failure(401, "AUTH_REQUIRED", "Authentication refused")
        for sid, (expires, _) in tuple(sessions.items()):
            if expires <= now:
                del sessions[sid]
        if len(sessions) >= 64:
            return _failure(401, "AUTH_REQUIRED", "Authentication refused")
        sessions.pop(request.cookies.get(_COOKIE, ""), None)
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        sessions[sid] = (now + session_ttl_s, csrf)
        response = _json(SessionResponse(schema_version="2.3", authenticated=True, csrf_token=csrf))
        response.set_cookie(
            _COOKIE,
            sid,
            max_age=max(1, int(session_ttl_s)),
            httponly=True,
            samesite="strict",
            path="/",
        )
        return response

    @app.get("/api/v1/session", response_model=SessionResponse)
    def session(request: Request):
        return _json(SessionResponse(schema_version="2.3", authenticated=True, csrf_token=request.state.csrf))

    @app.post("/api/v1/session/logout", response_model=LogoutResponse)
    async def logout(request: Request):
        await _require_empty_body(request)
        sessions.pop(request.state.sid, None)
        response = _json(LogoutResponse(schema_version="2.3", authenticated=False))
        response.delete_cookie(_COOKIE, path="/", httponly=True, samesite="strict")
        return response

    @app.get("/api/v1/incidents", response_model=IncidentsResponse)
    def incidents(request: Request):
        params = request.query_params
        if len(params.multi_items()) != len(params) or set(params) - {"before", "limit"}:
            raise ValueError("invalid query")
        limit = query_uint(params.get("limit", "50"), minimum=1, maximum=100)
        items, cursor = read_history(lambda store: store.list_incidents(limit=limit, cursor=params.get("before")))
        return _json(IncidentsResponse(schema_version="2.3", items=items, next_cursor=cursor))

    @app.get("/api/v1/status", response_model=StatusResponse)
    async def status():
        health_obs, control = await run_in_threadpool(relay.observe_health_and_control)

        def snapshot(store: StoreReader) -> StatusResponse:
            with read_tx(store.conn):
                active = store.conn.execute("SELECT id FROM incidents WHERE terminal_at IS NULL").fetchone()
                sequence = store.conn.execute("SELECT coalesce(max(sequence),0) FROM audit_events").fetchone()[0]
                rows = store.conn.execute(
                    "SELECT session_cap_microusd,reserved_microusd,settled_microusd FROM usage_budget"
                ).fetchall()
                if len(rows) != 1:
                    raise StoreError("ambiguous budget session")
                cap, reserved, settled = rows[0]
                sample = store.conn.execute(
                    """SELECT * FROM monitor_samples WHERE target_id='orders-lab'
                       ORDER BY observed_at DESC, rowid DESC LIMIT 1"""
                ).fetchone()
                target = TargetObservation(target_id="orders-lab")
                if sample is not None:
                    route = sample["route_json"]
                    target = TargetObservation(
                        target_id="orders-lab",
                        observed_at=sample["observed_at"],
                        process_ok=bool(sample["process_ok"]),
                        ready_ok=bool(sample["ready_ok"]),
                        functional_ok=bool(sample["functional_ok"]),
                        **({"route": RouteRef.from_wire(route.encode())} if route else {}),
                    )
                return StatusResponse(
                    schema_version="2.3",
                    control=control,
                    runner_reachable=health_obs.runner_reachable,
                    mode="TEST",
                    active_incident_id=active["id"] if active else None,
                    target=target,
                    last_event_sequence=sequence,
                    budget=Budget(
                        session_cap_microusd=cap,
                        reserved_microusd=reserved,
                        settled_microusd=settled,
                        remaining_microusd=cap - reserved - settled,
                    ),
                )

        return _json(await run_in_threadpool(read_history, snapshot))

    @app.get("/api/v1/incidents/{incident_id}", response_model=IncidentDetailResponse)
    def incident(incident_id: str):
        return _json(read_history(lambda store: store.get_incident_detail(_UUID.validate_python(incident_id))))

    @app.get("/api/v1/incidents/{incident_id}/events", response_model=EventsResponse)
    def incident_events(incident_id: str, request: Request):
        params = request.query_params
        if len(params.multi_items()) != len(params) or set(params) - {"after", "limit"}:
            raise ValueError("invalid query")
        after = query_uint(params.get("after", "0"), minimum=0, maximum=2**53 - 1)
        limit = query_uint(params.get("limit", "100"), minimum=1, maximum=500)
        valid_id = _UUID.validate_python(incident_id)

        def lookup(store: StoreReader):
            store.get_incident(valid_id)
            return store.list_incident_events(valid_id, after=after, limit=limit)

        items, cursor = read_history(lookup)
        return _json(EventsResponse(schema_version="2.3", items=items, next_after=cursor))

    @app.get("/api/v1/events")
    async def events(request: Request):
        params = request.query_params
        if len(params.multi_items()) != len(params) or set(params) - {"after"}:
            raise ValueError("invalid query")
        after = query_uint(params.get("after", "0"), minimum=0, maximum=2**53 - 1)
        last_ids = request.headers.getlist("last-event-id")
        if last_ids:
            if len(last_ids) != 1:
                raise ValueError("duplicate replay cursor")
            after = query_uint(last_ids[0], minimum=0, maximum=2**53 - 1)

        def page(cursor: int):
            return read_history(lambda store: store.list_events(after=cursor, limit=100))

        initial, after = await run_in_threadpool(page, after)

        async def stream():
            items, cursor = initial, after
            next_heartbeat = time.monotonic() + 10
            while not await request.is_disconnected():
                session = sessions.get(request.state.sid)
                if session is None or session[0] <= time.monotonic():
                    return
                for event in items:
                    data = AuditStreamData(schema_version="2.3", event=event).wire_bytes()
                    yield f"event: audit\nid: {event.sequence}\ndata: ".encode() + data + b"\n\n"
                if time.monotonic() >= next_heartbeat:
                    yield b": heartbeat\n\n"
                    next_heartbeat = time.monotonic() + 10
                if not items:
                    await asyncio.sleep(0.2)
                    if await request.is_disconnected():
                        return
                try:
                    items, cursor = await run_in_threadpool(page, cursor)
                except (sqlite3.Error, StoreError, ValueError):
                    return

        return StreamingResponse(stream(), media_type="text/event-stream", headers=_NO_STORE)

    @app.get("/api/v1/incidents/{incident_id}/trace")
    def trace(incident_id: str):
        valid_id = _UUID.validate_python(incident_id)

        def bounds(store: StoreReader):
            store.get_incident(valid_id)
            return store.conn.execute(
                "SELECT min(sequence),max(sequence) FROM audit_events WHERE incident_id=?", (valid_id,)
            ).fetchone()

        first, last = read_history(bounds)
        header = TraceHeader(schema_version="2.3", mode="TEST", first_sequence=first, last_sequence=last)

        def stream():
            yield header.wire_bytes() + b"\n"
            if first is None:
                return
            cursor = first - 1
            while cursor < last:
                try:
                    items, cursor = read_history(
                        lambda store, c=cursor: store.list_incident_events(valid_id, after=c, limit=100)
                    )
                except (sqlite3.Error, StoreError, ValueError):
                    return
                if not items:
                    return
                for event in items:
                    if event.sequence > last:
                        return
                    yield event.wire_bytes() + b"\n"

        return StreamingResponse(
            stream(),
            media_type="application/x-ndjson",
            headers={**_NO_STORE, "Content-Disposition": f'attachment; filename="{valid_id}.jsonl"'},
        )

    @app.post("/api/v1/control/stop", response_model=PublicControlResponse)
    async def stop(request: Request):
        await _require_empty_body(request)
        _, snapshot = await run_in_threadpool(relay.request_stop)
        if snapshot.state not in {"STOPPING", "STOPPED", "RECOVERY_REQUIRED"}:
            return _failure(503, "DEPENDENCY_UNAVAILABLE", "STOP outcome unavailable")
        observation = AvailableControl(kind="available", observed_at=utc_now(), snapshot=snapshot)
        return _json(
            PublicControlResponse(schema_version="2.3", control=observation),
            202 if snapshot.state == "STOPPING" else 200,
        )

    @app.post("/api/v1/control/reset", response_model=PublicControlResponse)
    async def reset(request: Request):
        body = await _read_bounded_model(request, PublicResetRequest)
        if operator_token is None or broker_socket is None:
            return _failure(503, "DEPENDENCY_UNAVAILABLE", "Operator reset relay not configured")
        snapshot = await run_in_threadpool(operator_reset, body.expected_generation)
        observation = AvailableControl(kind="available", observed_at=utc_now(), snapshot=snapshot)
        return _json(PublicControlResponse(schema_version="2.3", control=observation), 200)

    @app.post("/api/v1/control/rearm", response_model=PublicRearmResponse)
    async def rearm(request: Request):
        body = await _read_bounded_model(request, PublicRearmRequest)
        if operator_token is None or broker_socket is None:
            return _failure(503, "DEPENDENCY_UNAVAILABLE", "Operator rearm relay not configured")
        rearm_res = await run_in_threadpool(operator_rearm, body)
        observation = AvailableControl(kind="available", observed_at=utc_now(), snapshot=rearm_res.control)
        return _json(
            PublicRearmResponse(schema_version="2.3", control=observation, episode_id=rearm_res.episode_id),
            200,
        )

    if resolved_static is not None:
        index_html = resolved_static / "index.html"

        @app.get("/")
        def dashboard_index():
            if not index_html.is_file() or index_html.is_symlink():
                return _failure(404, "NOT_FOUND", "Dashboard not built")
            return FileResponse(index_html, media_type="text/html", headers=_NO_STORE)

        @app.get("/assets/{asset_path:path}")
        def dashboard_asset(asset_path: str):
            assets_root = (resolved_static / "assets").resolve()
            candidate = (assets_root / asset_path).resolve()
            if not candidate.is_relative_to(assets_root) or candidate.is_symlink() or not candidate.is_file():
                return _failure(404, "NOT_FOUND", "Asset not found")
            return FileResponse(candidate)

    return app
