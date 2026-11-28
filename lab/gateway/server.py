"""Trusted fail-closed HTTP gateway forwarding only fixed paths to active slot."""

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from lab.application.config import parse_strict_json_object
from opsguardian.domain.records import RouteRef

ALLOWED_GET_PATHS = frozenset({"/health", "/ready", "/products"})
ALLOWED_POST_PATHS = frozenset({"/quote"})
DEFAULT_SLOT_TARGETS = {
    "A": ("app-a", 8000),
    "B": ("app-b", 8000),
}
MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 65536


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_OPENER = build_opener(_NoRedirect)


def load_active_route(route_file: Path) -> RouteRef:
    """Strictly load and validate the broker-owned active route pointer."""
    if route_file.is_symlink() or not route_file.is_file():
        raise ValueError("active route file missing or symlink")
    raw = route_file.read_bytes()
    return RouteRef.from_wire(raw)


def _json_bytes(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class GatewayServer:
    """Bounded fail-closed gateway bound exclusively to its frontend address."""

    def __init__(
        self,
        *,
        bind_host: str,
        bind_port: int,
        route_file: Path,
        slot_targets: dict[str, tuple[str, int]] | None = None,
        upstream_timeout_s: float = 2.5,
        extra_binds: list[tuple[str, int]] | None = None,
    ) -> None:
        self.route_file = route_file
        self.slot_targets = dict(slot_targets or DEFAULT_SLOT_TARGETS)
        self.upstream_timeout_s = upstream_timeout_s

        route_file_ref = self.route_file
        targets_ref = self.slot_targets
        timeout_ref = self.upstream_timeout_s

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_json(
                self,
                status: int,
                body: bytes,
                *,
                route: RouteRef | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if route is not None:
                    self.send_header("X-OpsGuardian-Target", route.target_id)
                    self.send_header("X-OpsGuardian-Slot", route.slot)
                    self.send_header("X-OpsGuardian-Revision", route.revision_id)
                    self.send_header("X-OpsGuardian-Slot-Epoch", str(route.slot_epoch))
                    self.send_header("X-OpsGuardian-Route-Epoch", str(route.route_epoch))
                self.end_headers()
                self.wfile.write(body)

            def _fail(self, status: HTTPStatus, message: str, *, route: RouteRef | None = None) -> None:
                self._send_json(int(status), _json_bytes({"error": message}), route=route)

            def _resolve_route(self) -> tuple[RouteRef, tuple[str, int]] | None:
                try:
                    route = load_active_route(route_file_ref)
                except Exception:
                    return None
                target = targets_ref.get(route.slot)
                if target is None:
                    return None
                return route, target

            def _forward(self, method: str, path: str, body: bytes | None = None) -> None:
                split = urlsplit(self.path)
                if split.query or split.fragment:
                    self._fail(HTTPStatus.NOT_FOUND, "query strings not allowed")
                    return
                resolved = self._resolve_route()
                if resolved is None:
                    self._fail(HTTPStatus.SERVICE_UNAVAILABLE, "active route unavailable")
                    return
                route, (host, port) = resolved
                url = f"http://{host}:{port}{path}"
                headers = {"Content-Type": "application/json"} if body is not None else {}
                req = Request(url, data=body, headers=headers, method=method)
                try:
                    with _OPENER.open(req, timeout=timeout_ref) as resp:
                        if 300 <= resp.status < 400:
                            self._fail(HTTPStatus.BAD_GATEWAY, "upstream redirect rejected", route=route)
                            return
                        raw = resp.read(MAX_RESPONSE_BYTES + 1)
                        if len(raw) > MAX_RESPONSE_BYTES:
                            self._fail(HTTPStatus.BAD_GATEWAY, "upstream response too large", route=route)
                            return
                        # Validate JSON so upstream cannot smuggle non-JSON payloads; strip all upstream headers.
                        parse_strict_json_object(raw, max_bytes=MAX_RESPONSE_BYTES)
                        self._send_json(int(resp.status), raw, route=route)
                except HTTPError as exc:
                    if 300 <= exc.code < 400:
                        self._fail(HTTPStatus.BAD_GATEWAY, "upstream redirect rejected", route=route)
                        return
                    raw = exc.read(MAX_RESPONSE_BYTES + 1)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        self._fail(HTTPStatus.BAD_GATEWAY, "upstream error too large", route=route)
                        return
                    try:
                        parse_strict_json_object(raw, max_bytes=MAX_RESPONSE_BYTES)
                        self._send_json(int(exc.code), raw, route=route)
                    except Exception:
                        self._fail(HTTPStatus.BAD_GATEWAY, "invalid upstream error body", route=route)
                except (URLError, TimeoutError, OSError, ValueError):
                    self._fail(HTTPStatus.SERVICE_UNAVAILABLE, "upstream unavailable", route=route)

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path not in ALLOWED_GET_PATHS:
                    self._fail(HTTPStatus.NOT_FOUND, "path not allowed")
                    return
                self._forward("GET", path)

            def do_POST(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path not in ALLOWED_POST_PATHS:
                    self._fail(HTTPStatus.NOT_FOUND, "path not allowed")
                    return
                raw_len = self.headers.get("Content-Length")
                if raw_len is None or not raw_len.isdigit():
                    self._fail(HTTPStatus.UNPROCESSABLE_ENTITY, "invalid content length")
                    return
                length = int(raw_len)
                if length <= 0 or length > MAX_REQUEST_BYTES:
                    self._fail(HTTPStatus.UNPROCESSABLE_ENTITY, "request size out of bounds")
                    return
                body = self.rfile.read(length)
                self._forward("POST", path, body=body)

            def _unsupported(self) -> None:
                self._fail(HTTPStatus.METHOD_NOT_ALLOWED, "method not allowed")

            do_PUT = _unsupported  # noqa: N815
            do_DELETE = _unsupported  # noqa: N815
            do_PATCH = _unsupported  # noqa: N815
            do_HEAD = _unsupported  # noqa: N815
            do_OPTIONS = _unsupported  # noqa: N815

        self._httpd = ThreadingHTTPServer((bind_host, bind_port), Handler)
        self._httpd.daemon_threads = True
        self._extra_httpds: list[ThreadingHTTPServer] = []
        for extra_host, extra_port in extra_binds or ():
            srv = ThreadingHTTPServer((extra_host, extra_port), Handler)
            srv.daemon_threads = True
            self._extra_httpds.append(srv)
        self._threads: list[threading.Thread] = []

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def host(self) -> str:
        return str(self._httpd.server_address[0])

    def start(self) -> None:
        if self._threads:
            return
        for srv in (self._httpd, *self._extra_httpds):
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        for srv in (self._httpd, *self._extra_httpds):
            if self._threads:
                srv.shutdown()
        for t in self._threads:
            t.join(timeout=5.0)
        self._threads.clear()
        for srv in (self._httpd, *self._extra_httpds):
            srv.server_close()

    def __enter__(self) -> "GatewayServer":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OpsGuardian trusted lab gateway")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=18081)
    parser.add_argument("--route-file", type=Path, required=True)
    parser.add_argument("--app-a-host", default="app-a")
    parser.add_argument("--app-a-port", type=int, default=8000)
    parser.add_argument("--app-b-host", default="app-b")
    parser.add_argument("--app-b-port", type=int, default=8000)
    parser.add_argument("--extra-bind", action="append", default=[])
    args = parser.parse_args(argv)
    extra_binds: list[tuple[str, int]] = []
    for item in args.extra_bind:
        ehost, _, eport = item.rpartition(":")
        if not ehost or not eport.isdigit():
            raise ValueError(f"invalid --extra-bind value: {item}")
        extra_binds.append((ehost, int(eport)))
    server = GatewayServer(
        bind_host=args.host,
        bind_port=args.port,
        route_file=args.route_file,
        slot_targets={
            "A": (args.app_a_host, args.app_a_port),
            "B": (args.app_b_host, args.app_b_port),
        },
        extra_binds=extra_binds,
    )
    try:
        server.start()
        for t in list(server._threads):
            t.join()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
