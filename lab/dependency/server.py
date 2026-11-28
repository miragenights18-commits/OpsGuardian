"""Read-only synthetic catalog HTTP service."""

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from urllib.parse import unquote, urlsplit

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "catalog.json"


def load_catalog(catalog_path: Path = DEFAULT_CATALOG_PATH) -> dict[str, dict[str, object]]:
    """Load and validate the fixed synthetic product catalog."""
    raw = json.loads(catalog_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or set(raw.keys()) != {"products"}:
        raise ValueError("catalog fixture must contain only 'products'")
    items = raw["products"]
    if not isinstance(items, list) or not items:
        raise ValueError("catalog 'products' must be a non-empty list")
    catalog: dict[str, dict[str, object]] = {}
    for entry in items:
        if not isinstance(entry, dict) or set(entry.keys()) != {"sku", "unit_price_cents"}:
            raise ValueError("invalid catalog product entry")
        sku = entry["sku"]
        price = entry["unit_price_cents"]
        if not isinstance(sku, str) or not sku or type(price) is not int or price <= 0:
            raise ValueError("invalid product sku or integer price")
        if sku in catalog:
            raise ValueError(f"duplicate catalog sku: {sku}")
        catalog[sku] = {"sku": sku, "unit_price_cents": price}
    return {sku: catalog[sku] for sku in sorted(catalog)}


def _json_bytes(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class CatalogServer:
    """Managed loopback/container HTTP server for the read-only catalog dependency."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8001,
        catalog_path: Path = DEFAULT_CATALOG_PATH,
    ) -> None:
        self.catalog = load_catalog(catalog_path)
        catalog_ref = self.catalog

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send(self, status: HTTPStatus, payload: dict[str, object]) -> None:
                body = _json_bytes(payload)
                self.send_response(int(status))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path == "/health":
                    self._send(HTTPStatus.OK, {"status": "ok"})
                    return
                if path == "/products":
                    self._send(HTTPStatus.OK, {"products": list(catalog_ref.values())})
                    return
                if path.startswith("/products/"):
                    raw_sku = path.removeprefix("/products/")
                    if "/" in raw_sku or not raw_sku:
                        self._send(HTTPStatus.NOT_FOUND, {"error": "unknown sku"})
                        return
                    sku = unquote(raw_sku)
                    product = catalog_ref.get(sku)
                    if product is None:
                        self._send(HTTPStatus.NOT_FOUND, {"error": "unknown sku"})
                        return
                    self._send(HTTPStatus.OK, product)
                    return
                self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self._httpd.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def host(self) -> str:
        return str(self._httpd.server_address[0])

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is not None:
            self._httpd.shutdown()
            self._thread.join(timeout=5.0)
            self._thread = None
        self._httpd.server_close()

    def __enter__(self) -> "CatalogServer":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OpsGuardian read-only catalog dependency")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG_PATH)
    args = parser.parse_args(argv)
    server = CatalogServer(host=args.host, port=args.port, catalog_path=args.catalog)
    try:
        server._httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
