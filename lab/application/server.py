"""Stateless synthetic order-quotation HTTP server."""

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from urllib.error import HTTPError, URLError
from urllib.parse import quote as url_quote, urlsplit
from urllib.request import Request, urlopen

from .config import LabConfig, load_lab_config, parse_strict_json_object
from .pricing import calculate_quote_total

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "config.json"


def _json_bytes(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _validate_quote_request(raw: bytes) -> tuple[str, int]:
    data = parse_strict_json_object(raw, max_bytes=4096)
    if set(data.keys()) != {"sku", "quantity"}:
        raise ValueError("quote request must contain exactly 'sku' and 'quantity'")
    sku = data["sku"]
    quantity = data["quantity"]
    if not isinstance(sku, str) or not sku or len(sku) > 64 or any(ord(ch) < 32 for ch in sku):
        raise ValueError("invalid sku")
    if type(quantity) is not int or not (1 <= quantity <= 10):
        raise ValueError("quantity must be strict integer between 1 and 10")
    return sku, quantity


class CatalogClient:
    """Fixed-destination HTTP client to the configured catalog dependency."""

    def __init__(self, config: LabConfig) -> None:
        self._base_url = f"http://{config.catalog_host}:{config.catalog_port}"
        self._timeout_s = config.request_timeout_ms / 1000.0

    def _get_json(self, path: str) -> tuple[int, dict[str, object]]:
        req = Request(f"{self._base_url}{path}", method="GET")
        try:
            with urlopen(req, timeout=self._timeout_s) as resp:
                raw = resp.read(65536)
                data = parse_strict_json_object(raw, max_bytes=65536)
                return int(resp.status), data
        except HTTPError as exc:
            raw = exc.read(4096)
            try:
                data = parse_strict_json_object(raw, max_bytes=4096)
            except Exception:
                data = {"error": "dependency error"}
            return int(exc.code), data
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            raise ConnectionError(f"dependency unavailable: {exc}") from exc

    def check_ready(self) -> bool:
        try:
            status, data = self._get_json("/health")
            return status == 200 and data.get("status") == "ok"
        except ConnectionError:
            return False

    def get_products(self) -> list[dict[str, object]]:
        status, data = self._get_json("/products")
        if status != 200 or not isinstance(data.get("products"), list):
            raise ConnectionError("catalog /products unavailable")
        products = data["products"]
        validated: list[dict[str, object]] = []
        for item in products:
            if (
                not isinstance(item, dict)
                or set(item.keys()) != {"sku", "unit_price_cents"}
                or not isinstance(item["sku"], str)
                or type(item["unit_price_cents"]) is not int
            ):
                raise ConnectionError("invalid catalog product payload")
            validated.append({"sku": item["sku"], "unit_price_cents": item["unit_price_cents"]})
        validated.sort(key=lambda item: str(item["sku"]))
        return validated

    def get_product(self, sku: str) -> dict[str, object] | None:
        status, data = self._get_json(f"/products/{url_quote(sku, safe='')}")
        if status == 404:
            return None
        if (
            status != 200
            or set(data.keys()) != {"sku", "unit_price_cents"}
            or data.get("sku") != sku
            or type(data.get("unit_price_cents")) is not int
        ):
            raise ConnectionError("catalog product lookup failed")
        return {"sku": sku, "unit_price_cents": data["unit_price_cents"]}


class QuoteAppServer:
    """Managed HTTP server for the stateless order-quotation application."""

    def __init__(
        self,
        config: LabConfig,
        *,
        host: str = "127.0.0.1",
        port: int = 8000,
    ) -> None:
        self.config = config
        client = CatalogClient(config)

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
                if path == "/ready":
                    if client.check_ready():
                        self._send(HTTPStatus.OK, {"status": "ok"})
                    else:
                        self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"status": "unavailable"})
                    return
                if path == "/products":
                    try:
                        products = client.get_products()
                    except ConnectionError:
                        self._send(
                            HTTPStatus.SERVICE_UNAVAILABLE,
                            {"error": "catalog dependency unavailable"},
                        )
                        return
                    self._send(HTTPStatus.OK, {"products": products})
                    return
                self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path != "/quote":
                    self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
                    return
                raw_len = self.headers.get("Content-Length")
                if raw_len is None or not raw_len.isdigit():
                    self._send(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "invalid content length"})
                    return
                length = int(raw_len)
                if length <= 0 or length > 4096:
                    self._send(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "invalid request size"})
                    return
                body = self.rfile.read(length)
                try:
                    sku, quantity = _validate_quote_request(body)
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    self._send(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "invalid quote payload"})
                    return
                try:
                    product = client.get_product(sku)
                except ConnectionError:
                    self._send(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"error": "catalog dependency unavailable"},
                    )
                    return
                if product is None:
                    self._send(HTTPStatus.NOT_FOUND, {"error": "unknown sku"})
                    return
                unit_price = int(product["unit_price_cents"])  # type: ignore[arg-type]
                total_cents = calculate_quote_total(unit_price, quantity)
                self._send(
                    HTTPStatus.OK,
                    {"sku": sku, "quantity": quantity, "total_cents": total_cents},
                )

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

    def __enter__(self) -> "QuoteAppServer":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OpsGuardian order-quotation app")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--catalog-host", default="127.0.0.1")
    args = parser.parse_args(argv)
    config = load_lab_config(args.config, catalog_host=args.catalog_host)
    server = QuoteAppServer(config, host=args.host, port=args.port)
    try:
        server._httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
