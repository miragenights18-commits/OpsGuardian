"""Independent black-box HTTP verification suite (CONTRACTS §10.3)."""

import argparse
from datetime import datetime, timezone
import hashlib
from http.client import HTTPResponse
import json
from pathlib import Path
import time
from typing import Any, Literal
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = build_opener(_NoRedirect)

from opsguardian.domain.canonical import canonical_json, canonical_sha256, parse_json
from opsguardian.domain.records import Assertion, RouteRef

SUITE_VERSION = "2.3.0"
REQUEST_TIMEOUT_S = 2.0
SUITE_WALL_TIMEOUT_S = 60.0
STABILITY_INTERVAL_S = 1.0
MAX_BODY_BYTES = 65536

REQUIRED_ASSERTION_IDS = (
    "HEALTH",
    "READY",
    "PRODUCTS",
    "QUOTE_P100_2",
    "QUOTE_P200_3",
    "QUOTE_P100_1",
    "QUOTE_P100_10",
    "QUOTE_INVALID_0",
    "QUOTE_INVALID_11",
    "QUOTE_UNKNOWN",
    "QUOTE_BOOL_INVALID",
    "STABILITY_1",
    "STABILITY_2",
    "STABILITY_3",
)

EXPECTED_PRODUCTS = [
    {"sku": "P100", "unit_price_cents": 1200},
    {"sku": "P200", "unit_price_cents": 2500},
]


def _utc_now() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def compute_suite_sha256() -> str:
    """Compute deterministic digest binding assertion manifest, timings, and verifier code."""
    code_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    manifest = {
        "suite_version": SUITE_VERSION,
        "code_sha256": code_sha,
        "request_timeout_ms": int(REQUEST_TIMEOUT_S * 1000),
        "wall_timeout_ms": int(SUITE_WALL_TIMEOUT_S * 1000),
        "stability_interval_ms": int(STABILITY_INTERVAL_S * 1000),
        "assertions": list(REQUIRED_ASSERTION_IDS),
        "expected_products": EXPECTED_PRODUCTS,
    }
    return canonical_sha256(manifest)


def _extract_route_headers(headers: Any) -> RouteRef | None:
    target = headers.get("X-OpsGuardian-Target")
    slot = headers.get("X-OpsGuardian-Slot")
    revision = headers.get("X-OpsGuardian-Revision")
    slot_epoch = headers.get("X-OpsGuardian-Slot-Epoch")
    route_epoch = headers.get("X-OpsGuardian-Route-Epoch")
    if not all((target, slot, revision, slot_epoch, route_epoch)):
        return None
    try:
        return RouteRef(
            target_id=target,
            slot=slot,
            revision_id=revision,
            slot_epoch=int(slot_epoch),
            route_epoch=int(route_epoch),
        )
    except Exception:
        return None


def _http_call(
    base_url: str,
    method: str,
    path: str,
    body: bytes | None = None,
    *,
    timeout_s: float = REQUEST_TIMEOUT_S,
) -> tuple[int, dict[str, Any], RouteRef | None]:
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = Request(f"{base_url.rstrip('/')}{path}", data=body, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=timeout_s) as resp:  # type: ignore[misc]
            assert isinstance(resp, HTTPResponse)
            raw = resp.read(MAX_BODY_BYTES + 1)
            if len(raw) > MAX_BODY_BYTES:
                raise ValueError("response exceeds max bytes")
            parsed = parse_json(raw)
            if not isinstance(parsed, dict):
                raise ValueError("expected JSON object body")
            return int(resp.status), parsed, _extract_route_headers(resp.headers)
    except HTTPError as exc:
        raw = exc.read(MAX_BODY_BYTES + 1)
        if len(raw) > MAX_BODY_BYTES:
            raise ValueError("error response exceeds max bytes") from exc
        parsed = parse_json(raw)
        if not isinstance(parsed, dict):
            raise ValueError("expected JSON object error body") from exc
        return int(exc.code), parsed, _extract_route_headers(exc.headers)


def _truncate_summary(text: str, limit: int = 300) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    return encoded[: limit - 3].decode("utf-8", errors="ignore") + "..."


def run_suite(
    *,
    base_url: str,
    subject: Literal["candidate", "active"],
    expected_route: RouteRef | None = None,
    stability_interval_s: float = STABILITY_INTERVAL_S,
    request_timeout_s: float = REQUEST_TIMEOUT_S,
    wall_timeout_s: float = SUITE_WALL_TIMEOUT_S,
) -> dict[str, Any]:
    """Execute the fixed 14-assertion black-box verification suite."""
    started_at = _utc_now()
    t0 = time.monotonic()
    suite_sha = compute_suite_sha256()
    assertions: list[dict[str, Any]] = []
    observed_routes: list[RouteRef] = []
    stability_samples = 0
    error_code: str | None = None

    def check_deadline() -> None:
        if (time.monotonic() - t0) > wall_timeout_s:
            raise TimeoutError("suite wall timeout exceeded")

    def record(aid: str, expected: str, observed: str, passed: bool) -> None:
        Assertion(
            id=aid,  # type: ignore[arg-type]
            passed=passed,
            expected_summary=_truncate_summary(expected),
            observed_summary=_truncate_summary(observed),
        )
        assertions.append(
            {
                "id": aid,
                "passed": passed,
                "expected_summary": _truncate_summary(expected),
                "observed_summary": _truncate_summary(observed),
            }
        )

    def do_check(
        aid: str,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
        expected_status: int,
        validator,
        expected_desc: str,
    ) -> bool:
        nonlocal error_code
        check_deadline()
        raw_body = canonical_json(payload) if payload is not None else None
        try:
            status, data, route_hdr = _http_call(
                base_url, method, path, raw_body, timeout_s=request_timeout_s
            )
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            if isinstance(exc, TimeoutError):
                error_code = error_code or "DEADLINE"
            record(aid, expected_desc, f"error: {exc}", False)
            return False
        if route_hdr is not None:
            observed_routes.append(route_hdr)
        elif subject == "active":
            record(aid, expected_desc, f"status={status}, missing route headers", False)
            return False
        ok = status == expected_status and validator(data)
        obs = f"status={status}, body={json.dumps(data, separators=(',', ':'))}"
        record(aid, expected_desc, obs, ok)
        return ok

    try:
        do_check(
            "HEALTH", "GET", "/health", None, 200,
            lambda d: set(d.keys()) == {"status"} and d["status"] == "ok",
            "200 {status:ok}",
        )
        do_check(
            "READY", "GET", "/ready", None, 200,
            lambda d: set(d.keys()) == {"status"} and d["status"] == "ok",
            "200 {status:ok}",
        )
        do_check(
            "PRODUCTS", "GET", "/products", None, 200,
            lambda d: set(d.keys()) == {"products"} and d["products"] == EXPECTED_PRODUCTS,
            "200 exact P100=1200,P200=2500",
        )
        for aid, sku, qty, total in (
            ("QUOTE_P100_2", "P100", 2, 2400),
            ("QUOTE_P200_3", "P200", 3, 7500),
            ("QUOTE_P100_1", "P100", 1, 1200),
            ("QUOTE_P100_10", "P100", 10, 12000),
        ):
            do_check(
                aid, "POST", "/quote", {"sku": sku, "quantity": qty}, 200,
                lambda d, s=sku, q=qty, t=total: (
                    set(d.keys()) == {"sku", "quantity", "total_cents"}
                    and d["sku"] == s and type(d["quantity"]) is int and d["quantity"] == q
                    and type(d["total_cents"]) is int and d["total_cents"] == t
                ),
                f"200 {sku} qty={qty} total={total}",
            )
        do_check(
            "QUOTE_INVALID_0", "POST", "/quote", {"sku": "P100", "quantity": 0}, 422,
            lambda d: isinstance(d.get("error"), str),
            "422 invalid quantity 0",
        )
        do_check(
            "QUOTE_INVALID_11", "POST", "/quote", {"sku": "P100", "quantity": 11}, 422,
            lambda d: isinstance(d.get("error"), str),
            "422 invalid quantity 11",
        )
        do_check(
            "QUOTE_UNKNOWN", "POST", "/quote", {"sku": "UNKNOWN_SKU", "quantity": 1}, 404,
            lambda d: isinstance(d.get("error"), str),
            "404 unknown sku",
        )
        do_check(
            "QUOTE_BOOL_INVALID", "POST", "/quote", {"sku": "P100", "quantity": True}, 422,
            lambda d: isinstance(d.get("error"), str),
            "422 boolean quantity",
        )

        for idx in (1, 2, 3):
            check_deadline()
            if stability_interval_s > 0:
                time.sleep(stability_interval_s)
            aid = f"STABILITY_{idx}"
            try:
                r_st, r_data, r_hdr = _http_call(
                    base_url, "GET", "/ready", None, timeout_s=request_timeout_s
                )
                q_st, q_data, q_hdr = _http_call(
                    base_url, "POST", "/quote",
                    canonical_json({"sku": "P100", "quantity": 2}),
                    timeout_s=request_timeout_s,
                )
                for h in (r_hdr, q_hdr):
                    if h is not None:
                        observed_routes.append(h)
                hdr_ok = subject != "active" or (r_hdr is not None and q_hdr is not None)
                ok = (
                    hdr_ok
                    and r_st == 200 and r_data == {"status": "ok"}
                    and q_st == 200 and q_data == {"sku": "P100", "quantity": 2, "total_cents": 2400}
                )
                if ok:
                    stability_samples += 1
                record(aid, "ready=200 & P100 qty2=2400", f"ready={r_st},quote={q_st}:{q_data}", ok)
            except (URLError, TimeoutError, OSError, ValueError) as exc:
                if isinstance(exc, TimeoutError):
                    error_code = error_code or "DEADLINE"
                record(aid, "ready=200 & P100 qty2=2400", f"error: {exc}", False)
    except TimeoutError:
        error_code = "DEADLINE"

    completed_at = _utc_now()
    duration_ms = max(0, int((time.monotonic() - t0) * 1000))
    route_before = observed_routes[0] if observed_routes else None
    route_after = observed_routes[-1] if observed_routes else None
    route_consistent = (
        subject == "candidate"
        or (
            bool(observed_routes)
            and all(r == route_before for r in observed_routes)
            and (expected_route is None or route_before == expected_route)
        )
    )
    if not route_consistent:
        error_code = error_code or "ROUTE_CONFLICT"

    all_ids = [a["id"] for a in assertions]
    passed = (
        error_code is None
        and len(assertions) == 14
        and tuple(all_ids) == REQUIRED_ASSERTION_IDS
        and all(a["passed"] for a in assertions)
        and stability_samples == 3
        and route_consistent
    )
    if not passed and error_code is None:
        error_code = "VERIFY_FAILED"

    return {
        "subject": subject,
        "suite_sha256": suite_sha,
        "assertions": assertions,
        "stability_samples": stability_samples,
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "passed": passed,
        "error_code": error_code,
        "observed_route_before": route_before.model_dump(mode="json") if route_before else None,
        "observed_route_after": route_after.model_dump(mode="json") if route_after else None,
    }


def validate_verifier_output(
    raw: bytes,
    *,
    expected_suite_sha256: str,
    expected_subject: Literal["candidate", "active"],
    expected_route: RouteRef | None = None,
) -> dict[str, Any]:
    """Strictly validate verifier JSON output against S26/S43 completeness and identity rules."""
    data = parse_json(raw)
    if not isinstance(data, dict):
        raise ValueError("verifier output must be a JSON object")
    if data.get("subject") != expected_subject:
        raise ValueError("verifier subject mismatch")
    if data.get("suite_sha256") != expected_suite_sha256:
        raise ValueError("verifier suite_sha256 mismatch")
    assertions = data.get("assertions")
    if not isinstance(assertions, list) or len(assertions) != 14:
        raise ValueError("verifier output must include exactly 14 assertions")
    parsed_assertions = [Assertion.model_validate(item) for item in assertions]
    ids = [a.id for a in parsed_assertions]
    if len(set(ids)) != 14 or set(ids) != set(REQUIRED_ASSERTION_IDS):
        raise ValueError("missing, duplicate, or unrecognized assertion IDs")
    if data.get("passed") is True:
        if not all(a.passed for a in parsed_assertions):
            raise ValueError("passed=True with failing assertion")
        if data.get("stability_samples") != 3 or data.get("error_code") is not None:
            raise ValueError("passed=True requires 3 stability samples and no error")
        if expected_subject == "active":
            rb_raw = data.get("observed_route_before")
            ra_raw = data.get("observed_route_after")
            if rb_raw is None or ra_raw is None:
                raise ValueError("active verification passed without route observations")
            rb = RouteRef.model_validate(rb_raw)
            ra = RouteRef.model_validate(ra_raw)
            if rb != ra or (expected_route is not None and rb != expected_route):
                raise ValueError("active verification route mismatch or mid-suite change")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OpsGuardian independent verifier")
    parser.add_argument("--url", required=True)
    parser.add_argument("--subject", choices=("candidate", "active"), required=True)
    parser.add_argument("--expected-route-json")
    parser.add_argument("--stability-interval", type=float, default=STABILITY_INTERVAL_S)
    args = parser.parse_args(argv)
    expected_route = (
        RouteRef.from_wire(args.expected_route_json.encode("utf-8"))
        if args.expected_route_json
        else None
    )
    result = run_suite(
        base_url=args.url,
        subject=args.subject,
        expected_route=expected_route,
        stability_interval_s=args.stability_interval,
    )
    print(json.dumps(result, separators=(",", ":"), ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
