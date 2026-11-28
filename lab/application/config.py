"""Strict configuration loading and validation for the lab quote application."""

from dataclasses import dataclass
import json
from pathlib import Path

ALLOWED_CATALOG_PORTS = frozenset({8001, 8002})
MIN_TIMEOUT_MS = 200
MAX_TIMEOUT_MS = 3000
ALLOWED_CATALOG_HOSTS = frozenset({"127.0.0.1", "localhost", "catalog-a", "catalog-b", "catalog"})


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def _reject_nonfinite(_value: str) -> object:
    raise ValueError("nonfinite JSON number")


def parse_strict_json_object(raw: bytes, *, max_bytes: int = 4096) -> dict[str, object]:
    """Decode UTF-8 strict JSON object without duplicate keys or NaN/Infinity."""
    if len(raw) > max_bytes:
        raise ValueError("request body exceeds size limit")
    data = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_reject_duplicates,
        parse_constant=_reject_nonfinite,
    )
    if not isinstance(data, dict):
        raise ValueError("expected JSON object")
    return data


@dataclass(frozen=True)
class LabConfig:
    """Validated runtime configuration for the order-quotation service."""

    catalog_port: int
    request_timeout_ms: int
    catalog_host: str = "127.0.0.1"

    def __post_init__(self) -> None:
        if type(self.catalog_port) is not int or self.catalog_port not in ALLOWED_CATALOG_PORTS:
            raise ValueError("catalog_port must be strict integer 8001 or 8002")
        if (
            type(self.request_timeout_ms) is not int
            or not (MIN_TIMEOUT_MS <= self.request_timeout_ms <= MAX_TIMEOUT_MS)
        ):
            raise ValueError("request_timeout_ms must be strict integer in 200..3000")
        if self.catalog_host not in ALLOWED_CATALOG_HOSTS:
            raise ValueError("catalog_host is not in trusted allowlist")

    def canonical_config_dict(self) -> dict[str, int]:
        return {
            "catalog_port": self.catalog_port,
            "request_timeout_ms": self.request_timeout_ms,
        }


def load_lab_config(config_path: Path, *, catalog_host: str = "127.0.0.1") -> LabConfig:
    """Load and strictly validate a lab configuration JSON file."""
    data = parse_strict_json_object(config_path.read_bytes())
    expected_keys = {"catalog_port", "request_timeout_ms"}
    if set(data.keys()) != expected_keys:
        raise ValueError("configuration must contain exactly catalog_port and request_timeout_ms")
    return LabConfig(
        catalog_port=data["catalog_port"],  # type: ignore[arg-type]
        request_timeout_ms=data["request_timeout_ms"],  # type: ignore[arg-type]
        catalog_host=catalog_host,
    )
