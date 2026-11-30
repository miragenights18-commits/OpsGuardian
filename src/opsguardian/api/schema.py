"""Generate deterministic OpenAPI 2.3 schema from the shared FastAPI/Pydantic API."""

from __future__ import annotations

from pathlib import Path

from fastapi.openapi.utils import get_openapi
from pydantic.json_schema import models_json_schema

from opsguardian.domain.api import (
    AuditStreamData,
    ErrorResponse,
    PublicRearmRequest,
    PublicResetRequest,
    SessionRequest,
    TraceHeader,
)
from opsguardian.domain.canonical import canonical_json, canonical_sha256
from opsguardian.domain.records import ArtifactRef
from runner.config import BrokerConfig
from runner.relay import StopRelay, StopRelayConfig

from .app import create_test_app

OPENAPI_PATH = Path(__file__).resolve().parent / "openapi-2.3.json"


def generate_openapi_bytes() -> bytes:
    """Build deterministic OpenAPI JSON bytes from the actual FastAPI app."""
    sha = "0" * 64
    runtime_digest = f"sha256:{sha}"
    revision_id = canonical_sha256(
        {"source_sha256": sha, "config_sha256": sha, "runtime_digest": runtime_digest}
    )
    dummy_artifact = ArtifactRef(
        revision_id=revision_id,
        source_sha256=sha,
        config_sha256=sha,
        runtime_digest=runtime_digest,
        registry_id="orders-lab-baseline",
    )
    repo_root = Path(__file__).resolve().parents[3]
    cfg = BrokerConfig(
        runtime_dir=Path("/tmp/opsguardian-schema-placeholder"),
        compose_file=repo_root / "compose.yaml",
        base_app_dir=repo_root / "lab/application",
        baseline_config_path=repo_root / "lab/fixtures/config.json",
        fault_fixtures_dir=repo_root / "lab/fault_fixtures",
        app_runtime_digest=runtime_digest,
        known_good_artifact=dummy_artifact,
    )
    app = create_test_app(
        config=cfg,
        port=8081,
        login_secret="schema-placeholder-secret-0001",
        relay=StopRelay(StopRelayConfig(Path("/tmp/opsguardian-schema.sock"), "schema-placeholder-token")),
    )
    spec = get_openapi(title="OpsGuardian Operator API", version="2.3", routes=app.routes)
    _, extra_schemas = models_json_schema(
        [
            (SessionRequest, "validation"),
            (PublicResetRequest, "validation"),
            (PublicRearmRequest, "validation"),
            (AuditStreamData, "serialization"),
            (TraceHeader, "serialization"),
            (ErrorResponse, "serialization"),
        ],
        ref_template="#/components/schemas/{model}",
    )
    schemas = spec.setdefault("components", {}).setdefault("schemas", {})
    for name, schema_def in extra_schemas.get("$defs", {}).items():
        schemas.setdefault(name, schema_def)
    return canonical_json(spec, allow_float=True) + b"\n"


def write_openapi_schema(path: Path = OPENAPI_PATH) -> Path:
    path.write_bytes(generate_openapi_bytes())
    return path


if __name__ == "__main__":
    out = write_openapi_schema()
    print(f"wrote {out}")
