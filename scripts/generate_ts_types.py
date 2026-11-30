"""Generate TypeScript types for the A07b dashboard from the OpenAPI 2.3 schema."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
OPENAPI_PATH = REPO_ROOT / "src" / "opsguardian" / "api" / "openapi-2.3.json"
TS_OUT_PATH = REPO_ROOT / "dashboard" / "src" / "types" / "api.ts"


def _ts_type(node: dict[str, Any], defs: dict[str, Any] | None = None) -> str:
    if "$ref" in node:
        return node["$ref"].rsplit("/", 1)[-1]
    if "const" in node:
        return json.dumps(node["const"])
    if "enum" in node:
        return " | ".join(json.dumps(v) for v in node["enum"])
    if "anyOf" in node:
        return " | ".join(_ts_type(sub, defs) for sub in node["anyOf"])
    if "oneOf" in node:
        return " | ".join(_ts_type(sub, defs) for sub in node["oneOf"])
    kind = node.get("type")
    if kind == "null":
        return "null"
    if kind == "boolean":
        return "boolean"
    if kind in ("integer", "number"):
        return "number"
    if kind == "string":
        return "string"
    if kind == "array":
        item_t = _ts_type(node.get("items", {}), defs)
        return f"Array<{item_t}>"
    if kind == "object":
        props = node.get("properties", {})
        if not props:
            return "Record<string, unknown>"
        req = set(node.get("required", []))
        parts: list[str] = []
        for pname in sorted(props):
            opt = "" if pname in req else "?"
            parts.append(f"  {pname}{opt}: {_ts_type(props[pname], defs)};")
        return "{\n" + "\n".join(parts) + "\n}"
    return "unknown"


def generate_ts_source(spec_path: Path = OPENAPI_PATH) -> str:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    schemas: dict[str, Any] = spec.get("components", {}).get("schemas", {})
    lines = [
        "/* Generated from src/opsguardian/api/openapi-2.3.json via scripts/generate_ts_types.py. Do not edit manually. */",
        "",
    ]
    for name in sorted(schemas):
        schema = schemas[name]
        if schema.get("type") == "object" and "properties" in schema:
            req = set(schema.get("required", []))
            lines.append(f"export interface {name} {{")
            for pname in sorted(schema["properties"]):
                opt = "" if pname in req else "?"
                lines.append(f"  {pname}{opt}: {_ts_type(schema['properties'][pname])};")
            lines.append("}")
        else:
            lines.append(f"export type {name} = {_ts_type(schema)};")
        lines.append("")
    if "AuditStreamData" in schemas:
        lines.append('export type AuditEvent = AuditStreamData["event"];')
        lines.append("")
    return "\n".join(lines)


def write_ts_types(out_path: Path = TS_OUT_PATH) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(generate_ts_source(), encoding="utf-8")
    return out_path


if __name__ == "__main__":
    written = write_ts_types()
    print(f"wrote {written}")
