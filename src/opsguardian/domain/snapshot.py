"""Generate deterministic domain schemas from the validated wire definitions."""
from pathlib import Path

from pydantic import TypeAdapter

from . import actions, api, audit, broker, context, records, transitions
from .canonical import canonical_json
from .wire import Record, WIRE_VERSION

SNAPSHOT = Path(__file__).with_name("schemas") / "domain-2.3.json"


def snapshot_bytes() -> bytes:
    schemas = {}
    for module in (actions, api, broker, context, records, transitions):
        for name, value in vars(module).items():
            if isinstance(value, type) and issubclass(value, Record) and value.__module__ == module.__name__:
                schemas[name] = value.model_json_schema(by_alias=True)
    for name, annotation in {
        "AuditEvent": audit.AuditEvent,
        "BrokerOperation": broker.BrokerOperation,
        "ControlObservation": api.ControlObservation,
        "ModelAction": actions.ModelAction,
        "Usage": records.Usage,
    }.items():
        schemas[name] = TypeAdapter(annotation).json_schema()
    return canonical_json({
        "schema_version": WIRE_VERSION,
        "records": schemas,
        "model_tool_arguments": {
            name: actions.tool_argument_schema(name)
            for name in actions.model_tool_names()
        },
    }) + b"\n"


if __name__ == "__main__":
    SNAPSHOT.parent.mkdir(exist_ok=True)
    SNAPSHOT.write_bytes(snapshot_bytes())
