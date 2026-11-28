"""Typed model proposals and canonical argument schema registry."""

from functools import reduce
from operator import or_
from typing import Annotated, Literal

from pydantic import BeforeValidator, Field, JsonValue, TypeAdapter, create_model, model_validator

from .canonical import canonical_json
from .wire import Record, UUID, require_int

type Text300 = Annotated[str, Field(min_length=1, max_length=300)]


class EmptyArguments(Record):
    pass


class LogArguments(Record):
    component: Literal["app", "dependency"]
    lines: Annotated[int, Field(ge=1, le=100)]


class SourceArguments(Record):
    file: Literal["business", "config"]


class CatalogPortChange(Record):
    key: Literal["catalog_port"]
    value: Annotated[Literal[8001, 8002], BeforeValidator(require_int)]


class TimeoutChange(Record):
    key: Literal["request_timeout_ms"]
    value: Annotated[int, Field(ge=200, le=3000)]


ConfigurationChange = Annotated[CatalogPortChange | TimeoutChange, Field(discriminator="key")]


class EscalationArguments(Record):
    reason: Text300


_ARGUMENTS = {
    "get_health": EmptyArguments,
    "get_logs": LogArguments,
    "get_revision": EmptyArguments,
    "get_recent_diff": EmptyArguments,
    "probe_dependency": EmptyArguments,
    "read_source": SourceArguments,
    "stage_config": ConfigurationChange,
    "stage_known_good": EmptyArguments,
    "restart_dependency": EmptyArguments,
    "escalate": EscalationArguments,
}

ToolName = Literal[*_ARGUMENTS]
_variants = tuple(
    create_model(
        "".join(part.capitalize() for part in name.split("_")) + "Action",
        __base__=Record,
        name=(Literal[name], ...),
        arguments=(arguments, ...),
    )
    for name, arguments in _ARGUMENTS.items()
)

ModelAction = Annotated[reduce(or_, _variants), Field(discriminator="name")]


def tool_argument_schema(name: str) -> dict:
    return TypeAdapter(_ARGUMENTS[name]).json_schema()


class ToolDescriptor(Record):
    name: ToolName
    argument_schema: dict[str, JsonValue] = Field(alias="schema")

    @model_validator(mode="after")
    def canonical_schema_matches(self):
        if canonical_json(self.argument_schema) != canonical_json(tool_argument_schema(self.name)):
            raise ValueError("tool schema does not match the registered argument schema")
        return self


class ModelProposal(Record):
    hypothesis: Annotated[str, Field(min_length=1, max_length=600)]
    evidence_ids: Annotated[list[UUID], Field(max_length=16)]
    uncertainty: Literal["low", "medium", "high"]
    action: ModelAction
    expected_result: Text300

    @model_validator(mode="after")
    def evidence_required(self):
        if len(self.evidence_ids) != len(set(self.evidence_ids)):
            raise ValueError("duplicate evidence ID")
        if self.action.name != "escalate" and not self.evidence_ids:
            raise ValueError("action requires evidence")
        return self


def model_tool_names() -> tuple[str, ...]:
    return tuple(_ARGUMENTS)
