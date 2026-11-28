"""Shared strict wire primitives."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BeforeValidator, BaseModel, ConfigDict, Field, WithJsonSchema

from .canonical import canonical_json, parse_json

WIRE_VERSION = "2.3"
Version = Literal[WIRE_VERSION]
UInt = Annotated[int, Field(ge=0, le=2**53 - 1)]
Pos = Annotated[int, Field(ge=1, le=2**53 - 1)]
UUID = Annotated[str, Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")]
SHA = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Target = Literal["orders-lab"]
Slot = Literal["A", "B"]


def _utc(value: str) -> str:
    datetime.fromisoformat(value)
    return value


UTC = Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$"), AfterValidator(_utc)]


def bounded_bytes(limit: int):
    def validate(value: str) -> str:
        if len(value.encode("utf-8")) > limit:
            raise ValueError("UTF-8 byte limit exceeded")
        return value

    return Annotated[str, AfterValidator(validate), WithJsonSchema(
        {"type": "string", "maxLength": limit, "x-max-utf8-bytes": limit}
    )]


Summary = bounded_bytes(1000)


class Record(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)

    @classmethod
    def from_wire(cls, raw: bytes):
        return cls.model_validate(parse_json(raw))

    def wire_bytes(self) -> bytes:
        return canonical_json(self.model_dump(mode="json", by_alias=True, exclude_unset=True))


def omitted():
    """Represent an absent field without allowing explicit JSON null."""
    return Field(default_factory=lambda: None)

def require_bool(value):
    if type(value) is not bool:
        raise ValueError("expected a JSON boolean")
    return value


def require_int(value):
    if type(value) is not int:
        raise ValueError("expected a JSON integer")
    return value


TrueValue = Annotated[Literal[True], BeforeValidator(require_bool)]
FalseValue = Annotated[Literal[False], BeforeValidator(require_bool)]
