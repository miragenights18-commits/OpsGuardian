"""Public versioned API and stream records."""
import base64
import re
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from .audit import AuditEvent
from .broker import ActionView, ControlSnapshot
from .context import Decision
from .records import ErrorCode, Evidence, Incident, Mode, Report, RouteRef, Short, VerificationReceipt
from .wire import FalseValue, TrueValue, Pos, Record, Target, UInt, UTC, UUID, Version, bounded_bytes, omitted


class CursorValue(Record):
    created_at: UTC
    id: UUID

def _base64url(value: str) -> bytes:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise ValueError("noncanonical base64url")
    return raw


def _validate_cursor(value: str) -> str:
    raw = _base64url(value)
    if CursorValue.from_wire(raw).wire_bytes() != raw:
        raise ValueError("noncanonical cursor JSON")
    return value


def _validate_csrf(value: str) -> str:
    _base64url(value)
    return value


Cursor = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]+$", max_length=128), AfterValidator(_validate_cursor)]
Csrf = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$"), AfterValidator(_validate_csrf)]
Secret = Annotated[bounded_bytes(1024), Field(min_length=1, repr=False)]
IncidentPage = Annotated[list[Incident], Field(max_length=100)]
EventPage = Annotated[list[AuditEvent], Field(max_length=500)]


def query_uint(value: str, *, minimum: int, maximum: int) -> int:
    if len(value) > len(str(maximum)) or not re.fullmatch(r"0|[1-9][0-9]*", value):
        raise ValueError("expected canonical unsigned decimal")
    result = int(value)
    if not minimum <= result <= maximum:
        raise ValueError("query integer out of range")
    return result


class AvailableControl(Record):
    kind: Literal["available"]
    observed_at: UTC
    snapshot: ControlSnapshot


class UnavailableControl(Record):
    kind: Literal["unavailable"]
    observed_at: UTC
    error_code: Literal["TRANSPORT","DEPENDENCY_UNAVAILABLE"]


class TargetObservation(Record):
    target_id: Target
    observed_at: UTC = omitted()
    process_ok: bool = omitted()
    ready_ok: bool = omitted()
    functional_ok: bool = omitted()
    route: RouteRef = omitted()


class Budget(Record):
    session_cap_microusd: UInt
    reserved_microusd: UInt
    settled_microusd: UInt
    remaining_microusd: UInt

ControlObservation = Annotated[AvailableControl | UnavailableControl, Field(discriminator="kind")]
Decisions = Annotated[list[Decision], Field(max_length=12)]
Actions = Annotated[list[ActionView], Field(max_length=50)]
Verifications = Annotated[list[VerificationReceipt], Field(max_length=50)]


class HealthResponse(Record):
    schema_version: Version
    process_ok: TrueValue
    runner_reachable: bool


class StatusResponse(Record):
    schema_version: Version
    control: ControlObservation
    runner_reachable: bool
    mode: Mode
    active_incident_id: UUID|None
    target: TargetObservation
    budget: Budget
    last_event_sequence: UInt

    @model_validator(mode="after")
    def reachability_matches(self):
        if self.runner_reachable != (self.control.kind == "available"):
            raise ValueError("control observation and reachability disagree")
        return self


class IncidentsResponse(Record):
    schema_version: Version
    items: IncidentPage
    next_cursor: Cursor|None


class IncidentDetailResponse(Record):
    schema_version: Version
    incident: Incident
    evidence: list[Evidence]
    decisions: Decisions
    actions: Actions
    verifications: Verifications
    report: Report | None

    @model_validator(mode="after")
    def match_incident(self):
        records = (*self.evidence, *self.decisions, *self.actions, *self.verifications)
        if any(record.incident_id != self.incident.id for record in records):
            raise ValueError("detail record belongs to another incident")
        if sum(len(evidence.excerpt.encode("utf-8")) for evidence in self.evidence) > 2 * 1024**2:
            raise ValueError("detail exceeds evidence budget")
        if self.report and (
            self.report.incident_id != self.incident.id
            or self.report.outcome != self.incident.outcome
            or self.report.report_id != self.incident.report_ref
        ):
            raise ValueError("report does not match incident")
        return self


class EventsResponse(Record):
    schema_version: Version
    items: EventPage
    next_after: UInt


class PublicResetRequest(Record):
    expected_generation: UInt
    confirm: TrueValue


class PublicRearmRequest(Record):
    expected_generation: UInt
    confirm: TrueValue
    target_id: Target
    expected_episode_id: UUID


class PublicControlResponse(Record):
    schema_version: Version
    control: AvailableControl


class PublicRearmResponse(Record):
    schema_version: Version
    control: AvailableControl
    episode_id: UUID


class SessionRequest(Record):
    operator_secret: Secret


class SessionResponse(Record):
    schema_version: Version
    authenticated: TrueValue
    csrf_token: Csrf


class LogoutResponse(Record):
    schema_version: Version
    authenticated: FalseValue


class AuditStreamData(Record):
    schema_version: Version
    event: AuditEvent


class TraceHeader(Record):
    schema_version: Version
    mode: Mode
    first_sequence: Pos|None
    last_sequence: Pos|None

    @model_validator(mode="after")
    def valid_range(self):
        if self.first_sequence is None or self.last_sequence is None:
            if self.first_sequence is not self.last_sequence:
                raise ValueError("empty trace requires both null bounds")
        elif self.first_sequence > self.last_sequence:
            raise ValueError("trace sequence bounds reversed")
        return self


class Error(Record):
    code: ErrorCode
    message: Short
    request_id: UUID


class ErrorResponse(Record):
    error: Error
