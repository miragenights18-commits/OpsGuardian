"""Audit event details discriminated by the outer event type."""
from functools import reduce
from operator import or_
from typing import Annotated, Literal

from pydantic import Field, create_model

from .broker import PolicyDecision
from .records import ActionPhase, ControlState, Effect, ErrorCode, Ids, IncidentState, Outcome, RouteRef, Usage
from .wire import Pos, Record, Summary, UInt, UTC, UUID, omitted


class MonitorDetails(Record):
    sample_id: UUID
    process_ok: bool
    ready_ok: bool
    functional_ok: bool


class EpisodeDetails(Record):
    episode_id: UUID


class CloseDetails(Record):
    episode_id: UUID
    outcome: Outcome


class ReservationDetails(Record):
    reservation_id: UUID


class ActionDetails(Record):
    phase: ActionPhase
    effect: Effect = omitted()


class VerificationDetails(Record):
    verification_id: UUID
    passed: bool


class RouteDetails(Record):
    before: RouteRef
    after: RouteRef


class ControlDetails(Record):
    control_state: ControlState


class LeaseDetails(Record):
    lease_id: UUID


class ReconcileDetails(Record):
    reconciled: bool


class ActionReconciledDetails(Record):
    reconciliation_id: UUID
    effect: Effect


class BootstrapDetails(Record):
    check_id: UUID
    passed: bool


class OperatorDetails(Record):
    operation_id: UUID
    phase: ActionPhase


class ReportDetails(Record):
    report_id: UUID

class EmptyDetails(Record):
    pass


class Event(Record):
    sequence: Pos
    event_id: UUID
    timestamp: UTC
    incident_id: UUID = omitted()
    action_id: UUID = omitted()
    generation: UInt
    actor: Literal["monitor", "controller", "policy", "broker", "verifier", "operator", "system"]
    state_from: IncidentState = omitted()
    state_to: IncidentState = omitted()
    summary: Summary
    error_code: ErrorCode = omitted()
    evidence_ids: Ids
    policy_decision: PolicyDecision = omitted()
    duration_ms: UInt = omitted()
    usage: Usage = omitted()


_DETAILS = {
    MonitorDetails: "MONITOR_SAMPLE",
    EpisodeDetails: "INCIDENT_OPENED REARM",
    CloseDetails: "INCIDENT_CLOSED",
    EmptyDetails: "STATE_CHANGED EVIDENCE_ADDED MODEL_INVALID PROVIDER_ERROR POLICY_ALLOWED POLICY_DENIED ERROR",
    ReservationDetails: "MODEL_REQUESTED MODEL_DECISION BUDGET_RESERVED BUDGET_SETTLED",
    ActionDetails: "ACTION_INTENT ACTION_ACCEPTED ACTION_STARTED ACTION_FINISHED",
    VerificationDetails: "VERIFICATION_FINISHED",
    RouteDetails: "ROUTE_CHANGED ROLLBACK_FINISHED",
    ControlDetails: "STOP_REQUESTED STOP_ACK STOP_UNKNOWN RESET",
    LeaseDetails: "LEASE_ACQUIRED LEASE_RELEASED LEASE_EXPIRED",
    ReconcileDetails: "RECONCILIATION",
    ActionReconciledDetails: "ACTION_RECONCILED",
    BootstrapDetails: "BOOTSTRAP_CHECK",
    OperatorDetails: "HARNESS_EVENT OPERATOR_INTENT OPERATOR_RECEIPT",
    ReportDetails: "REPORT_WRITTEN",
}
AuditEvent = Annotated[reduce(or_, (
    create_model(
        details.__name__.removesuffix("Details") + "Event",
        __base__=Event,
        event_type=(Literal[*names.split()], ...), sanitized_details=(details, ...),
    )
    for details, names in _DETAILS.items()
)), Field(discriminator="event_type")]
