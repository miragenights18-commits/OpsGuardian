"""Closed broker protocol records and receipt validation."""
from functools import reduce
from operator import or_
from typing import Annotated, Literal

from pydantic import Field, create_model, model_validator

from .actions import CatalogPortChange, EmptyArguments, LogArguments, SourceArguments, TimeoutChange
from .canonical import canonical_sha256
from .records import (
    ActionPhase, CandidateRef, ControlState, Effect, ErrorCode, Ids,
    Outcome, RouteRef, Short, TERMINAL_OUTCOMES, ToolStatus, VerificationReceipt,
)
from .wire import FalseValue, TrueValue, Pos, Record, SHA, Summary, Target, UInt, UTC, UUID, Version, omitted

PolicyVersion = Annotated[str, Field(min_length=1, max_length=32)]
PendingPhase = Literal["ACCEPTED", "RUNNING"]
ReceiptPhase = Literal["ACCEPTED", "RUNNING", "FINISHED", "REJECTED", "UNKNOWN"]
CloseState = Literal[*TERMINAL_OUTCOMES]
ResolutionOutcome = Literal["recovered", "rollback_recovered", "self_recovered"]
Scenario = Literal["config", "dependency", "regression", "compound"]


class CatalogStrategy(CatalogPortChange):
    kind: Literal["config"]


class TimeoutStrategy(TimeoutChange):
    kind: Literal["config"]


class KnownGoodStrategy(Record):
    kind: Literal["known_good"]


class CandidateArguments(Record):
    candidate_id: UUID


class ReconcileArguments(Record):
    action_id: UUID = omitted()


class RollbackArguments(Record):
    promotion_action_id: UUID


class FinalizeArguments(Record):
    verification_id: UUID
    outcome: ResolutionOutcome
    expected_incident_version: UInt

class PromoteArguments(CandidateArguments):
    verification_id: UUID


class CreateArguments(Record):
    strategy: CatalogStrategy | TimeoutStrategy | KnownGoodStrategy


CONTROLLER_INITIAL_DIAGNOSTICS = frozenset(
    {"inspect_health", "inspect_revision", "inspect_diff", "inspect_dependency", "inspect_logs"}
)


_OPERATIONS = {
    "inspect_health": EmptyArguments,
    "inspect_logs": LogArguments,
    "inspect_revision": EmptyArguments,
    "inspect_diff": EmptyArguments,
    "inspect_dependency": EmptyArguments,
    "inspect_source": SourceArguments,
    "create_candidate": CreateArguments,
    "verify_candidate": CandidateArguments,
    "discard_candidate": CandidateArguments,
    "promote_candidate": PromoteArguments,
    "rollback_slot": RollbackArguments,
    "restart_dependency": EmptyArguments,
    "verify_active": EmptyArguments,
    "reconcile": ReconcileArguments,
    "finalize_resolution": FinalizeArguments,
}
OperationName = Literal[*_OPERATIONS]
BrokerOperation = Annotated[reduce(or_, (
    create_model(
        "".join(segment.capitalize() for segment in name.split("_")) + "Operation",
        __base__=Record, name=(Literal[name], ...), arguments=(arguments, ...),
    )
    for name, arguments in _OPERATIONS.items()
)), Field(discriminator="name")]


class PolicyDecision(Record):
    decision_id: UUID
    policy_version: PolicyVersion
    verdict: Literal["allowed","denied"]
    error_code: ErrorCode = omitted()

    @model_validator(mode="after")
    def denied_requires_error(self):
        if (self.verdict == "denied") != (self.error_code is not None):
            raise ValueError("policy verdict and error disagree")
        return self


class ActionEnvelope(Record):
    protocol_version: Version
    action_id: UUID
    incident_id: UUID
    target_id: Target
    lease_id: UUID
    generation: UInt
    expected_route: RouteRef
    deadline_at: UTC
    policy_version: PolicyVersion
    decision_id: UUID = omitted()
    operation: BrokerOperation
    intent_sha256: SHA

    def intent_payload(self):
        return self.model_dump(mode="json", exclude_unset=True, exclude={"intent_sha256"})

    @model_validator(mode="after")
    def check_intent(self):
        if canonical_sha256(self.intent_payload()) != self.intent_sha256:
            raise ValueError("intent digest mismatch")
        if self.operation.name in {
            "verify_candidate", "discard_candidate", "promote_candidate", "rollback_slot",
            "verify_active", "reconcile", "finalize_resolution",
        }:
            if self.decision_id is not None:
                raise ValueError("controller lifecycle operation cannot carry a decision ID")
        elif self.decision_id is None and self.operation.name not in CONTROLLER_INITIAL_DIAGNOSTICS:
            raise ValueError("model operation requires a decision ID")
        return self


class ToolResult(Record):
    action_id: UUID
    status: ToolStatus
    error_code: ErrorCode = omitted()
    started_at: UTC = omitted()
    completed_at: UTC
    duration_ms: UInt
    observed_route: RouteRef = omitted()
    candidate: CandidateRef = omitted()
    evidence_ids: Ids
    result_summary: Summary
    artifact_refs: Ids
    effect: Effect
    receipt_id: UUID = omitted()

    @model_validator(mode="after")
    def validate_result(self):
        if self.started_at and self.started_at > self.completed_at:
            raise ValueError("action timestamps reversed")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("duplicate result evidence")
        return self


class Reconciliation(Record):
    reconciliation_id: UUID
    action_id: UUID
    incident_id: UUID
    operation: OperationName
    started_at: UTC
    observed_at: UTC
    recorded_at: UTC
    route: RouteRef|None
    control_state: ControlState
    generation: UInt
    effect: Effect
    evidence_refs: Ids
    audit_sequence: Pos

    @model_validator(mode="after")
    def timestamp_order(self):
        if not self.started_at <= self.observed_at <= self.recorded_at:
            raise ValueError("reconciliation timestamps reversed")
        return self


def validate_phase_result(phase, result):
    if result is None:
        if phase in ("FINISHED", "REJECTED"):
            raise ValueError("terminal result required")
        return
    match phase:
        case "FINISHED":
            valid = result.status in ("OK", "FAILED", "TIMEOUT", "CANCELLED") and result.effect in ("none", "applied")
        case "REJECTED":
            valid = result.status == "DENIED" and result.effect == "none"
        case "UNKNOWN":
            valid = result.status == "UNKNOWN" and result.effect == "unknown"
        case _:
            valid = False
    if not valid:
        raise ValueError("invalid action phase, status and effect")


class Acceptance(Record):
    action_id: UUID
    phase: PendingPhase
    receipt_available: FalseValue


class Receipt(Record):
    action_id: UUID
    phase: ReceiptPhase
    result: ToolResult = omitted()
    verification: VerificationReceipt = omitted()
    reconciliation: Reconciliation = omitted()

    def matches_verification_intent(self, intent: ActionEnvelope) -> bool:
        """Check the lineage of a passing or failed verifier result."""
        receipt = self.verification
        if not self._verification_result_compatible() or self.action_id != intent.action_id:
            return False
        if (receipt.incident_id, receipt.generation) != (intent.incident_id, intent.generation):
            return False
        match intent.operation.name:
            case "verify_active":
                return (
                    receipt.subject == "active" and receipt.route == intent.expected_route
                    and (self.result.observed_route is None or self.result.observed_route == receipt.route)
                )
            case "verify_candidate":
                candidate = self.result.candidate if self.result else None
                return (
                    receipt.subject == "candidate"
                    and candidate is not None
                    and receipt.candidate_id == intent.operation.arguments.candidate_id == candidate.candidate_id
                    and candidate.incident_id == intent.incident_id
                    and candidate.created_generation == intent.generation
                    and candidate.base_route == intent.expected_route
                    and receipt.revision_id == candidate.artifact.revision_id
                    and receipt.slot_epoch == candidate.slot_epoch
                    and (receipt.route is None or receipt.route.slot == candidate.slot)
                )
            case _:
                return False

    def has_passing_verification(self, intent: ActionEnvelope) -> bool:
        """Check the passing result and lineage before independent admission checks."""
        return self.matches_verification_intent(intent) and self.verification.passed

    def _verification_result_compatible(self) -> bool:
        verification, result = self.verification, self.result
        if self.phase != "FINISHED" or verification is None or result is None:
            return False
        if result.action_id != self.action_id or verification.action_id != self.action_id:
            return False
        if result.effect != "none":
            return False
        if verification.passed:
            return result.status == "OK" and result.error_code is None
        return result.status in ("FAILED", "TIMEOUT", "CANCELLED")

    @model_validator(mode="after")
    def receipt_bindings(self):
        validate_phase_result(self.phase, self.result)
        if self.result is not None and (self.result.action_id != self.action_id or self.result.evidence_ids):
            raise ValueError("invalid broker result binding or evidence")
        if self.verification is not None and not self._verification_result_compatible():
            raise ValueError("invalid verification action binding")
        if self.reconciliation and (self.phase != "UNKNOWN" or self.reconciliation.action_id != self.action_id):
            raise ValueError("invalid reconciliation binding")
        return self


class ActionView(Record):
    action_id: UUID
    incident_id: UUID
    operation: OperationName
    phase: ActionPhase
    intent_sha256: SHA
    created_at: UTC
    result: ToolResult = omitted()
    reconciliation: Reconciliation = omitted()

    @model_validator(mode="after")
    def projected_bindings(self):
        if self.phase in ("PROPOSED", "INTENT_RECORDED"):
            if self.result is not None:
                raise ValueError("pre-admission projection cannot contain a broker result")
        elif self.result is not None:
            validate_phase_result(self.phase, self.result)
            if self.result.action_id != self.action_id:
                raise ValueError("projected result action mismatch")
        detail = self.reconciliation
        if detail is not None and (
            self.phase != "UNKNOWN"
            or (detail.action_id, detail.incident_id, detail.operation)
            != (self.action_id, self.incident_id, self.operation)
        ):
            raise ValueError("projected reconciliation lineage mismatch")
        return self


class ControlSnapshot(Record):
    state: ControlState
    generation: UInt
    requested_at: UTC = omitted()
    ack_at: UTC = omitted()
    reason: Short = omitted()
    reconciled: bool
    runner_ready: bool
    route: RouteRef = omitted()

    @model_validator(mode="after")
    def acknowledgement(self):
        if self.ack_at is not None and (
            self.state != "STOPPED" or self.requested_at is None or self.ack_at < self.requested_at
        ):
            raise ValueError("invalid STOP acknowledgement")
        return self


class StopRequest(Record):
    protocol_version: Version


class ResetRequest(Record):
    protocol_version: Version
    expected_generation: UInt
    confirm: TrueValue


class RearmRequest(Record):
    protocol_version: Version
    expected_generation: UInt
    confirm: TrueValue
    target_id: Target
    expected_episode_id: UUID


class RearmResponse(Record):
    control: ControlSnapshot
    episode_id: UUID


class LeaseAcquireRequest(Record):
    protocol_version: Version
    incident_id: UUID
    target_id: Target
    generation: UInt


class LeaseAcquireResponse(Record):
    lease_id: UUID
    expires_at: UTC
    generation: UInt


class LeaseHeartbeatRequest(Record):
    protocol_version: Version
    incident_id: UUID
    lease_id: UUID
    generation: UInt


class LeaseHeartbeatResponse(Record):
    expires_at: UTC


class LeaseReleaseRequest(Record):
    protocol_version: Version
    incident_id: UUID
    lease_id: UUID
    generation: UInt


class CloseRequest(Record):
    protocol_version: Version
    expected_incident_version: UInt
    generation: UInt
    lease_id: UUID = omitted()
    terminal_state: CloseState
    error_code: ErrorCode = omitted()
    outcome: Outcome

    @model_validator(mode="after")
    def matching_outcome(self):
        if self.outcome != TERMINAL_OUTCOMES[self.terminal_state]:
            raise ValueError("terminal state and outcome do not match")
        return self


class FaultRequest(Record):
    protocol_version: Version
    operation_id: UUID
    expected_generation: UInt
    expected_route: RouteRef
    scenario: Scenario


class OperatorAcceptance(Record):
    operation_id: UUID
    phase: PendingPhase
    receipt_available: FalseValue


class OperatorIntent(Record):
    operation_id: UUID
    expected_generation: UInt
    expected_route: RouteRef
    scenario: Scenario
    admitted_at: UTC


class OperatorResult(Record):
    effect: Effect
    status: ToolStatus
    generation: UInt
    before: RouteRef
    after: RouteRef = omitted()
    completed_at: UTC
    error_code: ErrorCode = omitted()


class OperatorReceipt(Record):
    operation_id: UUID
    phase: ReceiptPhase
    result: OperatorResult = omitted()

    @model_validator(mode="after")
    def phase_result(self):
        validate_phase_result(self.phase, self.result)
        return self
