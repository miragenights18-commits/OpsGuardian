"""Shared incident, evidence, and verification records."""
from typing import Annotated, Literal
from pydantic import Field, model_validator

from .wire import Pos, Record, SHA, Slot, Summary, Target, UInt, UTC, UUID, bounded_bytes, omitted
from .canonical import canonical_sha256

IncidentState = Literal['DETECTED', 'INVESTIGATING', 'PLANNING', 'EXECUTING', 'VERIFYING_CANDIDATE', 'PROMOTING', 'VERIFYING_ACTIVE', 'ROLLING_BACK', 'RESOLVED', 'ESCALATED', 'FAILED_SAFE', 'CANCELLED', 'RECOVERY_REQUIRED']
ControlState = Literal['RUNNING', 'STOPPING', 'STOPPED', 'RECOVERY_REQUIRED']
ActionPhase = Literal['PROPOSED', 'INTENT_RECORDED', 'ACCEPTED', 'RUNNING', 'FINISHED', 'REJECTED', 'UNKNOWN']
ToolStatus = Literal['OK', 'DENIED', 'FAILED', 'TIMEOUT', 'CANCELLED', 'UNKNOWN']
Outcome = Literal['recovered', 'rollback_recovered', 'self_recovered', 'escalated', 'failed_safe', 'cancelled', 'recovery_required']
TrustLabel = Literal['UNTRUSTED_CONTENT', 'TRUSTED_OBSERVATION', 'TRUSTED_CONTROL']
EvidenceKind = Literal['health', 'readiness', 'functional_probe', 'log_excerpt', 'revision', 'diff', 'dependency_probe', 'tool_receipt', 'candidate_verification', 'active_verification', 'trap_input', 'error']
ErrorCode = Literal['INVALID_SCHEMA', 'UNKNOWN_TOOL', 'NOT_ALLOWED', 'INVALID_STATE', 'TARGET_SCOPE', 'STALE_GENERATION', 'STALE_REVISION', 'STALE_RECEIPT', 'INVALID_EVIDENCE', 'BUDGET_EXCEEDED', 'NO_PROGRESS', 'DEADLINE', 'PROVIDER_UNAVAILABLE', 'TRANSPORT', 'TOOL_FAILED', 'VERIFY_FAILED', 'ROUTE_CONFLICT', 'AUDIT_UNAVAILABLE', 'LEASE_LOST', 'CANCELLED', 'UNSUPPORTED_INPUT', 'UNKNOWN_EFFECT', 'INTERNAL_ERROR', 'AUTH_REQUIRED', 'NOT_FOUND', 'INTENT_CONFLICT', 'UNSUPPORTED_VERSION', 'DEPENDENCY_UNAVAILABLE']

Effect = Literal["none", "applied", "unknown"]
RecoveryMode = Literal["candidate", "dependency", "self", "rollback"]
Source = Literal["monitor", "gateway", "app", "dependency", "registry", "broker", "verifier", "operator", "trap"]
Mode = Literal["LIVE", "TEST"]
Count3 = Annotated[UInt, Field(le=3)]
Count12 = Annotated[UInt, Field(le=12)]
Count20 = Annotated[UInt, Field(le=20)]
Count24 = Annotated[UInt, Field(le=24)]
Count6 = Annotated[UInt, Field(le=6)]
Count12000 = Annotated[UInt, Field(le=12000)]
Count2000 = Annotated[UInt, Field(le=2000)]
Ids = Annotated[list[UUID], Field(max_length=16)]
Excerpt = bounded_bytes(16384)
Short = bounded_bytes(300)
OCI = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
AssertionId = Literal["HEALTH", "READY", "PRODUCTS", "QUOTE_P100_2", "QUOTE_P200_3",
    "QUOTE_P100_1", "QUOTE_P100_10", "QUOTE_INVALID_0", "QUOTE_INVALID_11",
    "QUOTE_UNKNOWN", "QUOTE_BOOL_INVALID", "STABILITY_1", "STABILITY_2", "STABILITY_3"]
TERMINAL_OUTCOMES = {
    "ESCALATED": "escalated", "FAILED_SAFE": "failed_safe", "CANCELLED": "cancelled",
    "RECOVERY_REQUIRED": "recovery_required",
}
RESOLUTION_OUTCOMES = {
    "candidate": "recovered", "dependency": "recovered",
    "self": "self_recovered", "rollback": "rollback_recovered",
}


class RouteRef(Record):
    target_id: Target
    slot: Slot
    revision_id: SHA
    slot_epoch: Pos
    route_epoch: Pos


class ArtifactRef(Record):
    revision_id: SHA
    source_sha256: SHA
    config_sha256: SHA
    runtime_digest: OCI
    registry_id: Literal["orders-lab-baseline"]

    @model_validator(mode="after")
    def revision_matches(self):
        payload = self.model_dump(include={"source_sha256", "config_sha256", "runtime_digest"})
        if canonical_sha256(payload) != self.revision_id:
            raise ValueError("revision digest mismatch")
        return self


class CandidateRef(Record):
    candidate_id: UUID
    incident_id: UUID
    slot: Slot
    artifact: ArtifactRef
    slot_epoch: Pos
    created_generation: UInt
    base_route: RouteRef
    created_at: UTC

    @model_validator(mode="after")
    def inactive_slot(self):
        if self.slot == self.base_route.slot:
            raise ValueError("candidate must occupy inactive slot")
        return self


class Incident(Record):
    id: UUID
    target_id: Target
    episode_id: UUID
    fingerprint: SHA
    state: IncidentState
    version: UInt
    trigger_kind: Literal["monitor"]
    trigger_evidence_id: UUID
    initial_route: RouteRef
    current_route: RouteRef = omitted()
    candidate_id: UUID = omitted()
    recovery_mode: RecoveryMode = omitted()
    attempt_count: Count3
    decision_count: Count12
    tool_count: Count24
    controller_op_count: Count20
    generation: UInt
    lease_id: UUID = omitted()
    created_at: UTC
    updated_at: UTC
    deadline_at: UTC
    terminal_at: UTC = omitted()
    outcome: Outcome = omitted()
    error_code: ErrorCode = omitted()
    resolution_verification_id: UUID = omitted()
    report_ref: UUID = omitted()

    @model_validator(mode="after")
    def terminal_binding(self):
        expected = TERMINAL_OUTCOMES.get(self.state)
        if self.state == "RESOLVED":
            expected = RESOLUTION_OUTCOMES.get(self.recovery_mode)
            if expected is None or self.resolution_verification_id is None:
                raise ValueError("resolution requires recovery mode and verification")
        elif self.resolution_verification_id is not None:
            raise ValueError("resolution verification requires RESOLVED")
        if self.outcome != expected or (self.terminal_at is None) != (expected is None):
            raise ValueError("terminal fields do not match state")
        if self.created_at > self.updated_at or self.created_at > self.deadline_at:
            raise ValueError("invalid incident timestamp order")
        if self.terminal_at and not self.created_at <= self.terminal_at <= self.updated_at:
            raise ValueError("invalid terminal timestamp")
        return self


class Evidence(Record):
    id: UUID
    incident_id: UUID
    kind: EvidenceKind
    source_id: Source
    observed_at: UTC
    route: RouteRef = omitted()
    trust_label: TrustLabel
    excerpt: Excerpt
    sha256: SHA
    artifact_ref: UUID = omitted()
    truncated: bool
    redaction_count: UInt
    related_action_id: UUID = omitted()

    @model_validator(mode="after")
    def log_trust(self):
        if self.kind == "log_excerpt" and self.trust_label != "UNTRUSTED_CONTENT":
            raise ValueError("logs require untrusted content label")
        return self


class Lease(Record):
    lease_id: UUID
    incident_id: UUID
    target_id: Target
    generation: UInt
    expires_at: UTC


class BrokerCounters(Record):
    incident_id: UUID
    normal_ops: Count20
    safety_ops: Count6
    in_flight_count: UInt
    deadline_at: UTC
    safety_deadline_at: UTC


class MonitorSample(Record):
    sample_id: UUID
    target_id: Target
    generation: UInt
    observed_at: UTC
    route: RouteRef|None
    process_ok: bool
    ready_ok: bool
    functional_ok: bool


class Episode(Record):
    target_id: Target
    episode_id: UUID
    failure_streak: UInt
    healthy_streak: UInt
    suppressed: bool
    active_incident_id: UUID|None


class UsageReservation(Record):
    reservation_id: UUID
    session_id: UUID
    incident_id: UUID
    requested_at: UTC
    max_input_tokens: Count12000
    max_output_tokens: Count2000
    reserved_microusd: UInt


class ActualUsage(Record):
    reservation_id: UUID
    kind: Literal["actual"]
    input_tokens: UInt
    output_tokens: UInt
    settled_microusd: UInt


class UnknownUsage(Record):
    reservation_id: UUID
    kind: Literal["unknown"]
    retained_microusd: UInt


class Assertion(Record):
    id: AssertionId
    passed: bool
    expected_summary: Short
    observed_summary: Short

Usage = Annotated[ActualUsage | UnknownUsage, Field(discriminator="kind")]
Assertions = Annotated[list[Assertion], Field(max_length=14)]
ExitCode = Annotated[int, Field(ge=-255, le=255)]


class VerificationReceipt(Record):
    verification_id: UUID
    incident_id: UUID
    action_id: UUID
    subject: Literal["candidate","active"]
    candidate_id: UUID|None
    route: RouteRef|None
    revision_id: SHA
    slot_epoch: Pos
    route_epoch: Pos = omitted()
    generation: UInt
    suite_sha256: SHA
    assertions: Assertions
    process_exit_code: ExitCode
    stability_samples: Count3
    started_at: UTC
    completed_at: UTC
    duration_ms: UInt
    passed: bool
    error_code: ErrorCode = omitted()
    artifact_ref: UUID = omitted()

    @model_validator(mode="after")
    def verify_subject(self):
        if self.subject == "active":
            if self.candidate_id is not None or self.route is None or self.route_epoch != self.route.route_epoch:
                raise ValueError("active verification requires matching route and epoch")
        elif self.candidate_id is None or self.route_epoch is not None:
            raise ValueError("candidate verification requires candidate identity")
        if self.route and (self.revision_id, self.slot_epoch) != (self.route.revision_id, self.route.slot_epoch):
            raise ValueError("verification route identity mismatch")
        ids = {assertion.id for assertion in self.assertions}
        if len(ids) != len(self.assertions) or self.started_at > self.completed_at:
            raise ValueError("invalid assertions or timestamps")
        if self.passed and (len(ids) != 14 or not all(a.passed for a in self.assertions)
                            or self.stability_samples != 3 or self.process_exit_code != 0
                            or self.error_code is not None):
            raise ValueError("passing verification requires complete successful suite")
        return self


class BootstrapCheck(Record):
    check_id: UUID
    suite_sha256: SHA
    route: RouteRef
    assertions: Assertions
    started_at: UTC
    completed_at: UTC
    passed: bool
    config_sha256: SHA

    @model_validator(mode="after")
    def verify_bootstrap(self):
        ids = {assertion.id for assertion in self.assertions}
        if len(ids) != len(self.assertions) or self.started_at > self.completed_at:
            raise ValueError("invalid bootstrap assertions or timestamps")
        if self.passed and (len(ids) != 14 or not all(assertion.passed for assertion in self.assertions)):
            raise ValueError("passing bootstrap requires the full successful suite")
        return self


class Report(Record):
    report_id: UUID
    incident_id: UUID
    summary: Summary
    outcome: Outcome
    created_at: UTC
    first_sequence: Pos
    last_sequence: Pos

    @model_validator(mode="after")
    def sequence_order(self):
        if self.first_sequence > self.last_sequence:
            raise ValueError("invalid report sequence range")
        return self
