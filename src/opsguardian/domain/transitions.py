"""Pure transition checks over evidence established by trusted callers."""

from .broker import ActionEnvelope, ControlSnapshot, Receipt
from .records import Incident, IncidentState, Lease, RouteRef, TERMINAL_OUTCOMES
from .wire import Record, UInt, UTC, UUID


class PromotionRetry(Record):
    """Inputs from the broker journal and independent resource readback."""

    promotion: Receipt
    promotion_intent: ActionEnvelope
    discarded_candidate_id: UUID
    base_route: RouteRef
    observed_route: RouteRef
    discard_succeeded: bool
    fenced: bool
    remaining_normal_ops: UInt


def can_reinvestigate(
    incident: Incident, lease: Lease, control: ControlSnapshot,
    proof: PromotionRetry, *, now: UTC,
) -> bool:
    result = proof.promotion.result
    return (
        incident.state == "PROMOTING"
        and proof.promotion.action_id == proof.promotion_intent.action_id
        and proof.promotion_intent.operation.name == "promote_candidate"
        and proof.promotion_intent.operation.arguments.candidate_id == proof.discarded_candidate_id
        and proof.promotion_intent.incident_id == incident.id
        and proof.promotion_intent.generation == incident.generation
        and proof.promotion_intent.lease_id == lease.lease_id
        and proof.promotion_intent.expected_route == proof.base_route
        and proof.promotion.phase == "FINISHED"
        and result is not None
        and result.status in ("FAILED", "TIMEOUT")
        and result.effect == "none"
        and incident.candidate_id == proof.discarded_candidate_id
        and proof.discard_succeeded
        and proof.base_route == proof.observed_route == control.route == incident.current_route
        and lease.incident_id == incident.id
        and lease.target_id == incident.target_id
        and lease.lease_id == incident.lease_id
        and lease.generation == incident.generation == control.generation
        and control.state == "RUNNING"
        and control.reconciled
        and control.runner_ready
        and not proof.fenced
        and now < min(lease.expires_at, incident.deadline_at)
        and proof.remaining_normal_ops > 0
        and incident.controller_op_count < 20
        and incident.attempt_count < 3
    )


def can_prepare_replacement(
    *, current_admission_valid: bool, prior_retry_proven: bool,
    existing_candidate_id: UUID | None, discarded_candidate_id: UUID,
    proposed_candidate_id: UUID, prior_action_id: UUID, proposed_action_id: UUID,
    fresh_progress_evidence: bool,
) -> bool:
    return (
        current_admission_valid is True
        and prior_retry_proven is True
        and existing_candidate_id is None
        and proposed_candidate_id != discarded_candidate_id
        and proposed_action_id != prior_action_id
        and fresh_progress_evidence is True
    )


_NORMAL = {
    ("DETECTED", "INVESTIGATING"): "durable_trigger_and_lease",
    ("INVESTIGATING", "INVESTIGATING"): "read_evidence_and_budget",
    ("INVESTIGATING", "PLANNING"): "valid_mutation_with_evidence",
    ("INVESTIGATING", "VERIFYING_ACTIVE"): "monitor_indicates_self_recovery",
    ("PLANNING", "INVESTIGATING"): "reconsideration_permitted",
    ("PLANNING", "EXECUTING"): "policy_intent_and_lease",
    ("EXECUTING", "VERIFYING_CANDIDATE"): "candidate_prepared",
    ("EXECUTING", "VERIFYING_ACTIVE"): "dependency_restarted",
    ("EXECUTING", "INVESTIGATING"): "known_no_effect_and_budget",
    ("VERIFYING_CANDIDATE", "PROMOTING"): "bound_verification_and_reserve",
    ("VERIFYING_CANDIDATE", "INVESTIGATING"): "failed_verification_known_discard_and_budget",
    ("PROMOTING", "VERIFYING_ACTIVE"): "verified_route_update",
    ("PROMOTING", "ROLLING_BACK"): "applied_promotion_failed_validation",
    ("VERIFYING_ACTIVE", "ROLLING_BACK"): "candidate_verification_failed_known_route",
    ("VERIFYING_ACTIVE", "INVESTIGATING"): "self_or_dependency_failed_replan_permitted",
    ("ROLLING_BACK", "VERIFYING_ACTIVE"): "route_restored",
}
_TERMINAL = frozenset(TERMINAL_OUTCOMES) | {"RESOLVED"}


def can_transition(
    before: Incident, after: IncidentState, *, actor: str, stop: bool,
    satisfied: frozenset[str],
    promotion_retry: tuple[Lease, ControlSnapshot, PromotionRetry, UTC] | None = None,
) -> bool:
    """Check graph edges and their trusted preconditions without performing I/O."""
    source = before.state
    if source in _TERMINAL:
        return False
    if after in _TERMINAL:
        if actor != "broker":
            return False
        if after == "RESOLVED":
            return (
                source == "VERIFYING_ACTIVE" and not stop
                and "finalize_resolution_checks" in satisfied
            )
        if after == "CANCELLED":
            return stop is True and "acknowledged_stop_and_known_unchanged_effect" in satisfied
        if after == "RECOVERY_REQUIRED":
            return "recovery_fence_required" in satisfied
        return not stop and (
            (after == "FAILED_SAFE" and "attempted_known_unhealthy_no_safe_plan" in satisfied)
            or (after == "ESCALATED" and "known_state_no_safe_plan_or_budget" in satisfied)
        )
    if actor != "controller" or stop:
        return False
    if (source, after) == ("PROMOTING", "INVESTIGATING"):
        if promotion_retry is None:
            return False
        lease, control, proof, now = promotion_retry
        return can_reinvestigate(before, lease, control, proof, now=now)
    if source == "VERIFYING_ACTIVE":
        if after == "ROLLING_BACK" and before.recovery_mode != "candidate":
            return False
        if after == "INVESTIGATING" and before.recovery_mode not in ("self", "dependency"):
            return False
    return _NORMAL.get((source, after)) in satisfied


_ACTION_EDGES = {
    "PROPOSED": {"INTENT_RECORDED", "REJECTED"},
    "INTENT_RECORDED": {"ACCEPTED"},
    "ACCEPTED": {"RUNNING", "FINISHED", "REJECTED", "UNKNOWN"},
    "RUNNING": {"FINISHED", "REJECTED", "UNKNOWN"},
}


def can_transition_action(before: str, after: str, *, actor: str) -> bool:
    owner = "controller" if before == "PROPOSED" else "broker"
    return actor == owner and after in _ACTION_EDGES.get(before, ())
