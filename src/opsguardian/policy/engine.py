"""Pure deny-by-default authorization over persisted domain snapshots."""

from datetime import datetime
from typing import Annotated

from pydantic import Field

from opsguardian.domain.actions import ModelProposal
from opsguardian.domain.broker import (
    CONTROLLER_INITIAL_DIAGNOSTICS,
    ActionEnvelope,
    BrokerOperation,
    ControlSnapshot,
    PolicyDecision,
    PolicyVersion,
    Receipt,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.records import (
    ArtifactRef,
    BrokerCounters,
    CandidateRef,
    ErrorCode,
    Evidence,
    Incident,
    Lease,
    RESOLUTION_OUTCOMES,
    RouteRef,
)
from opsguardian.domain.transitions import PromotionRetry, can_prepare_replacement
from opsguardian.domain.wire import Record, SHA, UInt, UTC, UUID, omitted

_DIAGNOSTIC_MODEL_TOOLS = frozenset(
    {"get_health", "get_logs", "get_revision", "get_recent_diff", "probe_dependency", "read_source"}
)
_MUTATION_MODEL_TOOLS = frozenset({"stage_config", "stage_known_good", "restart_dependency"})
_PROMOTE_RESERVE_MS = 180_000
_PROMOTE_RESERVE_OPS = 4


def _utc_ms(stamp: str) -> int:
    dt = datetime.fromisoformat(stamp)
    return int(dt.timestamp()) * 1000 + dt.microsecond // 1000


class PolicyConfig(Record):
    """Trusted static policy configuration snapshot."""

    policy_version: PolicyVersion
    expected_suite_sha256: SHA
    known_good_artifact: ArtifactRef
    active_catalog_port: Annotated[int, Field(ge=8001, le=8002)] = 8001
    active_request_timeout_ms: Annotated[int, Field(ge=200, le=3000)] = 1000


class PolicyContext(Record):
    """Trusted persisted snapshots supplied to pure policy evaluation."""

    incident: Incident
    control: ControlSnapshot
    lease: Lease | None = None
    counters: BrokerCounters | None = None
    evidence: list[Evidence] = []
    prior_fingerprints: list[SHA] = []
    active_candidate: CandidateRef | None = None
    candidate_verification: Receipt | None = None
    candidate_verification_intent: ActionEnvelope | None = None
    active_verification: Receipt | None = None
    active_verification_intent: ActionEnvelope | None = None
    pending_route_operation: bool = False
    dependency_down_observed: bool = False
    active_known_unhealthy: bool = False
    promotion_retry_proof: PromotionRetry | None = None
    discarded_candidate_id: UUID = omitted()
    prior_promotion_action_id: UUID = omitted()
    fresh_progress_evidence: bool = False
    remaining_budget_microusd: UInt = 0
    now: UTC


def _deny(decision_id: str, policy_version: str, error_code: ErrorCode) -> PolicyDecision:
    return PolicyDecision(
        decision_id=decision_id,
        policy_version=policy_version,
        verdict="denied",
        error_code=error_code,
    )


def _allow(decision_id: str, policy_version: str) -> PolicyDecision:
    return PolicyDecision(
        decision_id=decision_id,
        policy_version=policy_version,
        verdict="allowed",
    )


def compute_proposal_fingerprint(proposal: ModelProposal, *, route: RouteRef) -> str:
    """Compute canonical fingerprint for NO_PROGRESS duplicate-mutation detection."""
    return canonical_sha256(
        {
            "action": proposal.action.model_dump(mode="json", exclude_unset=True),
            "revision_id": route.revision_id,
            "route_epoch": route.route_epoch,
            "slot": route.slot,
        }
    )


def _base_lease_and_control_error(ctx: PolicyContext, *, safety: bool = False) -> ErrorCode | None:
    inc = ctx.incident
    ctrl = ctx.control
    if inc.terminal_at is not None:
        return "INVALID_STATE"
    if not safety and ctrl.state != "RUNNING":
        return "STALE_GENERATION" if ctrl.generation != inc.generation else "INVALID_STATE"
    if safety and ctrl.state not in ("RUNNING", "STOPPING"):
        return "INVALID_STATE"
    if not safety and (not ctrl.reconciled or not ctrl.runner_ready):
        return "INVALID_STATE"
    if ctrl.generation != inc.generation:
        return "STALE_GENERATION"
    if ctx.lease is None:
        return "LEASE_LOST"
    if (
        ctx.lease.incident_id != inc.id
        or ctx.lease.target_id != inc.target_id
        or ctx.lease.generation != inc.generation
        or inc.lease_id != ctx.lease.lease_id
    ):
        return "LEASE_LOST"
    now_ms = _utc_ms(ctx.now)
    if now_ms >= _utc_ms(ctx.lease.expires_at):
        return "LEASE_LOST"
    deadline_ms = _utc_ms(inc.deadline_at)
    if ctx.counters is not None and safety:
        deadline_ms = _utc_ms(ctx.counters.safety_deadline_at)
    elif ctx.counters is not None:
        deadline_ms = min(deadline_ms, _utc_ms(ctx.counters.deadline_at))
    if now_ms >= deadline_ms:
        return "DEADLINE"
    return None


def authorize_model_proposal(
    proposal: ModelProposal,
    ctx: PolicyContext,
    config: PolicyConfig,
    *,
    decision_id: str,
) -> PolicyDecision:
    """Pure deny-by-default authorization for an untrusted ModelProposal."""
    pv = config.policy_version
    inc = ctx.incident
    action_name = proposal.action.name

    # Escalation is safe in any nonterminal state when generation/incident are valid.
    if action_name == "escalate":
        if inc.terminal_at is not None or ctx.control.generation != inc.generation:
            return _deny(decision_id, pv, "INVALID_STATE")
        return _allow(decision_id, pv)

    base_err = _base_lease_and_control_error(ctx, safety=False)
    if base_err is not None:
        return _deny(decision_id, pv, base_err)

    if inc.state != "INVESTIGATING":
        return _deny(decision_id, pv, "INVALID_STATE")
    if ctx.pending_route_operation:
        return _deny(decision_id, pv, "ROUTE_CONFLICT")
    if inc.tool_count >= 24:
        return _deny(decision_id, pv, "BUDGET_EXCEEDED")
    if ctx.counters is not None and ctx.counters.normal_ops >= 20:
        return _deny(decision_id, pv, "BUDGET_EXCEEDED")

    ev_by_id = {ev.id: ev for ev in ctx.evidence if ev.incident_id == inc.id}
    if any(eid not in ev_by_id for eid in proposal.evidence_ids):
        return _deny(decision_id, pv, "INVALID_EVIDENCE")

    if action_name in _DIAGNOSTIC_MODEL_TOOLS:
        return _allow(decision_id, pv)

    if action_name not in _MUTATION_MODEL_TOOLS:
        return _deny(decision_id, pv, "UNKNOWN_TOOL")

    # Mutation proposals require current route observation, attempt budget, and no rollback cutoff.
    if inc.recovery_mode == "rollback":
        return _deny(decision_id, pv, "INVALID_STATE")
    if inc.attempt_count >= 3:
        return _deny(decision_id, pv, "BUDGET_EXCEEDED")
    if ctx.control.route is None:
        return _deny(decision_id, pv, "ROUTE_CONFLICT")
    if not any(ev_by_id[eid].route == ctx.control.route for eid in proposal.evidence_ids):
        return _deny(decision_id, pv, "INVALID_EVIDENCE")

    fp = compute_proposal_fingerprint(proposal, route=ctx.control.route)
    if fp in ctx.prior_fingerprints and not ctx.fresh_progress_evidence:
        return _deny(decision_id, pv, "NO_PROGRESS")

    if action_name in ("stage_config", "stage_known_good"):
        if ctx.active_candidate is not None or inc.candidate_id is not None:
            return _deny(decision_id, pv, "INVALID_STATE")
        if action_name == "stage_config":
            args = proposal.action.arguments
            if args.key == "catalog_port" and args.value == config.active_catalog_port:
                return _deny(decision_id, pv, "NO_PROGRESS")
            if args.key == "request_timeout_ms" and args.value == config.active_request_timeout_ms:
                return _deny(decision_id, pv, "NO_PROGRESS")
        elif (
            ctx.control.route.revision_id == config.known_good_artifact.revision_id
            and not ctx.active_known_unhealthy
        ):
            return _deny(decision_id, pv, "NO_PROGRESS")
        return _allow(decision_id, pv)

    if action_name == "restart_dependency":
        if not ctx.dependency_down_observed:
            return _deny(decision_id, pv, "INVALID_STATE")
        return _allow(decision_id, pv)

    return _deny(decision_id, pv, "UNKNOWN_TOOL")


def authorize_broker_operation(
    operation: BrokerOperation,
    ctx: PolicyContext,
    config: PolicyConfig,
    *,
    decision_id: str,
    expected_route: RouteRef,
    bound_decision_id: str | None = None,
    proposed_candidate_id: str | None = None,
    proposed_action_id: str | None = None,
    safety: bool = False,
) -> PolicyDecision:
    """Pure authorization of a typed BrokerOperation before envelope construction."""
    pv = config.policy_version
    inc = ctx.incident
    op = operation.name

    base_err = _base_lease_and_control_error(ctx, safety=safety)
    if base_err is not None:
        return _deny(decision_id, pv, base_err)

    if op != "reconcile":
        if ctx.pending_route_operation or ctx.control.route != expected_route:
            return _deny(decision_id, pv, "ROUTE_CONFLICT")

    if op not in ("reconcile", "finalize_resolution") and ctx.counters is not None:
        if safety and ctx.counters.safety_ops >= 6:
            return _deny(decision_id, pv, "BUDGET_EXCEEDED")
        if not safety and ctx.counters.normal_ops >= 20:
            return _deny(decision_id, pv, "BUDGET_EXCEEDED")

    if op.startswith("inspect_"):
        if inc.state != "INVESTIGATING":
            return _deny(decision_id, pv, "INVALID_STATE")
        if bound_decision_id is not None:
            if inc.tool_count >= 24:
                return _deny(decision_id, pv, "BUDGET_EXCEEDED")
            return _allow(decision_id, pv)
        if op not in CONTROLLER_INITIAL_DIAGNOSTICS:
            return _deny(decision_id, pv, "INVALID_STATE")
        if inc.controller_op_count >= 20:
            return _deny(decision_id, pv, "BUDGET_EXCEEDED")
        return _allow(decision_id, pv)

    if op == "create_candidate":
        if inc.state not in ("PLANNING", "EXECUTING") or inc.recovery_mode == "rollback":
            return _deny(decision_id, pv, "INVALID_STATE")
        if inc.attempt_count >= 3:
            return _deny(decision_id, pv, "BUDGET_EXCEEDED")
        if ctx.active_candidate is not None or inc.candidate_id is not None:
            return _deny(decision_id, pv, "INVALID_STATE")
        if ctx.promotion_retry_proof is not None:
            if (
                ctx.discarded_candidate_id is None
                or proposed_candidate_id is None
                or ctx.prior_promotion_action_id is None
                or proposed_action_id is None
            ):
                return _deny(decision_id, pv, "INVALID_STATE")
            if not can_prepare_replacement(
                current_admission_valid=True,
                prior_retry_proven=True,
                existing_candidate_id=inc.candidate_id,
                discarded_candidate_id=ctx.discarded_candidate_id,
                proposed_candidate_id=proposed_candidate_id,
                prior_action_id=ctx.prior_promotion_action_id,
                proposed_action_id=proposed_action_id,
                fresh_progress_evidence=ctx.fresh_progress_evidence,
            ):
                return _deny(decision_id, pv, "NO_PROGRESS")
        return _allow(decision_id, pv)

    if op == "verify_candidate":
        if inc.state != "VERIFYING_CANDIDATE" or ctx.active_candidate is None:
            return _deny(decision_id, pv, "INVALID_STATE")
        if ctx.active_candidate.candidate_id != operation.arguments.candidate_id:
            return _deny(decision_id, pv, "TARGET_SCOPE")
        if inc.controller_op_count >= 20:
            return _deny(decision_id, pv, "BUDGET_EXCEEDED")
        return _allow(decision_id, pv)

    if op == "discard_candidate":
        if inc.state not in ("VERIFYING_CANDIDATE", "INVESTIGATING", "PLANNING", "PROMOTING"):
            return _deny(decision_id, pv, "INVALID_STATE")
        if ctx.active_candidate is None or ctx.active_candidate.candidate_id != operation.arguments.candidate_id:
            return _deny(decision_id, pv, "TARGET_SCOPE")
        return _allow(decision_id, pv)

    if op == "promote_candidate":
        if safety or inc.state not in ("VERIFYING_CANDIDATE", "PROMOTING") or inc.recovery_mode == "rollback":
            return _deny(decision_id, pv, "INVALID_STATE")
        if ctx.active_candidate is None or ctx.active_candidate.candidate_id != operation.arguments.candidate_id:
            return _deny(decision_id, pv, "TARGET_SCOPE")
        if ctx.counters is None:
            return _deny(decision_id, pv, "INVALID_STATE")
        now_ms = _utc_ms(ctx.now)
        deadline_ms = min(_utc_ms(inc.deadline_at), _utc_ms(ctx.counters.deadline_at))
        if ctx.counters.normal_ops + _PROMOTE_RESERVE_OPS > 20 or (deadline_ms - now_ms) < _PROMOTE_RESERVE_MS:
            return _deny(decision_id, pv, "BUDGET_EXCEEDED")
        if ctx.candidate_verification is None or ctx.candidate_verification_intent is None:
            return _deny(decision_id, pv, "STALE_RECEIPT")
        if not ctx.candidate_verification.has_passing_verification(ctx.candidate_verification_intent):
            return _deny(decision_id, pv, "STALE_RECEIPT")
        v = ctx.candidate_verification.verification
        assert v is not None
        if (
            v.verification_id != operation.arguments.verification_id
            or v.suite_sha256 != config.expected_suite_sha256
            or v.candidate_id != operation.arguments.candidate_id
        ):
            return _deny(decision_id, pv, "STALE_RECEIPT")
        age_ms = now_ms - _utc_ms(v.completed_at)
        if age_ms < 0 or age_ms > 60_000:
            return _deny(decision_id, pv, "STALE_RECEIPT")
        return _allow(decision_id, pv)

    if op == "verify_active":
        if inc.state != "VERIFYING_ACTIVE":
            return _deny(decision_id, pv, "INVALID_STATE")
        if not safety and inc.controller_op_count >= 20:
            return _deny(decision_id, pv, "BUDGET_EXCEEDED")
        return _allow(decision_id, pv)

    if op == "rollback_slot":
        if ctx.control.state != "RUNNING" or inc.recovery_mode != "candidate":
            return _deny(decision_id, pv, "INVALID_STATE")
        if inc.state not in ("PROMOTING", "VERIFYING_ACTIVE", "ROLLING_BACK"):
            return _deny(decision_id, pv, "INVALID_STATE")
        return _allow(decision_id, pv)

    if op == "restart_dependency":
        if inc.state not in ("PLANNING", "EXECUTING") or not ctx.dependency_down_observed:
            return _deny(decision_id, pv, "INVALID_STATE")
        if inc.attempt_count >= 3:
            return _deny(decision_id, pv, "BUDGET_EXCEEDED")
        return _allow(decision_id, pv)

    if op == "reconcile":
        return _allow(decision_id, pv)

    if op == "finalize_resolution":
        if inc.state != "VERIFYING_ACTIVE" or ctx.control.state != "RUNNING":
            return _deny(decision_id, pv, "INVALID_STATE")
        if inc.version != operation.arguments.expected_incident_version:
            return _deny(decision_id, pv, "INVALID_STATE")
        if inc.recovery_mode is None or RESOLUTION_OUTCOMES[inc.recovery_mode] != operation.arguments.outcome:
            return _deny(decision_id, pv, "INVALID_STATE")
        if ctx.active_verification is None or ctx.active_verification_intent is None:
            return _deny(decision_id, pv, "STALE_RECEIPT")
        if not ctx.active_verification.has_passing_verification(ctx.active_verification_intent):
            return _deny(decision_id, pv, "STALE_RECEIPT")
        v = ctx.active_verification.verification
        assert v is not None
        if (
            v.verification_id != operation.arguments.verification_id
            or v.subject != "active"
            or v.suite_sha256 != config.expected_suite_sha256
            or v.route != expected_route
            or v.route_epoch != expected_route.route_epoch
        ):
            return _deny(decision_id, pv, "STALE_RECEIPT")
        age_ms = _utc_ms(ctx.now) - _utc_ms(v.completed_at)
        if age_ms < 0 or age_ms > 60_000:
            return _deny(decision_id, pv, "STALE_RECEIPT")
        return _allow(decision_id, pv)

    return _deny(decision_id, pv, "UNKNOWN_TOOL")
