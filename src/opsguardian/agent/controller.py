"""Single-incident A04b/A05 recovery using the existing broker lifecycle."""

import asyncio
from dataclasses import dataclass
from pathlib import Path
import re
import sqlite3
import time
from typing import Protocol
from collections.abc import Callable
from threading import Event
from uuid import uuid4

from opsguardian.domain.broker import ActionEnvelope, Receipt
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.context import (
    ContextBudget,
    ContextEvidence,
    ContextIncident,
    Decision,
    ModelContext,
    PriorAction,
)
from opsguardian.domain.records import ActualUsage, Evidence, Incident, Lease, Report, RouteRef, UsageReservation
from opsguardian.domain.transitions import PromotionRetry, can_reinvestigate
from opsguardian.monitor import IncidentHandoff
from opsguardian.monitor.lifecycle import UncertainHandoffError
from opsguardian.policy.engine import (
    PolicyConfig,
    PolicyContext,
    authorize_broker_operation,
    authorize_model_proposal,
    compute_proposal_fingerprint,
)
from opsguardian.policy.redaction import sanitize_text
from opsguardian.runner_client import RunnerClient, RunnerProtocolError, RunnerTransportError
from opsguardian.store import ControllerStore, StoreReader
from opsguardian.store.audit import append_audit_event
from opsguardian.store.db import parse_utc_ms, utc_now, write_tx
from opsguardian.store.errors import InvalidStateError, LeaseLostError, StoreError
from opsguardian.tools.registry import (
    build_model_action_envelope,
    parse_model_proposal,
    permitted_tool_descriptors,
)

from .accounting import MAX_INPUT_TOKENS, MAX_OUTPUT_TOKENS, MAX_REFERENCE_RESERVATION, reference_usage


@dataclass(frozen=True)
class ModelReply:
    body: bytes
    input_tokens: int
    visible_tokens: int
    thinking_tokens: int


class ModelProvider(Protocol):
    model_id: str

    async def decide(self, context: ModelContext, timeout_s: float) -> ModelReply: ...


class DeterministicTestProvider:
    """Use the trusted observations and config differences in synthetic TEST evidence."""

    model_id = "TEST-config-diff"

    async def decide(self, context: ModelContext, timeout_s: float) -> ModelReply:
        failed_tools = {act.name for act in context.previous_actions if act.status != "OK"}
        if "restart_dependency" not in failed_tools and any(
            tool.name == "restart_dependency" for tool in context.tools
        ):
            for evidence in context.evidence:
                if (
                    evidence.kind == "dependency_probe"
                    and evidence.trust_label == "TRUSTED_OBSERVATION"
                    and "running=False" in evidence.excerpt.split()
                ):
                    return ModelReply(
                        parse_model_proposal(
                            {
                                "hypothesis": "The catalog dependency container is stopped.",
                                "evidence_ids": [evidence.id],
                                "uncertainty": "low",
                                "action": {"name": "restart_dependency", "arguments": {}},
                                "expected_result": "Restarting the dependency restores active readiness and quotes.",
                            }
                        ).wire_bytes(),
                        0,
                        0,
                        0,
                    )
        if "stage_config" not in failed_tools and any(tool.name == "stage_config" for tool in context.tools):
            for evidence in context.evidence:
                if evidence.kind != "diff":
                    continue
                earlier = re.search(r'(?:^|\s)-\s*\{?\s*"catalog_port"\s*:\s*(800[12])\b', evidence.excerpt, re.M)
                current = re.search(r'(?:^|\s)\+\s*\{?\s*"catalog_port"\s*:\s*(800[12])\b', evidence.excerpt, re.M)
                if earlier and current and earlier[1] != current[1]:
                    proposal = {
                        "hypothesis": "The configured catalog port differs from the baseline.",
                        "evidence_ids": [evidence.id],
                        "uncertainty": "low",
                        "action": {
                            "name": "stage_config",
                            "arguments": {"key": "catalog_port", "value": int(earlier[1])},
                        },
                        "expected_result": "The candidate reaches the catalog and passes verification.",
                    }
                    return ModelReply(parse_model_proposal(proposal).wire_bytes(), 0, 0, 0)
        if "stage_known_good" not in failed_tools and any(
            tool.name == "stage_known_good" for tool in context.tools
        ):
            for evidence in context.evidence:
                if (
                    evidence.kind == "revision"
                    and evidence.trust_label == "TRUSTED_OBSERVATION"
                    and "known_good=False" in evidence.excerpt.split()
                ):
                    extra_ids = [
                        ev.id for ev in context.evidence
                        if ev.kind == "candidate_verification" and ev.id != evidence.id
                    ][:2]
                    return ModelReply(
                        parse_model_proposal(
                            {
                                "hypothesis": "The active revision differs from the trusted baseline.",
                                "evidence_ids": [evidence.id, *extra_ids],
                                "uncertainty": "low",
                                "action": {"name": "stage_known_good", "arguments": {}},
                                "expected_result": "The known-good candidate passes independent verification.",
                            }
                        ).wire_bytes(),
                        0,
                        0,
                        0,
                    )
        return ModelReply(
            parse_model_proposal(
                {
                    "hypothesis": "The evidence does not identify a supported recovery action.",
                    "evidence_ids": [],
                    "uncertainty": "high",
                    "action": {"name": "escalate", "arguments": {"reason": "No supported correction"}},
                    "expected_result": "The controller stops recovery safely.",
                }
            ).wire_bytes(),
            0,
            0,
            0,
        )


class ReservedModelProvider(Protocol):
    model_id: str

    async def decide_reserved(
        self, context: ModelContext, timeout_s: float, reservation: str, check_authority: Callable[[], object]
    ) -> ModelReply: ...

    def validate_completed(self, reservation: str) -> None: ...

    def fence(self, reservation: str) -> None: ...


class IncidentController:
    """Shared recovery path. The monitor retains heartbeat ownership."""

    def __init__(
        self, conn: sqlite3.Connection, socket: Path, worker_token: str,
        policy: PolicyConfig, session_id: str, *, provider: ModelProvider | ReservedModelProvider,
        mode: str, stop_event: Event | None = None, redactions: tuple[str, ...] = (),
        test_known_good: bool = False,
    ) -> None:
        self.mode = mode
        self.conn = conn
        self.stop_event = stop_event
        self.redactions = tuple(secret for secret in redactions if secret)
        self.reader = StoreReader(conn)
        self.store = ControllerStore(conn)
        self.socket = socket
        self.worker_token = worker_token
        self.policy = policy
        self.session_id = session_id
        self.provider = provider
        if test_known_good and mode != "TEST":
            raise ValueError("known-good strategy is only enabled for deterministic TEST evaluation")
        self.test_known_good = test_known_good

    def _authority(self, lease: Lease, route: RouteRef) -> PolicyContext:
        if self.stop_event is not None and self.stop_event.is_set():
            raise LeaseLostError("local controller stop requested")
        control = self.reader.get_control_snapshot()
        incident = self.reader.get_incident(lease.incident_id)
        current = self.reader.get_lease(lease.target_id)
        stored_route, pending = self.reader.get_route_state(lease.target_id)
        now = utc_now()
        if (
            control.state != "RUNNING" or not control.reconciled
            or control.generation != lease.generation or control.route != route
            or stored_route != route or pending or current is None
            or current.lease_id != lease.lease_id or incident.lease_id != lease.lease_id
            or current.generation != lease.generation or current.incident_id != incident.id
            or incident.generation != lease.generation or incident.terminal_at is not None
            or parse_utc_ms(now) >= min(parse_utc_ms(current.expires_at), parse_utc_ms(incident.deadline_at))
        ):
            raise LeaseLostError("A04b no longer has current authority")
        return PolicyContext(
            incident=incident, control=control, lease=current, now=now,
            counters=self.reader.get_broker_counters(incident.id),
        )

    async def _decide(
        self, context: ModelContext, lease: Lease, route: RouteRef, timeout: float, reservation_id: str,
    ) -> ModelReply:
        def check_reserved():
            authority = self._authority(lease, route)
            row = self.conn.execute(
                """SELECT 1 FROM usage_reservations
                WHERE reservation_id = ? AND session_id = ? AND incident_id = ? AND status = 'RESERVED'""",
                (reservation_id, self.session_id, lease.incident_id),
            ).fetchone()
            if row is None:
                raise LeaseLostError("provider reservation is no longer current")
            return authority

        async with asyncio.timeout(timeout):
            check_reserved()
            if self.mode in {"LIVE", "TEST-WIRE"}:
                call = self.provider.decide_reserved(context, timeout, reservation_id, check_reserved)
            else:
                call = self.provider.decide(context, timeout)
            task = asyncio.create_task(call)
            try:
                while not task.done():
                    await asyncio.wait({task}, timeout=0.1)
                    check_reserved()
                check_reserved()
                return task.result()
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    def _dispatch(
        self, client: RunnerClient, envelope: ActionEnvelope, lease: Lease, *, mutates: bool, charge_attempt: bool = False
    ) -> Receipt:
        self._authority(lease, envelope.expected_route)
        self.store.record_action_intent(
            envelope,
            intended_effect="mutation" if mutates else "none",
            charge_attempt=charge_attempt or envelope.operation.name == "create_candidate",
        )
        try:
            _, result = client.dispatch(envelope)
        except RunnerProtocolError as error:
            if error.status_code < 500:
                raise
            result = self._lookup_action(client, envelope.action_id)
        except RunnerTransportError:
            result = self._lookup_action(client, envelope.action_id)
        if not isinstance(result, Receipt):
            result = self._lookup_action(client, envelope.action_id)
        if result.action_id != envelope.action_id or result.phase not in ("FINISHED", "REJECTED"):
            raise UncertainHandoffError("broker action has no authoritative terminal result")
        return result

    @staticmethod
    def _lookup_action(client: RunnerClient, action_id: str) -> Receipt:
        try:
            return client.get_receipt(action_id)
        except (RunnerProtocolError, RunnerTransportError):
            raise UncertainHandoffError("could not reconcile broker action by receipt") from None

    def _lifecycle(
        self, client: RunnerClient, lease: Lease, route: RouteRef, name: str,
        arguments: dict, **policy_inputs,
    ) -> tuple[ActionEnvelope, Receipt]:
        ctx = self._authority(lease, route).model_copy(update=policy_inputs)
        payload = {
            "protocol_version": "2.3", "action_id": str(uuid4()), "incident_id": lease.incident_id,
            "target_id": lease.target_id, "lease_id": lease.lease_id, "generation": lease.generation,
            "expected_route": route.model_dump(mode="json"), "deadline_at": ctx.incident.deadline_at,
            "policy_version": self.policy.policy_version, "operation": {"name": name, "arguments": arguments},
        }
        envelope = ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})
        verdict = authorize_broker_operation(
            envelope.operation, ctx, self.policy, decision_id=str(uuid4()), expected_route=route
        )
        if verdict.verdict != "allowed":
            raise InvalidStateError(f"policy denied {name}: {verdict.error_code}")
        return envelope, self._dispatch(
            client, envelope, lease, mutates=name in {"discard_candidate", "promote_candidate", "rollback_slot"}
        )

    def _transition(
        self, lease: Lease, route: RouteRef, state: str, condition: str, **fields
    ) -> Incident:
        incident = self._authority(lease, route).incident
        return self.store.transition_incident(
            incident.id, state, expected_version=incident.version, satisfied=frozenset({condition}), **fields
        )

    def _sanitized_excerpt(self, raw: str) -> str:
        for secret in self.redactions:
            raw = raw.replace(secret, "[REDACTED]")
        return sanitize_text(raw, max_bytes=1_000)[0]

    def _append_failure_evidence(self, lease: Lease, route: RouteRef, summary: str) -> Evidence:
        excerpt = self._sanitized_excerpt(summary)
        now = utc_now()
        ev = Evidence(
            id=str(uuid4()),
            incident_id=lease.incident_id,
            kind="candidate_verification",
            source_id="verifier",
            observed_at=now,
            route=route,
            trust_label="TRUSTED_OBSERVATION",
            excerpt=excerpt,
            sha256=canonical_sha256(excerpt),
            truncated=False,
            redaction_count=0,
        )
        return self.store.append_evidence(ev, now=now)

    @staticmethod
    def _dependency_down(evidence: list[Evidence]) -> bool:
        return any(
            item.kind == "dependency_probe"
            and item.trust_label == "TRUSTED_OBSERVATION"
            and "running=False" in item.excerpt.split()
            for item in evidence
        )

    @staticmethod
    def _self_recovered(evidence: list[Evidence]) -> bool:
        return any(
            item.kind == "health"
            and item.trust_label == "TRUSTED_OBSERVATION"
            and "health_ok=True ready_ok=True functional_ok=True" in item.excerpt
            for item in evidence
        )

    def _request(
        self,
        lease: Lease,
        route: RouteRef,
        evidence: list[Evidence],
        *,
        prior_fingerprints: list[str] | tuple[str, ...] = (),
        fresh_progress_evidence: bool = False,
        previous_actions: list[PriorAction] | tuple[PriorAction, ...] = (),
    ) -> tuple[Decision | None, str | None]:
        ctx = self._authority(lease, route)
        reservation = UsageReservation(
            reservation_id=str(uuid4()), session_id=self.session_id, incident_id=ctx.incident.id,
            requested_at=ctx.now, max_input_tokens=MAX_INPUT_TOKENS, max_output_tokens=MAX_OUTPUT_TOKENS,
            reserved_microusd=MAX_REFERENCE_RESERVATION,
        )
        budget = self.store.reserve_model_budget(reservation, authority=(lease, route))
        remaining_ms = parse_utc_ms(ctx.incident.deadline_at) - parse_utc_ms(ctx.now)
        dependency_down = self._dependency_down(evidence)
        enabled_tools = {"stage_config", "escalate"}
        if self.test_known_good:
            enabled_tools.add("stage_known_good")
        if dependency_down:
            enabled_tools.add("restart_dependency")
        tools = [
            tool for tool in permitted_tool_descriptors(ctx.incident, probe_dependency_down=dependency_down)
            if tool.name in enabled_tools
        ]
        context = ModelContext(
            objective="Investigate and recover the authorized lab service or escalate safely.",
            incident=ContextIncident(state=ctx.incident.state, target_id=ctx.incident.target_id, summary="Investigate the current observations."),
            tools=tools,
            evidence=[
                ContextEvidence(
                    id=item.id, kind=item.kind, age_ms=max(0, parse_utc_ms(ctx.now) - parse_utc_ms(item.observed_at)),
                    trust_label=item.trust_label, excerpt=self._sanitized_excerpt(item.excerpt),
                    revision_id=route.revision_id,
                )
                for item in evidence[:16]
            ],
            previous_actions=list(previous_actions[:24]),
            budget=ContextBudget(
                remaining_decisions=max(0, 11 - ctx.incident.decision_count),
                remaining_tools=24 - ctx.incident.tool_count,
                remaining_attempts=3 - ctx.incident.attempt_count,
                remaining_ms=remaining_ms, remaining_microusd=budget.remaining_microusd,
            ),
        )
        started = time.monotonic()
        try:
            current = self._authority(lease, route)
            seconds = (parse_utc_ms(current.incident.deadline_at) - parse_utc_ms(current.now)) / 1000
            reply = asyncio.run(self._decide(context, lease, route, min(30.0, seconds), reservation.reservation_id))
            if len(reply.body) > 8_192:
                raise ValueError("oversized model proposal")
            proposal = parse_model_proposal(reply.body)
            if self.redactions:
                parsed_body = proposal.wire_bytes()
                if any(secret.encode() in parsed_body for secret in self.redactions):
                    raise ValueError("provider returned protected material")
            if self.mode in {"LIVE", "TEST-WIRE"}:
                self._authority(lease, route)
                self.provider.validate_completed(reservation.reservation_id)
        except (TimeoutError, ValueError, LeaseLostError):
            if self.mode in {"LIVE", "TEST-WIRE"}:
                self.provider.fence(reservation.reservation_id)
            self.store.settle_model_budget(reference_usage(
                reservation, input_tokens=None, visible_tokens=None, thinking_tokens=None
            ), incident_id=lease.incident_id)
            return None, None
        usage = reference_usage(
            reservation, input_tokens=reply.input_tokens,
            visible_tokens=reply.visible_tokens, thinking_tokens=reply.thinking_tokens,
        )
        self.store.settle_model_budget(usage, incident_id=lease.incident_id)
        if not isinstance(usage, ActualUsage) or proposal.action.name not in {tool.name for tool in tools}:
            return None, None
        ctx = self._authority(lease, route)
        decision = Decision(
            **proposal.model_dump(mode="json"), decision_id=str(uuid4()), incident_id=ctx.incident.id,
            model_id=self.provider.model_id, prompt_version="a04b-live-1" if self.mode == "LIVE" else "a04b-test-1", created_at=ctx.now,
            duration_ms=int((time.monotonic() - started) * 1000), usage=usage,
        )
        active_port = self.policy.active_catalog_port
        for item in evidence:
            if item.kind == "revision":
                match = re.search(r"\bcatalog_port=(800[12])\b", item.excerpt)
                if match:
                    active_port = int(match[1])
        active_policy = self.policy.model_copy(update={"active_catalog_port": active_port})
        verdict = authorize_model_proposal(
            proposal,
            ctx.model_copy(
                update={
                    "evidence": evidence,
                    "prior_fingerprints": list(prior_fingerprints),
                    "fresh_progress_evidence": fresh_progress_evidence,
                    "dependency_down_observed": dependency_down,
                    "active_known_unhealthy": True,
                }
            ),
            active_policy,
            decision_id=decision.decision_id,
        )
        if verdict.verdict != "allowed":
            with write_tx(self.conn):
                append_audit_event(
                    self.conn,
                    timestamp=utc_now(),
                    incident_id=ctx.incident.id,
                    generation=ctx.incident.generation,
                    event_type="POLICY_DENIED",
                    actor="policy",
                    summary=f"policy denied {proposal.action.name}: {verdict.error_code}",
                    error_code=verdict.error_code,
                    policy_decision=verdict.model_dump(mode="json"),
                    sanitized_details={},
                )
            return None, None
        self._authority(lease, route)
        if self.mode in {"LIVE", "TEST-WIRE"}:
            try:
                self.provider.validate_completed(reservation.reservation_id)
            except ValueError:
                return None, None
        fp = compute_proposal_fingerprint(proposal, route=route)
        return self.store.record_decision(decision, reservation_id=reservation.reservation_id), fp

    def _finalize_and_report(self, client: RunnerClient, lease: Lease, route: RouteRef, intent: ActionEnvelope, active: Receipt) -> None:
        ctx = self._authority(lease, route)
        self._lifecycle(
            client, lease, route, "finalize_resolution",
            {"verification_id": active.verification.verification_id, "expected_incident_version": ctx.incident.version,
             "outcome": "self_recovered" if ctx.incident.recovery_mode == "self"
             else "rollback_recovered" if ctx.incident.recovery_mode == "rollback"
             else "recovered"},
            active_verification=active, active_verification_intent=intent,
        )
        closed = client.get_closure(lease.incident_id)
        if closed.id == lease.incident_id and closed.state == "RESOLVED":
            events, last = self.reader.list_incident_events(closed.id, limit=500)
            self.store.save_report(Report(
                report_id=str(uuid4()), incident_id=closed.id, outcome=closed.outcome,
                summary=(
                    "LIVE: broker resolved with an active verifier receipt. Ledger is reference cost. "
                    "Provider charges expected zero under operator attestation; invoice unverified."
                    if self.mode == "LIVE" else
                    "TEST: broker resolved with an active verifier receipt. External provider spend: zero (no external calls)."
                ),
                first_sequence=events[0].sequence, last_sequence=last, created_at=utc_now(),
            ))

    def __call__(self, handoff: IncidentHandoff) -> None:
        try:
            self._run(handoff)
        except (StoreError, RunnerProtocolError, RunnerTransportError):
            incident = self.reader.get_incident(handoff.incident.id)
            if incident.state in {
                "EXECUTING", "VERIFYING_CANDIDATE", "PROMOTING", "ROLLING_BACK", "VERIFYING_ACTIVE",
            }:
                raise UncertainHandoffError("recovery requires broker-owned reconciliation") from None
            raise

    def _run(self, handoff: IncidentHandoff) -> None:
        lease = handoff.lease
        route = handoff.incident.initial_route
        detail = self.reader.get_incident_detail(lease.incident_id)
        evidence = [
            item for item in detail.evidence
            if item.route == route and item.id in handoff.diagnostic_evidence_ids
        ]

        with RunnerClient(self.socket, token=self.worker_token, timeout_s=65.0) as client:
            if self._self_recovered(evidence):
                self._transition(
                    lease, route, "VERIFYING_ACTIVE", "monitor_indicates_self_recovery", recovery_mode="self"
                )
                intent, active = self._lifecycle(client, lease, route, "verify_active", {})
                if active.verification is not None and active.verification.passed:
                    self._finalize_and_report(client, lease, route, intent, active)
                    return
                self._transition(lease, route, "INVESTIGATING", "self_or_dependency_failed_replan_permitted")
                evidence.append(self._append_failure_evidence(lease, route, "self-recovery active verification failed"))

            prior_fingerprints: list[str] = []
            previous_actions: list[PriorAction] = []
            fresh_progress = False
            promotion_retry_proof: PromotionRetry | None = None
            discarded_candidate_id: str | None = None
            prior_promotion_action_id: str | None = None

            while True:
                ctx = self._authority(lease, route)
                if ctx.incident.attempt_count >= 3 or ctx.incident.decision_count >= 12 or ctx.incident.tool_count >= 24:
                    return
                decision, fp = self._request(
                    lease,
                    route,
                    evidence,
                    prior_fingerprints=prior_fingerprints,
                    fresh_progress_evidence=fresh_progress,
                    previous_actions=previous_actions,
                )
                if decision is None or decision.action.name == "escalate":
                    return
                if self.mode in {"LIVE", "TEST-WIRE"}:
                    try:
                        self.provider.validate_completed(decision.usage.reservation_id)
                    except ValueError:
                        return
                self._transition(lease, route, "PLANNING", "valid_mutation_with_evidence")
                incident = self._transition(lease, route, "EXECUTING", "policy_intent_and_lease")
                envelope = build_model_action_envelope(
                    decision, action_id=str(uuid4()), incident=incident, lease_id=lease.lease_id,
                    expected_route=route, policy_version=self.policy.policy_version,
                )
                if self.mode in {"LIVE", "TEST-WIRE"}:
                    try:
                        self.provider.validate_completed(decision.usage.reservation_id)
                    except ValueError:
                        return

                if decision.action.name == "restart_dependency":
                    restarted = self._dispatch(client, envelope, lease, mutates=True, charge_attempt=True)
                    if restarted.result is None:
                        raise UncertainHandoffError("dependency restart returned no result")
                    if restarted.result.status != "OK" or restarted.result.observed_route is None:
                        if restarted.result.effect != "none":
                            raise UncertainHandoffError("failed dependency restart requires broker reconciliation")
                        if fp:
                            prior_fingerprints.append(fp)
                        previous_actions.append(
                            PriorAction(name="restart_dependency", status=restarted.result.status, result_summary=restarted.result.result_summary)
                        )
                        if self._authority(lease, route).incident.attempt_count >= 3:
                            return
                        self._transition(lease, route, "INVESTIGATING", "known_no_effect_and_budget")
                        evidence.append(self._append_failure_evidence(lease, route, restarted.result.result_summary))
                        fresh_progress = False
                        continue
                    route = restarted.result.observed_route
                    self._transition(
                        lease, route, "VERIFYING_ACTIVE", "dependency_restarted",
                        current_route=route, recovery_mode="dependency",
                    )
                    intent, active = self._lifecycle(client, lease, route, "verify_active", {})
                    if active.verification is not None and active.verification.passed:
                        self._finalize_and_report(client, lease, route, intent, active)
                        return
                    if fp:
                        prior_fingerprints.append(fp)
                    previous_actions.append(
                        PriorAction(name="restart_dependency", status="FAILED", result_summary="dependency restart active verification failed")
                    )
                    if self._authority(lease, route).incident.attempt_count >= 3:
                        return
                    self._transition(lease, route, "INVESTIGATING", "self_or_dependency_failed_replan_permitted")
                    evidence.append(self._append_failure_evidence(lease, route, "dependency restart active verification failed"))
                    fresh_progress = False
                    continue

                if promotion_retry_proof is not None:
                    retry_ctx = self._authority(lease, route).model_copy(
                        update={
                            "promotion_retry_proof": promotion_retry_proof,
                            "discarded_candidate_id": discarded_candidate_id,
                            "prior_promotion_action_id": prior_promotion_action_id,
                            "fresh_progress_evidence": fresh_progress,
                        }
                    )
                    v_retry = authorize_broker_operation(
                        envelope.operation,
                        retry_ctx,
                        self.policy,
                        decision_id=decision.decision_id,
                        expected_route=route,
                        bound_decision_id=decision.decision_id,
                        proposed_candidate_id=str(uuid4()),
                        proposed_action_id=envelope.action_id,
                    )
                    if v_retry.verdict != "allowed":
                        return
                created = self._dispatch(client, envelope, lease, mutates=True)
                if created.result is None or created.result.status != "OK" or created.result.candidate is None:
                    if created.result is not None and created.result.effect == "none" and self._authority(lease, route).incident.attempt_count < 3:
                        if fp:
                            prior_fingerprints.append(fp)
                        previous_actions.append(
                            PriorAction(name=decision.action.name, status=created.result.status, result_summary=created.result.result_summary)
                        )
                        self._transition(lease, route, "INVESTIGATING", "known_no_effect_and_budget")
                        evidence.append(self._append_failure_evidence(lease, route, created.result.result_summary))
                        fresh_progress = False
                        continue
                    return
                candidate = created.result.candidate
                self._transition(
                    lease, route, "VERIFYING_CANDIDATE", "candidate_prepared",
                    candidate_id=candidate.candidate_id, recovery_mode="candidate",
                )
                intent, verification = self._lifecycle(
                    client, lease, route, "verify_candidate", {"candidate_id": candidate.candidate_id},
                    active_candidate=candidate,
                )
                if verification.verification is None or not verification.verification.passed:
                    _, discarded = self._lifecycle(
                        client, lease, route, "discard_candidate", {"candidate_id": candidate.candidate_id},
                        active_candidate=candidate,
                    )
                    if discarded.result is None or discarded.result.status != "OK":
                        raise UncertainHandoffError("candidate cleanup unconfirmed")
                    if fp:
                        prior_fingerprints.append(fp)
                    previous_actions.append(
                        PriorAction(name=decision.action.name, status="FAILED", result_summary="candidate failed independent verification")
                    )
                    if self._authority(lease, route).incident.attempt_count >= 3:
                        return
                    self._transition(
                        lease, route, "INVESTIGATING", "failed_verification_known_discard_and_budget",
                        clear_candidate=True,
                    )
                    evidence.append(self._append_failure_evidence(lease, route, "candidate failed independent verification"))
                    fresh_progress = False
                    continue

                self._transition(lease, route, "PROMOTING", "bound_verification_and_reserve")
                promotion, promoted = self._lifecycle(
                    client, lease, route, "promote_candidate",
                    {"candidate_id": candidate.candidate_id, "verification_id": verification.verification.verification_id},
                    active_candidate=candidate, candidate_verification=verification,
                    candidate_verification_intent=intent,
                )
                if promoted.result is None or promoted.result.status != "OK" or promoted.result.observed_route is None:
                    if promoted.result is None or promoted.result.effect != "none":
                        raise UncertainHandoffError("failed promotion requires broker reconciliation")
                    _, discarded = self._lifecycle(
                        client, lease, route, "discard_candidate", {"candidate_id": candidate.candidate_id},
                        active_candidate=candidate,
                    )
                    if discarded.result is None or discarded.result.status != "OK":
                        raise UncertainHandoffError("post-promotion cleanup unconfirmed")
                    ctrl_snap = client.get_control()
                    ctx_now = self._authority(lease, route)
                    proof = PromotionRetry(
                        promotion=promoted,
                        promotion_intent=promotion,
                        discarded_candidate_id=candidate.candidate_id,
                        base_route=route,
                        observed_route=promoted.result.observed_route or route,
                        discard_succeeded=True,
                        fenced=False,
                        remaining_normal_ops=max(0, 20 - (ctx_now.counters.normal_ops if ctx_now.counters else 20)),
                    )
                    if can_reinvestigate(ctx_now.incident, lease, ctrl_snap, proof, now=ctx_now.now):
                        self.store.transition_incident(
                            ctx_now.incident.id,
                            "INVESTIGATING",
                            expected_version=ctx_now.incident.version,
                            satisfied=frozenset(),
                            promotion_retry=(lease, ctrl_snap, proof, ctx_now.now),
                            clear_candidate=True,
                            now=ctx_now.now,
                        )
                        if fp:
                            prior_fingerprints.append(fp)
                        previous_actions.append(
                            PriorAction(name=decision.action.name, status="FAILED", result_summary="promotion failed with no effect")
                        )
                        evidence.append(self._append_failure_evidence(lease, route, "promotion failed with no effect"))
                        fresh_progress = True
                        promotion_retry_proof = proof
                        discarded_candidate_id = candidate.candidate_id
                        prior_promotion_action_id = promotion.action_id
                        continue
                    return

                route = promoted.result.observed_route
                self._transition(lease, route, "VERIFYING_ACTIVE", "verified_route_update", current_route=route)
                intent, active = self._lifecycle(client, lease, route, "verify_active", {})
                if active.verification is None or not active.verification.passed:
                    self._transition(lease, route, "ROLLING_BACK", "candidate_verification_failed_known_route")
                    _, rollback = self._lifecycle(
                        client, lease, route, "rollback_slot", {"promotion_action_id": promotion.action_id},
                        prior_promotion_action_id=promotion.action_id,
                    )
                    if rollback.result is None or rollback.result.status != "OK" or rollback.result.observed_route is None:
                        raise UncertainHandoffError("rollback unconfirmed")
                    route = rollback.result.observed_route
                    self._transition(
                        lease, route, "VERIFYING_ACTIVE", "route_restored", current_route=route, recovery_mode="rollback"
                    )
                    intent, active = self._lifecycle(client, lease, route, "verify_active", {})
                if active.verification is None or not active.verification.passed:
                    return
                self._finalize_and_report(client, lease, route, intent, active)
                return


class TestIncidentController(IncidentController):
    """Explicit deterministic provider restricted to the test namespace."""

    __test__ = False

    def __init__(
        self, conn: sqlite3.Connection, socket: Path, worker_token: str,
        policy: PolicyConfig, session_id: str, *, namespace: str, mode: str,
        test_known_good: bool = False,
    ) -> None:
        if namespace != "opsguardian-test" or mode != "TEST":
            raise ValueError("deterministic provider requires the explicit test namespace and mode")
        super().__init__(
            conn, socket, worker_token, policy, session_id,
            provider=DeterministicTestProvider(), mode="TEST", test_known_good=test_known_good,
        )
