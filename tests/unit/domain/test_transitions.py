import pytest
from pydantic import ValidationError

from opsguardian.domain.actions import CatalogPortChange
from opsguardian.domain.broker import ActionEnvelope, ControlSnapshot, Receipt
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.records import Incident, Lease
from opsguardian.domain.transitions import (
    PromotionRetry, can_prepare_replacement, can_reinvestigate, can_transition,
    can_transition_action,
)

from test_contracts import ID, OTHER, ROUTE, STAMP, incident_payload, result


def retry_inputs():
    incident = Incident.model_validate(incident_payload())
    lease = Lease(lease_id=ID, incident_id=ID, target_id="orders-lab",
                  generation=4, expires_at=incident.deadline_at)
    control = ControlSnapshot(state="RUNNING", generation=4, reconciled=True,
                              runner_ready=True, route=ROUTE)
    intent = dict(
        protocol_version="2.3", action_id=ID, incident_id=ID, target_id="orders-lab",
        lease_id=ID, generation=4, expected_route=ROUTE, deadline_at=incident.deadline_at,
        policy_version="1", operation=dict(name="promote_candidate",
        arguments=dict(candidate_id=OTHER, verification_id=ID)),
    )
    proof = PromotionRetry(
        promotion=Receipt(action_id=ID, phase="FINISHED", result=result("FAILED", "none")),
        promotion_intent=ActionEnvelope.model_validate(intent | dict(intent_sha256=canonical_sha256(intent))),
        discarded_candidate_id=OTHER, base_route=ROUTE,
        observed_route=ROUTE, discard_succeeded=True, fenced=False, remaining_normal_ops=1,
    )
    return incident, lease, control, proof


def test_promotion_retry_requires_authoritative_unchanged_route_and_exact_discard():
    args = retry_inputs()
    assert can_reinvestigate(*args, now=STAMP)
    assert can_transition(args[0], "INVESTIGATING", actor="controller", stop=False,
                          satisfied=frozenset(), promotion_retry=(*args[1:], STAMP))


@pytest.mark.parametrize("record,changes", [
    (0, {"attempt_count": 3}),
    (0, {"controller_op_count": 20}),
    (1, {"expires_at": STAMP}),
    (1, {"generation": 3}),
    (2, {"generation": 5}),
    (2, {"state": "STOPPING"}),
    (2, {"route": dict(ROUTE, route_epoch=2)}),
    (3, {"discard_succeeded": False}),
    (3, {"discarded_candidate_id": ID}),
    (3, {"fenced": True}),
    (3, {"remaining_normal_ops": 0}),
    (3, {"promotion": Receipt(action_id=ID, phase="UNKNOWN")}),
    (3, {"promotion": Receipt(action_id=ID, phase="FINISHED", result=result("FAILED", "applied"))}),
])
def test_promotion_retry_rejects_unsafe_conditions(record, changes):
    args = list(retry_inputs())
    existing = args[record]
    args[record] = type(existing).model_validate(existing.model_dump(exclude_unset=True) | changes)
    assert not can_reinvestigate(*args, now=STAMP)


def test_replacement_requires_fresh_ids_evidence_and_current_admission():
    inputs = dict(current_admission_valid=True, prior_retry_proven=True,
                  existing_candidate_id=None, discarded_candidate_id=ID,
                  proposed_candidate_id=OTHER, prior_action_id=ID,
                  proposed_action_id=OTHER, fresh_progress_evidence=True)
    assert can_prepare_replacement(**inputs)
    for changes in (dict(proposed_candidate_id=ID), dict(proposed_action_id=ID),
                    dict(fresh_progress_evidence=False), dict(existing_candidate_id=ID),
                    dict(current_admission_valid=False), dict(prior_retry_proven=False)):
        assert not can_prepare_replacement(**(inputs | changes))


def test_applied_promotion_rolls_back_without_resuming_recovery():
    before = Incident.model_validate(incident_payload())
    kwargs = dict(actor="controller", stop=False,
                  satisfied=frozenset({"applied_promotion_failed_validation"}))
    assert can_transition(before, "ROLLING_BACK", **kwargs)
    assert not can_transition(before, "ROLLING_BACK", **(kwargs | {"stop": True}))
    assert not can_transition(before, "INVESTIGATING", **kwargs)
    rollback = Incident.model_validate(incident_payload(state="VERIFYING_ACTIVE", recovery_mode="rollback"))
    assert not can_transition(rollback, "INVESTIGATING", **kwargs)
    assert not can_transition(rollback, "ROLLING_BACK", **kwargs)


def test_only_broker_resolves_and_terminal_state_has_no_outgoing_edges():
    before = Incident.model_validate(incident_payload(state="VERIFYING_ACTIVE"))
    proof = frozenset({"finalize_resolution_checks"})
    assert can_transition(before, "RESOLVED", actor="broker", stop=False, satisfied=proof)
    assert not can_transition(before, "RESOLVED", actor="controller", stop=False, satisfied=proof)
    terminal = Incident.model_validate(incident_payload(state="CANCELLED", outcome="cancelled", terminal_at=STAMP))
    assert not can_transition(terminal, "INVESTIGATING", actor="controller", stop=False, satisfied=proof)
    assert not can_transition_action("UNKNOWN", "RUNNING", actor="broker")


@pytest.mark.parametrize("invalid", [8001.0, "8001", True, 8000])
def test_catalog_port_rejects_coercion_and_out_of_range_values(invalid):
    with pytest.raises(ValidationError):
        CatalogPortChange(key="catalog_port", value=invalid)
