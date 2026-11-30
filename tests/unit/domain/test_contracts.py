import json

import pytest
from pydantic import ValidationError

from opsguardian.domain.actions import ToolDescriptor, model_tool_names, tool_argument_schema
from opsguardian.domain.api import (
    HealthResponse, StatusResponse, TraceHeader, UnavailableControl,
)
from opsguardian.domain.broker import ActionEnvelope, Receipt, StopRequest
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.context import ModelContext
from opsguardian.domain.records import Incident, VerificationReceipt
from opsguardian.domain.snapshot import SNAPSHOT, snapshot_bytes

ID = "11111111-1111-4111-8111-111111111111"
OTHER = "22222222-2222-4222-8222-222222222222"
STAMP = "2026-11-28T13:44:00.000Z"
ROUTE = dict(target_id="orders-lab", slot="A", revision_id="a"*64, slot_epoch=1, route_epoch=1)


def context(tools):
    return dict(
        objective="Investigate and recover the authorized lab service or escalate safely.",
        incident=dict(state="INVESTIGATING", target_id="orders-lab", summary=""),
        tools=tools, evidence=[], previous_actions=[],
        budget=dict(remaining_decisions=12, remaining_tools=24, remaining_attempts=3,
                    remaining_ms=300000, remaining_microusd=0),
    )


def description(name):
    return dict(name=name, schema=tool_argument_schema(name))


@pytest.mark.parametrize("names", [(), ("get_health",), ("get_logs", "stage_config"), model_tool_names()])
def test_model_context_tools_match_shared_variants(names):
    value = context([description(name) for name in names])
    reversed_value = json.loads(json.dumps(value, sort_keys=True))
    model = ModelContext.model_validate(reversed_value)
    assert json.loads(model.wire_bytes()) == value
    assert set(ToolDescriptor.model_json_schema()["required"]) == {"name", "schema"}


@pytest.mark.parametrize("tools", [
    [description("get_health")]*2,
    [{"name": "discard_candidate", "schema": {}}],
    [{"name": "unknown", "schema": {}}],
    [{"name": "get_health"}],
    [{"schema": {}}],
    [{"name": "get_health", "schema": None}],
    [{"name": "get_health", "schema": []}],
    [{"name": "get_health", "schema": {"$ref": "https://example.invalid/schema"}}],
    [{"name": "get_health", "schema": tool_argument_schema("get_logs")}],
    [dict(description("get_health"), extra=True)],
    [dict(description("get_logs"), schema={**tool_argument_schema("get_logs"), "title": "changed"})],
])
def test_model_context_rejects_invalid_tools(tools):
    with pytest.raises(ValidationError):
        ModelContext.model_validate(context(tools))


def test_wire_23_version_and_closed_boundaries():
    assert StopRequest.from_wire(b'{"protocol_version":"2.3"}').wire_bytes() == b'{"protocol_version":"2.3"}'
    for raw in (
        b'{"protocol_version":"2.2"}',
        b'{"protocol_version":"2.3","confirm":true}',
        b'{"protocol_version":"2.3","protocol_version":"2.3"}',
    ):
        with pytest.raises(ValueError):
            StopRequest.from_wire(raw)


def test_intent_golden_bytes_and_digest():
    payload = dict(
        protocol_version="2.3", action_id=ID, incident_id=ID, target_id="orders-lab",
        lease_id=ID, generation=1, expected_route=ROUTE, deadline_at=STAMP, policy_version="1",
        operation=dict(name="verify_active", arguments={}),
    )
    envelope = dict(payload, intent_sha256=canonical_sha256(payload))
    model = ActionEnvelope.model_validate(envelope)
    assert model.intent_payload() == payload
    for replacement in (True, 1.0, "1"):
        with pytest.raises(ValidationError):
            ActionEnvelope.model_validate(dict(envelope, generation=replacement))
    for change in (dict(decision_id=None), dict(deadline_at=STAMP.replace(".000", "")),
                   dict(intent_sha256="0"*64)):
        with pytest.raises(ValidationError):
            ActionEnvelope.model_validate(envelope | change)


def result(status, effect):
    return dict(action_id=ID, status=status, effect=effect, completed_at=STAMP, duration_ms=0,
                evidence_ids=[], artifact_refs=[], result_summary="")


@pytest.mark.parametrize("phase,status,effect,allowed", [
    ("ACCEPTED", "OK", "none", False), ("RUNNING", "OK", "none", False),
    ("FINISHED", "OK", "applied", True), ("FINISHED", "FAILED", "none", True),
    ("FINISHED", "OK", "unknown", False), ("REJECTED", "DENIED", "none", True),
    ("REJECTED", "DENIED", "applied", False), ("UNKNOWN", "UNKNOWN", "unknown", True),
    ("UNKNOWN", "FAILED", "none", False), ("FINISHED", "CANCELLED", "applied", True),
])
def test_receipt_phase_effect_matrix(phase, status, effect, allowed):
    value = dict(action_id=ID, phase=phase, result=result(status, effect))
    if allowed:
        assert Receipt.model_validate(value).result.status == status
    else:
        with pytest.raises(ValidationError):
            Receipt.model_validate(value)


def incident_payload(**changes):
    return dict(
        id=ID, target_id="orders-lab", episode_id=ID, fingerprint="a"*64, state="PROMOTING",
        version=1, trigger_kind="monitor", trigger_evidence_id=ID, initial_route=ROUTE,
        current_route=ROUTE, candidate_id=OTHER, lease_id=ID, attempt_count=1, decision_count=1,
        tool_count=1, controller_op_count=2, generation=4, created_at=STAMP, updated_at=STAMP,
        deadline_at="2026-11-28T13:45:00.000Z",
    ) | changes


def test_terminal_outcome_and_subject_bindings():
    terminal = incident_payload(state="RESOLVED", terminal_at=STAMP, recovery_mode="candidate",
                                outcome="recovered", resolution_verification_id=ID)
    assert Incident.model_validate(terminal).outcome == "recovered"
    with pytest.raises(ValidationError):
        Incident.model_validate(terminal | dict(outcome="rollback_recovered"))
    value = dict(verification_id=ID, incident_id=ID, action_id=ID, subject="active",
                 candidate_id=None, route=ROUTE, revision_id=ROUTE["revision_id"],
                 slot_epoch=1, route_epoch=1, generation=4, suite_sha256="b"*64, assertions=[],
                 process_exit_code=1, stability_samples=0, started_at=STAMP, completed_at=STAMP,
                 duration_ms=1, passed=False)
    assert VerificationReceipt.model_validate(value).subject == "active"
    for change in (dict(route_epoch=2), dict(candidate_id=OTHER), dict(passed=True)):
        with pytest.raises(ValidationError):
            VerificationReceipt.model_validate(value | change)


def test_public_observations_and_stream_schemas():
    assert HealthResponse(schema_version="2.3", process_ok=True, runner_reachable=False).process_ok
    with pytest.raises(ValidationError):
        HealthResponse(schema_version="2.3", process_ok=1, runner_reachable=False)
    assert UnavailableControl(kind="unavailable", observed_at=STAMP, error_code="TRANSPORT")
    with pytest.raises(ValidationError):
        UnavailableControl(kind="unavailable", observed_at=STAMP, error_code="TRANSPORT", snapshot={})
    assert TraceHeader(schema_version="2.3", mode="TEST", first_sequence=None, last_sequence=None)
    with pytest.raises(ValidationError):
        TraceHeader(schema_version="2.3", mode="TEST", first_sequence=1, last_sequence=None)
    assert StatusResponse.model_json_schema()["additionalProperties"] is False


def test_snapshot_matches_definitions():
    assert SNAPSHOT.read_bytes() == snapshot_bytes()


def test_audit_stream_requires_matching_closed_detail_variant():
    from opsguardian.domain.api import AuditStreamData

    record = dict(sequence=1, event_id=ID, timestamp=STAMP, generation=0,
                  event_type="LEASE_RELEASED", actor="broker", summary="", evidence_ids=[],
                  sanitized_details={"lease_id": OTHER})
    assert AuditStreamData(schema_version="2.3", event=record).event.sequence == 1
    with pytest.raises(ValidationError):
        AuditStreamData(schema_version="2.3", event=record | {"sanitized_details": {"reconciled": True}})


def test_session_tokens_and_optional_wire_values_are_strict():
    from opsguardian.domain.api import SessionResponse, TargetObservation

    assert SessionResponse(schema_version="2.3", authenticated=True, csrf_token="A"*43)
    for changes in ({"authenticated": 1}, {"csrf_token": "A"*42 + "B"}, {"operator_secret": "example"}):
        with pytest.raises(ValidationError):
            SessionResponse.model_validate(
                dict(schema_version="2.3", authenticated=True, csrf_token="A"*43) | changes
            )
    assert TargetObservation(target_id="orders-lab").wire_bytes() == b'{"target_id":"orders-lab"}'
    with pytest.raises(ValidationError):
        TargetObservation(target_id="orders-lab", observed_at=None)


def active_verification(*, passed=True):
    from typing import get_args
    from opsguardian.domain.records import AssertionId

    return dict(
        verification_id=OTHER, incident_id=ID, action_id=ID, subject="active",
        candidate_id=None, route=ROUTE, revision_id=ROUTE["revision_id"],
        slot_epoch=1, route_epoch=1, generation=4, suite_sha256="b"*64,
        assertions=[dict(id=name, passed=True, expected_summary="ok", observed_summary="ok")
                    for name in get_args(AssertionId)] if passed else [],
        process_exit_code=0 if passed else 1, stability_samples=3 if passed else 0,
        started_at=STAMP, completed_at=STAMP, duration_ms=0, passed=passed,
    )


@pytest.mark.parametrize("phase,status,effect", [
    ("UNKNOWN", "UNKNOWN", "unknown"), ("REJECTED", "DENIED", "none"),
    ("FINISHED", "FAILED", "none"), ("FINISHED", "OK", "applied"),
    ("ACCEPTED", None, None), ("RUNNING", None, None),
])
def test_passing_verification_requires_completed_success(phase, status, effect):
    payload = dict(action_id=ID, phase=phase, verification=active_verification())
    if status is not None:
        payload["result"] = result(status, effect)
    with pytest.raises(ValidationError):
        Receipt.model_validate(payload)


def verification_intent(name="verify_active", arguments=None, **changes):
    payload = dict(
        protocol_version="2.3", action_id=ID, incident_id=ID, target_id="orders-lab",
        lease_id=ID, generation=4, expected_route=ROUTE, deadline_at=STAMP,
        policy_version="1", operation=dict(name=name, arguments=arguments or {}),
    ) | changes
    return ActionEnvelope.model_validate(payload | dict(intent_sha256=canonical_sha256(payload)))


@pytest.mark.parametrize("passed,status", [(True, "OK"), (False, "FAILED")])
def test_completed_active_verification_lineage_and_eligibility(passed, status):
    receipt = Receipt(action_id=ID, phase="FINISHED", result=result(status, "none"),
                      verification=active_verification(passed=passed))
    assert receipt.matches_verification_intent(verification_intent())
    assert receipt.has_passing_verification(verification_intent()) is passed
    for intent in (
        verification_intent(action_id=OTHER), verification_intent(incident_id=OTHER),
        verification_intent(generation=5), verification_intent(expected_route=ROUTE | {"route_epoch": 2}),
        verification_intent("reconcile"), verification_intent("verify_candidate", {"candidate_id": OTHER}),
    ):
        assert not receipt.matches_verification_intent(intent)
        assert not receipt.has_passing_verification(intent)


def test_completed_receipt_requires_result_and_matching_action():
    with pytest.raises(ValidationError):
        Receipt(action_id=ID, phase="FINISHED", verification=active_verification())
    with pytest.raises(ValidationError):
        Receipt(action_id=ID, phase="FINISHED", result=result("OK", "none"),
                verification=active_verification() | {"action_id": OTHER})
    bare = Receipt(action_id=ID, phase="FINISHED", result=result("OK", "none"))
    assert not bare.has_passing_verification(verification_intent())


def test_candidate_verification_binds_candidate_artifact_and_epoch():
    artifact = dict(source_sha256="a"*64, config_sha256="b"*64, runtime_digest="sha256:" + "c"*64)
    revision = canonical_sha256(artifact)
    candidate = dict(candidate_id=OTHER, incident_id=ID, slot="B", slot_epoch=2,
                     created_generation=4, base_route=ROUTE, created_at=STAMP,
                     artifact=artifact | dict(revision_id=revision, registry_id="orders-lab-baseline"))
    verification = active_verification() | dict(subject="candidate", candidate_id=OTHER,
                                                 route=None, revision_id=revision, slot_epoch=2)
    del verification["route_epoch"]
    intent = verification_intent("verify_candidate", {"candidate_id": OTHER})
    for changes in ({}, {"revision_id": "e"*64}, {"slot_epoch": 3}, {"candidate_id": ID}):
        receipt = Receipt(action_id=ID, phase="FINISHED", verification=verification | changes,
                          result=result("OK", "none") | {"candidate": candidate})
        assert receipt.has_passing_verification(intent) is (not changes)


def test_adr0008_diagnostic_decision_id_and_canonical_digest():
    allowed_no_dec = (
        {"name": "inspect_health", "arguments": {}},
        {"name": "inspect_revision", "arguments": {}},
        {"name": "inspect_diff", "arguments": {}},
        {"name": "inspect_dependency", "arguments": {}},
        {"name": "inspect_logs", "arguments": {"component": "app", "lines": 50}},
    )
    for op in allowed_no_dec:
        payload = dict(
            protocol_version="2.3",
            action_id=ID,
            incident_id=ID,
            target_id="orders-lab",
            lease_id=ID,
            generation=1,
            expected_route=ROUTE,
            deadline_at=STAMP,
            policy_version="1",
            operation=op,
        )
        env = ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})
        assert env.decision_id is None
        assert "decision_id" not in env.intent_payload()
        assert canonical_sha256(env.intent_payload()) == env.intent_sha256

        with_dec = payload | {"decision_id": OTHER}
        env_dec = ActionEnvelope.model_validate(with_dec | {"intent_sha256": canonical_sha256(with_dec)})
        assert env_dec.decision_id == OTHER

        with pytest.raises(ValidationError):
            bad_null = payload | {"decision_id": None}
            ActionEnvelope.model_validate(bad_null | {"intent_sha256": canonical_sha256(bad_null)})

    for bad_log_args in (
        {"component": "gateway", "lines": 10},
        {"component": "app", "lines": 0},
        {"component": "app", "lines": 101},
        {"component": "app", "lines": True},
        {"component": "app", "lines": 10, "extra": "x"},
    ):
        payload = dict(
            protocol_version="2.3",
            action_id=ID,
            incident_id=ID,
            target_id="orders-lab",
            lease_id=ID,
            generation=1,
            expected_route=ROUTE,
            deadline_at=STAMP,
            policy_version="1",
            operation={"name": "inspect_logs", "arguments": bad_log_args},
        )
        with pytest.raises(ValidationError):
            ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})

    for op in (
        {"name": "inspect_source", "arguments": {"file": "config"}},
        {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
        {"name": "restart_dependency", "arguments": {}},
    ):
        payload = dict(
            protocol_version="2.3",
            action_id=ID,
            incident_id=ID,
            target_id="orders-lab",
            lease_id=ID,
            generation=1,
            expected_route=ROUTE,
            deadline_at=STAMP,
            policy_version="1",
            operation=op,
        )
        with pytest.raises(ValidationError):
            ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})

    for op in (
        {"name": "verify_candidate", "arguments": {"candidate_id": OTHER}},
        {"name": "discard_candidate", "arguments": {"candidate_id": OTHER}},
        {"name": "promote_candidate", "arguments": {"candidate_id": OTHER, "verification_id": ID}},
        {"name": "rollback_slot", "arguments": {"promotion_action_id": ID}},
        {"name": "verify_active", "arguments": {}},
        {"name": "reconcile", "arguments": {}},
        {
            "name": "finalize_resolution",
            "arguments": {"verification_id": ID, "outcome": "recovered", "expected_incident_version": 1},
        },
    ):
        payload = dict(
            protocol_version="2.3",
            action_id=ID,
            incident_id=ID,
            target_id="orders-lab",
            lease_id=ID,
            generation=1,
            expected_route=ROUTE,
            deadline_at=STAMP,
            policy_version="1",
            decision_id=OTHER,
            operation=op,
        )
        with pytest.raises(ValidationError):
            ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})
