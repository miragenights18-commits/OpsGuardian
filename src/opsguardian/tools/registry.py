"""Closed model-visible tool registry and canonical Action-to-Operation mapping."""

from typing import get_args

from opsguardian.domain.actions import (
    ModelAction,
    ModelProposal,
    ToolDescriptor,
    ToolName,
    model_tool_names,
    tool_argument_schema,
)
from opsguardian.domain.broker import ActionEnvelope, BrokerOperation, PolicyVersion
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.context import Decision
from opsguardian.domain.records import Incident, RouteRef
from opsguardian.domain.wire import UTC, UUID
from pydantic import TypeAdapter

_PROPOSAL_ADAPTER = TypeAdapter(ModelProposal)
_OPERATION_ADAPTER = TypeAdapter(BrokerOperation)

DIAGNOSTIC_TOOLS = frozenset(
    {
        "get_health",
        "get_logs",
        "get_revision",
        "get_recent_diff",
        "probe_dependency",
        "read_source",
    }
)
MUTATION_TOOLS = frozenset({"stage_config", "stage_known_good", "restart_dependency"})


def all_tool_descriptors() -> list[ToolDescriptor]:
    """Return closed canonical descriptors for all 10 model-visible tools."""
    return [
        ToolDescriptor(name=name, schema=tool_argument_schema(name))
        for name in model_tool_names()
    ]


def permitted_tool_descriptors(
    incident: Incident,
    *,
    probe_dependency_down: bool = False,
    can_stage_candidate: bool = True,
) -> list[ToolDescriptor]:
    """Select the closed permitted subset of canonical tool descriptors for ModelContext."""
    names: list[ToolName] = []
    if incident.terminal_at is None and incident.state == "INVESTIGATING":
        names.extend(
            (
                "get_health",
                "get_logs",
                "get_revision",
                "get_recent_diff",
                "probe_dependency",
                "read_source",
            )
        )
        if (
            incident.attempt_count < 3
            and incident.recovery_mode != "rollback"
            and incident.candidate_id is None
            and can_stage_candidate
        ):
            names.extend(("stage_config", "stage_known_good"))
        if (
            incident.attempt_count < 3
            and incident.recovery_mode != "rollback"
            and probe_dependency_down
        ):
            names.append("restart_dependency")
    if incident.terminal_at is None:
        names.append("escalate")

    allowed = set(get_args(ToolName))
    assert all(name in allowed for name in names)
    return [
        ToolDescriptor(name=name, schema=tool_argument_schema(name))
        for name in names
    ]


def parse_model_proposal(raw: bytes | dict) -> ModelProposal:
    """Strictly parse an untrusted model proposal using shared v2.3 domain contracts."""
    if isinstance(raw, (bytes, bytearray)):
        return ModelProposal.from_wire(bytes(raw))
    return _PROPOSAL_ADAPTER.validate_python(raw)


def translate_model_action(action: ModelAction) -> BrokerOperation | None:
    """Translate a validated ModelAction to a typed BrokerOperation, or None for escalate."""
    name = action.name
    args = action.arguments.model_dump(mode="json", exclude_unset=True)
    mapping = {
        "get_health": "inspect_health",
        "get_logs": "inspect_logs",
        "get_revision": "inspect_revision",
        "get_recent_diff": "inspect_diff",
        "probe_dependency": "inspect_dependency",
        "read_source": "inspect_source",
        "restart_dependency": "restart_dependency",
    }
    if name == "escalate":
        return None
    if name in mapping:
        return _OPERATION_ADAPTER.validate_python({"name": mapping[name], "arguments": args})
    if name == "stage_config":
        return _OPERATION_ADAPTER.validate_python(
            {
                "name": "create_candidate",
                "arguments": {"strategy": {"kind": "config", **args}},
            }
        )
    if name == "stage_known_good":
        return _OPERATION_ADAPTER.validate_python(
            {
                "name": "create_candidate",
                "arguments": {"strategy": {"kind": "known_good"}},
            }
        )
    raise ValueError(f"unknown model action: {name}")


def build_model_action_envelope(
    decision: Decision,
    *,
    action_id: UUID,
    incident: Incident,
    lease_id: UUID,
    expected_route: RouteRef,
    policy_version: PolicyVersion,
    deadline_at: UTC | None = None,
) -> ActionEnvelope:
    """Build a decision-bound ActionEnvelope for a model proposal; never omits decision_id."""
    if not isinstance(decision, Decision) or not decision.decision_id:
        raise ValueError("model action envelope requires a persisted Decision with decision_id")
    if decision.incident_id != incident.id:
        raise ValueError("decision incident_id does not match target incident")
    operation = translate_model_action(decision.action)
    if operation is None:
        raise ValueError("escalate does not translate to a broker dispatch envelope")
    payload = {
        "protocol_version": "2.3",
        "action_id": action_id,
        "incident_id": incident.id,
        "target_id": incident.target_id,
        "lease_id": lease_id,
        "generation": incident.generation,
        "expected_route": expected_route.model_dump(mode="json"),
        "deadline_at": deadline_at or incident.deadline_at,
        "policy_version": policy_version,
        "decision_id": decision.decision_id,
        "operation": operation.model_dump(mode="json", exclude_unset=True),
    }
    return ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})
