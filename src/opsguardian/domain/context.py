"""Trusted controller and provider projections."""
from typing import Annotated, Literal
from pydantic import Field, model_validator

from .actions import ModelProposal, ToolDescriptor, ToolName
from .records import Count3, Count12, Count24, EvidenceKind, Excerpt, IncidentState, ToolStatus, TrustLabel, Usage
from .wire import Record, SHA, Summary, Target, UInt, UTC, UUID, omitted

ExternalId = Annotated[str, Field(min_length=1, max_length=200)]
PromptVersion = Annotated[str, Field(min_length=1, max_length=32)]
Objective = Literal["Investigate and recover the authorized lab service or escalate safely."]


class Decision(ModelProposal):
    decision_id: UUID
    incident_id: UUID
    model_id: ExternalId
    request_id: ExternalId = omitted()
    prompt_version: PromptVersion
    created_at: UTC
    duration_ms: UInt
    usage: Usage = omitted()


class ContextIncident(Record):
    state: IncidentState
    target_id: Target
    summary: Summary


class ContextEvidence(Record):
    id: UUID
    kind: EvidenceKind
    age_ms: UInt
    revision_id: SHA = omitted()
    trust_label: TrustLabel
    excerpt: Excerpt


class PriorAction(Record):
    name: ToolName
    status: ToolStatus
    result_summary: Summary


class ContextBudget(Record):
    remaining_decisions: Count12
    remaining_tools: Count24
    remaining_attempts: Count3
    remaining_ms: UInt
    remaining_microusd: UInt

class ModelContext(Record):
    objective: Objective
    incident: ContextIncident
    tools: Annotated[list[ToolDescriptor], Field(max_length=10)]
    evidence: Annotated[list[ContextEvidence], Field(max_length=16)]
    previous_actions: Annotated[list[PriorAction], Field(max_length=24)]
    budget: ContextBudget

    @model_validator(mode="after")
    def unique_tools(self):
        if len({tool.name for tool in self.tools}) != len(self.tools):
            raise ValueError("duplicate model tool")
        return self
