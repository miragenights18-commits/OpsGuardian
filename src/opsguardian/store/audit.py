"""Shared transactional audit writer and JSONL trace formatting."""

import json
import sqlite3
from typing import Any
from uuid import uuid4

from pydantic import TypeAdapter

from opsguardian.domain.api import TraceHeader
from opsguardian.domain.audit import AuditEvent
from opsguardian.domain.records import Mode

from .errors import AuditUnavailableError

_AUDIT_ADAPTER = TypeAdapter(AuditEvent)


def append_audit_event(
    conn: sqlite3.Connection,
    *,
    timestamp: str,
    generation: int,
    event_type: str,
    actor: str,
    summary: str,
    sanitized_details: dict[str, Any],
    incident_id: str | None = None,
    action_id: str | None = None,
    state_from: str | None = None,
    state_to: str | None = None,
    error_code: str | None = None,
    evidence_ids: list[str] | None = None,
    policy_decision: dict[str, Any] | None = None,
    duration_ms: int | None = None,
    usage: dict[str, Any] | None = None,
    event_id: str | None = None,
) -> AuditEvent:
    """Validate and append an ordered audit event inside the caller's transaction."""
    if not conn.in_transaction:
        raise AuditUnavailableError("append_audit_event requires an active transaction")
    eid = event_id or str(uuid4())
    ev_ids = list(evidence_ids or [])
    base_payload: dict[str, Any] = {
        "sequence": 1,
        "event_id": eid,
        "timestamp": timestamp,
        "generation": generation,
        "event_type": event_type,
        "actor": actor,
        "summary": summary,
        "evidence_ids": ev_ids,
        "sanitized_details": sanitized_details,
    }
    if incident_id is not None:
        base_payload["incident_id"] = incident_id
    if action_id is not None:
        base_payload["action_id"] = action_id
    if state_from is not None:
        base_payload["state_from"] = state_from
    if state_to is not None:
        base_payload["state_to"] = state_to
    if error_code is not None:
        base_payload["error_code"] = error_code
    if policy_decision is not None:
        base_payload["policy_decision"] = policy_decision
    if duration_ms is not None:
        base_payload["duration_ms"] = duration_ms
    if usage is not None:
        base_payload["usage"] = usage

    # Validate structure and details variant before inserting.
    _AUDIT_ADAPTER.validate_python(base_payload)

    try:
        cursor = conn.execute(
            """
            INSERT INTO audit_events (
                event_id, timestamp, incident_id, action_id, generation,
                event_type, actor, state_from, state_to, summary, error_code,
                evidence_ids_json, policy_decision_json, duration_ms, usage_json,
                sanitized_details_json, record_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                eid,
                timestamp,
                incident_id,
                action_id,
                generation,
                event_type,
                actor,
                state_from,
                state_to,
                summary,
                error_code,
                json.dumps(ev_ids),
                json.dumps(policy_decision) if policy_decision is not None else None,
                duration_ms,
                json.dumps(usage) if usage is not None else None,
                json.dumps(sanitized_details),
                "{}",
            ),
        )
        sequence = int(cursor.lastrowid)
        base_payload["sequence"] = sequence
        event = _AUDIT_ADAPTER.validate_python(base_payload)
        conn.execute(
            "UPDATE audit_events SET record_json = ? WHERE sequence = ?",
            (event.wire_bytes().decode("utf-8"), sequence),
        )
        return event
    except sqlite3.Error as exc:
        raise AuditUnavailableError(f"failed to persist audit event: {exc}") from exc


def parse_audit_row(row: sqlite3.Row) -> AuditEvent:
    """Hydrate a validated AuditEvent from an audit_events row."""
    return _AUDIT_ADAPTER.validate_json(row["record_json"])


def format_trace_jsonl(events: list[AuditEvent], *, mode: Mode) -> bytes:
    """Render deterministic JSONL trace export from ordered persisted AuditEvents."""
    first_seq = events[0].sequence if events else None
    last_seq = events[-1].sequence if events else None
    header = TraceHeader(
        schema_version="2.3",
        mode=mode,
        first_sequence=first_seq,
        last_sequence=last_seq,
    )
    lines = [header.wire_bytes()]
    lines.extend(event.wire_bytes() for event in events)
    return b"\n".join(lines) + b"\n"
