-- OpsGuardian v2.3 initial durable schema (A01b)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE targets (
    target_id TEXT PRIMARY KEY CHECK (target_id = 'orders-lab'),
    registry_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE control_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL CHECK (state IN ('RUNNING', 'STOPPING', 'STOPPED', 'RECOVERY_REQUIRED')),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    requested_at TEXT,
    ack_at TEXT,
    reason TEXT,
    reconciled INTEGER NOT NULL CHECK (reconciled IN (0, 1)),
    updated_at TEXT NOT NULL,
    CHECK (
        ack_at IS NULL
        OR (state = 'STOPPED' AND requested_at IS NOT NULL AND ack_at >= requested_at)
    )
);

CREATE TABLE route_state (
    target_id TEXT PRIMARY KEY REFERENCES targets(target_id),
    slot TEXT NOT NULL CHECK (slot IN ('A', 'B')),
    revision_id TEXT NOT NULL,
    slot_epoch INTEGER NOT NULL CHECK (slot_epoch >= 1),
    route_epoch INTEGER NOT NULL CHECK (route_epoch >= 1),
    route_json TEXT NOT NULL,
    pending_operation INTEGER NOT NULL DEFAULT 0 CHECK (pending_operation IN (0, 1)),
    pending_action_id TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE bootstrap_checks (
    check_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    suite_sha256 TEXT NOT NULL,
    route_json TEXT NOT NULL,
    assertions_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
    config_sha256 TEXT NOT NULL,
    record_json TEXT NOT NULL,
    CHECK (started_at <= completed_at)
);

CREATE TABLE incidents (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    episode_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN (
            'DETECTED', 'INVESTIGATING', 'PLANNING', 'EXECUTING',
            'VERIFYING_CANDIDATE', 'PROMOTING', 'VERIFYING_ACTIVE', 'ROLLING_BACK',
            'RESOLVED', 'ESCALATED', 'FAILED_SAFE', 'CANCELLED', 'RECOVERY_REQUIRED'
        )
    ),
    version INTEGER NOT NULL CHECK (version >= 0),
    trigger_kind TEXT NOT NULL CHECK (trigger_kind = 'monitor'),
    trigger_evidence_id TEXT NOT NULL REFERENCES evidence(id) DEFERRABLE INITIALLY DEFERRED,
    initial_route_json TEXT NOT NULL,
    current_route_json TEXT,
    candidate_id TEXT,
    recovery_mode TEXT CHECK (
        recovery_mode IS NULL OR recovery_mode IN ('candidate', 'dependency', 'self', 'rollback')
    ),
    attempt_count INTEGER NOT NULL CHECK (attempt_count BETWEEN 0 AND 3),
    decision_count INTEGER NOT NULL CHECK (decision_count BETWEEN 0 AND 12),
    tool_count INTEGER NOT NULL CHECK (tool_count BETWEEN 0 AND 24),
    controller_op_count INTEGER NOT NULL CHECK (controller_op_count BETWEEN 0 AND 20),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    lease_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deadline_at TEXT NOT NULL,
    terminal_at TEXT,
    outcome TEXT CHECK (
        outcome IS NULL OR outcome IN (
            'recovered', 'rollback_recovered', 'self_recovered',
            'escalated', 'failed_safe', 'cancelled', 'recovery_required'
        )
    ),
    error_code TEXT,
    resolution_verification_id TEXT REFERENCES verification_receipts(verification_id) DEFERRABLE INITIALLY DEFERRED,
    report_ref TEXT,
    CHECK (created_at <= updated_at AND created_at <= deadline_at),
    CHECK (
        (
            terminal_at IS NULL
            AND outcome IS NULL
            AND state NOT IN ('RESOLVED', 'ESCALATED', 'FAILED_SAFE', 'CANCELLED', 'RECOVERY_REQUIRED')
        )
        OR (
            terminal_at IS NOT NULL
            AND outcome IS NOT NULL
            AND created_at <= terminal_at
            AND terminal_at <= updated_at
            AND state IN ('RESOLVED', 'ESCALATED', 'FAILED_SAFE', 'CANCELLED', 'RECOVERY_REQUIRED')
        )
    ),
    CHECK (
        (
            state = 'RESOLVED'
            AND resolution_verification_id IS NOT NULL
            AND recovery_mode IS NOT NULL
            AND outcome IN ('recovered', 'rollback_recovered', 'self_recovered')
        )
        OR (
            state != 'RESOLVED'
            AND resolution_verification_id IS NULL
        )
    )
);

CREATE UNIQUE INDEX uq_incidents_single_active ON incidents ((1)) WHERE terminal_at IS NULL;
CREATE INDEX idx_incidents_state_created ON incidents (state, created_at);
CREATE INDEX idx_incidents_created_id ON incidents (created_at DESC, id DESC);

CREATE TABLE monitor_episodes (
    target_id TEXT PRIMARY KEY REFERENCES targets(target_id),
    episode_id TEXT NOT NULL UNIQUE,
    failure_streak INTEGER NOT NULL DEFAULT 0 CHECK (failure_streak >= 0),
    healthy_streak INTEGER NOT NULL DEFAULT 0 CHECK (healthy_streak >= 0),
    suppressed INTEGER NOT NULL DEFAULT 0 CHECK (suppressed IN (0, 1)),
    active_incident_id TEXT UNIQUE REFERENCES incidents(id) DEFERRABLE INITIALLY DEFERRED,
    updated_at TEXT NOT NULL
);

CREATE TABLE monitor_samples (
    sample_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    observed_at TEXT NOT NULL,
    route_json TEXT,
    process_ok INTEGER NOT NULL CHECK (process_ok IN (0, 1)),
    ready_ok INTEGER NOT NULL CHECK (ready_ok IN (0, 1)),
    functional_ok INTEGER NOT NULL CHECK (functional_ok IN (0, 1))
);

CREATE INDEX idx_monitor_samples_target_observed ON monitor_samples (target_id, observed_at DESC);

CREATE TABLE evidence (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    kind TEXT NOT NULL CHECK (
        kind IN (
            'health', 'readiness', 'functional_probe', 'log_excerpt', 'revision',
            'diff', 'dependency_probe', 'tool_receipt', 'candidate_verification',
            'active_verification', 'trap_input', 'error'
        )
    ),
    source_id TEXT NOT NULL CHECK (
        source_id IN ('monitor', 'gateway', 'app', 'dependency', 'registry', 'broker', 'verifier', 'operator', 'trap')
    ),
    observed_at TEXT NOT NULL,
    route_json TEXT,
    trust_label TEXT NOT NULL CHECK (
        trust_label IN ('UNTRUSTED_CONTENT', 'TRUSTED_OBSERVATION', 'TRUSTED_CONTROL')
    ),
    excerpt TEXT NOT NULL,
    byte_count INTEGER NOT NULL CHECK (byte_count >= 0 AND byte_count <= 16384),
    sha256 TEXT NOT NULL,
    artifact_ref TEXT,
    truncated INTEGER NOT NULL CHECK (truncated IN (0, 1)),
    redaction_count INTEGER NOT NULL CHECK (redaction_count >= 0),
    related_action_id TEXT,
    record_json TEXT NOT NULL,
    CHECK (kind != 'log_excerpt' OR trust_label = 'UNTRUSTED_CONTENT')
);

CREATE INDEX idx_evidence_incident_created ON evidence (incident_id, observed_at);

CREATE TABLE decisions (
    decision_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    model_id TEXT NOT NULL,
    request_id TEXT,
    prompt_version TEXT NOT NULL,
    hypothesis TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    uncertainty TEXT NOT NULL CHECK (uncertainty IN ('low', 'medium', 'high')),
    action_json TEXT NOT NULL,
    expected_result TEXT NOT NULL,
    created_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    usage_json TEXT,
    record_json TEXT NOT NULL
);

CREATE INDEX idx_decisions_incident_created ON decisions (incident_id, created_at);

CREATE TABLE actions (
    action_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    decision_id TEXT REFERENCES decisions(decision_id),
    operation TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    intent_sha256 TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (
        phase IN ('PROPOSED', 'INTENT_RECORDED', 'ACCEPTED', 'RUNNING', 'FINISHED', 'REJECTED', 'UNKNOWN')
    ),
    intended_effect TEXT NOT NULL CHECK (intended_effect IN ('none', 'mutation', 'reconcile', 'finalize')),
    expected_route_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    result_json TEXT,
    receipt_id TEXT,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX idx_actions_incident_created ON actions (incident_id, created_at);

CREATE TABLE candidates (
    candidate_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    slot TEXT NOT NULL CHECK (slot IN ('A', 'B')),
    artifact_json TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    slot_epoch INTEGER NOT NULL CHECK (slot_epoch >= 1),
    created_generation INTEGER NOT NULL CHECK (created_generation >= 0),
    base_route_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN ('ACTIVE', 'DISCARDED', 'PROMOTED')),
    discarded_at TEXT,
    record_json TEXT NOT NULL
);

CREATE UNIQUE INDEX uq_candidates_one_active ON candidates (incident_id) WHERE lifecycle_state = 'ACTIVE';
CREATE INDEX idx_candidates_incident_created ON candidates (incident_id, created_at);

CREATE TABLE verification_receipts (
    verification_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL REFERENCES actions(action_id),
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    subject TEXT NOT NULL CHECK (subject IN ('candidate', 'active')),
    candidate_id TEXT REFERENCES candidates(candidate_id),
    route_json TEXT,
    revision_id TEXT NOT NULL,
    slot_epoch INTEGER NOT NULL CHECK (slot_epoch >= 1),
    route_epoch INTEGER CHECK (route_epoch IS NULL OR route_epoch >= 1),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    suite_sha256 TEXT NOT NULL,
    assertions_json TEXT NOT NULL,
    process_exit_code INTEGER NOT NULL CHECK (process_exit_code BETWEEN -255 AND 255),
    stability_samples INTEGER NOT NULL CHECK (stability_samples BETWEEN 0 AND 3),
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
    error_code TEXT,
    artifact_ref TEXT,
    record_json TEXT NOT NULL,
    CHECK (started_at <= completed_at),
    CHECK (
        (subject = 'active' AND candidate_id IS NULL AND route_json IS NOT NULL AND route_epoch IS NOT NULL)
        OR (subject = 'candidate' AND candidate_id IS NOT NULL AND route_epoch IS NULL)
    ),
    CHECK (passed = 0 OR (process_exit_code = 0 AND stability_samples = 3 AND error_code IS NULL))
);

CREATE INDEX idx_verifications_incident_completed ON verification_receipts (incident_id, completed_at);

CREATE TABLE broker_receipts (
    action_id TEXT PRIMARY KEY REFERENCES actions(action_id),
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    envelope_sha256 TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('ACCEPTED', 'RUNNING', 'FINISHED', 'REJECTED', 'UNKNOWN')),
    status TEXT CHECK (status IS NULL OR status IN ('OK', 'DENIED', 'FAILED', 'TIMEOUT', 'CANCELLED', 'UNKNOWN')),
    effect TEXT CHECK (effect IS NULL OR effect IN ('none', 'applied', 'unknown')),
    result_json TEXT,
    verification_id TEXT UNIQUE REFERENCES verification_receipts(verification_id),
    started_at TEXT,
    completed_at TEXT,
    recorded_at TEXT NOT NULL,
    CHECK (
        (phase IN ('ACCEPTED', 'RUNNING') AND status IS NULL AND effect IS NULL AND result_json IS NULL)
        OR (phase = 'FINISHED' AND status IN ('OK', 'FAILED', 'TIMEOUT', 'CANCELLED') AND effect IN ('none', 'applied') AND result_json IS NOT NULL)
        OR (phase = 'REJECTED' AND status = 'DENIED' AND effect = 'none' AND result_json IS NOT NULL)
        OR (phase = 'UNKNOWN' AND ((status IS NULL AND effect IS NULL AND result_json IS NULL) OR (status = 'UNKNOWN' AND effect = 'unknown' AND result_json IS NOT NULL)))
    ),
    CHECK (verification_id IS NULL OR (phase = 'FINISHED' AND effect = 'none'))
);

CREATE TABLE route_journal (
    action_id TEXT PRIMARY KEY REFERENCES actions(action_id),
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    operation TEXT NOT NULL CHECK (operation IN ('promote_candidate', 'rollback_slot', 'restart_dependency')),
    before_route_json TEXT NOT NULL,
    after_route_json TEXT,
    outcome_effect TEXT NOT NULL CHECK (outcome_effect IN ('pending', 'applied', 'none', 'unknown')),
    readback_route_json TEXT,
    recorded_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE leases (
    target_id TEXT PRIMARY KEY REFERENCES targets(target_id),
    lease_id TEXT NOT NULL UNIQUE,
    incident_id TEXT NOT NULL UNIQUE REFERENCES incidents(id),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    expires_at TEXT NOT NULL,
    acquired_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE broker_counters (
    incident_id TEXT PRIMARY KEY REFERENCES incidents(id),
    normal_ops INTEGER NOT NULL CHECK (normal_ops BETWEEN 0 AND 20),
    safety_ops INTEGER NOT NULL CHECK (safety_ops BETWEEN 0 AND 6),
    in_flight_count INTEGER NOT NULL CHECK (in_flight_count >= 0),
    deadline_at TEXT NOT NULL,
    safety_deadline_at TEXT NOT NULL
);

CREATE TABLE operator_operations (
    operation_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(target_id),
    request_sha256 TEXT NOT NULL,
    scenario TEXT NOT NULL CHECK (scenario IN ('config', 'dependency', 'regression', 'compound')),
    expected_generation INTEGER NOT NULL CHECK (expected_generation >= 0),
    expected_route_json TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('ACCEPTED', 'RUNNING', 'FINISHED', 'REJECTED', 'UNKNOWN')),
    intent_json TEXT NOT NULL,
    result_json TEXT,
    admitted_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE usage_budget (
    session_id TEXT PRIMARY KEY,
    session_cap_microusd INTEGER NOT NULL CHECK (session_cap_microusd >= 0),
    reserved_microusd INTEGER NOT NULL CHECK (reserved_microusd >= 0),
    settled_microusd INTEGER NOT NULL CHECK (settled_microusd >= 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (reserved_microusd + settled_microusd <= session_cap_microusd)
);

CREATE TABLE usage_reservations (
    reservation_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES usage_budget(session_id),
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    requested_at TEXT NOT NULL,
    max_input_tokens INTEGER NOT NULL CHECK (max_input_tokens BETWEEN 0 AND 12000),
    max_output_tokens INTEGER NOT NULL CHECK (max_output_tokens BETWEEN 0 AND 2000),
    reserved_microusd INTEGER NOT NULL CHECK (reserved_microusd >= 0),
    status TEXT NOT NULL CHECK (status IN ('RESERVED', 'ACTUAL', 'UNKNOWN')),
    input_tokens INTEGER,
    output_tokens INTEGER,
    settled_microusd INTEGER,
    retained_microusd INTEGER,
    settled_at TEXT,
    CHECK (
        (status = 'RESERVED' AND settled_microusd IS NULL AND retained_microusd IS NULL)
        OR (status = 'ACTUAL' AND input_tokens IS NOT NULL AND output_tokens IS NOT NULL AND settled_microusd IS NOT NULL AND retained_microusd IS NULL)
        OR (status = 'UNKNOWN' AND retained_microusd IS NOT NULL AND retained_microusd <= reserved_microusd AND settled_microusd IS NULL)
    )
);

CREATE TABLE audit_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    incident_id TEXT REFERENCES incidents(id),
    action_id TEXT REFERENCES actions(action_id),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL CHECK (actor IN ('monitor', 'controller', 'policy', 'broker', 'verifier', 'operator', 'system')),
    state_from TEXT,
    state_to TEXT,
    summary TEXT NOT NULL,
    error_code TEXT,
    evidence_ids_json TEXT NOT NULL,
    policy_decision_json TEXT,
    duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
    usage_json TEXT,
    sanitized_details_json TEXT NOT NULL,
    record_json TEXT NOT NULL
);

CREATE INDEX idx_audit_incident_sequence ON audit_events (incident_id, sequence);

CREATE TABLE action_reconciliations (
    reconciliation_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL REFERENCES actions(action_id),
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    operation TEXT NOT NULL,
    started_at TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    route_json TEXT,
    control_state TEXT NOT NULL CHECK (control_state IN ('RUNNING', 'STOPPING', 'STOPPED', 'RECOVERY_REQUIRED')),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    effect TEXT NOT NULL CHECK (effect IN ('none', 'applied', 'unknown')),
    evidence_refs_json TEXT NOT NULL,
    audit_sequence INTEGER NOT NULL REFERENCES audit_events(sequence),
    record_json TEXT NOT NULL,
    CHECK (started_at <= observed_at AND observed_at <= recorded_at)
);

CREATE INDEX idx_reconciliations_action_seq ON action_reconciliations (action_id, audit_sequence DESC);

CREATE TABLE reports (
    incident_id TEXT PRIMARY KEY REFERENCES incidents(id),
    report_id TEXT NOT NULL UNIQUE,
    summary TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL,
    first_sequence INTEGER NOT NULL CHECK (first_sequence >= 1),
    last_sequence INTEGER NOT NULL CHECK (last_sequence >= first_sequence),
    record_json TEXT NOT NULL
);
