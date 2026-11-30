/* Generated from src/opsguardian/api/openapi-2.3.json via scripts/generate_ts_types.py. Do not edit manually. */

export interface ActionDetails {
  effect?: "none" | "applied" | "unknown";
  phase: "PROPOSED" | "INTENT_RECORDED" | "ACCEPTED" | "RUNNING" | "FINISHED" | "REJECTED" | "UNKNOWN";
}

export interface ActionEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "ACTION_INTENT" | "ACTION_ACCEPTED" | "ACTION_STARTED" | "ACTION_FINISHED";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: ActionDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface ActionReconciledDetails {
  effect: "none" | "applied" | "unknown";
  reconciliation_id: string;
}

export interface ActionReconciledEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "ACTION_RECONCILED";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: ActionReconciledDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface ActionView {
  action_id: string;
  created_at: string;
  incident_id: string;
  intent_sha256: string;
  operation: "inspect_health" | "inspect_logs" | "inspect_revision" | "inspect_diff" | "inspect_dependency" | "inspect_source" | "create_candidate" | "verify_candidate" | "discard_candidate" | "promote_candidate" | "rollback_slot" | "restart_dependency" | "verify_active" | "reconcile" | "finalize_resolution";
  phase: "PROPOSED" | "INTENT_RECORDED" | "ACCEPTED" | "RUNNING" | "FINISHED" | "REJECTED" | "UNKNOWN";
  reconciliation?: Reconciliation;
  result?: ToolResult;
}

export interface ActualUsage {
  input_tokens: number;
  kind: "actual";
  output_tokens: number;
  reservation_id: string;
  settled_microusd: number;
}

export interface ArtifactRef {
  config_sha256: string;
  registry_id: "orders-lab-baseline";
  revision_id: string;
  runtime_digest: string;
  source_sha256: string;
}

export interface Assertion {
  expected_summary: string;
  id: "HEALTH" | "READY" | "PRODUCTS" | "QUOTE_P100_2" | "QUOTE_P200_3" | "QUOTE_P100_1" | "QUOTE_P100_10" | "QUOTE_INVALID_0" | "QUOTE_INVALID_11" | "QUOTE_UNKNOWN" | "QUOTE_BOOL_INVALID" | "STABILITY_1" | "STABILITY_2" | "STABILITY_3";
  observed_summary: string;
  passed: boolean;
}

export interface AuditStreamData {
  event: MonitorEvent | EpisodeEvent | CloseEvent | EmptyEvent | ReservationEvent | ActionEvent | VerificationEvent | RouteEvent | ControlEvent | LeaseEvent | ReconcileEvent | ActionReconciledEvent | BootstrapEvent | OperatorEvent | ReportEvent;
  schema_version: "2.3";
}

export interface AvailableControl {
  kind: "available";
  observed_at: string;
  snapshot: ControlSnapshot;
}

export interface BootstrapDetails {
  check_id: string;
  passed: boolean;
}

export interface BootstrapEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "BOOTSTRAP_CHECK";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: BootstrapDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface Budget {
  remaining_microusd: number;
  reserved_microusd: number;
  session_cap_microusd: number;
  settled_microusd: number;
}

export interface CandidateRef {
  artifact: ArtifactRef;
  base_route: RouteRef;
  candidate_id: string;
  created_at: string;
  created_generation: number;
  incident_id: string;
  slot: "A" | "B";
  slot_epoch: number;
}

export interface CatalogPortChange {
  key: "catalog_port";
  value: 8001 | 8002;
}

export interface CloseDetails {
  episode_id: string;
  outcome: "recovered" | "rollback_recovered" | "self_recovered" | "escalated" | "failed_safe" | "cancelled" | "recovery_required";
}

export interface CloseEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "INCIDENT_CLOSED";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: CloseDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface ControlDetails {
  control_state: "RUNNING" | "STOPPING" | "STOPPED" | "RECOVERY_REQUIRED";
}

export interface ControlEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "STOP_REQUESTED" | "STOP_ACK" | "STOP_UNKNOWN" | "RESET";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: ControlDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface ControlSnapshot {
  ack_at?: string;
  generation: number;
  reason?: string;
  reconciled: boolean;
  requested_at?: string;
  route?: RouteRef;
  runner_ready: boolean;
  state: "RUNNING" | "STOPPING" | "STOPPED" | "RECOVERY_REQUIRED";
}

export interface Decision {
  action: GetHealthAction | GetLogsAction | GetRevisionAction | GetRecentDiffAction | ProbeDependencyAction | ReadSourceAction | StageConfigAction | StageKnownGoodAction | RestartDependencyAction | EscalateAction;
  created_at: string;
  decision_id: string;
  duration_ms: number;
  evidence_ids: Array<string>;
  expected_result: Text300;
  hypothesis: string;
  incident_id: string;
  model_id: string;
  prompt_version: string;
  request_id?: string;
  uncertainty: "low" | "medium" | "high";
  usage?: ActualUsage | UnknownUsage;
}

export interface EmptyArguments {
}

export interface EmptyDetails {
}

export interface EmptyEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "STATE_CHANGED" | "EVIDENCE_ADDED" | "MODEL_INVALID" | "PROVIDER_ERROR" | "POLICY_ALLOWED" | "POLICY_DENIED" | "ERROR";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: EmptyDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface EpisodeDetails {
  episode_id: string;
}

export interface EpisodeEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "INCIDENT_OPENED" | "REARM";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: EpisodeDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface Error {
  code: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  message: string;
  request_id: string;
}

export interface ErrorResponse {
  error: Error;
}

export interface EscalateAction {
  arguments: EscalationArguments;
  name: "escalate";
}

export interface EscalationArguments {
  reason: Text300;
}

export interface EventsResponse {
  items: Array<MonitorEvent | EpisodeEvent | CloseEvent | EmptyEvent | ReservationEvent | ActionEvent | VerificationEvent | RouteEvent | ControlEvent | LeaseEvent | ReconcileEvent | ActionReconciledEvent | BootstrapEvent | OperatorEvent | ReportEvent>;
  next_after: number;
  schema_version: "2.3";
}

export interface Evidence {
  artifact_ref?: string;
  excerpt: string;
  id: string;
  incident_id: string;
  kind: "health" | "readiness" | "functional_probe" | "log_excerpt" | "revision" | "diff" | "dependency_probe" | "tool_receipt" | "candidate_verification" | "active_verification" | "trap_input" | "error";
  observed_at: string;
  redaction_count: number;
  related_action_id?: string;
  route?: RouteRef;
  sha256: string;
  source_id: "monitor" | "gateway" | "app" | "dependency" | "registry" | "broker" | "verifier" | "operator" | "trap";
  truncated: boolean;
  trust_label: "UNTRUSTED_CONTENT" | "TRUSTED_OBSERVATION" | "TRUSTED_CONTROL";
}

export interface GetHealthAction {
  arguments: EmptyArguments;
  name: "get_health";
}

export interface GetLogsAction {
  arguments: LogArguments;
  name: "get_logs";
}

export interface GetRecentDiffAction {
  arguments: EmptyArguments;
  name: "get_recent_diff";
}

export interface GetRevisionAction {
  arguments: EmptyArguments;
  name: "get_revision";
}

export interface HTTPValidationError {
  detail?: Array<ValidationError>;
}

export interface HealthResponse {
  process_ok: true;
  runner_reachable: boolean;
  schema_version: "2.3";
}

export interface Incident {
  attempt_count: number;
  candidate_id?: string;
  controller_op_count: number;
  created_at: string;
  current_route?: RouteRef;
  deadline_at: string;
  decision_count: number;
  episode_id: string;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  fingerprint: string;
  generation: number;
  id: string;
  initial_route: RouteRef;
  lease_id?: string;
  outcome?: "recovered" | "rollback_recovered" | "self_recovered" | "escalated" | "failed_safe" | "cancelled" | "recovery_required";
  recovery_mode?: "candidate" | "dependency" | "self" | "rollback";
  report_ref?: string;
  resolution_verification_id?: string;
  state: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  target_id: "orders-lab";
  terminal_at?: string;
  tool_count: number;
  trigger_evidence_id: string;
  trigger_kind: "monitor";
  updated_at: string;
  version: number;
}

export interface IncidentDetailResponse {
  actions: Array<ActionView>;
  decisions: Array<Decision>;
  evidence: Array<Evidence>;
  incident: Incident;
  report: Report | null;
  schema_version: "2.3";
  verifications: Array<VerificationReceipt>;
}

export interface IncidentsResponse {
  items: Array<Incident>;
  next_cursor: string | null;
  schema_version: "2.3";
}

export interface LeaseDetails {
  lease_id: string;
}

export interface LeaseEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "LEASE_ACQUIRED" | "LEASE_RELEASED" | "LEASE_EXPIRED";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: LeaseDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface LogArguments {
  component: "app" | "dependency";
  lines: number;
}

export interface LogoutResponse {
  authenticated: false;
  schema_version: "2.3";
}

export interface MonitorDetails {
  functional_ok: boolean;
  process_ok: boolean;
  ready_ok: boolean;
  sample_id: string;
}

export interface MonitorEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "MONITOR_SAMPLE";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: MonitorDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface OperatorDetails {
  operation_id: string;
  phase: "PROPOSED" | "INTENT_RECORDED" | "ACCEPTED" | "RUNNING" | "FINISHED" | "REJECTED" | "UNKNOWN";
}

export interface OperatorEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "HARNESS_EVENT" | "OPERATOR_INTENT" | "OPERATOR_RECEIPT";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: OperatorDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface PolicyDecision {
  decision_id: string;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  policy_version: string;
  verdict: "allowed" | "denied";
}

export interface ProbeDependencyAction {
  arguments: EmptyArguments;
  name: "probe_dependency";
}

export interface PublicControlResponse {
  control: AvailableControl;
  schema_version: "2.3";
}

export interface PublicRearmRequest {
  confirm: true;
  expected_episode_id: string;
  expected_generation: number;
  target_id: "orders-lab";
}

export interface PublicRearmResponse {
  control: AvailableControl;
  episode_id: string;
  schema_version: "2.3";
}

export interface PublicResetRequest {
  confirm: true;
  expected_generation: number;
}

export interface ReadSourceAction {
  arguments: SourceArguments;
  name: "read_source";
}

export interface ReconcileDetails {
  reconciled: boolean;
}

export interface ReconcileEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "RECONCILIATION";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: ReconcileDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface Reconciliation {
  action_id: string;
  audit_sequence: number;
  control_state: "RUNNING" | "STOPPING" | "STOPPED" | "RECOVERY_REQUIRED";
  effect: "none" | "applied" | "unknown";
  evidence_refs: Array<string>;
  generation: number;
  incident_id: string;
  observed_at: string;
  operation: "inspect_health" | "inspect_logs" | "inspect_revision" | "inspect_diff" | "inspect_dependency" | "inspect_source" | "create_candidate" | "verify_candidate" | "discard_candidate" | "promote_candidate" | "rollback_slot" | "restart_dependency" | "verify_active" | "reconcile" | "finalize_resolution";
  reconciliation_id: string;
  recorded_at: string;
  route: RouteRef | null;
  started_at: string;
}

export interface Report {
  created_at: string;
  first_sequence: number;
  incident_id: string;
  last_sequence: number;
  outcome: "recovered" | "rollback_recovered" | "self_recovered" | "escalated" | "failed_safe" | "cancelled" | "recovery_required";
  report_id: string;
  summary: string;
}

export interface ReportDetails {
  report_id: string;
}

export interface ReportEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "REPORT_WRITTEN";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: ReportDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface ReservationDetails {
  reservation_id: string;
}

export interface ReservationEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "MODEL_REQUESTED" | "MODEL_DECISION" | "BUDGET_RESERVED" | "BUDGET_SETTLED";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: ReservationDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface RestartDependencyAction {
  arguments: EmptyArguments;
  name: "restart_dependency";
}

export interface RouteDetails {
  after: RouteRef;
  before: RouteRef;
}

export interface RouteEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "ROUTE_CHANGED" | "ROLLBACK_FINISHED";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: RouteDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface RouteRef {
  revision_id: string;
  route_epoch: number;
  slot: "A" | "B";
  slot_epoch: number;
  target_id: "orders-lab";
}

export interface SessionRequest {
  operator_secret: string;
}

export interface SessionResponse {
  authenticated: true;
  csrf_token: string;
  schema_version: "2.3";
}

export interface SourceArguments {
  file: "business" | "config";
}

export interface StageConfigAction {
  arguments: CatalogPortChange | TimeoutChange;
  name: "stage_config";
}

export interface StageKnownGoodAction {
  arguments: EmptyArguments;
  name: "stage_known_good";
}

export interface StatusResponse {
  active_incident_id: string | null;
  budget: Budget;
  control: AvailableControl | UnavailableControl;
  last_event_sequence: number;
  mode: "LIVE" | "TEST";
  runner_reachable: boolean;
  schema_version: "2.3";
  target: TargetObservation;
}

export interface TargetObservation {
  functional_ok?: boolean;
  observed_at?: string;
  process_ok?: boolean;
  ready_ok?: boolean;
  route?: RouteRef;
  target_id: "orders-lab";
}

export type Text300 = string;

export interface TimeoutChange {
  key: "request_timeout_ms";
  value: number;
}

export interface ToolResult {
  action_id: string;
  artifact_refs: Array<string>;
  candidate?: CandidateRef;
  completed_at: string;
  duration_ms: number;
  effect: "none" | "applied" | "unknown";
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  evidence_ids: Array<string>;
  observed_route?: RouteRef;
  receipt_id?: string;
  result_summary: string;
  started_at?: string;
  status: "OK" | "DENIED" | "FAILED" | "TIMEOUT" | "CANCELLED" | "UNKNOWN";
}

export interface TraceHeader {
  first_sequence: number | null;
  last_sequence: number | null;
  mode: "LIVE" | "TEST";
  schema_version: "2.3";
}

export interface UnavailableControl {
  error_code: "TRANSPORT" | "DEPENDENCY_UNAVAILABLE";
  kind: "unavailable";
  observed_at: string;
}

export interface UnknownUsage {
  kind: "unknown";
  reservation_id: string;
  retained_microusd: number;
}

export interface ValidationError {
  ctx?: Record<string, unknown>;
  input?: unknown;
  loc: Array<string | number>;
  msg: string;
  type: string;
}

export interface VerificationDetails {
  passed: boolean;
  verification_id: string;
}

export interface VerificationEvent {
  action_id?: string;
  actor: "monitor" | "controller" | "policy" | "broker" | "verifier" | "operator" | "system";
  duration_ms?: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  event_id: string;
  event_type: "VERIFICATION_FINISHED";
  evidence_ids: Array<string>;
  generation: number;
  incident_id?: string;
  policy_decision?: PolicyDecision;
  sanitized_details: VerificationDetails;
  sequence: number;
  state_from?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  state_to?: "DETECTED" | "INVESTIGATING" | "PLANNING" | "EXECUTING" | "VERIFYING_CANDIDATE" | "PROMOTING" | "VERIFYING_ACTIVE" | "ROLLING_BACK" | "RESOLVED" | "ESCALATED" | "FAILED_SAFE" | "CANCELLED" | "RECOVERY_REQUIRED";
  summary: string;
  timestamp: string;
  usage?: ActualUsage | UnknownUsage;
}

export interface VerificationReceipt {
  action_id: string;
  artifact_ref?: string;
  assertions: Array<Assertion>;
  candidate_id: string | null;
  completed_at: string;
  duration_ms: number;
  error_code?: "INVALID_SCHEMA" | "UNKNOWN_TOOL" | "NOT_ALLOWED" | "INVALID_STATE" | "TARGET_SCOPE" | "STALE_GENERATION" | "STALE_REVISION" | "STALE_RECEIPT" | "INVALID_EVIDENCE" | "BUDGET_EXCEEDED" | "NO_PROGRESS" | "DEADLINE" | "PROVIDER_UNAVAILABLE" | "TRANSPORT" | "TOOL_FAILED" | "VERIFY_FAILED" | "ROUTE_CONFLICT" | "AUDIT_UNAVAILABLE" | "LEASE_LOST" | "CANCELLED" | "UNSUPPORTED_INPUT" | "UNKNOWN_EFFECT" | "INTERNAL_ERROR" | "AUTH_REQUIRED" | "NOT_FOUND" | "INTENT_CONFLICT" | "UNSUPPORTED_VERSION" | "DEPENDENCY_UNAVAILABLE";
  generation: number;
  incident_id: string;
  passed: boolean;
  process_exit_code: number;
  revision_id: string;
  route: RouteRef | null;
  route_epoch?: number;
  slot_epoch: number;
  stability_samples: number;
  started_at: string;
  subject: "candidate" | "active";
  suite_sha256: string;
  verification_id: string;
}

export type AuditEvent = AuditStreamData["event"];
