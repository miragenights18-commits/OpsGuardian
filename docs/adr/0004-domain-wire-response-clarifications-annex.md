# ADR 0004 annex — normative shared contract 2.3

Status: ACCEPTED under ADRs 0004, 0006 and 0007. Existing caps, operational preconditions, deadlines and admission checks in CONTRACTS remain binding. This proposal adds no execution authority.

## Field notation and wire primitives

Tables describe closed objects. Fields are required and non-null by default. A suffix ? permits omission only. A suffix ~ means required and nullable. An optional nullable field is written ?~. Arrays are ordered. List bounds are inclusive. All counters are strict JSON integers, excluding booleans. UInt means 0 through 9,007,199,254,740,991; Pos means 1 through that maximum. Smaller existing bounds take precedence. Booleans are strict. Enum spelling is exact. Str(N) is nonempty and ≤N Unicode code points. Bytes(N) is a string of 0..N UTF-8 bytes. Identifier strings do not accept surrogate code points.

| Type | Wire form |
|---|---|
| UUID | Lowercase, hyphenated UUIDv4 with RFC variant |
| UTC | YYYY-MM-DDTHH:MM:SS.sssZ, exactly three fractional digits, valid Gregorian calendar date, no leap seconds or offsets |
| SHA | 64 lowercase hexadecimal digits |
| OCI | sha256: followed by SHA, identifies a prebuilt image manifest |
| Registry | Literal orders-lab-baseline, operator registry entry for P0 |
| Target / Slot / Mode | orders-lab / A or B / LIVE or TEST |
| Ref | UUID for opaque store/broker evidence, artifact or report references, never a filesystem path |
| External ID | Str(200) for provider model/request identifiers, from the trusted adapter, never a credential |
| Summary | Bytes(1000), sanitized; public error messages use Bytes(300) |
| Version | Literal string 2.3; PolicyVersion is Str(32), independently issued and checked against trusted policy |

Strictly decode UTF-8 first. Reject duplicate members recursively, unpaired surrogates, nonfinite numbers, coercion, unknown fields and noncanonical identifiers/timestamps. Canonical bytes use Python JSON, sorted keys, separators comma and colon without spaces, ensure_ascii=False, allow_nan=False, no normalization, and UTF-8. Render typed enum/UUID/UTC values to their wire strings. Producers mint timestamps in millisecond precision; consumers reject alternate wire precision. There are no floats or default-injected fields in hashed envelopes. Serialize only validated fields, preserving declared explicit nulls. Omit absent optional fields. Action intent SHA covers the entire envelope except intent_sha256. Revision SHA covers the canonical object with source_sha256, config_sha256 and runtime_digest only. Configuration SHA covers the canonical validated configuration object. Source SHA covers the canonical sorted source manifest of relative trusted snapshot entries (path and content SHA); a broker also rechecks each staged file's exact bytes. Evidence SHA covers the sanitized artifact's exact UTF-8 bytes. Suite digest continues to bind the trusted assertion manifest and suite code/image version under §10.3.

Golden canonical-byte fixtures (hash these UTF-8 bytes in the eventual domain suite):

| Input | Expected |
|---|---|
| {"z":1,"a":"é"} and {"a":"é","z":1} | Both produce the exact bytes of {"a":"é","z":1}, SHA-256 fb64e573f7cde5b7efeda52ffc4bdd57572055b0b7e64a70172606c82c6c7eac |
| Omitted decision_id on a controller-only envelope | Field absent in intent bytes |
| Explicit decision_id:null | Reject before hashing |
| generation:true, generation:1.0, generation:"1" | Reject each |
| {"x":{"n":1,"n":2}}; lone surrogate; NaN; invalid UTF-8 | Reject each before typed parsing |
| UTC "2026-11-28T13:44:00.000Z" and "2026-11-28T13:44:00Z" | Accept first, reject second |

## Domain records and authority

CONTRACTS §§1–5 enum members for incident/control/action states, tool status, outcome, trust, evidence kind and audit actor are inherited exactly. ErrorCode extends the existing set only as specified below. Source is monitor/gateway/app/dependency/registry/broker/verifier/operator/trap. RecoveryMode is candidate/dependency/self/rollback; Effect is none/applied/unknown. Trusted provenance does not make text authoritative. The domain layer can check structure and cross-field equality. Policy, broker, store and verifier must independently enforce authority and time-dependent predicates.

| Record and producer → consumer | Fields |
|---|---|
| RouteRef, broker or trusted gateway → trusted consumers | target_id Target, slot Slot, revision_id SHA, slot_epoch Pos, route_epoch Pos |
| ArtifactRef, broker registry → broker/controller | revision_id SHA, source_sha256 SHA, config_sha256 SHA, runtime_digest OCI, registry_id Registry |
| CandidateRef, broker → controller | candidate_id UUID, incident_id UUID, slot Slot, artifact ArtifactRef, slot_epoch Pos, created_generation UInt, base_route RouteRef, created_at UTC |
| Incident, controller nonterminal and broker terminal → store/API | id UUID, target_id Target, episode_id UUID, fingerprint SHA, state IncidentState, version UInt, trigger_kind literal monitor, trigger_evidence_id UUID, initial_route RouteRef, current_route? RouteRef, candidate_id? UUID, recovery_mode? RecoveryMode, attempt_count UInt ≤3, decision_count UInt ≤12, tool_count UInt ≤24, controller_op_count UInt ≤20, generation UInt, lease_id? UUID, created_at UTC, updated_at UTC, deadline_at UTC, terminal_at? UTC, outcome? Outcome, error_code? ErrorCode, resolution_verification_id? UUID, report_ref? Ref |
| Evidence, controller from trusted/sanitized ingestion → store/context/API | id UUID, incident_id UUID, kind EvidenceKind, source_id Source, observed_at UTC, route? RouteRef, trust_label TrustLabel, excerpt Bytes(16384), sha256 SHA, artifact_ref? Ref, truncated bool, redaction_count UInt, related_action_id? UUID |
| ModelProposal, untrusted model → controller | hypothesis Str(600), evidence_ids UUID[0..16] unique, uncertainty low/medium/high, action ModelAction, expected_result Str(300). Evidence required except escalation. |
| Decision, controller → store/API | ModelProposal fields plus decision_id UUID, incident_id UUID, model_id External ID, request_id? External ID, prompt_version Str(32), created_at UTC, duration_ms UInt, usage? Usage |
| UsageReservation, controller → store | reservation_id UUID, session_id UUID, incident_id UUID, requested_at UTC, max_input_tokens UInt ≤12000, max_output_tokens UInt ≤2000, reserved_microusd UInt |
| Usage, controller after provider observation → audit/store/API | reservation_id UUID, kind actual/unknown; actual additionally requires input_tokens UInt, output_tokens UInt, settled_microusd UInt; unknown additionally requires retained_microusd UInt. No provider payloads. |
| PolicyDecision, policy → controller/audit | decision_id UUID, policy_version PolicyVersion, verdict allowed/denied, error_code? ErrorCode required for denied only |
| ActionEnvelope, controller → broker | protocol_version Version, action_id UUID, incident_id UUID, target_id Target, lease_id UUID, generation UInt, expected_route RouteRef, deadline_at UTC, policy_version PolicyVersion, decision_id? UUID, operation BrokerOperation, intent_sha256 SHA |
| ToolResult, broker → controller/store; controller attaches evidence | action_id UUID, status ToolStatus, error_code? ErrorCode, started_at? UTC, completed_at UTC, duration_ms UInt, observed_route? RouteRef, candidate? CandidateRef, evidence_ids UUID[0..16] unique, result_summary Summary, artifact_refs Ref[0..16], effect Effect, receipt_id? UUID. Broker evidence_ids empty. |
| ActionView, controller projection → API | action_id UUID, incident_id UUID, operation name from BrokerOperation, phase ActionPhase, intent_sha256 SHA, created_at UTC, result? ToolResult, reconciliation? Reconciliation |
| Assertion, trusted verifier → broker | id one of exact §10.3 IDs, passed bool, expected_summary Bytes(300), observed_summary Bytes(300) |
| VerificationReceipt, trusted verifier result certified by broker → store/controller/API | verification_id UUID, incident_id UUID, action_id UUID, subject candidate/active, candidate_id~ UUID, route~ RouteRef, revision_id SHA, slot_epoch Pos, route_epoch? Pos, generation UInt, suite_sha256 SHA, assertions Assertion[0..14] unique IDs, process_exit_code int −255..255, stability_samples UInt 0..3, started_at UTC, completed_at UTC, duration_ms UInt, passed bool, error_code? ErrorCode, artifact_ref? Ref |
| BootstrapCheck, trusted operator bootstrap/verifier → store | check_id UUID, suite_sha256 SHA, route RouteRef, assertions Assertion[0..14], started_at UTC, completed_at UTC, passed bool, config_sha256 SHA |
| Report, controller → store/API | report_id UUID, incident_id UUID, summary Summary, outcome Outcome, created_at UTC, first_sequence Pos, last_sequence Pos. First ≤ last; outcome agrees with terminal incident. |
| Lease, broker → store | lease_id UUID, incident_id UUID, target_id Target, generation UInt, expires_at UTC |
| BrokerCounters, broker → store | incident_id UUID, normal_ops UInt ≤20, safety_ops UInt ≤6, in_flight_count UInt, deadline_at UTC, safety_deadline_at UTC |
| MonitorSample, monitor → store | sample_id UUID, target_id Target, generation UInt, observed_at UTC, route~ RouteRef, process_ok bool, ready_ok bool, functional_ok bool |
| Episode, controller/broker scoped writers → store | target_id Target, episode_id UUID, failure_streak UInt, healthy_streak UInt, suppressed bool, active_incident_id~ UUID |

Candidate requires non-null candidate_id, permits null route, forbids route_epoch. Active requires null candidate_id, non-null route, and route_epoch equal to route.route_epoch. Any present route binds target, revision and slot epoch. Passing requires exact required assertions, three passing stability observations, zero exit code, no error and authority checks in §10.3. Started/completed and incident creation/update/terminal order must be consistent. RESOLVED requires resolution_verification_id and recovery_mode. Other terminal states forbid it. Nonterminal states forbid terminal_at and outcome. Counts and epochs are monotonic through persistence. Incident trigger evidence belongs to that incident; logs always carry UNTRUSTED_CONTENT; per-incident sanitized evidence remains ≤2 MiB. Candidate slot differs from base route slot.

ModelAction is a discriminated {name,arguments} union using exactly the ten §4 names. Empty args are closed objects. get_logs uses component app/dependency and lines int 1..100; read_source uses file business/config; stage_config uses key catalog_port with int 8001/8002 or request_timeout_ms with int 200..3000; escalate uses reason Str(300). BrokerOperation is a separate {name,arguments} union. The six inspect_* names and diagnostic argument fields are exactly the §10.2 mapping. create_candidate has strategy {kind:"config",key,value} with the same key/value variants, or {kind:"known_good"}. verify_candidate and discard_candidate require candidate_id UUID; promote_candidate additionally requires verification_id UUID; rollback_slot requires promotion_action_id UUID; restart_dependency and verify_active take {}; reconcile takes action_id? UUID; finalize_resolution takes verification_id UUID, outcome recovered/rollback_recovered/self_recovered, expected_incident_version UInt. `decision_id` is required for dispatch on behalf of a model proposal (including all `inspect_source`, `create_candidate`, and `restart_dependency` envelopes, and all model tool translations), forbidden for autonomous controller lifecycle operations (`verify_candidate`, `discard_candidate`, `promote_candidate`, `rollback_slot`, `verify_active`, `reconcile`, `finalize_resolution`), and permitted omitted only for the five autonomous controller initial diagnostic reads (`inspect_health`, `inspect_revision`, `inspect_diff`, `inspect_dependency`, `inspect_logs`) in `INVESTIGATING` per ADR 0008. Model proposals never carry envelope identifiers, policy or approval fields.

ModelContext is controller-produced {objective,incident,tools,evidence,previous_actions,budget}: objective is the constant "Investigate and recover the authorized lab service or escalate safely."; incident is {state,target_id,summary}; tools is an ordered list of at most 10 closed {name,schema} entries, both required. Names must be unique and exactly match the ModelAction enum. Schema is a JSON object equal in canonical JSON content to the generated argument schema for the named action, including self-contained local definitions. The trusted controller selects permitted tools and the provider consumes their schemas. Listing grants no authority; evidence is up to 16 {id,kind,age_ms UInt,revision_id? SHA,trust_label,excerpt Bytes(16384)}; previous_actions is up to 24 {name,status,result_summary}; budget is {remaining_decisions UInt,remaining_tools UInt,remaining_attempts UInt,remaining_ms UInt,remaining_microusd UInt}, capped by the persisted limits. Context contains no operator scenario, raw provider response or credentials.

#Incident summary and previous action result_summary use Summary. Previous action name uses the model-visible enum and status uses ToolStatus.

### Promotion retry (ADR 0007)

A durable broker result must establish failed promotion with no effect, and independent readback must match the full authoritative base route including epochs. Require successful known discard of the exact owned inactive candidate, valid incident, lease and generation, RUNNING without another fence, and sufficient normal deadline, operation and attempt budget. Transport errors and absent receipts prove nothing. A new candidate requires normal admission, fresh action and candidate IDs, fresh progress evidence, current route identity and independent verification. Keep one candidate, charge a new attempt, preserve counters and recheck promotion reserve. Applied failures allow only existing rollback, verification or safe termination. Unknown effects and failed or uncertain cleanup remain fenced for reconciliation and RECOVERY_REQUIRED as applicable. Never resume normal recovery after rollback.

## Audit

AuditEvent is {sequence Pos,event_id UUID,timestamp UTC,incident_id? UUID,action_id? UUID,generation UInt,event_type,actor,state_from? IncidentState,state_to? IncidentState,summary Summary,error_code? ErrorCode,evidence_ids UUID[0..16],policy_decision? PolicyDecision,duration_ms? UInt,usage? Usage,sanitized_details}. Use the §§2 and 10.4 event enum, plus proposed ACTION_RECONCILED. sanitized_details is closed and tagged by event_type (no arbitrary dictionary). Field families:

| Event types | Details fields |
|---|---|
| MONITOR_SAMPLE | sample_id UUID, process_ok bool, ready_ok bool, functional_ok bool |
| INCIDENT_OPENED, INCIDENT_CLOSED, REARM | episode_id UUID, outcome? Outcome (required only for close) |
| STATE_CHANGED, EVIDENCE_ADDED, MODEL_INVALID, PROVIDER_ERROR, POLICY_ALLOWED, POLICY_DENIED, ERROR | {} (use existing typed outer fields) |
| MODEL_REQUESTED, MODEL_DECISION, BUDGET_RESERVED, BUDGET_SETTLED | reservation_id UUID |
| ACTION_INTENT, ACTION_ACCEPTED, ACTION_STARTED, ACTION_FINISHED | phase ActionPhase, effect? Effect |
| VERIFICATION_FINISHED | verification_id UUID, passed bool |
| ROUTE_CHANGED, ROLLBACK_FINISHED | before RouteRef, after RouteRef |
| STOP_REQUESTED, STOP_ACK, STOP_UNKNOWN, RESET | control_state ControlState |
| LEASE_ACQUIRED, LEASE_RELEASED, LEASE_EXPIRED | lease_id UUID |
| RECONCILIATION | reconciled bool |
| ACTION_RECONCILED | reconciliation_id UUID, effect Effect |
| BOOTSTRAP_CHECK | check_id UUID, passed bool |
| HARNESS_EVENT, OPERATOR_INTENT, OPERATOR_RECEIPT | operation_id UUID, phase ActionPhase |
| REPORT_WRITTEN | report_id UUID |

## Broker wire and effects

All broker routes use existing role credentials over UDS. JSON POSTs require application/json and protocol_version:"2.3"; GETs are bodyless. JSON body limit 64 KiB and response limit 256 KiB. Broker success bodies are the named objects directly below, with no protocol version echoed. 204 carries no body. Error envelope and codes appear below.

Worker-only routes are dispatch, incident action receipt lookup, lease operations and incident close. Closure readback is worker-only. Control read is available to worker, operator and stop-relay. POST /v1/control/stop authorizes only the stop-relay credential. Reject valid direct operator and worker credentials with 403 NOT_ALLOWED. The authenticated public operator STOP uses the independently supervised relay, which retains its status-read permission. The relay credential never reaches the browser or model. The broker watchdog and internal safety supervisor retain their internal safety functions. Reset, rearm, fault and operator receipt lookup are operator-only. These role checks precede any disclosure of receipt existence. No broker route accepts browser session credentials. Any role matrix entry beyond the already adopted permissions requires separate approval.

| Action phase | Journal and allowed status/effect | Wire |
|---|---|---|
| PROPOSED → INTENT_RECORDED | Controller-only; pre-admission rejection can end REJECTED in controller audit, DENIED/none, no broker record | No receipt |
| INTENT_RECORDED → ACCEPTED | Durable broker admission, no result | Dispatch 202; lookup 200 |
| ACCEPTED → RUNNING | Effects may be in flight; no result | Dispatch duplicate 202; lookup 200 |
| ACCEPTED/RUNNING → FINISHED | Authoritative known result. OK/none or applied; FAILED, TIMEOUT or CANCELLED/none or applied only when that effect is established. CANCELLED with applied does not certify STOPPED or incident CANCELLED. | 200 terminal wrapper |
| ACCEPTED/RUNNING → REJECTED | Authoritative DENIED/none after admission | 200 terminal wrapper |
| ACCEPTED/RUNNING → UNKNOWN | No result if unavailable, or recorded UNKNOWN/unknown | 200 terminal wrapper once durably UNKNOWN; 503 if the broker cannot authoritatively classify from storage |
| FINISHED, REJECTED, UNKNOWN | Original action ends. Later reconciliation is a separate append-only record; no phase re-entry, execution or terminal incident rewrite. | Lookup original result and separate projection |

No unlisted phase/status/effect combination is legal. A verifier failure can be an authoritative result without implying a mutation. Only independently bound passing active verification can support resolution. Keep rule priority from §§1, 9–10. A known late effect does not confer current health. STOP wins admission over new work, including rollback. Counters, route and slot epochs, leases and generation fences continue to be checked by the broker.

Acceptance is {action_id UUID,phase ACCEPTED/RUNNING,receipt_available:false}. Receipt is {action_id UUID,phase ACCEPTED/RUNNING/FINISHED/REJECTED/UNKNOWN,result? ToolResult,verification? VerificationReceipt,reconciliation? Reconciliation}. Result is forbidden when pending, required FINISHED/REJECTED, optional UNKNOWN. Verification is permitted only for a recorded result from the applicable verification operation with authoritative matching incident, action, subject, candidate/route, revision, epoch and generation. Reconciliation is permitted only for UNKNOWN. It is the latest committed reconciliation record by durable audit sequence, never a replacement for original phase/result. Dispatch duplicate also uses this wrapper. Receipt/action IDs must match path or request; same ID with different intent digest is a conflict. Lookup is bounded after transport loss; no duplicate action execution.

Reconciliation is {reconciliation_id UUID,action_id UUID,incident_id UUID,operation name,started_at UTC,observed_at UTC,recorded_at UTC,route~ RouteRef,control_state ControlState,generation UInt,effect Effect,evidence_refs Ref[0..16],audit_sequence Pos}. Broker records observed state and durable audit atomically. Explicit null route represents no authoritative observation. Unknown effects keep the recovery fence. Known observations never imply reset permission or resolve an incident. No mutation endpoint is added.

| Broker route (under /v1) | Success requests and responses |
|---|---|
| POST /dispatch | ActionEnvelope → 202 Acceptance or 200 Receipt as above |
| GET /receipts/{action_id} | 200 Receipt, 404 only for proven never accepted, 503 if unavailable |
| GET /control | 200 ControlSnapshot |
| POST /control/stop | version only → 202 ControlSnapshot for STOPPING, 200 for STOPPED or RECOVERY_REQUIRED |
| POST /control/reset | version, expected_generation UInt, confirm literal true → 200 ControlSnapshot |
| POST /control/rearm | reset fields plus target_id Target, expected_episode_id UUID → 200 {control ControlSnapshot,episode_id UUID} |
| POST /lease/acquire | version, incident_id UUID, target_id Target, generation UInt → 200 {lease_id UUID,expires_at UTC,generation UInt} |
| POST /lease/heartbeat | version, incident_id UUID, lease_id UUID, generation UInt → 200 {expires_at UTC} only after valid renewal |
| POST /lease/release | heartbeat fields → 204 only after proven exact release |
| POST /incidents/{id}/close | version, expected_incident_version UInt,generation UInt,lease_id? UUID,terminal_state (see table),error_code? ErrorCode,outcome Outcome restricted to matching non-RESOLVED value → 200 committed terminal Incident |
| GET /incidents/{id}/closure | Worker scoped to its namespace and incident; 200 committed terminal Incident, 409 known open, 404 absent, 503 unavailable. No list, evidence, control or mutation authority. |
| POST /operator/fault | version, operation_id UUID, expected_generation UInt, expected_route RouteRef, scenario config/dependency/regression/compound → 202 {operation_id,phase ACCEPTED/RUNNING,receipt_available:false}; 200 matching recorded terminal OperatorReceipt |
| GET /operator/receipts/{operation_id} | Operator-only, 200 OperatorReceipt, 404 proven never admitted, 503 unavailable |

ControlSnapshot is {state ControlState,generation UInt,requested_at? UTC,ack_at? UTC,reason? Bytes(300),reconciled bool,runner_ready bool,route? RouteRef}. Broker GET provides authoritative state at read time. ACK means broker-proven quiescence for the corresponding stop in the current generation. STOPPING or RECOVERY_REQUIRED never implies ACK. runner_ready reports actual broker/reconciliation readiness, without granting permission to act in STOPPED. Stop response unavailable is 503; the request may have been received. Use GET to re-observe. No automatic STOP rollback or optimistic state. Rearm introduces a new episode only under the adopted idle and generation conditions.

OperatorReceipt is {operation_id UUID,phase ACCEPTED/RUNNING/FINISHED/REJECTED/UNKNOWN,result? OperatorResult}. OperatorResult is {effect Effect,status ToolStatus,generation UInt,before RouteRef,after? RouteRef,completed_at UTC,error_code? ErrorCode}. Phase/result presence follows the action matrix without incident/action/verification IDs. Persist OperatorIntent {operation_id UUID,expected_generation UInt,expected_route RouteRef,scenario,admitted_at UTC} separately; compare the canonical validated fault request including version for duplicate identity and never repeat an operation. Operator receipts and scenario labels are excluded from model context and browser control. Audit operator events are sanitized.

Release proof is a durable broker event with incident_id, lease_id, generation and event timestamp written in the same transaction as release, including releases performed by terminalization. Consult exact proof under the gate for a retry; otherwise conflict. Existing active work blocks a fresh release; no successor lease may be affected. An expired or stale lease cannot heartbeat. Close uses CAS under the admission gate, commits audit/suppression/release once, and returns the committed Incident. For stale CAS or response loss use the scoped readback, never blindly retry. A nonterminal, missing or unavailable read is not evidence of closure. Omitted lease is permitted only in DETECTED with no admitted effects and broker confirmation. The read path returns the current stored incident, so subsequent report attachment is allowed without changing the committed terminal decision.

| State | Derived outcome |
|---|---|
| RESOLVED via finalize_resolution only | candidate/dependency → recovered; self → self_recovered; rollback → rollback_recovered |
| ESCALATED | escalated |
| FAILED_SAFE | failed_safe |
| CANCELLED | cancelled |
| RECOVERY_REQUIRED | recovery_required |

The broker derives outcome from actual state, persisted mode and authority checks. A mismatched caller outcome is rejected. A RESOLVED commit requires fresh bound active verification under §9. Terminal state, outcome, terminal time and authoritative verification reference are immutable. Optional report attachment remains a separate operation.

## Public JSON, streams and errors

All public JSON successes add required schema_version:"2.3" to the fields below. No version field in the error envelope or bodyless responses. SSE uses event name audit, id decimal AuditEvent.sequence, and data {schema_version:"2.3",event:AuditEvent}. Last-Event-ID retains precedence over query after when valid. Replay from committed ordered sequences. JSONL first line is {schema_version:"2.3",mode,first_sequence~ Pos,last_sequence~ Pos} with both sequence bounds null for empty exports; subsequent lines are AuditEvent directly. Freeze the export upper bound at capture. Content types are application/json, text/event-stream, and application/x-ndjson respectively. Errors before a stream starts are JSON; once streaming, disconnect on failure/expiry. Public JSON requests use application/json and a 64 KiB body cap. Public response data is bounded by route pagination and per-incident limits, not the broker's 256 KiB transport cap.

| Route | Success payload beyond schema_version |
|---|---|
| GET /healthz | 200 {schema_version:"2.3",process_ok:true,runner_reachable bool}; minimal process observation per the adoption decision below |
| GET /api/v1/status | 200 {control ControlObservation,runner_reachable bool,mode Mode,active_incident_id~ UUID,target TargetObservation,budget Budget,last_event_sequence UInt} |
| GET /api/v1/incidents | 200 {items Incident[0..100],next_cursor~ Cursor}; newest first by created_at/id |
| GET /api/v1/incidents/{id} | 200 {incident Incident,evidence Evidence[],decisions Decision[],actions ActionView[],verifications VerificationReceipt[],report~ Report}; full bounded shared records supersede earlier preview wording |
| GET /api/v1/incidents/{id}/events | 200 {items AuditEvent[0..500],next_after UInt} |
| GET /api/v1/incidents/{id}/trace | 200 JSONL attachment as above |
| GET /api/v1/events | 200 SSE as above |
| POST /api/v1/control/stop | bodyless; 202 {control available observation} for STOPPING; 200 same wrapper for STOPPED/RECOVERY_REQUIRED |
| POST /api/v1/control/reset | {expected_generation UInt,confirm:true} → 200 {control available observation} |
| POST /api/v1/control/rearm | reset fields plus target_id Target, expected_episode_id UUID → 200 {control available observation,episode_id UUID} |
| POST /api/v1/session | {operator_secret Bytes(1024), nonempty} → 200 {authenticated:true,csrf_token} plus cookie |
| GET /api/v1/session | 200 {authenticated:true,csrf_token} with valid session |
| POST /api/v1/session/logout | bodyless → 200 {authenticated:false}; server-side invalidation and clears cookie |

ControlObservation is tagged: {kind:"available",observed_at UTC,snapshot ControlSnapshot} or {kind:"unavailable",observed_at UTC,error_code TRANSPORT/DEPENDENCY_UNAVAILABLE}. runner_reachable equals available. No last-known state in P0. The status DB snapshot and sequence are atomic locally; broker observation timestamp is separate. TargetObservation is {target_id Target,observed_at? UTC,process_ok? bool,ready_ok? bool,functional_ok? bool,route? RouteRef}; no fabricated probe outcome. Budget is {session_cap_microusd UInt,reserved_microusd UInt,settled_microusd UInt,remaining_microusd UInt}. Cursor is unpadded canonical base64url of canonical JSON {created_at UTC,id UUID}, ≤128 ASCII characters, reject noncanonical bytes and unexpected members. Query integers accept only canonical unsigned decimal, with defaults and ranges from §§7 and 10.5. Incident detail stays within incident evidence/decision/operation budgets; audit history is paginated/exported separately.

CSRF token is proposed base64url unpadded encoding of 32 random bytes, 43 ASCII characters, required on true responses only. Session responses including errors use Cache-Control: no-store. JSON has no secret or cookie identifier. Cookies remain HttpOnly, SameSite=Strict, Path=/ and Secure under HTTPS. Authentication, Host, exact Origin, CSRF, rate limiting, constant-time checks and expiry remain as specified in §9. Missing/expired session is 401. No fault controls in the browser.

| HTTP and code | Applicability |
|---|---|
| 401 AUTH_REQUIRED (new) | Missing/invalid broker credential or browser session; generic invalid/limited login |
| 403 NOT_ALLOWED | Wrong authenticated role, Host/Origin/CSRF denied, scope disallowed; TARGET_SCOPE for typed target mismatch |
| 404 NOT_FOUND (new) | Proven absent action/operator record or incident; never inferred from unavailable storage |
| 409 INVALID_STATE, STALE_GENERATION, LEASE_LOST, STALE_REVISION, STALE_RECEIPT, ROUTE_CONFLICT, BUDGET_EXCEEDED, DEADLINE, UNKNOWN_EFFECT, INTENT_CONFLICT (new) | Known state/admission conflict; match the actual failed invariant. Close/release stale CAS uses INVALID_STATE, stale generation uses STALE_GENERATION, expired/wrong lease uses LEASE_LOST. Changed duplicate intent uses INTENT_CONFLICT. |
| 422 INVALID_SCHEMA, UNKNOWN_TOOL, UNSUPPORTED_VERSION (new) | Malformed body, headers relevant to JSON parsing, extra fields, invalid bounds, disallowed body or unknown operation; supported structure with wrong version uses UNSUPPORTED_VERSION |
| 503 AUDIT_UNAVAILABLE, DEPENDENCY_UNAVAILABLE (new), TRANSPORT | Authoritative storage unavailable, required service unready or transport unavailable. Status may instead return the explicitly unavailable broker observation when its local snapshot succeeds. |
| 500 INTERNAL_ERROR | Unexpected sanitized application failure |

Error is exactly {error:{code ErrorCode,message Bytes(300),request_id UUID}}. Server mints a request ID, separate from action, incident, lease, provider and operation identifiers. Normalize framework validation exceptions, including content type/body limit failures under 422. No raw exceptions, inputs, credentials, stack traces or arbitrary framework detail. On model schema denial or error, use the domain codes without inventing a wire receipt. For read endpoints, omit write-specific conflicts except documented closure readback; require auth before revealing existence. Existing lab endpoint error semantics remain within §10.3, outside the control API envelope.

Examples (current proposal):
- Dispatch 202: {"action_id":"11111111-1111-4111-8111-111111111111","phase":"ACCEPTED","receipt_available":false}
- UNKNOWN lookup 200: {"action_id":"11111111-1111-4111-8111-111111111111","phase":"UNKNOWN"}
- Heartbeat 200: {"expires_at":"2026-11-28T13:44:00.000Z"}
- Unavailable public observation: {"kind":"unavailable","observed_at":"2026-11-28T13:44:00.000Z","error_code":"TRANSPORT"}
- Logout 200: {"schema_version":"2.3","authenticated":false}
- Missing record 404: {"error":{"code":"NOT_FOUND","message":"Record not found","request_id":"22222222-2222-4222-8222-222222222222"}}

## Regressions and approval questions

Preserve all existing acceptance IDs. Add partial G1 tests named `test_wire_23_version_and_closed_boundaries`, `test_intent_golden_bytes_and_digest`, `test_receipt_phase_effect_matrix`, `test_terminal_outcome_and_subject_bindings`, and `test_public_observations_and_stream_schemas`, alongside A01a transition, timestamp, range, unknown-key/tool and coercion tests. G3 additions: `test_dispatch_duplicate_and_lookup_unavailable`, `test_close_lost_response_readback_without_duplicate_effects`, `test_release_retry_proof_cannot_release_successor`. G6 additions: `test_unknown_reconciliation_preserves_original_and_fence`, `test_stop_races_close_without_false_ack`. G7 additions: `test_session_shapes_no_store_and_no_credentials`, `test_public_unavailable_observation_never_fabricates_state`, `test_versioned_sse_replay_and_trace_header`. Produce the schema snapshot from the same shared domain definitions tested in partial G1. Endpoint behavior belongs to later integrations.

### Operator decisions recorded at 2026-11-28T15:11:51Z

1. Closure readback uses authenticated worker-only GET /v1/incidents/{id}/closure, scoped to the configured namespace, target and exact incident ID. It works after lease release without requiring a lease. The broker returns 200 only for a matching committed terminal incident, 409 INVALID_STATE for an existing open incident, 404 NOT_FOUND for a proven missing ID and 503 AUDIT_UNAVAILABLE when storage cannot establish the answer. Transport failure does not establish closure. No write, audit duplication, release repetition or browser route.
2. Leaseless startup reconciliation is internal to the broker lifecycle under its exclusive role lock and admission fence. Reconcile the durable journal against actual route and resources, fence stale operations, use only bounded authorized cleanup and preserve persisted STOP. Never re-admit, resume or start an incident through startup reconciliation. Uncertain effects keep RECOVERY_REQUIRED and the fence. Worker dispatch retains live incident, lease and generation checks. There is no startup HTTP endpoint.
3. Public GET /healthz returns HTTP 200 with {schema_version:"2.3",process_ok:true,runner_reachable:bool} on a successful liveness observation even when runner reachability is false. The reachability check is bounded. Apply the Host allowlist. Omit operational readiness, target health, route, internal state, diagnostics and credentials. Public control uses its separate readiness and unavailability fields.

### STOP regression ownership

A01a checks the closed versioned STOP request and response DTOs. G3 covers `test_broker_stop_denies_worker_and_direct_operator` and `test_broker_stop_accepts_relay_credential`. G6 covers fencing, quiescence and truthful acknowledgement under the existing stop tests. G7 covers `test_authenticated_public_stop_uses_scoped_relay`, including credential isolation. These are planned checks.
ADR 0009 specifies the cost basis for free-tier reference sessions. Existing reservation, settlement and usage wire fields retain their shapes. Reports and status presentations must identify the cost basis and distinguish it from provider billing.
