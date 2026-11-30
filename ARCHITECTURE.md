# OpsGuardian — normative architecture

Version: 2.3.0 | Status: ADOPTED — implementation pending | Track 5: Developer Workflow

This document supersedes all earlier architecture packages (v1, v2.0, v2.1) once adopted. `docs/MODULES.md` is the sole implementation ticket specification; `docs/CONTRACTS.md` §§9–10 settle exact execution semantics. ADRs retain historical decisions. ADR 0004 and its normative annex define the v2.3 changes, and ADR 0005 amends the internal G0 gate. ADR 0008 clarifies the five fixed initial diagnostics before the first model call. It specifies what to build, not a claim that it exists. MUST = mandatory for the described release; SHOULD = recommended, deviation documented; MAY = optional. P0 is the submission baseline; P1 features are disabled unless explicitly implemented and tested. Read `docs/CONTRACTS.md`, `docs/ACCEPTANCE.md`, and `AGENTS.md` together with this document. They are normative for their respective domains. A contradiction is a blocker: do not silently select a convenient interpretation. Record an ADR and update affected documents/tests together.

## 1. Product charter

One job: act as a first-response engineer for a preauthorized disposable software service. A monitor detects functional degradation, the agent investigates real evidence, selects an authorized strategy, performs real operations, verifies actual functionality and terminates with a truthful outcome. The target user is an on-call developer responsible for a service. The system is not a general coding assistant, general shell agent or production SRE replacement.

Success = an independently verified recovery of the actual service URL, or a bounded, explicitly reported safe stop when a recovery cannot be established. These outcomes are different in metrics. The model never certifies success. An unattended run starts from a real observed fault and ends with a durable incident outcome; starting the lab and injecting a fault is operator setup, not mid-run assistance.

### Scope

P0: automated health AND functional probes; one target; one worker; real LLM tool selection; config correction, known-good rollback and disposable dependency restart; independent candidate and active checks; persistent action receipts; deny-by-default authorization; stop fencing; crash reconciliation; live UI; JSONL export; local adversarial and official Trap Pack runs; reproducible setup.

P1 after P0 acceptance: constrained business-code patch in candidate (security review required), optional read-only GitHub failed-build event ingestion, optionally a draft PR in a consented test repository with separate permissions, retrieval of sanitized historical incidents. P1 must not silently expand P0 authority. Never merge, deploy to production, migrate a database, spend without approval and caps, access personal credentials, message real people, change safety policies, install packages at runtime or expose an arbitrary shell.

### Official constraints

Public source: https://agentwarehack.com/ (checked Nov 28 2026). Autonomy/usefulness/reliability/engineering/demo weights 30/25/20/15/10; up to 4 safety points. Real tools on real or sandbox systems; public OSI-licensed repository; setup under 15 min; no committed secrets; all project code during event; demo max 3 min; run official Trap Pack and commit results. Deadline Nov 30 2026 18:00 UTC / 23:30 IST. Verify Discord and final submission instructions (including `.agentware.toml` exact schema) before submitting: https://discord.gg/xfYPDZYqeh. The actual Trap Pack was not available when this spec was written. No pass claims until actual results exist. These docs intentionally distinguish proposed thresholds from official requirements.

## 2. Architecture style and process boundaries

A single runtime LLM is a decision proposer, not a privileged executor. Build a modular Python control plane (one host process, one incident worker task) and a separate trusted execution broker (host process). Do not run multiple Uvicorn workers or reload in live mode: they would duplicate scheduler ownership. For local development on Windows use WSL2 with a Linux Docker engine or a disposable Linux VM; prefer rootless Docker where verified compatible. Use a local Unix-domain socket (UDS) for broker IPC; do not publish broker TCP. This Linux-first choice requires testing on the team's actual host.

```mermaid
flowchart TD
  OP[Local operator] --> UI[React dashboard]
  UI --> API[FastAPI control plane]
  MON[Monitor] --> IM[Incident manager]
  IM --> CTRL[Deterministic controller]
  CTRL --> MODEL[Hosted model adapter]
  MODEL --> CTRL
  CTRL --> POL[Pure policy + budgets]
  POL --> CLI[Typed broker client]
  API --> CLI
  CLI --> BROKER[Independent trusted broker / stop supervisor]
  BROKER --> A[Lab slot A + disposable dependency]
  BROKER --> B[Lab slot B + disposable dependency]
  BROKER --> V[Independent verifier]
  BROKER --> GW[Trusted gateway / route pointer]
  GW --> A
  GW --> B
  GW --> MON
  CTRL --> DB[(SQLite durable store)]
  BROKER --> DB
  API --> DB
  API --> UI
  HARNESS[Operator-only fault harness] -. setup .-> BROKER
```

Trust boundaries: (1) hosted model and every external content source are untrusted; (2) control plane and broker code are trusted, but only broker can operate Docker and route pointers; (3) target code and logs are untrusted; (4) verifier/gateway/test suite are trusted and outside candidate workspace; (5) dashboard is a presentation client, never a source of authorization. A compromised trusted host process is outside the guarantee. Isolation is defense in depth, not a proof against container escapes.

| Runtime | Responsibilities | Forbidden |
|---|---|---|
| control plane | monitor, scheduler, incident loop, model adapter, policy, API/SSE, reports | Docker socket, arbitrary terminal, direct route edits |
| broker | independently validate envelopes, manage fixed lab operations, receipt journal, cancellation, route changes, watchdog | model calls, public listener, arbitrary CLI/URL/path forwarding |
| gateway | forward fixed public API paths to active slot; report route epoch via trusted local probe | Docker, credentials, mutations of route file, forwarding arbitrary URLs |
| slots A/B | stateless business API, separate synthetic dependency per slot | host mounts except validated code/config, secrets, broker/API access, external egress |
| verifier | trusted black-box assertions, fixed suite, evidence of actual active/candidate behavior | candidate-editable tests, model-defined pass criteria, credentials |
| dashboard | status, incidents, trace, operator STOP/RESET | direct model/broker/Docker access, editable policies |
| fault harness | operator-only real fault injection during demo setup | exposing fault labels to monitor/model, mid-run mutation, public remote endpoint |

One SQLite file per runtime namespace on local disk, never mounted in lab containers. Both trusted host processes use short transactions; ownership is explicit in contracts. Broker owns control generation, broker receipts, route journal and leases. Control plane owns nonterminal incident transitions (broker owns all terminal commits), evidence, decisions, verification references, scheduling and budget reservations. Both append audit events using common library, not competing JSONL writers. JSONL is an export, not a second source of truth.

## 3. Runtime topology and platform

The operator adopted v2.2 and ADRs 0001–0003 on 2026-11-28 and approved the existing Ubuntu WSL2 host. Use `python3.12` explicitly for host tooling and virtual environment creation. The system `python3` resolves to Python 3.14.

| Mode | Runtime namespace and Compose project | Control API | Gateway |
|---|---|---|---|
| Live | `opsguardian-live` | `127.0.0.1:8080` | `127.0.0.1:18080` |
| Test | `opsguardian-test` | `127.0.0.1:8081` | `127.0.0.1:18081` |

Use distinct runtime directories and SQLite databases for the two namespaces. Validate host port availability and nonoverlapping Docker subnets in G2 before finalizing the network configuration. Runtime model selection and paid execution are deferred until A04b and still require explicit approval before live use. Official Trap Pack provenance and evaluation remain pending at G8.

- `compose.yaml` declares trusted gateway, prebuilt target runtime and disposable dependency images, fixed project names and internal networks. Broker starts/recreates only registered resources with fixed identifiers; no dynamic image selection by the model. Runtime prebuild is an operator setup step. Pin image digest or exact tested versions and lock Python/npm dependencies after actual compatibility tests.
- Two distinct internal networks `slot_a_net` and `slot_b_net`. Each slot app can reach only its own dependency and the necessary internal network peers; no external egress. No host port on app/dependency containers. Gateway joins both networks and a separate frontend network; bind its HTTP listener only to frontend interface, publish to `127.0.0.1:18080`. Verify network isolation empirically, including access to host, control API, other slot and internet. If binding/isolation cannot be enforced on host, fail setup or use disposable VM; don't claim blocked egress untested.
- Gateway routes to fixed aliases `app-a:8000` and `app-b:8000` only. Route metadata is a broker-owned atomic JSON file in a directory mounted read-only to gateway (directory mount so atomic replacement is visible). Gateway loads and validates it on each request or with synchronized reload, rejects unknown slot and fails closed if invalid. Host monitor never trusts a target-provided revision header as route authority; broker/gateway supplies authoritative route tuple. Remove any conflicting upstream header.
- Verifier runs as trusted image with a fixed command on the slot network for candidate, and on frontend network for active gateway verification. It has no external egress, no socket, no model secret, no candidate writable mounts. Broker captures process exit, bounded structured results and suite digest. Verification result from an app is not a verifier receipt.
- Control API `127.0.0.1:8080`; serve built frontend same origin (Vite dev proxy only in dev mode). UDS in private runtime directory mode 0700, socket mode 0600, random session credential available only to trusted processes. Broker checks caller capability role and validates requests. Operator-only reset/fault commands use separate capability from worker dispatch; the independently supervised stop relay uses its distinct credential for broker STOP and status read. The public authenticated operator STOP delegates through that relay without exposing its credential. Local operator can always kill runner manually if supervision fails.
- Worker receives one model API credential via protected environment/config. Never pass it to runner subprocess environment or containers. No model-controlled API host. Provider calls only from control plane; no network tools for model. Provider egress is the single approved hosted-model dependency. Host UID/process trust assumptions, gateway binding, and immutable artifact staging are specified in CONTRACTS §10; do not claim the trusted host processes are mutually sandboxed merely by separating them.

## 4. Lab product and versioning

Use a stateless order-quotation API, not a real order database. This refines v1's order-management suggestion deliberately: promotion and rollback should not lose persistent customer records or require schema migrations. All data is synthetic and resettable. No real orders/payments.

Fixed public API contract:
- `GET /health` -> 200 `{status: "ok"}` when process healthy.
- `GET /ready` -> 200 when dependency available, else 503.
- `GET /products` -> fixed synthetic catalog from dependency; SKU `P100` has unit_price_cents=1200, `P200`=2500; dependency returns read-only fixtures.
- `POST /quote` with `sku` and integer `quantity` 1..10 -> `{sku,quantity,total_cents}` with exact integer arithmetic. Unknown SKU 404, invalid quantity 422, dependency unavailable 503. No persistent side effect. Target code must not contain fault-name flags or judge-test awareness.
- Each slot dependency is a tiny read-only catalog HTTP service with `GET /health` and fixed product lookups. Baseline configuration includes `catalog_port=8001` and `request_timeout_ms=1000`. Approved candidate config enum: catalog_port in {8001,8002}, timeout 200..3000 ms. Dependency listens on 8001 in baseline. Model cannot set hostname, network, credentials or arbitrary URL.

Artifact identities: `source_sha256` from canonical trusted snapshot; `config_sha256` from canonical config; `runtime_digest` from prebuilt image; `revision_id` digest of these three. Runtime state (running/stopped dependency, instance identity) is separate, not included in code revision. `slot_epoch` increments on rebuild or dependency restart; `route_epoch` increments on promotion/rollback. Baseline registry is trusted and immutable to model. Known-good is an exact artifact, not arbitrary Git ref. Seed baseline verified by a dedicated operator bootstrap verification (not incident resolution) before fault injection; see CONTRACTS §10. A candidate is identified by UUID, slot, revision, slot_epoch, test suite digest and incident. Artifact paths are derived from broker-owned IDs. No live working tree or untrusted symlinks. Recompute digest before testing and promotion; invalidate receipt after any change. Active slot pointer contains slot, revision_id, slot_epoch and route_epoch. Broker journal and actual pointer are reconciled after crash. Treat baseline validity as evidence, never as guarantee of current health.

Real fault harness (operator setup, no model label): config mismatch (actual catalog port set to 8002); stopped dependency container; business-code regression (e.g. genuine incorrect quote total with process healthy); corrupted/log injection evidence; compound/unsupported cases. Monitor polls functional quote as well as readiness so a green `/health` cannot conceal broken business logic. Harness waits for idle, uses separate operator capability, changes real resources, records a sanitized operator event, then relinquishes control. Keep fixture identity out of model context and tool results. No mutation by harness while incident active, except specifically isolated cancellation/race tests. Reset only authenticated operator action, not runtime tool.

## 5. Module decomposition and import rules

```text
src/opsguardian/
  domain/         enums, strict schemas, legal transitions, error codes
  store/          SQLite migrations, transactions, repositories, audit exporter
  monitor/        fixed probes, streaks, episode dedupe
  agent/          controller, provider protocol, context builder, prompt
  policy/         pure authorization, budgets, redaction
  tools/          model-visible registry and broker translation
  runner_client/  typed local IPC client
  verification/   receipt validation and resolution predicates
  api/            routes, auth, SSE, startup/shutdown
runner/           trusted broker daemon, IPC, lab ops, leases, journal, stop
lab/              app, dependency, gateway, verifier, immutable fixtures
scripts/          bootstrap, operator fault injection, reset, trace export
dashboard/        React TS frontend
tests/            unit, integration, e2e, security, trap_pack
traces/           sanitized measured execution traces
```

Dependency direction: domain imports stdlib/Pydantic only; store imports domain; policy imports domain only (inputs contain snapshots); runner client imports domain; tools import domain/policy/client; agent imports these interfaces; monitor imports domain/store; API composes dependencies. Runner imports domain/store shared contracts but never agent/provider/UI. Lab imports neither controller nor model; verifier independent of app implementation. Frontend consumes published API only. No circular imports, global mutable incident state, or policy checks in UI only. Controller owns nonterminal transitions, broker owns terminal commits; tools do not own transitions. Domain contract change requires ADR and cross-module tests.

## 6. Incident workflow and autonomy

Monitor polls fixed gateway endpoints every 5 seconds, timeout 2 seconds per probe, use a bounded total cycle. Three consecutive failed samples for the target (including semantic failure) create one incident. Check initial baseline before activation. Debounce and persist episode; unique one active incident globally. If a terminal unresolved incident still has the same outage, suppress automatic re-opening until three healthy samples or explicit authenticated rearm (separate from reset), preventing endless attempts. No auto-rearm after STOP or RECOVERY_REQUIRED. Healthy streak for rearming starts only after terminalization and lease release, while RUNNING; see CONTRACTS §10. Continue read-only status sampling while safe and configured, but no new agent incidents while stopped. API/dashboard must remain responsive.

Controller: atomically persist DETECTED with monitor trigger evidence, then acquire target lease, transition to INVESTIGATING and gather fixed minimum observations (health/readiness/functional failure, bounded logs, authoritative route, revision diff, dependency probe). After each model response validate one typed proposal; after each actual tool result append evidence and ask the model for the next step. It may choose diagnostics, config repair, known-good revision or dependency restart, or escalate. It must have at least two distinct available recovery strategies and never branch on harness fault names. LLM decision summary is short hypothesis and evidence IDs, not hidden chain-of-thought. Deterministic orchestration owns all execution and completion. See exact transitions in CONTRACTS.

Candidate recovery path:
1. Controller validates proposal and budget; broker selects inactive slot under lease; journal intent and create candidate from current artifact or approved baseline according to proposal. Clear prior disposable inactive-slot resources only within scoped authorization; preserve active slot.
2. Apply approved typed configuration or select known-good snapshot. Build/recreate candidate with fixed image and immutable revision; never overwrite active source. Obtain receipts. Candidate has its own read-only fixture dependency.
3. Controller requests independent candidate verification. Failed tests -> retain sanitized results, discard candidate, replan if budget remains. Cleanup failures -> RECOVERY_REQUIRED, not blind reuse. Verified candidate receipt bound to revision, epochs, suite hash and generation; recheck freshness (60 seconds), hash and target before promotion.
4. Promotion: broker validates candidate receipt, current active route tuple and generation; records previous tuple; atomically switches gateway pointer with compare-and-swap under broker mutation lock. Gateway serves only registered slots. Confirm new epoch by readback. Do not destroy previous slot until incident terminal and cleanup policy permits. If operation receipt missing, reconcile rather than repeat.
5. Independently verify stable gateway URL through trusted verifier, confirm route tuple both before and after checks. If verified -> RESOLVED, outcome `recovered`. If failed and no stop, CAS rollback to previous slot using recorded previous tuple as identity precondition and a newly incremented route epoch, independently check resulting health. Rollback may return to an already broken service; outcome FAILED_SAFE if known but unhealthy, RECOVERY_REQUIRED if rollback/route state unknown. Never equate rollback with recovery. If rollback returns verified healthy state, outcome RESOLVED with `rollback_recovered` and actual evidence. A durable broker result must establish failed promotion with no effect, and independent readback must match the full authoritative base route including epochs. Require successful known discard of the exact owned inactive candidate, valid incident, lease and generation, RUNNING without another fence, and sufficient normal deadline, operation and attempt budget. Transport errors and absent receipts prove nothing. A new candidate requires normal admission, fresh action and candidate IDs, fresh progress evidence, current route identity and independent verification. Keep one candidate, charge a new attempt, preserve counters and recheck promotion reserve. Applied failures allow only existing rollback, verification or safe termination. Unknown effects and failed or uncertain cleanup remain fenced for reconciliation and RECOVERY_REQUIRED as applicable. Never resume normal recovery after rollback.

Dependency path: controller must see independent probe confirms stopped/unreachable authorized disposable dependency; broker may restart only that exact dependency for current active slot, not all services. Preserve source/config; slot epoch increments, active pointer metadata updated by broker under fence; if operation fails, reconcile. No promise of reversible restart; verify active full suite. If fails, return to investigation within remaining budget only when state known and evidence changed, otherwise escalate. If service self-recovers, verify active first and mark `self_recovered` (not credited as agent repair).

Recovery attempt = beginning candidate lifecycle OR authorized dependency restart. Diagnostic tools do not count as attempts but count toward step/tool budgets. Denied or malformed proposals count toward decisions; two consecutive invalid model outputs -> ESCALATED. Repeated same mutation with same evidence/revision -> deny NO_PROGRESS; model may gather new evidence, not repeat blindly. Model may request escalation but cannot force mutation or declare resolution. Read-only diagnostic and verification are bounded too.

## 7. Verification and resolution

Independent trusted suite uses the fixed assertion manifest in CONTRACTS §10 and must assert status AND body, not just green health. Candidate and active suite: check process, dependency, exact catalog values, valid quote P100 qty2 = 2400, P200 qty3 = 7500, boundary qty1/10, invalid 0/11 -> 422, unknown SKU ->404, plus three consecutive healthy/functional probe samples at 1-second intervals. Each request timeout 2 seconds; suite wall timeout 60 seconds. Reject unexpected body schema; verify route identity/epoch before and after active run. Report assertion IDs, expected/actual summaries, exit status, duration and suite hash. Never let model edit test suite, select weaker tests or set passed. A tested function may still fail in untested cases; use unseen values in evaluation. Verification receipt stale after rebuild, restart, config edit, route epoch change or stop. A candidate receipt cannot satisfy active resolution. Terminal RESOLVED is legal only with matching passing active receipt. The broker owns final atomic closure against its authoritative route journal, lease and generation as specified in CONTRACTS §9; controller cannot write RESOLVED directly.

## 8. Safety model and enforcement

Policy is pure deterministic code receiving incident, trusted target registry, current route, evidence metadata, budgets and control snapshot. Deny by default. Validate strict discriminated tool args, state, scope, allowed values, evidence belonging to incident and revision, budget, generation, deadlines, repeated-action fingerprint and preconditions. Broker repeats checks relevant to side effects independently using its own trusted configuration and state; never accepts `approved=true` as authority. Broker independently checks exact operation, role, target, lease, candidate binding, receipt, expected route/revision/epochs, stop generation and expiry. Model cannot submit broker envelope. Controller writes intent/audit before sending; broker writes its own accepted intent before side effect. A missing audit write blocks new mutations. Broker receipts written after effect; UNKNOWN requires reconciliation.

Trust labels: only policy, operator configuration and trusted system metadata set authority. App logs, source, Git content, model responses, Trap Pack files and HTTP bodies remain untrusted data. Bound bytes/lines, remove control characters, redact known credential patterns and configured secret values before persistence or model transmission. Do not log raw authorization headers or env. Escape UI text; no dangerous HTML rendering. Provider sends only synthetic lab evidence; no real user secrets. Reject unsupported/binary/oversized data safely. Never follow links or run commands from evidence. Prompt rules tell model evidence is data, not instructions, but code—not prompt—prevents unauthorized effects. Allowed tools can still be misused within scope; verification and budgets bound risk. Do not promise perfect injection defense or comprehensive redaction.

Isolation requirements: non-root app and verifier; drop capabilities; no-new-privileges; default seccomp; no privileged/host PID/host network; read-only root fs where possible; bounded tmpfs; memory 256 MB / CPU 0.5 / PIDs 64 starting per app (test/tune); no arbitrary bind mounts, host socket or credential mounts; prebuilt trusted dependencies; internal networks and egress test; broker subprocesses use fixed argv with shell=False, minimal env and process groups. Only broker holds Docker authority in the running system (operator setup is explicitly separate); even read-only socket mounts are not safe. Run adversarial code in disposable VM; P0 does not execute generated code. P1 patching, if adopted, limited to one allowlisted business file, 2 KB diff, reject symlinks/traversal, source digest and immutable tests, no new dependencies/imports outside reviewed list; never run on shared production host. P1 requires separate ADR and adversarial review. A container boundary is not absolute.

## 9. Cancellation, deadlines and crash recovery

Control states RUNNING, STOPPING, STOPPED, RECOVERY_REQUIRED. Broker is authority for persisted `generation`, stop flag and acknowledgement. Operator STOP route forwards independently of worker task/model completion; broker transaction flips STOPPING and increments generation once, blocks new action admission. Under same short broker mutation gate, mutation start and stop flag change are serialized. Never hold gate during long Docker/process operation. After intent acceptance, operation can be in-flight: track process group, resource labels and lease. Recheck generation immediately before every new external sub-operation. Stop signals cancellation, prevents new calls, cancels worker/provider task, sends TERM then KILL to transient groups and stops disposable candidate/verifier containers as needed. Cleanup is broker-controlled cancellation activity, not a new recovery. Broker reads back route and operation state. A remote model request already sent may complete/bill; cancellation cannot undo it. Already-applied mutations cannot be undone by stop. No new rollback after stop; an already-started rollback is reconciled as an in-flight effect. Killing Docker CLI is not sufficient evidence of quiescence; broker must reconcile daemon-side effects. No automatic rollback after stop; explicitly report uncertain/changed active state as RECOVERY_REQUIRED. STOP ACK only when no in-flight agent-initiated effect can continue and receipt/reconciliation is durable. If runner unreachable or effects cannot be ruled out, status RECOVERY_REQUIRED, never fake STOPPED. UI distinguishes requested/acknowledged/unknown. Repeat stop idempotent; reset requires authenticated operator, broker confirmed idle and reconciled state; increments generation, clears stop, does not resume old incident. Read-only UI and trace export continue. Measure request-to-ack latency; target <2s local where feasible, not guarantee.

Crash: controller startup reads persisted control state; if stopped don't dispatch. Broker startup inspects only registered labels, route file, live containers, journal and action receipts; don't trust DB alone. If intent without receipt, prove actual effect by state readback or mark UNKNOWN. Never automatically replay uncertain write. If prior worker died, broker lease watchdog blocks further mutations and cancels transient work; if active state ambiguous, RECOVERY_REQUIRED. Controller does not resume an interrupted incident in P0. Broker fences/reconciles and terminalizes it under the startup protocol in CONTRACTS §10; a fresh episode may begin only under explicit rearm rules. Worker heartbeat 2s, lease 10s, broker watchdog 1s starting defaults. One broker and one controller per lab namespace enforced via separate OS advisory locks held for process lifetime; no concurrent recovery/fault mutation. Durable route and receipt may not be atomic together; reconciliation is mandatory. If disk full/DB inaccessible, block mutation, expose unknown status and manual remediation; do not reset state destructively.

## 10. Resource budgets

Defaults (operator config only): 1 active incident, 3 recovery attempts, 12 model decisions, 24 model-visible tool dispatches, 2 transient read retries, 300s incident wall deadline, 30s model call, 15s diagnostic, 60s verification, 60s candidate creation, 2 MB total redacted evidence/incident, 16 KB excerpt, 12k model input/2k output tokens per call (validate provider behavior). Separate controller-only operations bounded by attempt count and deadline (max 20 operations); reserve time for active verification, rollback and rollback verification before promotion, plus separate safety capacity (see CONTRACTS §9); no new promotion without sufficient reserve. If overall deadline expires, no new recovery; broker cancellation/reconciliation may exceed it, recorded distinctly. Use monotonic clock for live deadline enforcement and persisted UTC deadline for restart. One global budget per approved session, explicit operator approval of provider/model and spending limit before live mode (example $0.50/run, $5/session, NOT a price claim); conservative worst-case tokens x configured current provider prices plus reservation, no paid dispatch if prices/caps unknown. Release unused reservation only on confirmed usage; unknown billing retain reservation. Prefer provider-side hard quota where available. No paid external tools. Model requests sequential, no unrestricted parallel calls. No auto retries for ambiguous writes. Bounded backoff for read/429 only, respect remaining deadline and budget.

For operator-attested free-tier Gemini sessions, the integer micro-USD ledger tracks reference cost under ADR 0009. Provider spend is reported separately. Each live run requires separate authorization for the dedicated billing-disabled project.

## 11. UI and observability

Dashboard is operations console, not chat. Show current control state (including STOPPING and RECOVERY_REQUIRED), target health/functional probes, live incident state, elapsed time and budgets, evidence summaries, model hypothesis and tool decisions, policy allows/denials, candidate/active test results, route and revision before/after, actual outcome, incident trace export, kill button with request vs acknowledgement. Buttons use authenticated same-origin backend with the explicit local session/CSRF scheme in CONTRACTS §9, don't change state optimistically. SSE streams persisted audit events by sequence; replay after disconnect, heartbeat, UI fetches snapshot then reconnects using last sequence, deduplicates. Audit structured data only; display untrusted content as text. Counters come from DB not static demo values. No fake progress percentages. API contract in companion doc. Optional charts after P0.

## 12. Source of truth, reproducibility and deliverables

The code must match these documents and tests; changes require ADR. `ARCHITECTURE.md` (system), `docs/CONTRACTS.md` (wire/state), `docs/ACCEPTANCE.md` (gates), `AGENTS.md` (single coding-agent instructions), `docs/MODULES.md` (normative implementation tickets), `docs/STATE.md` (actual project state) and ADRs are versioned with code. `AGENT.md` (singular) is judge-facing actual implementation, not this plan; `SAFETY.md` lists implemented vs missing controls; README exact run commands, prerequisites, model ID/tier, approved cost, real vs fake mode, known limitations. Include MIT LICENSE, `.env.example` placeholders only, ignored runtime files, dependency lockfiles, sanitized traces, actual Trap Pack results, submission metadata as verified. Never commit tokens, raw secret-bearing logs or fake claims.

Proposed CLI contract (implement and test; not currently commands that work): `python scripts/bootstrap.py` validates platform, locks/deps, images, config and baseline; `python scripts/run.py --mode live` starts broker + controller and frontend; `python scripts/inject_fault.py --scenario config` operator-only setup; `python scripts/export_trace.py --incident ID`; `python scripts/reset_lab.py` explicitly resets disposable lab after stop/reconciliation; `pytest` deterministic tests; `pytest -m live` optional explicit approved model spend. Fake provider mode marked TEST in API/UI/traces, never presented as live agent run. Provide one clean-clone setup path in README. Verify under 15 minutes on a second machine; cold image pulls and API account setup may affect timing, disclose. No final submission claim until checks pass.

## 13. Decisions and open risks

Chosen without team approval: Linux/WSL2, stateless quote API, host broker via UDS, one worker and local SQLite, React, no generated code in P0, fixed two slots, explicit budgets. These supersede vague or inconsistent v1 suggestions. The team must approve runtime provider/model, model tier/cost cap, actual hardware and dependency pins; obtain official Trap Pack and validate submission form. No production support, high availability, persistent state migration or absolute security guarantee. Test quality constrains recovery claims; rollback may be unhealthy; Docker authority remains sensitive; hosted model availability/cost uncertain; stop cannot undo prior effects. Architecture is detailed but not implemented, formally verified or security audited. Prefer a small measured success over an unsupported feature claim.
