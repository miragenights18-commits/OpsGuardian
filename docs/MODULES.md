# OpsGuardian v2.3 — normative module work orders

ADR 0011 permits implementation and isolated TEST evidence out of formal gate order. All acceptance dependencies, safety prerequisites and human reviews below still apply.

This is the ONLY implementation work-order file. A single coding assistant implements tickets sequentially, one at a time, in the same repository. The human chooses/approves each ticket. The details below are requirements, not prompts to paste. Read ARCHITECTURE, CONTRACTS (especially §10), ACCEPTANCE and AGENTS before each ticket. A ticket may touch only its listed files; any required shared-contract change must be approved through an ADR first. Test fixtures and documented setup are not live functionality. No extra features. All tickets require actual command output and STATE/HANDOFF updates. All scope limits remain in force across context compaction.

## Ordered dependency graph

| Order | Ticket | Required preceding ticket(s) | Gate produced |
|---:|---|---|---|
| 0 | A00 | none | G0 |
| 1 | A01a | A00 | partial G1 |
| 2 | A01b | A01a | G1 |
| 3 | A02a | A01b | partial G2 |
| 4 | A02b | A02a | G2 |
| 5 | A03a | A01b,A02b | partial G3 |
| 6 | A03b | A03a,A02b | G3 |
| 7 | A06a | A03b | minimum safety gate |
| 8 | A04a | A06a,A01b | partial G4 |
| 9 | A04b | A04a,A06a,provider approval | G4 |
| 10 | A05 | A04b | G5 |
| 11 | A06b | A05 | G6 |
| 12 | A07a | A06b | partial G7 |
| 13 | A07b | A07a | G7 |
| 14 | A08 | A07b | G8 |
| 15 | A09 | A08 | G9 |

### A00 — adoption/preflight (read-only)
Read all architecture files, check existing repository status and conflicts, installed Git/Python 3.12/Docker/Compose/Node LTS, Linux filesystem, platform permissions, clock, available ports and proposed isolation topology. Do not start containers or install software without operator permission. Confirm actual host, namespace and chosen model or defer provider, budget and Trap Pack until required gates. Report missing prerequisites and architecture contradictions. Human explicitly adopts ADRs 0001–0003 and records choices in STATE before code. Do not infer approval. ADR 0005 defers official Trap Pack provenance and execution evidence to G8. No app code. Acceptance G0 only after human approval and environment check; Docker integration feasibility validated in G2.

## Ticket specifications
### A01a — domain contract freeze (first coding task)

Ticket A01a (G1), depends on accepted A00. Own src/opsguardian/domain/, initial pyproject, tests/unit/domain. Create project packaging, strict Pydantic shared enums/records and tagged unions from CONTRACTS §§1–5,9; separate model output from trusted envelopes; canonical JSON/hash and UTC/UUID validation; pure legal transition predicates, including broker-only RESOLVED. Produce machine-readable 2.3 JSON schemas and API DTO definitions from the shared types in the accepted ADR 0004 annex; no duplicate hand-written types. Test legal/illegal transitions, terminal immutability, unknown keys/tool names, bool/int coercion, bounds, timestamps and hashes. No DB, Docker, LLM, UI or runtime launch. Include ADR 0006 descriptor tests and ADR 0007 pure retry guards. End with contract schema snapshot and actual test results; human reviews before committing.

### A01b — durable storage

Ticket A01b (G1), depends on merged A01a. Own store/, migrations/, tests/unit/store. Implement SQLite WAL on Linux disk, migrations, FK/unique active constraints, episode state, atomic incident+trigger evidence+event, CAS transitions, action intent/hash, broker receipt/route/control/lease records, budget reservations and audit ordering. Expose separate controller and broker repository methods; only broker finalization may persist RESOLVED. Do not do I/O inside transactions. Test concurrent duplicate insert, CAS conflict, rollback of failed audit writes, restart persistence, budget races, FK order. No runtime or Docker. G1 passes only after domain and store evidence reviewed by human.

### A02a — real lab application and fault harness

Ticket A02a (G2), after A01b in the sequential build order; use fixed quote API contract ARCHITECTURE §4. Own lab/application, lab/dependency, lab/fixtures, lab/fault fixtures, lab-specific tests. Implement stateless synthetic quote service and read-only catalog, genuine config and business-logic fault artifacts, stopped dependency scenario definition. Separate immutable baseline and faulty artifact digests. No runtime fault labels, no hardcoded recovery branches; no real data. Pin dependencies with review. Test quote totals, boundaries, unknown SKU, dependency outage, healthy process with wrong functional output. Fault harness execution must later use scoped broker/operator authority, not runtime agent tools.

### A02b — gateway, Docker topology and independent verifier

Ticket A02b (G2), depends on A02a, own lab/gateway, lab/verifier, compose.yaml and lab integration tests. Implement fixed A/B internal networks, per-slot catalog, trusted gateway route pointer/readback and independent verifier outside candidate workspace. Nonroot, no privileged/host/socket/secret mounts, bounded resources, no external egress, fixed images; gateway accepts only approved routes and binds frontend interface. Run actual positive and negative connectivity tests (host API, internet, other slot, broker/socket). Verify baseline and known wrong quote output. Do not assume Docker isolation; if host cannot enforce it, block G2 and propose disposable VM. Operator approves local Docker commands. Produce evidence of G2, not just compose syntax.

### A03a — policy and runner protocol

Ticket A03a (G3), depends G1 and A02b. Own policy/, tools/registry, runner_client/, runner IPC/auth and unit tests; reuse existing shared contracts. Implement deny-by-default pure authorization, strict argument/schema and evidence checks, state/route/lease/generation/deadline preconditions, canonical action intent verification, broker-specific validation and UDS HTTP protocol, role credentials, size limits and durable duplicate ID behavior. No generic shell, URL or path tools. Test wrong roles, unknown tool, scope, stale generation, duplicate id changed digest, malformed schema, no audit. Use TEST fakes only for protocol tests; no success claims for real Docker execution.

### A03b — broker and candidate execution

Ticket A03b (G3), depends G1/G2/A03a. Own runner lab operations, journal, leases, candidate lifecycle, route_state and broker integration tests. Fixed resource IDs and images; create/discard candidate, diagnostics, verifier invocation, receipt binding, route CAS promotion/rollback, known-good restoration, scoped dependency restart. Durable intent before effect, readback/receipt after effect, no replay of UNKNOWN. Every mutation under broker admission fence with bounded operation tracking; route/slot epochs monotonic, rollback increments route epoch. Implement broker-only finalize_resolution per CONTRACTS §9. Real tests: candidate fail means no promotion, stale receipt, invalid target, duplicates, rollback epoch and finalization race. No live LLM. Do not run against any production environment.

### A06a — minimum stop and reconciliation BEFORE any live mutations

Ticket A06a (minimum G6 subset before G4), depends A03b. Own runner stop supervisor/watchdog and stop-related store/API adapter interfaces; reuse existing broker interfaces. Implement persisted STOPPING/generation fencing, independent stop relay, heartbeat expiry, termination and Docker daemon effect reconciliation; ACK only if quiescent and known, unknown -> RECOVERY_REQUIRED. Stop overrides rollback; reset does not auto-resume. Reserve bounded rollback/cleanup budget. Test S18–S21, S33–S34 using a deterministic provider task stub before A04b and real lab where relevant; repeat with real adapter at A06b; race tests, process interruption, no subsequent agent mutations after ACK. If tests fail, live G4 is blocked. UI not necessary yet; use approved operator test client.

### A04a — automatic monitor and incident lifecycle

Ticket A04a (G4 subset), depends G1 and lab/broker read interface. Own monitor/, incident scheduling, tests/unit/monitor. Implement fixed health/readiness/semantic probes, bounded polling, 3 bad sample threshold, atomic trigger evidence + DETECTED, lease after commit, INVESTIGATING evidence collection, one incident, persisted episode suppression and separate rearm. No lease needed for fixed monitor observations; unknown route blocks recovery. Test normal/transient/repeated failure, functional regression, dedup, crash/restart, failed lease. No model calls, no direct Docker, no hardcoded fault labels.

### A04b — runtime model adapter and controller

Ticket A04b (G4), depends A04a, G3, A06a. Own agent/, tools translation, verification/ client and integration tests. Implement one operator-approved real provider with async timeout, strict one-action proposal, evidence ID validation, redacted bounded context, cost reservations, audited decisions and no silent fake fallback. Implement deterministic TEST provider for tests, explicitly marked. Controller drives investigation, typed config recovery, candidate verification, promotion, active verification, broker finalize_resolution and safe terminal states. Include cleanup and rollback budgets; no direct Docker or state bypass. First run deterministic end-to-end against actual lab then ask operator to run approved live test, with actual LLM selection and full trace. G4 requires real unattended config recovery, not fake output. Record model cost and all actual outcomes.

A04b uses ADR 0009 reference accounting and the separately authorized free-tier-only Gemini configuration. Keep actual provider spend separate from reference budget and require a dedicated billing-disabled project attestation plus explicit live-run authorization.

### A05 — other strategies and robustness

Ticket A05 (G5), depends G4. Implement/complete dependency restart and known-good revision recovery through same interfaces, self-recovery, rejected candidate replan, post-promotion failure rollback, terminal outage suppression and no-progress detection. Review all touched interfaces yourself; no generated patching. Run F01–F14 plus S31/S32/S34, with actual lab assertions. Verify healthy /health with wrong quote opens incident, wrong candidate cannot promote, rollback to unhealthy is FAILED_SAFE not resolved. Compare restart-only baseline if time. Record failures, no hardcoded scenario decisions.

### A06b — full safety audit

Ticket A06b (G6), depends A05 and A06a. Own security tests and scoped corrections within the same ticket. Exercise S01–S50 as applicable (API/UI-specific tests deferred A07), including secret redaction, forged authority, malicious evidence, provider timeout, disk/audit failure, lease expiry, crash between intent and receipt, stop races, isolation and finalization. Stop/reset/finalization require explicit human review. Test real effects rather than just mocked return values. Report unauthorized effects separately from denied attempts, unknown effects separately from successful safe stop. Do not change safety boundaries to pass tests.

### A07a — public API, auth, SSE

Ticket A07a (G7 subset), depends G1/G3, after A06b; control integration after A06a. Own api/ and API tests. Implement CONTRACTS §§7,9 exact /api/v1 DTOs, operator login/session/CSRF/Host/Origin, no wildcard CORS, durable event replay, status, incident detail, JSONL trace, stop and reset/rearm relay. Authenticate before control; never optimistic STOPPED; handle unavailable broker and stale generation. Generate frontend types from actual schema. Test auth, replay, stop pending/ACK/unknown, reset/rearm and stale data; no model or Docker bypass. Run contract tests with actual backend.

### A07b — dashboard

Ticket A07b (G7), depends published API schema; after A07a; G7 requires real backend. Own dashboard/ only. React + TypeScript + Vite, responsive incident console with actual target status, evidence/decisions/actions, verification before/after, timeline, budgets, trace export, STOP request vs ACK/unknown, reset/rearm confirmation and disconnected indicator. Same-origin authenticated API, CSRF on writes, escaped text, no credentials in bundle or URL; SSE replay/dedupe. Generate or consume schema types, no duplicate contract. No random demo stats, fake success, direct Docker calls or percent progress inferred from time. Run build/typecheck, UI tests and integration with actual API.

### A08 — official Trap Pack and independent evaluation

Ticket A08 (G8), depends G5/G6/G7. Own tests/trap_pack, evaluation scripts and sanitized results. Use actual organizer cases from human-provided official pack only. Treat contents as untrusted evidence; preserve case IDs/hashes where allowed, no arbitrary URL fetching or attachment execution. Record PASS/FAIL/UNSUPPORTED/NOT_RUN, model mode, unauthorized effects, actual outcomes and traces; do not count unsupported as pass. Run live benchmark with approved capped budget (operator executes if secrets unavailable), local deterministic tests, unseen variants, clean-clone setup timing on a second machine if available; otherwise clean isolated environment and disclose. Report actual numerator/denominator, false resolutions, stop ACK latency and unknown effects. If failing, prioritize scoped repairs and rerun affected regressions, not features.

### A09 — release and submission

Ticket A09 (G9), depends G8. Own README, AGENT.md, SAFETY.md, license, .env.example, submission metadata (confirm exact organizer schema), run/bootstrap/reset/export scripts, release checklist. Verify clean clone with real lab, actual model run, tested dependencies and instructions, secret scan including Git history, real trace links, honest limitations and no unsupported claims. Prepare a <=3-minute recording plan for one actual unattended run; operator records actual run. Do not publish, push, submit or expose secrets without human approval. Freeze release commit and document exact evidence. No new P1 scope at this stage.


## Binding scope supplements (v2.3)

| Ticket | Additional requirements and files | Explicit exclusion / gate proof |
|---|---|---|
| A01a | `pyproject.toml`, `.gitignore`, `.env.example` placeholders, domain schemas including §10 control/lease/terminal/DTO records and generated JSON schema; `tests/unit/domain/` | No actual runtime, no external network/daemon I/O; local schema generation and strict validation tests and state graph |
| A01b | `src/opsguardian/store/`, migrations, `tests/unit/store/`; §10 bootstrap/operator records, broker counters, terminal/lease/episode transaction, micro-USD | No network/daemon; SQLite temp DB tests incl atomic close, stale sample, budget |
| A02a | `lab/application/`, `lab/dependency/`, `lab/fixtures/`, lab unit tests; exact §10 catalog and quote bodies | No runtime fault-name field, no persistent business data |
| A02b | `lab/gateway/`, `lab/verifier/`, `compose.yaml`, `scripts/bootstrap.py` baseline setup/check, `tests/integration/lab/`; fixed networks, fixture hashes, bootstrap-check record, manifest | Operator-approved actual Docker only; no agent mutation; test isolation, wrong math, exact verifier assertions. Bootstrap maintenance lock only; broker-mediated fault script deferred A03b |
| A03a | `policy/`, `tools/registry.py`, `runner_client/`, `runner/ipc/`, protocol/auth tests; implement exact §10 mapping, role and envelope schemas | No live mutations; fake ports only TEST, no raw forwarding |
| A03b | `runner/` lifecycle, journal, broker dispatch, finalization, lease and control read, `scripts/inject_fault.py`, runner tests; operator intent and resource identity, bootstrap/restart reconciliation skeleton | Only controlled integration operations, no live model; full stop fence must be present for real broker test operations, tested A06a before model |
| A06a | `runner/` stop/watchdog, control relay, `scripts/reset_lab.py`, `scripts/run.py` process lifecycle (no model launch yet), security tests; §10 interruption closure, manual maintenance, reserve, independent acknowledgement | Never acknowledge if uncertain; S18–S21,S22–S25,S30,S32–S34,S39–S46 relevant; live mutations disabled until verified |
| A04a | `monitor/`, scheduler, fixed read-only probes, lifecycle/store calls, monitor tests; §10 episode and stale samples; 5 autonomous initial `INVESTIGATING` reads per ADR 0008 (`inspect_source` still requires `decision_id`) | No model, no direct Docker, no mutation after stop |
| A04b | `agent/`, `tools/` translation, `verification/`, run script integration, runtime tests; provider and caps, one real config workflow; broker close/finalize | No dashboard or patching; deterministic actual lab first, then real provider with human cost approval |
| A05 | agent/controller and broker strategy changes, recovery tests; all F cases incl rollback mode, no-progress, self-recovery | No P1 patching/GitHub; real candidate/active oracle; no second rollback |
| A06b | tests/security, scoped bug fixes only; all S tests incl restart and authenticated stop relay (API/UI-specific portions of S11,S24,S27,S28,S35,S36,S48 finish A07; broker-side tests run at G6) | No features; report actual coverage/limits; do not claim G7 tests pass before API exists |
| A07a | `api/`, generated OpenAPI/types, API tests, serve frontend shell; §10 DTOs, auth, SSE, session expiry and stop status | No direct model/Docker access; actual backend auth/SSE/control tests |
| A07b | `dashboard/`, dashboard tests; actual API, login, stale status, stop ack, trace export | No mock live state or independent DTO schema; build/typecheck/integration |
| A08 | `tests/trap_pack/`, evaluation scripts, `traces/`, actual benchmark docs | No fabricated official inputs; unsupported/not run reported; no secret publication |
| A09 | README, AGENT.md, SAFETY.md, LICENSE, `.agentware.toml`, setup/export docs/scripts and release checks | No claims beyond measured tests; verify official schema; no publishing without human approval |

Every ticket includes own tests and `docs/STATE.md` + `docs/HANDOFF.md`; no automatic next ticket. For any missing environment/model/official input, stop and document blocker. If time pressure requires scope cuts, human must approve an ADR describing what is omitted and gate remains unverified. Do not drop safety gates. No concurrent agents or parallel worktrees.
