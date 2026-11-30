# Project state — v2.3.0

Architecture 2.3.0 and wire 2.3 remain adopted. ADR 0008 clarifies controller-owned initial diagnostics under the existing wire contract. G1, G2, G3, and the A06a minimum safety gate retain their verified checkpoints.

## A00 decisions and pending checks

- Approved host: Ubuntu 26.04.1 LTS on x86-64 WSL2. Use `python3.12` explicitly (3.12.16 observed); system `python3` is 3.14.4. The checkout is on ext4 and was mounted read-only during preflight.
- Approved namespaces and default loopback ports: `opsguardian-live` uses 8080/18080 and `opsguardian-test` uses 8081/18081 for control/gateway respectively. G2 must validate host port availability and nonoverlapping Docker subnets before finalizing network configuration, then verify Docker feasibility and actual isolation.
- A04b and subsequent tickets are restricted to Gemini Developer API free tier under the approved configuration with zero actual spend. Each real run requires separate authorization and operator attestation of a dedicated billing-disabled project. Official Trap Pack request is unconfirmed and remains pending. Availability of the pack is a G8 dependency.
- Amended G0 verified. Operator reaffirmed ADR 0005 for all pre-G8 tickets. Organizer provenance and execution evidence are due at G8.

| Ticket | Status | Evidence |
|---|---|---|
| A00 | VERIFIED | Approved host, recorded preflight and deferred spend, frozen v2.3 under amended G0. |
| A01a | VERIFIED | Conditional acceptance satisfied. 66 domain tests passed on Python 3.12.16 after the receipt correction. |
| A01b | VERIFIED | Conditional acceptance satisfied (G1 complete). 78 tests (66 domain, 12 store) passed on Python 3.12.16 / SQLite 3.46.1; scoped checkpoint created. |
| A02a | VERIFIED | Conditional acceptance satisfied (partial G2 only). 84 tests (66 domain, 12 store, 6 lab) passed on Python 3.12.16; scoped checkpoint pending commit. |
| A02b | VERIFIED | Conditional acceptance satisfied for G2. 86 unit tests and 1 symmetric real Docker G2 integration test (61.07s) passed on opsguardian-test; scoped checkpoint pending commit. |
| A03a | VERIFIED | Conditional acceptance satisfied (partial G3 only). 96 unit tests (66 domain, 12 store, 8 lab, 3 policy/registry, 7 runner UDS) passed on Python 3.12.16; committed (`89d25c26a2f2ad8596010fc49337557b28e22023`). |
| A03b | VERIFIED | Conditional acceptance satisfied for G3. 106 unit tests (15.18s) and 1 real Docker/UDS G3 integration test (70.85s) passed on Python 3.12.16 in `opsguardian-test`. |
| A06a | VERIFIED | Conditional acceptance satisfied (minimum safety gate only, not full G6; `A06b` remains). 118 unit tests (`19.50s`) plus real Docker A06a (`47.59s`) and G3 (`77.81s`) integration tests passed on Python 3.12.16 in `opsguardian-test`. |
| A04a | VERIFIED | Operator conditional acceptance satisfied for partial G4. ADR 0008, 131 units, real A04a/G3/A06a/G2 and an isolated A06a repeat passed. |
| A04b | BLOCKED | Free-tier-only Gemini settings approved. Reference-cost accounting requires a separate ADR decision. No A04b implementation or provider request. |
| A05 | NOT_STARTED | none |
| A06b | NOT_STARTED | none |
| A07a | NOT_STARTED | none |
| A07b | NOT_STARTED | none |
| A08 | NOT_STARTED | none |
| A09 | NOT_STARTED | none |

Next: Operator decision on free-tier reference accounting before A04b. Full G4 requires real unattended recovery and human acceptance.

## A04a progress

- 2026-11-30T05:24:13Z — A04a IN_PROGRESS for conditional acceptance on `42949a2`, covering F01/F02/F05 detection/F06/F11 and S13/S19/S20/S30/S38/S40/S41, plus scope and durable intent checks under ADR 0008.

- 2026-11-29T18:08:00Z — A04a IN_PROGRESS on A06a checkpoint `42949a2`. Plan covers `F01`, `F02`, semantic quote regression trigger, `F06`, `F11`, `S38`, `S40`, `S41`, stale generation/route & pending operator/route operation filtering, non-overlapping bounded polling, episode suppression & rearm isolation, startup non-resumption, lease acquisition & autonomous `INVESTIGATING` `inspect_*` collection under ADR 0004 annex (`decision_id` omitted cleanly), and clean heartbeat shutdown/handoff.
- 2026-11-29T18:17:00Z — A04a BLOCKED on proposed `docs/adr/0008-controller-initial-diagnostics-authority.md`. Implemented `src/opsguardian/policy/redaction.py`, `src/opsguardian/monitor/` (`probes.py`, `lifecycle.py`, `scheduler.py`), `src/opsguardian/store/controller.py` & `src/opsguardian/policy/engine.py` hardening (`pending_operator`, `reconciled`, `sample.route` healthy guard, `controller_op_count < 20`), `tests/unit/monitor/test_monitor_and_lifecycle.py`, and `tests/integration/monitor/test_a04a_monitor_integration.py`. Passed 125 unit tests (`20.13s`) and real Docker A04a integration (`9.95s`); however, frozen `ActionEnvelope.check_intent` (`src/opsguardian/domain/broker.py:127-129`) and `BrokerStore._validate_operation_admission_in_tx` (`src/opsguardian/store/broker.py:625`) reject `inspect_*` without a bound `decisions` row (`decision_id`), blocking controller-initiated `INVESTIGATING` diagnostics without fabricating a `Decision`. Operator ADR 0008 decision requested; `A04b` not started.

- 2026-11-30T05:09:26Z — A04a IMPLEMENTED_UNVERIFIED at `42949a2991168bb88d1e79048a052ae8bf6bf1b2` (main, uncommitted). ADR 0008 Option A, per-action durable admission, fixed diagnostics, evidence handoff and broker-owned closure exercised. Final unit run 131 passed. A04a/G3/G2 passed against the final code; isolated A06a rerun passed after lease-expiry interruption. Scoped Docker cleanup confirmed. See HANDOFF for commands, acceptance mapping and failure evidence.

- 2026-11-30T07:55:33Z — A04a VERIFIED under conditional operator approval. 131 unit tests passed in 22.88s. Four real Docker integrations passed in 195.14s, and an isolated A06a repeat passed in 44.07s. The barrier regression renews the live lease and fences it with STOP while dispatch capacity is saturated. Known prior UTC discontinuity and diagnostic limitations are recorded in HANDOFF.

## A06a progress

- 2026-11-29T17:23:00Z — A06a IN_PROGRESS on G3 checkpoint `6af0c77889d237a2e86adbb5b9eb80aa9ecb7765`. Plan covers `S18–S25`, `S30`, `S32–S34`, `S39–S46`, `S50`, and ADR 0004 annex G6 regressions (`test_unknown_reconciliation_preserves_original_and_fence`, `test_stop_races_close_without_false_ack`).
- 2026-11-29T17:51:00Z — A06a IMPLEMENTED_UNVERIFIED pending human acceptance. Added `runner/locks.py`, `runner/supervisor.py`, `runner/relay.py`, `scripts/run.py`, `scripts/reset_lab.py`, `tests/unit/runner/test_a06a_stop_and_watchdog.py`, and `tests/integration/runner/test_a06a_stop_integration.py`, plus supporting updates in `src/opsguardian/store/broker.py`, `src/opsguardian/runner_client/`, `runner/lab_ops.py`, `runner/ipc/service.py`, `runner/executor.py`, and `tests/unit/runner/test_broker_unit_faults.py`. Passed 115 unit tests (`19.05s`) and real Docker integration tests in `opsguardian-test` (`test_a06a_stop_integration.py` `46.14s`, `test_broker_g3_integration.py` `70.60s`), with schema snapshot unchanged, `pip check` clean, and zero leftover Docker containers/networks.
- 2026-11-29T18:05:00Z — A06a VERIFIED (minimum safety gate only; full G6 deferred to `A06b`) under operator conditional acceptance after focused concurrency/security fixes: atomic `SubprocessTracker` STOP fence vs `keep_fenced=False` on single-incident lease expiry (`runner/lab_ops.py`, `runner/supervisor.py`, `runner/ipc/service.py`, `scripts/run.py`), successor-lease identity guards on `BrokerStore.expire_lease` (`src/opsguardian/store/broker.py`), moving external Docker/gateway I/O outside `self.gate` in `_op_rollback_slot` and `_op_reconcile` (`runner/executor.py`), plus 3 added unit regressions (`118 passed in 19.50s`), real Docker A06a (`47.59s`) and G3 (`77.81s`) integration passes, schema snapshot unchanged, `pip check` clean, and clean Docker teardown. Scoped local checkpoint follows before A04a.

## A03b progress

- 2026-11-28T18:07:48Z — A03b IN_PROGRESS on A03a checkpoint `89d25c26a2f2ad8596010fc49337557b28e22023`.
- 2026-11-28T18:27:29Z — A03b IMPLEMENTED_UNVERIFIED pending human acceptance. Added `runner/config.py`, `runner/redact.py`, `runner/lab_ops.py`, `runner/executor.py`, `scripts/inject_fault.py`, `tests/unit/runner/test_broker_unit_faults.py`, and `tests/integration/runner/test_broker_g3_integration.py`, plus `runner/ipc/service.py` gate/lifecycle updates. 100 unit tests (12.13s) and 1 real Docker/UDS G3 integration test (60.70s) passed in `opsguardian-test`; G3 pending human acceptance.
- 2026-11-29T17:01:00Z — A03b IN_PROGRESS for focused G3 acceptance audit and defect remediation (F03, F04, F08, F09, F14, S03–S05, S07, S10, S12–S15, S26, S31, S32, S42, S43, S45, S46, S49, ADR 0004 annex, ADR 0007).
- 2026-11-29T17:10:00Z — A03b BLOCKED at real Docker G3 integration gate. Fixed broker admission state/decision/evidence/ADR-0007/rollback preconditions in `src/opsguardian/store/broker.py` and `src/opsguardian/store/controller.py`, nonblocking `anyio.to_thread.run_sync` dispatch in `runner/ipc/app.py`, read-only `_op_reconcile` and generation rechecks in `runner/executor.py`, registered `integration` marker in `pyproject.toml`, and added G3 unit/integration regressions (`test_release_retry_proof_cannot_release_successor`, forbidden state/unbound decision/honest F09-S31 rollback, lease expiry & stale generation, concurrent barrier-synchronized S32 races, 2s worker IPC heartbeat loop). 104/104 unit tests passed (14.07s); snapshot, `pip check`, and whitespace clean. Real Docker G3 integration could not run because `/var/run/docker.sock` and `/mnt/wsl/docker-desktop` are absent after WSL2 boot at `16:45Z`. No commit made; A06a not started.
- 2026-11-29T17:21:00Z — A03b and G3 VERIFIED under operator conditional acceptance after Docker Desktop preflight (`29.9.3`, Compose `v5.7.1`, cached `opsguardian-lab-*:2.3.0` images), `StoreReader` gate serialization in `runner/ipc/service.py`, `crash_hooks`/finalize gate tightening in `runner/executor.py`, separate controller SQLite connection in `test_broker_g3_integration.py`, plus `test_concurrent_stop_not_blocked_by_long_dispatch_and_adr0007_negative_guards` and `test_adr0007_replacement_guards_and_foreign_decision_rejected`. 106/106 unit tests passed (15.18s) and real Docker G3 integration passed (70.85s, zero warnings, clean Docker teardown). Scoped local checkpoint pending commit before A06a.

## A03a progress

- 2026-11-28T17:49:53Z — A03a IN_PROGRESS on A02b/G2 checkpoint `dafb420181bc2ed6ec2fcc187aaf02ada57c40a3`.
- 2026-11-28T17:51:48Z — Operator authorized installing `fastapi==0.165.0`, `uvicorn==0.55.0`, `httpx==0.29.0` (and compatible transitive pins) alongside `pydantic==2.14.4` in `.venv` and `pyproject.toml`.
- 2026-11-28T17:57:18Z — A03a IMPLEMENTED_UNVERIFIED pending human acceptance. Added `src/opsguardian/policy/`, `src/opsguardian/tools/registry.py`, `src/opsguardian/runner_client/`, `runner/ipc/`, `tests/unit/policy/`, and `tests/unit/runner/`. 95 unit tests passed; G3 remains incomplete until A03b.
- 2026-11-28T18:06:51Z — A03a VERIFIED (partial G3 only) under operator conditional acceptance after focused acceptance review and regressions (`rollback_slot` blocked on `STOPPING` while safety `discard_candidate` allowed, `finalize_resolution` freshness/route/version binding, `POST /v1/operator/fault` duplicate vs conflicting `INTENT_CONFLICT`, extra operation argument rejection -> `422 INVALID_SCHEMA`, `ROUTE_CONFLICT` over UDS, and `RunnerClient` `>256 KiB` response cap). 96 unit tests passed in 11.19s; schema snapshot byte-identical; `pip check` and whitespace checks clean. Scoped local checkpoint pending commit.

## A02b progress

- 2026-11-28T17:31:59Z — A02b IN_PROGRESS on A02a checkpoint `8ba92267bd16a8d156b9f484bff56c2714dc8e5c`.
- 2026-11-28T17:35:21Z — Operator approved pulling and digest-pinning `python:3.12-slim-bookworm` (`sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64`) plus build-time pinned `pydantic==2.14.4` wheels and a 2s TCP connect negative egress probe to `1.1.1.1:443`.
- 2026-11-28T17:40:44Z — A02b IMPLEMENTED_UNVERIFIED pending human acceptance. Added `lab/gateway/`, `lab/verifier/`, `lab/docker/`, `compose.yaml`, `scripts/bootstrap.py`, `tests/unit/lab/test_gateway_and_verifier.py`, and `tests/integration/lab/test_g2_topology.py`. 86 unit tests and 1 real Docker G2 integration test passed in `opsguardian-test`. G2 pending human acceptance.
- 2026-11-28T17:48:46Z — A02b and G2 VERIFIED under operator conditional acceptance after adding parameterized live/test subnet prefixes, symmetric Slot-A/Slot-B and IPv6 probes, candidate verifier egress probe, S39 bootstrap restart/failure checks, mid-suite route-change `run_suite` failure test, and `ArtifactRef` digest mismatch tests (86 unit tests in 8.38s + 1 real Docker G2 test in 61.07s). Live namespace remains untested; G8 remains pending. Scoped local checkpoint pending commit.

## A02a progress

- 2026-11-28T17:22:44Z — A02a IN_PROGRESS on G1 checkpoint `2aa4e0508cc1e035eefd753dbe260c857e05c667`.
- 2026-11-28T17:25:10Z — A02a IMPLEMENTED_UNVERIFIED pending human acceptance. Added `lab/application/`, `lab/dependency/`, `lab/fixtures/`, `lab/fault_fixtures/`, and `tests/unit/lab/`. 5 lab tests (83 combined) passed; partial G2 lab proofs only (G2 remains unverified pending A02b).
- 2026-11-28T17:30:20Z — A02a VERIFIED (partial G2 only) under operator conditional acceptance after focused review and additional edge regressions (84 combined tests: 66 domain, 12 store, 6 lab; snapshot byte-identical; pip check and whitespace checks clean). Scoped local checkpoint pending commit.

## A01b progress

- 2026-11-28T17:06:22Z — A01b IN_PROGRESS after Antigravity takeover verification on HEAD `5200490fd29580e0ed32981280357c2f882b92d3`.
- 2026-11-28T17:12:39Z — A01b IMPLEMENTED_UNVERIFIED pending human acceptance. Added `migrations/0001_initial.sql`, `src/opsguardian/store/`, and `tests/unit/store/`. 77 tests (66 domain, 11 store) passed. Full G1 pending human acceptance.
- 2026-11-28T17:21:30Z — A01b and G1 VERIFIED under operator conditional acceptance after focused storage review and additional regressions (78 tests: 66 domain, 12 store; snapshot byte-identical; pip check and whitespace checks clean). Scoped local checkpoint pending commit.

## A01a progress

- 2026-11-28T13:43:25Z — IN_PROGRESS. Explicitly assigned. A00 adoption, host approval and paid-execution deferral are recorded. The official Trap Pack request remains unconfirmed. The G0 note permits local G1/G2 work while the pack is unavailable.
- 2026-11-28T13:43:25Z — BLOCKED at partial G1. Required broker and API DTO shapes need approval before schema generation. See proposed ADR 0004 and the A01a handoff. No implementation or acceptance tests exist for A01a. A01b depends on merged A01a.
- 2026-11-28T15:11:51Z — BLOCKED. Three ADR 0004 choices approved conditionally for adoption, but direct operator-role access to broker STOP remains unresolved. Adopted contract remains 2.2. G0 still lacks evidence of an official Trap Pack request/source. The existing local pack was preserved; its provenance and execution remain unverified. No application code, dependency setup or tests.

- 2026-11-28T15:23:20Z — BLOCKED. ADR 0005 preserves G8 provenance and evaluation requirements. ADR 0004 already specifies relay-only broker STOP and retains the three earlier operator decisions. Proposed ADR 0006 identifies the missing closed model-context tool entry representation.

- 2026-11-28T15:28:59Z — BLOCKED. ADR 0006 decision approved by operator. The focused review confirmed relay-only STOP, scoped closure readback, internal startup reconciliation, versioned healthz and the G0 amendment. ADR 0007 records the unresolved post-promotion candidate permission. Zero A01a tests.

- 2026-11-28T15:44:03+00:00 — A01a entered IN_PROGRESS after the approved v2.3 freeze under ADRs 0001–0007. The subsequent work order adds official request evidence before further A01a work. BLOCKED, with partial code and three passing canonical JSON unit tests preserved.

- 2026-11-28T15:52:15+00:00 — Operator reaffirmed ADR 0005 for this and all future pre-G8 tickets. Removed the temporary evidence prerequisite and retained amended G0 VERIFIED. A01a resumed in progress and finished IMPLEMENTED_UNVERIFIED after 56 passing domain tests. G1 requires A01b and human approval.

- 2026-11-28T16:24:18Z — A01a acceptance BLOCKED. Focused review reproduced passing active verification matching UNKNOWN and REJECTED action receipts. No checkpoint. A01b remains pending.

- 2026-11-28T16:46:31Z — A01a IN_PROGRESS. Operator authorized the scoped receipt binding correction and partial G1 rerun.
