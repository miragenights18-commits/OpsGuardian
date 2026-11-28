# Project state — v2.3.0

Architecture 2.3.0 and wire 2.3 are frozen under ADRs 0001–0007. Operator approved guarded retry and routine development decisions. G1 (A01a + A01b) and G2 (A02a + A02b) are VERIFIED; A03a is VERIFIED (partial G3). Next ticket is A03b.

## A00 decisions and pending checks

- Approved host: Ubuntu 26.04.1 LTS on x86-64 WSL2. Use `python3.12` explicitly (3.12.16 observed); system `python3` is 3.14.4. The checkout is on ext4 and was mounted read-only during preflight.
- Approved namespaces and default loopback ports: `opsguardian-live` uses 8080/18080 and `opsguardian-test` uses 8081/18081 for control/gateway respectively. G2 must validate host port availability and nonoverlapping Docker subnets before finalizing network configuration, then verify Docker feasibility and actual isolation.
- Provider, model and spending approval are deferred until A04b. Official Trap Pack request is unconfirmed and remains pending. Availability of the pack is a G8 dependency.
- Amended G0 verified. Operator reaffirmed ADR 0005 for all pre-G8 tickets. Organizer provenance and execution evidence are due at G8.

| Ticket | Status | Evidence |
|---|---|---|
| A00 | VERIFIED | Approved host, recorded preflight and deferred spend, frozen v2.3 under amended G0. |
| A01a | VERIFIED | Conditional acceptance satisfied. 66 domain tests passed on Python 3.12.16 after the receipt correction. |
| A01b | VERIFIED | Conditional acceptance satisfied (G1 complete). 78 tests (66 domain, 12 store) passed on Python 3.12.16 / SQLite 3.46.1; scoped checkpoint created. |
| A02a | VERIFIED | Conditional acceptance satisfied (partial G2 only). 84 tests (66 domain, 12 store, 6 lab) passed on Python 3.12.16; scoped checkpoint pending commit. |
| A02b | VERIFIED | Conditional acceptance satisfied for G2. 86 unit tests and 1 symmetric real Docker G2 integration test (61.07s) passed on opsguardian-test; scoped checkpoint pending commit. |
| A03a | VERIFIED | Conditional acceptance satisfied (partial G3 only). 96 unit tests (66 domain, 12 store, 8 lab, 3 policy/registry, 7 runner UDS) passed on Python 3.12.16; scoped checkpoint pending commit. |
| A03b | NOT_STARTED | none |
| A06a | NOT_STARTED | none |
| A04a | NOT_STARTED | none |
| A04b | NOT_STARTED | none |
| A05 | NOT_STARTED | none |
| A06b | NOT_STARTED | none |
| A07a | NOT_STARTED | none |
| A07b | NOT_STARTED | none |
| A08 | NOT_STARTED | none |
| A09 | NOT_STARTED | none |

Next: Local checkpoint of A03a, then A03b (broker execution, journal, and candidate lifecycle to complete G3).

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
