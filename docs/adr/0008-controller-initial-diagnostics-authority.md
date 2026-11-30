# ADR 0008 — Autonomous controller initial diagnostics in INVESTIGATING without fabricated Decision rows

Status: ACCEPTED | Date: 2026-11-29 | Human approver: operator (conditional Option A approval)

## Problem

There is a normative contract conflict preventing `A04a` (`INVESTIGATING` evidence collection without model calls) from dispatching initial fixed diagnostics through the broker:

1. `ARCHITECTURE.md §6` and `docs/MODULES.md` (`A04a`) require the deterministic controller to acquire a lease, transition `DETECTED -> INVESTIGATING`, and gather fixed minimum read-only observations via broker operations before any LLM call (`A04a` explicitly forbids model calls): health/readiness/functional status, bounded logs, authoritative revision, bounded diff, and dependency probe.
2. `docs/adr/0004-domain-wire-response-clarifications-annex.md` states:
   > "`decision_id` is required for dispatch on behalf of a model proposal, omitted for autonomous controller lifecycle steps."
   `src/opsguardian/store/controller.py` (`record_action_intent`) already charges `incidents.controller_op_count` (`<= 20`) when `decision_id is None`.
3. However, `src/opsguardian/domain/broker.py` (`ActionEnvelope.check_intent`, lines 127–129) previously raised `ValueError("model operation requires a decision ID")` whenever any `inspect_*` had `decision_id is None`, and `src/opsguardian/store/broker.py` (`_validate_operation_admission_in_tx`, line 625) unconditionally called `_validate_decision_binding_in_tx`, requiring a persisted `decisions` row even for autonomous `INVESTIGATING` initial reads.

Fabricating dummy `decisions` rows (`model_id=...`) violates `AGENTS.md` and `CONTRACTS.md` ("no fabricated model decisions"), while modifying `ActionEnvelope` without an accepted ADR violates `AGENTS.md` / `ARCHITECTURE.md`.

## Alternatives considered

1. **Option A (Selected, strictly scoped) — Permit omitted `decision_id` ONLY for the five fixed controller initial diagnostics in `INVESTIGATING`**:
   - Permit `decision_id=None` (omitted from `ActionEnvelope` wire JSON) strictly for:
     - `inspect_health` (`{}`)
     - `inspect_revision` (`{}`)
     - `inspect_diff` (`{}`)
     - `inspect_dependency` (`{}`)
     - `inspect_logs` (`{"component": "app" | "dependency", "lines": int 1..100}`)
   - Keep `inspect_source`, `create_candidate`, and `restart_dependency` requiring a valid, persisted, route-bound `decision_id` (matching `ARCHITECTURE.md §6`, which does not define `inspect_source` as a controller-owned initial diagnostic step).
   - Keep controller lifecycle operations (`verify_candidate`, `discard_candidate`, `promote_candidate`, `rollback_slot`, `verify_active`, `reconcile`, `finalize_resolution`) forbidding `decision_id`.
   - Enforce no-fallback rule: whenever `decision_id` is supplied (`!= None`) on any `inspect_*` operation, `BrokerStore._validate_operation_admission_in_tx` strictly validates `_validate_decision_binding_in_tx` and never falls back to controller diagnostic mode on an invalid or foreign `decision_id`.
   - Enforce call-site provenance boundary: only the deterministic controller initial diagnostic dispatcher (`opsguardian.monitor.lifecycle`) constructs envelopes without `decision_id`; model translation (`opsguardian.tools.registry`) and model-initiated execution (`A04b`) must always bind a persisted `Decision` (`decision_id != None`). No new auth role, wire flag, or synthetic `decisions` row is introduced.
   - Enforce transactional budget parity: `ControllerStore.record_action_intent` charges `incidents.controller_op_count` (`<= 20`) when `decision_id is None`, and `BrokerStore._validate_operation_admission_in_tx` independently checks `incident.state == "INVESTIGATING"`, persisted `actions.decision_id IS NULL`, `1 <= incident.controller_op_count <= 20`, and the matching controller `ACTION_INTENT` audit event, which the existing store transaction commits with that specific intent and its counter increment while preserving idempotent same-`action_id` replay before admission checks.
2. **Option B (Rejected) — Add separate controller-only `BrokerOperation` variants (`controller_inspect_*`)**:
   - Unnecessarily duplicates read operations in `BrokerOperation`, `domain-2.3.json`, `PolicyEngine`, `BrokerStore`, and `BrokerExecutor`.
3. **Option C (Rejected) — Defer initial `inspect_*` diagnostics to `A04b` model tool calls**:
   - Violates `ARCHITECTURE.md §6` and `docs/MODULES.md` `A04a` requirement for deterministic controller initial evidence gathering prior to LLM invocation.

## Security and compatibility impact

- **Zero mutation expansion**: Only the five bounded read-only observations in `INVESTIGATING` may omit `decision_id`. All mutations (`create_candidate`, `restart_dependency`) and source reads (`inspect_source`) retain strict `decisions`-row binding, and controller diagnostics remain bound to active lease, generation, `expected_route`, `deadline_at`, `normal_ops <= 20`, `controller_op_count <= 20`, STOP fencing, and sanitized/trust-labeled `Evidence`.
- **Wire compatibility**: `domain-2.3.json` preserves `ActionEnvelope.decision_id` as an optional field (`UUID`); its schema SHA-256 remains byte-identical (`d727308aba8f112c81e82f5307585b88a66eccdd26f0e3c0b23c8e68744d563e`). Explicit `decision_id: null` on wire continues to be rejected before hashing per ADR 0004.
- **Annex hash**: `docs/adr/0004-domain-wire-response-clarifications-annex.md` SHA-256 updated from `8caa30fd7c0badc89b8e3cbb7af893f196184760440d21e89a5eea2b3548fd9f` to `1e5726c112ce7125e41cc73d72d8c28064e7d536b5fbfe6286bc0b336b0e408f`.

## Affected docs, schemas, migrations, and tests

- Docs: `docs/CONTRACTS.md` (§§2, 5, 10.2), `docs/adr/0004-domain-wire-response-clarifications-annex.md`, `docs/MODULES.md`, `docs/ACCEPTANCE.md`.
- Code: `src/opsguardian/domain/broker.py` (`ActionEnvelope.check_intent`), `src/opsguardian/policy/engine.py` (`authorize_broker_operation`), `src/opsguardian/tools/registry.py` (`build_model_action_envelope`), `src/opsguardian/store/broker.py` (`_validate_operation_admission_in_tx`), `src/opsguardian/monitor/lifecycle.py`.
- Tests: `tests/unit/domain/test_contracts.py`, `tests/unit/policy/test_policy_and_registry.py`, `tests/unit/runner/test_broker_unit_faults.py`, `tests/unit/monitor/test_monitor_and_lifecycle.py`, `tests/integration/monitor/test_a04a_monitor_integration.py`.
- Migrations: none required (`actions.decision_id` is already nullable; `incidents.controller_op_count` already exists).

## Rollback plan

Revert the scoped Option A changes in `src/opsguardian/domain/broker.py` and `src/opsguardian/store/broker.py` and fall back to Option C (`INVESTIGATING` entry handoff only until model decision) pending operator approval.

## Operator approval

Conditionally approved by operator on 2026-11-29 under Option A limitations: fixed five-op scope (`inspect_source` still requires `decision_id`), exact typed arguments/bounds, no fallback when `decision_id` is provided, controller-only provenance boundary, and transactional `1 <= controller_op_count <= 20` enforcement.
