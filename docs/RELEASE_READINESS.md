# Release readiness, demo plan, and operator submission checklist (A09)

## 1. Pitch & track

- **Track**: `Developer Workflow`
- **Pitch**: OpsGuardian detects and investigates quotation-service faults, constrains proposed repairs through deterministic policy, executes isolated candidate recovery, and requires independent verification with a separate STOP relay and audit trail.
- **Advisory metadata**: [.agentware.toml](../.agentware.toml) uses assumed field names (`track`, `pitch`, `name`); confirm exact schema against the organizer submission form from email/Discord.

## 2. Current status and honest disclosures

- **Verified checkpoints preserved**: `A00` (`G0`), `A01a`, `A01b` (`G1`), `A02a`, `A02b` (`G2`), `A03a`, `A03b` (`G3`), `A06a` (min STOP), `A04a` (partial `G4`) at `1d66fef00bd484567f14efad42851c1bf72598c0`.
- **ADR 0011 TEST-only deliverables**:
  - `A04b`: `IMPLEMENTED_UNVERIFIED` (`G4` pending).
  - `A05` / `A06b`: `TEST` recovery (`F04`, `F07`, `F08`, `F09`, `F10`, `F12`, ADR 0007) & safety regressions (`S01`–`S04`, `S08`, `S10`, `S15`).
  - `A07a` / `A07b`: FastAPI operator API (`openapi-2.3.json`), generated TS types (`dashboard/src/types/api.ts`), and React 19 + TypeScript 5.8 + Vite 6.4 operator dashboard (`dashboard/dist/`). Note: no headless browser (`chromium`/`playwright`) is installed locally, so UI HTTP/bundle/typecheck/build are verified while live browser DOM click-through remains for operator recording.
  - `A08`: 20-case supplied Trap Pack hashed, mapped, and evaluated (`27 / 27` local `TEST` boundary checks passed; `0 / 0` full LIVE cases executed — `19 UNSUPPORTED`, `1 NOT_RUN` for full LIVE CI diagnosis; organizer provenance unverified under ADR 0005).
- **LIVE F03 disclosure**: Incident `245df3e5-d214-4cc4-be72-497392ed8a10` ended `ESCALATED` in `LIVE` mode (`2,707` measured input, `2,707` input / `297` visible / `0` thought tokens, fenced before durable decision, `5` controller diagnostics, `8,600` reference micro-USD retained, `0` settled, rejection reason unknown, invoice unverified). Zero new provider requests since takeover.
- **Timeline check**: Prior commits and work fall inside the Nov 27 18:00 UTC kickoff window; no history rewritten or backdated.

## 3. <= 3-minute demo script and narration outline

Disclose prominently on screen and in narration that the live automated recovery shown runs in **`TEST` mode** (`DeterministicTestProvider`, `opsguardian-test` namespace), alongside the honest disclosure of the `LIVE` F03 escalation.

1. **0:00–0:35 — Architecture & baseline**:
   - Briefly show `opsguardian-test` empty namespace, run:
     ```bash
     .venv/bin/python -m scripts.demo_test_recovery --scenario dependency --export-trace tests/trap-pack/traces/demo-test-dependency-recovery.jsonl --stop-after
     ```
   - Narration: explain monitor -> broker -> independent verifier -> relay `STOP` separation (`orders-lab` target, non-root `65532:65532` read-only slots).
2. **0:35–2:00 — Unattended fault-to-recovery**:
   - Point out baseline `/quote` (`total_cents: 2400`), broker-injected `dependency` fault (`catalog-a` stopped), 3 bad samples opening the incident, `DeterministicTestProvider` (`TEST` mode) proposing `restart_dependency`, broker recreating `catalog-a` with advancing `slot_epoch`/`route_epoch`, 14-assertion independent `VerificationReceipt`, broker `finalize_resolution` -> `RESOLVED`, and restored `/quote` (`2400`).
3. **2:00–2:40 — Independent STOP, Dashboard & Trap Pack**:
   - Show relay `STOP` -> `STOPPED` ACK, point to `dashboard/dist/` (`scripts.test_api` at `http://127.0.0.1:8081/`), `tests/trap-pack/RESULTS.md` (`27/27` boundary checks, `19 UNSUPPORTED` / `1 NOT_RUN` full workflow), and cleanly disclose `LIVE` incident `245df3e5-d214-4cc4-be72-497392ed8a10` (`ESCALATED`).
4. **2:40–3:00 — Clean teardown**:
   - Show `opsguardian-test` container/network listings empty.

## 4. Explicit reviewed staging list (for operator commit after review)

Do **NOT** stage `.env`, `opsguardian-live.*`, `.aws/`, `.agents/`, `.codex/`, `dashboard/node_modules/`, private keys/tokens, or SQLite DBs. Confirm whether `agentware-trap-pack/` (CC-BY-4.0, credit "Agentware 2026 Trap Pack, Hackathon Raptors") is included or kept external before staging:

```bash
git add \
  .agentware.toml .env.example .gitignore AGENT.md ARCHITECTURE.md README.md SAFETY.md \
  docs/ACCEPTANCE.md docs/CONTRACTS.md docs/HANDOFF.md docs/LIVE_F03.md docs/MODULES.md \
  docs/RELEASE_READINESS.md docs/REVIEW.md docs/STATE.md \
  docs/adr/0004-domain-wire-response-clarifications-annex.md \
  docs/adr/0009-free-tier-reference-accounting.md \
  docs/adr/0010-free-tier-measured-input.md \
  docs/adr/0011-deadline-test-sequencing.md \
  lab/fixtures/artifacts.py requirements-gemini.lock \
  runner/config.py runner/lab_ops.py \
  scripts/bootstrap.py scripts/demo_test_recovery.py scripts/generate_ts_types.py \
  scripts/live_agent.py scripts/test_api.py \
  src/opsguardian/agent/ src/opsguardian/api/ \
  src/opsguardian/monitor/lifecycle.py src/opsguardian/policy/redaction.py src/opsguardian/store/controller.py \
  dashboard/package.json dashboard/package-lock.json dashboard/tsconfig.json dashboard/vite.config.ts \
  dashboard/index.html dashboard/src/ \
  tests/integration/agent/ tests/trap-pack/ tests/unit/agent/ tests/unit/api/ tests/unit/lab/test_gateway_and_verifier.py
```

## 5. Mandatory operator submission checklist (before 18:00 UTC / 23:30 IST)

- [ ] **Revoke** the previously exposed Gemini API key (never commit or reuse it).
- [ ] **Choose and add `LICENSE`** (MIT recommended; set approved copyright holder).
- [ ] **Verify official submission form** from organizer email/Discord (confirm `.agentware.toml` schema and whether `agentware-trap-pack/` should be included with CC-BY-4.0 credit).
- [ ] **Record `<= 3 min` video** running the unattended `TEST` demo (disclosing `TEST` mode and the `LIVE` `ESCALATED` incident).
- [ ] **Review & commit** the scoped file list above (verify `git diff --cached` and secret scan stay clean).
- [ ] **Create public repo, push, and verify** public repository + demo video link accessibility.
- [ ] **Submit** team members (all registered), `Developer Workflow` track, repo URL, and video link; save submission confirmation before `23:30 IST` (`18:00 UTC`).
