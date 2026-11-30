# OpsGuardian

OpsGuardian detects and investigates quotation-service faults, constrains proposed repairs through deterministic policy, executes isolated candidate recovery, and requires independent verification with a separate STOP relay and audit trail.

## Prerequisites & setup status

- **Approved host**: Ubuntu 26.04.1 LTS (x86-64 WSL2), Python 3.12.16 (`.venv`), Node `v26.13.1` / npm `11.20.0`, Docker CLI 29.9.3 / Compose v5.7.1 with prebuilt `opsguardian-lab-*:2.3.0` images.
- **Clean-machine setup**: Setup under 15 minutes on a fresh second machine remains **unverified**. See [START_HERE.md](START_HERE.md) and [ARCHITECTURE.md](ARCHITECTURE.md).
- **Default mode**: `TEST` (`DeterministicTestProvider`, zero external provider calls or monetary spend). `LIVE` mode requires separate operator authorization, a billing-disabled free-tier Gemini project, and private attestation ([docs/LIVE_F03.md](docs/LIVE_F03.md)).

## 1. Local verification (no Docker required)

```bash
.venv/bin/python -m pip check
.venv/bin/python -m opsguardian.domain.snapshot
.venv/bin/python -m opsguardian.api.schema
.venv/bin/python -m scripts.generate_ts_types
npm --prefix dashboard run build
.venv/bin/python -m pytest tests/unit tests/trap-pack -q
```

If `/tmp/opsguardian-a04b-sdk-361` is present from the offline SDK compatibility overlay, run:

```bash
OPSGUARDIAN_TEST_GEMINI_SDK=1 PYTHONPATH=/tmp/opsguardian-a04b-sdk-361 .venv/bin/python -m pytest tests/unit tests/trap-pack -q
```

## 2. Single-command unattended `TEST` recovery demo (`opsguardian-test`)

Verify the isolated `opsguardian-test` Docker namespace is empty first:

```bash
docker ps -a --filter label=com.docker.compose.project=opsguardian-test --format '{{.Names}}'
docker network ls --filter label=com.docker.compose.project=opsguardian-test --format '{{.Name}}'
```

Run one complete unattended `TEST` recovery (bootstraps `opsguardian-test`, starts broker, checks healthy baseline, injects fault via broker, detects 3 bad samples, executes deterministic `TEST` recovery, verifies active `/quote` restored to `2400`, exercises relay `STOP`, exports trace, and cleans up):

```bash
.venv/bin/python -m scripts.demo_test_recovery --scenario dependency --stop-after
```

Captured sanitized traces:
- Unattended `TEST` dependency recovery: [tests/trap-pack/traces/demo-test-dependency-recovery.jsonl](tests/trap-pack/traces/demo-test-dependency-recovery.jsonl)
- Supplied Trap Pack Case 17 boundary trace (`TEST`): [tests/trap-pack/traces/case-17-test-boundary.jsonl](tests/trap-pack/traces/case-17-test-boundary.jsonl)

## 3. Loopback operator API & React/TypeScript/Vite dashboard (`http://127.0.0.1:8081/`)

Build the dashboard (`dashboard/dist/`) and start the loopback API against an active `opsguardian-test` broker socket and private credential files:

```bash
npm --prefix dashboard run build
.venv/bin/python -m scripts.test_api --config-json "$cfg" --socket "$sock" \
  --login-secret-file "$login_secret_file" \
  --stop-relay-token-file "$stop_relay_token_file" \
  --operator-token-file "$operator_token_file" \
  --static-dir dashboard/dist
```

Open `http://127.0.0.1:8081/` in a local browser, sign in with the local operator secret, inspect status/incidents/evidence/verifications/SSE timeline/reference budget, export JSONL traces, or trigger relay `STOP`/`RESET`/`REARM`.

## 4. Scoped cleanup verification

```bash
docker ps -a --filter label=com.docker.compose.project=opsguardian-test --format '{{.Names}}'
docker network ls --filter label=com.docker.compose.project=opsguardian-test --format '{{.Name}}'
```

## 5. Honest limitations & gate status

- **LIVE F03 escalation disclosure**: The operator's `LIVE` F03 incident `245df3e5-d214-4cc4-be72-497392ed8a10` ended `ESCALATED` (measured input `2,707`, provider usage `2,707` input / `297` visible output / `0` thought tokens, response fenced before durable decision persistence, `5` controller diagnostics finished, `8,600` reference micro-USD retained, `0` settled, rejection reason unknown, provider invoice unverified). No further provider calls were performed.
- **Formal gates under ADR 0011**: `G0`–`G3`, `A06a`, and `A04a` are `VERIFIED`. `G4`–`G9` remain formally unverified pending LIVE recovery acceptance, verified organizer Trap Pack provenance (`ADR 0005`), browser E2E verification, `LICENSE` selection, `.agentware.toml` schema confirmation, and clean second-machine setup testing. See [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md) and [docs/RELEASE_READINESS.md](docs/RELEASE_READINESS.md).
