# Runtime agent

OpsGuardian operates on a single isolated synthetic target (`orders-lab`) with two fixed slots (`A`/`B`) behind a loopback gateway.

## Architecture & authority

- **Monitor (`src/opsguardian/monitor/`)**: Runs bounded health, readiness, and semantic `/quote` probes without holding mutation authority. On three consecutive bad samples it atomically opens one `DETECTED` incident, acquires a short worker lease, and collects five controller-owned initial diagnostics (`inspect_health`, `inspect_revision`, `inspect_diff`, `inspect_dependency`, `inspect_logs`).
- **Controller & Model Adapter (`src/opsguardian/agent/`)**: Passes bounded, redacted evidence (`UNTRUSTED_CONTENT` vs `TRUSTED_OBSERVATION`) and a closed subset of `{name, schema}` tool descriptors. Only one typed action proposal (`stage_config`, `stage_known_good`, `restart_dependency`, or `escalate`) is permitted per step.
- **Policy & Broker (`src/opsguardian/policy/`, `runner/`)**: Pure deny-by-default policy and UDS broker independently verify lease, generation, route epochs, budgets, and candidate/active `VerificationReceipt`s before any route promotion, rollback, or `RESOLVED` finalization.
- **Modes**:
  - `TEST`: Explicit deterministic provider (`DeterministicTestProvider`) and real local Docker broker/verifier (`opsguardian-test` namespace).
  - `LIVE`: Single-text measured free-tier Gemini adapter (`gemini-3.5-flash-lite`) requiring explicit operator authorization, private attestation, and billing-disabled attestation ([docs/LIVE_F03.md](docs/LIVE_F03.md)). Earlier LIVE F03 attempt `245df3e5-d214-4cc4-be72-497392ed8a10` ended `ESCALATED` without recovery.

See [SAFETY.md](SAFETY.md) for isolation, redaction, and `STOP` guarantees, and [docs/CONTRACTS.md](docs/CONTRACTS.md) for wire schemas.
