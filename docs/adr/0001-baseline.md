# ADR 0001 — bounded autonomous on-call recovery

Status: ACCEPTED | Date: 2026-11-28

Context: build a credible unattended developer-workflow agent in 72 hours; multiple coding agents will implement it. Previous v1 spec left platform, routing, contracts and cancellation details flexible. Need stable boundaries and reproducibility.

Decision: use Python/FastAPI/Pydantic, SQLite, one runtime model with deterministic state machine, separate Linux host broker over UDS, two isolated stateless lab slots, independent verifier, React/TS SSE dashboard, versioned documentation and ticketed handoffs. No unrestricted runtime shell, no generated code in P0, no real production integration. Model provider selected after explicit operator approval. See architecture and contracts for authoritative details.

Alternatives rejected for baseline: unrestricted autonomous shell (excess authority); runtime multi-agent debate (extra nondeterminism and cost); single process holding Docker/model and UI (weak cancellation/privilege separation); direct repair of active service (harder to verify/rollback); stateful business database (promotion risks data continuity); distributed queue/DB (unnecessary for one worker); generated patches as mandatory P0 (untrusted code expands attack surface). P1 may add bounded patches with separate ADR.

Consequences: Linux/WSL2 or VM needed; broker remains trusted and privileged; gateway/isolated network setup must be tested; single target not HA; tests only establish covered behavior. Independent safety gates strengthen credibility without claiming formal guarantees. All interfaces must follow CONTRACTS.md.

Acceptance: team explicitly approves choices; review G1–G9 in ACCEPTANCE.md; verify actual host compatibility and network isolation before live demo. Rollback plan: if platform incompatible, replace broker transport/topology only via ADR, maintaining same trust and wire semantics. If model unavailable, switch provider via adapter; test mode cannot substitute live demo. Human approver: OpsGuardian operator, 2026-11-28. Adopted as part of the v2.2 baseline; implementation and gate evidence are tracked separately in STATE.md.
