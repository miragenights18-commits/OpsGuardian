# Development session handoffs

Append factual entries; never include credentials or raw sensitive logs. See AGENTS.md for required fields. This package is planning only.

## Initial architecture handoff
- Ticket A00 — IN_PROGRESS, proposal pending team approval.
- Branch/commit: not applicable; no repository access or code inspected.
- Files: ARCHITECTURE.md, AGENTS.md, docs/CONTRACTS.md, docs/ACCEPTANCE.md, docs/STATE.md, docs/HANDOFF.md, docs/adr/0001-baseline.md, START_HERE.md.
- Behavior implemented: none. Tests: none. No runtime or security claims verified.
- Decisions: single runtime agent, deterministic controller, separate trusted host broker, disposable stateless two-slot lab, trusted verification, explicit cancellation and persistent handoffs.
- Blockers: adoption, provider selection and spending approval, Linux/Docker feasibility, official Trap Pack and submission schema.
- Next: team reviews architecture and ADR, then explicitly assigns A01.

## Architecture audit v2.1
- A00 still IN_PROGRESS. Reviewed all eight v2.0 files; added ADR 0002 and tightened contracts. No source implementation or tests run.
- Next: human approves ADRs, chooses host and assigns A01/A02. See CODING_AGENT_PLAYBOOK.md.

## v2.2 architecture audit and single-assistant consolidation
- Date: 2026-11-28. A00 IN_PROGRESS, human adoption pending. No repository/host access; no application tests.
- Reviewed actual v2.1 ZIP and extracted files. Restored ADR 0001 from ZIP (missing in extracted directory), retained both historical ADRs. See REVIEW.md and ADR 0003.
- Changed architecture/contract/acceptance documents, moved ticket details to MODULES.md, simplified AGENTS/START_HERE/PLAYBOOK/CLAUDE/STATE. Single coding assistant sequential; no independent coding agent requirement.
- Clarified bootstrap verification, lease interruption/terminalization, episode ownership, exact UDS and tool mappings, operator fault lifecycle, route identity, gateway constraints, fixed verifier suite, budget reserve, session accounting, API DTO/SSE cursors. No change to runtime agent count, stack or P0 scope.
- Next: human adopts baseline and runs A00 preflight; do not begin A01a until approved. Actual host/provider/official pack still missing.

## 2026-11-28T13:40:15Z — A00 preflight and operator adoption
- A00 IMPLEMENTED_UNVERIFIED. The operator approved architecture v2.2, ADRs 0001–0003, the existing Ubuntu WSL2 host, Python 3.12, and distinct live/test namespaces. The contract is frozen at 2.2. G0 calls for requesting the official Trap Pack; no request is confirmed. Availability of the pack is a G8 dependency.
- Branch `main`; no base or result commit. Preflight made no edits. This uncommitted documentation update changes `ARCHITECTURE.md`, `docs/STATE.md`, `docs/HANDOFF.md`, and ADRs 0001–0003. No runtime behavior implemented.
- Git checks: `git status --short --branch` (0, unborn main with untracked planning files), `git log -5 --oneline` (128, no commits), `git ls-files --stage`, `git diff --check`, and `git diff --cached --check` (0 each, no tracked or staged files).
- Host checks: `uname -srm` reported x86-64 WSL2 kernel 6.18.58.1; `cat /etc/os-release` reported Ubuntu 26.04.1 LTS. `findmnt -T . -no FSTYPE,OPTIONS` exited 0, ext4 read-only in session. `date -u +%FT%TZ` exited 0 and reported 2026-11-28T13:36:39Z during preflight; no clock synchronization test.
- Tool checks: `git --version`, `python3.12 --version`, `python3 --version`, `docker --version`, `docker compose version`, `node --version`, and `npm --version` reported Git 2.53.0, Python 3.12.16 and 3.14.4 respectively, Docker CLI 29.9.3, Compose v5.7.1, Node 26.13.1 and npm 11.20.0. Node reported LTS via `node -p 'JSON.stringify(process.release)'`.
- Port and authority checks: `ss -H -ltn` exited 0 but reported netlink permission denied. The fallback read of `/proc/net/tcp` and `/proc/net/tcp6` found zero matching entries for 8080, 18080, 8081 or 18081 in the visible namespace. `id` and `stat` exited 0 and showed socket group membership; Docker daemon access and host-wide port availability remain unverified.
- G2 must validate default loopback ports and nonoverlapping Docker subnets before finalizing network configuration. Actual Docker feasibility and isolation tests remain pending. Zero application or integration tests ran because the checkout contains no implementation or suites. No Docker operations, secret access, external messages or paid calls occurred during preflight. Runtime model and spend are deferred until A04b.
- Next: record evidence of the official Trap Pack request for G0. A01a remains NOT_STARTED by operator instruction.
