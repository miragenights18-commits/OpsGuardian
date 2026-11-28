# Single coding assistant playbook — v2.3

All implementation details live in docs/MODULES.md and the normative architecture/contract/acceptance files. This file is setup only, not a second source of implementation instructions. Use one assistant of your choice; do not use multiple reviewers, parallel agents or shared worktrees.

## Setup
Windows: use WSL2 Ubuntu/Linux or dedicated disposable Linux VM, repository inside Linux filesystem. Check git --version, python3.12 --version, docker version, docker compose version, node --version, npm --version. Host permissions and actual network isolation must pass A00/G2. Open root of repository in coding assistant. Codex: AGENTS.md and workspace-write/on-request approvals; Claude Code: CLAUDE.md imports AGENTS.md, normal permissions; Cursor/other: explicitly read AGENTS.md, workspace-only edits and approvals. Choose ONE, not all. Exact setting names vary by installed version; use local help. Never grant arbitrary host access or production Docker socket; operator reviews installs, Docker commands, live spending and publication. Keep actual model credentials outside checkout; no keys in prompts. Initialize or clone Git, review proposed docs, approve ADRs and commit. If Git status shows preexisting changes, preserve them and report before editing.

## Minimal prompts

First (A00):
```
Read AGENTS.md. Run A00 read-only preflight from docs/MODULES.md. Do not write application code.
```

After approval, first coding ticket:
```
Read AGENTS.md and implement A01a from docs/MODULES.md. Stop at its acceptance gate.
```

For subsequent tickets, replace A01a with the next exact ID in MODULES.md. Never request all tickets at once. Human reviews actual results and authorizes next ticket. If module is blocked, fix prerequisite or approve ADR; do not skip it.

Resume after context reset:
```
Read AGENTS.md and the project state/handoff. Continue only the current assigned ticket.
```

Self-review (same assistant):
```
Review the current ticket against its contracts and acceptance tests. Fix scoped defects, rerun tests, update STATE/HANDOFF, and stop.
```

Architecture issue:
```
Propose an ADR for this issue. Do not change implementation until approved.
```

No need to paste long code prompts. AGENTS.md requires test results, diff review and persistent handoff. Human approves paid runtime calls, Docker operations, architecture and release. Do not allow coding assistant to assume implementation is complete merely because files exist.
