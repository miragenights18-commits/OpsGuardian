# Start here — OpsGuardian v2.3

Planning package only. Extract ZIP at project root; do not overwrite existing implementation without reviewing diff. This supersedes v1/v2.0/v2.1. One coding assistant, sequential modules; no application code included. Use docs/MODULES.md as the authoritative work order, not old prompts.

Read AGENTS.md, ARCHITECTURE.md, docs/CONTRACTS.md, docs/MODULES.md, docs/ACCEPTANCE.md, docs/STATE.md, docs/HANDOFF.md and ADRs 0001–0005 and the ADR 0004 annex. Historical ADRs are retained; later accepted provisions govern. Human approves baseline and records actual host/provider/approved caps; verify official Trap Pack provenance before G8. Keep checkout in Linux filesystem; use WSL2/Linux or disposable Linux VM, Git, Python 3.12, Docker/Compose v2, supported Node LTS. Verify versions; no blanket permissions. Provider choice can be deferred until A04b. No actual runtime tests have been executed by this package author.

1. Open project root in your ONE coding assistant. Give it repo-scoped writes and normal approval mode, not unrestricted access. AGENTS.md is canonical; CLAUDE.md imports it if relevant.
2. First prompt: `Read AGENTS.md. Run A00 read-only preflight. Do not write application code.`
3. Review findings and approve ADRs; commit architecture. Record A00 verified only after actual preflight and approval.
4. Next prompt: `Read AGENTS.md and implement A01a from docs/MODULES.md. Stop at its acceptance gate.`
5. Review exact tests and diff. Approve next ticket only after prerequisites pass; substitute its ID. Same assistant, same repo. No copying long prompts. If interrupted, `Read AGENTS.md, STATE and HANDOFF; continue the current assigned ticket only.`

See CODING_AGENT_PLAYBOOK.md for setup/short prompts. See docs/REVIEW.md for audit findings and limitations. No claim of flaw-free implementation, measured security or official Trap Pack pass. Never use previous archive concurrently.
