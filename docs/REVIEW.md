# Architecture review — v2.2

Static review of actual v2.1 files and ZIP. These are specification corrections, not runtime security results.

| Finding | Risk | Correction |
|---|---|---|
| Extracted folder omitted ADR 0001 though ZIP included it | Missing decision history | Restored from original archive |
| Parallel work instructions and inconsistent ticket board | Ambiguous scope and ordering | One normative MODULES file, ordered exact sub-tickets, single assistant |
| Bootstrap verification depended on incident-bound receipt | Startup circularity/fake incident | Dedicated bootstrap check, maintenance lock, explicit activation |
| Nonterminal incident after worker loss/lease expiry | Active uniqueness deadlock or blind resumption | Broker interruption closure under gate, no auto-resume, episode/lease atomic cleanup |
| Stop/terminal/episode authority not fully aligned | Orphan lease or false success | Broker owns terminal closure and stop fencing; current route CAS |
| Model diagnostic names and IPC control request schemas vague | Incompatible implementations | Exact UDS HTTP, typed diagnostic mapping, control/lease/receipt endpoints |
| Operator fault changes route but lacks journal | Stale receipt or unaudited mutation | Dedicated operator intent/receipt, epoch update, no model fault label |
| Active dependency restart identity inconsistent | Old receipts accepted | Advance slot and route epochs on active identity changes |
| Promotion reserve 90s vs possible 150s+ | Cannot complete rollback verification | Fixed 180s/4 normal ops, separate emergency reserve; safe stop if unavailable |
| Verifier assertion set not enumerated | Inconsistent passing criteria | Fixed manifest including invalid bool and stability samples |
| Same UID UDS/socket permission claim too strong | Misleading privilege isolation | Explicit host trust assumption, separate UID where feasible, no candidate mounts |
| Gateway listening/forwarding assumptions | Cross-slot/host access | Fixed interface, no arbitrary forwarding, actual negative tests |
| Model spend across restart / unknown usage | Cap bypass | Persistent micro-USD reservations and no automatic replenishment |
| SSE initial cursor and login secret wording ambiguous | Missed events or insecure UI | Exact cursor, auth/session DTOs and dedicated login form |
| G6/G7 tests had API prerequisites | False gate pass | G6 non-UI safety, API/UI tests G7 |

Remaining uncertainty: host/WSL/Docker and network isolation, actual model SDK/token accounting, dependency pins, official Trap Pack and submission form, actual runtime code and tests. No formal proof or security audit; no guarantee of zero build defects. Human must approve decisions. If A00 or implementation finds a contradiction, use ADR; do not guess. The architecture remains sandbox-only. The static audit does not establish hackathon success or runtime correctness.
