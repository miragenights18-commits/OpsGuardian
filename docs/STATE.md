# Project state — v2.2.0

Contract version: 2.2, adopted and frozen for implementation. The operator approved architecture v2.2 and ADRs 0001–0003 on 2026-11-28. Current ticket: A00. Repository contains planning files only. No application tests or metrics exist yet.

## A00 decisions and pending checks

- Approved host: Ubuntu 26.04.1 LTS on x86-64 WSL2. Use `python3.12` explicitly (3.12.16 observed); system `python3` is 3.14.4. The checkout is on ext4 and was mounted read-only during preflight.
- Approved namespaces and default loopback ports: `opsguardian-live` uses 8080/18080 and `opsguardian-test` uses 8081/18081 for control/gateway respectively. G2 must validate host port availability and nonoverlapping Docker subnets before finalizing network configuration, then verify Docker feasibility and actual isolation.
- Provider, model and spending approval are deferred until A04b. Official Trap Pack request is unconfirmed and remains pending. Availability of the pack is a G8 dependency.
- Read-only preflight complete. G0 verification remains open because the G0 Trap Pack request has no recorded evidence. See HANDOFF.md for commands and limitations.

| Ticket | Status | Evidence |
|---|---|---|
| A00 | IMPLEMENTED_UNVERIFIED | Read-only preflight complete; v2.2 and ADRs approved; official Trap Pack request unconfirmed |
| A01a | NOT_STARTED | none |
| A01b | NOT_STARTED | none |
| A02a | NOT_STARTED | none |
| A02b | NOT_STARTED | none |
| A03a | NOT_STARTED | none |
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

Next: record evidence of the official Trap Pack request for G0. A01a also requires explicit assignment and remains NOT_STARTED. A06a is required before live A04b.
