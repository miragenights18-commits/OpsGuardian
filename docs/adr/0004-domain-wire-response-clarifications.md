# ADR 0004 — shared domain wire response shapes

Status: ACCEPTED | Date: 2026-11-28 | Human approver: OpsGuardian operator

Architecture 2.3.0 and shared wire 2.3 are adopted with the [normative contract annex](0004-domain-wire-response-clarifications-annex.md). The path prefixes /v1 and /api/v1 are preserved. No 2.2 implementation or wire consumer existed, so there is no compatibility adapter.

## Revision history

- Initial proposal retained below. It shared the receipt wrapper and introduced lease, close, and session response shapes, but left UNKNOWN, response loss, and several shared DTOs ambiguous.
- Revision 2 incorporates the operator's proposed wire rules. A distinct reconciliation projection preserves historical uncertainty. Explicit HTTP and schema variants distinguish authoritative state, unavailable observations, and action results. The annex identifies the read scopes and remaining decisions that require approval.
- 2026-11-28T15:11:51Z — The operator approved scoped closure readback, broker-internal startup reconciliation and minimal versioned liveness with runner reachability. Overall adoption remains conditional. The targeted check found an unresolved direct broker STOP permission in the proposed role matrix. See the annex's adoption decision record.

- 2026-11-28T15:18:51Z — Recorded operator approval and adopted revision 3 after the targeted STOP correction. The independent relay alone holds broker HTTP STOP authority. The closure, startup and health decisions remain in force. ADR 0005 records the separate gate amendment.

## Adoption checklist

- ARCHITECTURE version header, §§2–3 boundary and transport descriptions, §11 observations and replay, and §12 versioned deliverables. Retain the dated 2.2 adoption in §3 as history.
- CONTRACTS title and introductory version, §§1–5 state, records, hashing, and broker routes, §6 reconciliation/release proof/readback persistence, §7 public responses, §9 finalization and sessions, §10 heading, §§10.1–10.5 field and version literals. Keep the §8 operator configuration boundary. Broker JSON request protocol_version and public JSON success/SSE/trace schema_version become 2.3. Path version stays v1.
- MODULES title, scope supplement heading, A01a/A01b/A03a/A03b/A06a/A06b/A07a entries and scope rows. ACCEPTANCE title, partial G1/G1 and G3/G6/G7 proofs. Keep existing acceptance IDs and add the named regressions in the annex.
- Synchronize AGENTS, START_HERE and CODING_AGENT_PLAYBOOK version headings and current-version references, STATE heading and current-version statement, schema snapshot metadata, generated JSON Schema/OpenAPI/types, protocol fixtures, compatibility tests, export/example headers, and startup schema compatibility checks. CLAUDE.md delegates to AGENTS without a wire literal. Keep dated ADRs 0001–0003, REVIEW, prior STATE decisions and HANDOFF entries as historical evidence. Record the 2.2 → 2.3 adoption separately. There is no existing database or supported wire consumer to migrate.

## Historical environment proposal (superseded)

Candidate pins for approval: Pydantic 2.11.7, setuptools 80.9.0, wheel 0.45.1, pytest 8.4.1. These are proposed compatibility pins, pending an approved install and test. From the project root use `python3.12 -m venv .venv`. Prefer an approved wheelhouse with `.venv/bin/python -m pip install --no-index --find-links /path/to/approved-wheelhouse 'pydantic==2.11.7' 'setuptools==80.9.0' 'wheel==0.45.1' 'pytest==8.4.1'`. With separate network approval, substitute `--index-url https://pypi.org/simple` for the offline flags. Record resolved transitive versions and hashes after testing. Once project metadata exists, use `.venv/bin/python -m pip install --no-build-isolation --no-deps -e .`, then `.venv/bin/python -m pytest tests/unit/domain`. No installs were performed.

## Initial proposal (retained for history)

## Problem

A01a must define and publish shared strict DTOs, including the §10 control, lease, terminal and API records. CONTRACTS §10.2 defines the receipt lookup wrapper but describes the dispatch HTTP 200 response only as the terminal receipt. Heartbeat specifies an expiry without a response object, and lease release and incident close specify admission rules without success body shapes. CONTRACTS §§7 and 10.5 also leave the public session success payload implicit. These are producer/consumer interfaces that a generated schema would freeze.

## Options and proposal

Use one receipt wrapper for terminal dispatch and receipt lookup. Require the terminal dispatch response to contain `result`, with `verification` when applicable. The alternatives are a bare dispatch result with no place for associated verification, or a second receipt shape that clients must parse separately.

Define heartbeat success as `{"expires_at": "<UTC timestamp>"}`, release success as HTTP 204 with an empty body, and close success as HTTP 200 with the committed shared Incident record. The close response is returned only after the broker transaction commits. An alternative is to acknowledge close with an empty body and require a separate read to learn its outcome.

Use the same public JSON response for successful login and authenticated session lookup with `schema_version`, `authenticated: true`, and `csrf_token`. Login still sets the session cookie and never returns the cookie value in JSON. Logout succeeds with a versioned response containing `authenticated: false` and clears the cookie. An alternative is to issue the CSRF token only on a separate session lookup after login.

## Security and compatibility

Keep broker roles, lease and generation checks, durable receipt lookup, and broker-only terminal commits. HTTP 200 for dispatch reports a recorded action result and does not certify incident resolution. Session responses are same-origin and must not be cached. Only the CSRF token is exposed to frontend code and kept in memory. The repository has no implementation or wire consumers to migrate.

## Adoption, tests and rollback

After operator approval, update ARCHITECTURE, CONTRACTS, MODULES and ACCEPTANCE where affected and align the contract version and generated schemas. Add partial G1 schema tests for dispatch terminal receipt shape, lease and terminal closure shapes, and public session DTOs. Later G3/G7 integration tests must verify the actual HTTP responses. No database migration is proposed. Before implementation, reject or revise this proposal without changing the adopted contracts. After adoption and implementation, any rollback must update producer and consumer contracts together and preserve the authorization and terminal ownership rules.

## Final v2.3 freeze

The operator authorized final adoption with ADRs 0005–0007 on 2026-11-28.
