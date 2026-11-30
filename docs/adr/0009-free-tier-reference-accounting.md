# ADR 0009 — Free-tier reference accounting for Gemini

Status: ACCEPTED | Operator approval: A04b free-tier work order | Recorded: 2026-11-30T08:07:57Z

## Decision needed

CONTRACTS §§7–8 and 10.4 use actual provider cost and price semantics for the existing reservation, settlement, usage and status fields. The ADR 0004 annex exposes those fields through the audit, API and trace. The A04b work order permits zero actual spend and requires the same budget enforcement with nonzero reference rates. The same unlabelled amount cannot serve as both an actual charge and a reference estimate.

## Adopted decision

Keep the existing integer micro-USD ledger and explicitly label its basis as reference cost for the approved free-tier session. Bind the basis, price schedule and operator attestation to the durable session so restart, reset and unknown settlement cannot relabel or replenish it. Reports, status and traces must distinguish the ledger from expected real spend. Record expected zero spend only for an operator-attested billing-disabled free-tier project. Invoice totals remain unknown unless independently supplied. Keep key material outside the checkout, audit and report.

Retain the approved text-only Gemini Developer API model `gemini-3.5-flash-lite`, the proposed SDK pin `google-genai==3.6.1` subject to a scoped dependency check, and the 0.30/2.50 USD-per-million reference rates. Preserve the 8,600 per-call, 120,000 incident and 1,000,000 session micro-USD rules, the 30-second/12,000-input/2,000-total-output bounds, and the existing incident and recovery counters. Persist unknown charges conservatively. Require a session-specific operator attestation of free-tier entitlement, zero billing, and observed project quota. A provider refusal or unknown authority fences further model requests. Separate authorization is required for any real session, including token-count preflight.

## Alternatives and compatibility

- A second hard-cap ledger independent of provider spend preserves existing field meanings but duplicates reservation and settlement state and requires a larger migration.
- Leaving existing accounting semantics and deferring A04b preserves current behavior. A zero-valued price table defeats the approved nonzero reference cap and cannot satisfy this work order.

Use an explicit basis for new free-tier sessions and retain historical semantics for legacy records. Keep existing strict wire fields and interpret their monetary values in the scope of the durable session. The token-usage kind actual denotes observed tokens, while the settlement amount uses the session’s cost basis. No new broker authority or endpoint is approved. Update ARCHITECTURE, CONTRACTS, MODULES, ACCEPTANCE and the annex together wherever definitions change. Regenerate schemas if the shared representation changes. Verify legacy interpretation, session persistence, retained reservations, spending labels, missing attestation refusal, quota refusal, and zero transport attempts under invalid approval. Broker authority and its wire paths remain outside this change.

Rollback disables the free-tier adapter and leaves recorded usage, bases, reservations and historical session caps intact. The operator approves the ADR separately from package resolution and the live run.
