# ADR 0010 — Free-tier measured-input admission

Status: ACCEPTED | Revision 2 operator approval: A04b LIVE startup work order | Recorded 2026-11-30T13:00:18Z

The operator approved counting one immutable text containing the exact trusted instructions,
sanitized context/tool descriptors, and canonical response schema. Native schema steering
and other client-controlled prompt inputs are omitted. The transport counts that text for
the exact model with Gemini Developer API v1beta CountTokens and submits it unchanged to
v1beta Interactions, pinned to Standard free-tier operation under a fresh billing-disabled
attestation. Local strict parsing and broker authorization remain mandatory.

There is one count per reserved inference attempt, and measurement must be a strict
nonnegative integer at most 8,000. It is an estimate, including across endpoint boundaries.
The 4,000-token headroom supplies no framing guarantee. Authoritative interaction usage is
required, input <=12,000 and visible plus thought <=2,000. The current Interactions
documentation supplies a combined hard output cutoff at 2,000. Record any observed overrun
separately, retain the uncertain reservation, reject the proposal, and durably fence the
session. A private sidecar request journal binds measured bytes, inference settings,
session and reservation without a shared-schema or wire change. Reference rates and caps
remain exactly as in ADR 0009. Inputs or responses themselves are never recorded there.

Official current sources:

- [Exact model and minimum thinking level](https://aistudio.google.com/docs/thinking#thinking-levels).
- [Interactions request, model list, lifecycle and usage](https://aistudio.google.com/api-reference/interactions-api/create-interaction).
- [Combined hard output cutoff](https://aistudio.google.com/docs/thinking#token-limits).
- [CountTokens input Content](https://aistudio.google.com/api-reference/tokens/count-tokens).
- [Stateless store=false](https://aistudio.google.com/docs/interactions-overview#data-storage-retention).
- [Gemini 3.5 Flash-Lite Standard pricing](https://aistudio.google.com/docs/pricing#gemini-3.5-flash-lite).

The model is documented for this surface and listed on Standard free tier; actual access
and remaining quota are operator-attested and verified only upon the separately authorized
run. LIVE is off unless enabled explicitly for that run. No provider request was made during
implementation. Production uses the authorized minimal fixed HTTPX transport because the
pinned SDK's generated Interactions path owns retry behavior separately from its standard
Developer API HTTP options. The original SDK transport remains offline-test-only. Reverting
this decision disables this adapter without modifying its historical accounting.

## Revision 1 history — conditional native-schema approach, inactive


## Decision and activation criteria

Keep the hard 12,000-token input pre-bound wherever the exact request supports it. For a separately authorized, attested billing-disabled free-tier session only, the operator conditionally permits a measured fallback if provider framing makes the hard pre-bound unprovable. Measure all client-controlled input for the exact immutable request, including instructions, context, tool descriptors and the structured-response schema. Admit generation only at a measured maximum of 8,000 tokens. The 4,000-token headroom is an engineering margin. It supplies no provider framing bound.

A measured request needs a digest-bound count, current durable authority, and a verified provider-enforced 2,000-token combined output ceiling. At most one separately audited, explicitly authorized free count request may precede an attempted inference within the same 30-second or stricter deadline and actual project quota. Preserve the 8,600 micro-USD inference reservation, incident/session caps, and all existing execution constraints. Accept a response only with reported input at most 12,000 and combined output at most 2,000. Unknown, malformed or excessive usage retains the reservation and fences subsequent calls. Preserve the actual reported amounts and any reference-cost overrun separately. Admission bounds reference reservations. Provider input usage can exceed the estimate and the ledger supplies no invoice guarantee.

LIVE remains disabled if any client-controlled input cannot reliably be included, output enforcement or free eligibility is unresolved, or reporting requires an unapproved wire or storage change. This decision grants no use of a paid or unknown tier.

## Evidence and current disposition

- The approved exact Gemini Developer API model is listed under [Standard free pricing](https://aistudio.google.com/docs/pricing#gemini-3.5-flash-lite).
- The [Count Tokens REST reference](https://aistudio.google.com/api-reference/tokens/count-tokens) describes a full `generateContentRequest` envelope but does not establish that native response schema tokens are included for the exact model and request. The pinned SDK's Developer API count path rejects both `system_instruction` and `generation_config` before transport. An offline SDK trace proves that behavior without sending data.
- The [GenerateContent reference](https://aistudio.google.com/api-reference/generate-content) describes `maxOutputTokens` in terms of response candidates. The [thinking guide's combined hard cutoff](https://aistudio.google.com/docs/thinking#token-limits) links to Interactions. Do not transfer that guarantee to the current GenerateContent request.
- Stateless Interactions is documented with `store=false`. Switching would still require verified count coverage for its complete exact request including the native schema. A text-only token count or an observation after inference cannot demonstrate that coverage.

The activation criteria are unmet. No measured policy is active. Preserve the existing hard bound and disabled LIVE transport. A supported complete-request count and combined cutoff for the exact request remain the minimum evidence needed. No change to wire fields, migration, provider authorization or existing safety limits. If later activated, test count exclusions, digest mismatches, 8,000/8,001 admission, observed overages, truthful overrun retention, and session fencing before enabling a separately authorized LIVE run. Rollback disables the measured policy without modifying historical accounting.
