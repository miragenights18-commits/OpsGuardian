# ADR 0006 — ModelContext tool descriptors

Status: ACCEPTED | Date: 2026-11-28 | Human approver: OpsGuardian operator

## Problem

ADR 0004 annex, “Domain records and authority,” requires a closed shared ModelContext and describes tools as ModelAction names with their generated schema variants. It does not specify the entry fields or whether the schema is embedded, referenced, or resolved by the adapter. CONTRACTS §3 requires the adapter to receive permitted current tool schemas and leaves that representation open. The same paragraph leaves the incident summary type implicit. A01a freezes these producer/consumer fields.

## Proposed decision

Use an ordered list of up to ten closed entries with required `name` and `schema` fields. Resolve each schema from the corresponding canonical shared ModelAction variant, including its dependencies, and validate that an embedded schema matches that generated variant. Reject duplicate names. Use the annex Summary type for the incident summary and ModelAction name, ToolStatus and Summary for prior action entries. The producer selects the permitted subset and the adapter uses only those entries.

An alternative is a list of names with adapter-side resolution from the shared registry. This reduces the serialized data but requires the controller and adapter to agree on the registry version and changes how §3 supplies schemas. Accepting unconstrained embedded schema documents would allow contract drift across adapters.

## Impact and proof

The choice fixes the model-facing DTO and introduces no execution authority. Synchronize CONTRACTS §3, the ADR 0004 annex and the A01a generated snapshot/acceptance criteria after approval. No migrations or existing consumers. Add `test_model_context_tools_match_shared_variants` covering a permitted subset, mismatched and unknown names, duplicate entries, altered schemas and unexpected fields. Also test summary bounds. Before implementation, reject or revise this proposal to roll it back. If the model-context wire shape later changes, update the shared schema and consumers together.

## Operator approval

Approved closed canonical descriptors during the v2.3 freeze.
