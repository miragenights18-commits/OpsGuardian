# ADR 0011 — Deadline TEST-only sequencing

Status: ACCEPTED | Operator approval in the deadline work order on 2026-11-30

Allow sequential implementation and isolated TEST evidence for A05, A06b,
A07a/A07b, A08 and A09 while formal prerequisites remain open. The exception
covers A05 after incomplete G4, A06b before A05 acceptance, A07a/A07b before
formal G6/G7 readiness, A08 before G5/G6/G7 acceptance, and A09 before G8
acceptance. A07b still needs the actual backend schema and A08/A09 still need
their actual inputs. Unsafe or unavailable tests remain open.

Formal G5 still requires G4. G6 still requires G3 and G5. G7 requires G1, G4 and
G6. G8 requires G5/G6/G7 and verified organizer provenance under ADR 0005. G9
requires G8. All original tests, real-provider evidence and human acceptance
remain due. The existing broker, independent STOP, lease, isolation and mutation
authorization rules apply to every TEST operation.

The alternative was waiting for formal G4 before beginning any later ticket.
This decision grants no LIVE authority, additional provider requests, monetary
spend, schema changes, publication or gate acceptance. Keep local fixture
results separate from official evaluation. Revert the sequencing exception by
pausing unfinished downstream work until its original prerequisites pass.
