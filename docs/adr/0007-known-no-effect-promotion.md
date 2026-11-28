# ADR 0007 — Replanning after a known no-effect promotion

Status: ACCEPTED | Date: 2026-11-28 | Human approver: OpsGuardian operator

ARCHITECTURE §6 says “No more candidates after a failed promotion in P0.” CONTRACTS §1 allows PROMOTING → INVESTIGATING after promotion is confirmed to have had no effect, the candidate was discarded, budget remains and STOP is inactive. CONTRACTS §10.2 allows replanning in that case. Neither text says whether replanning may include preparing another candidate. This changes whether A01a's state graph and later controller/policy and broker gates may admit a second candidate after that transition.

Proposed interpretation for approval: keep the existing PROMOTING → INVESTIGATING edge with its preconditions and preserve the architecture's candidate cutoff. Investigation can support safe terminalization or an otherwise authorized non-candidate path. No later candidate creation in the same incident after a failed promotion, including confirmed no effect. The transition predicates and later admission gates would need an explicit trusted fact for prior failed promotion.

Alternative: limit the architecture's candidate cutoff to failed promotion with an applied or unknown effect. Allow another candidate after a confirmed no-effect promotion only following successful discard, with remaining budget, no STOP and all normal admission checks. This permits another scoped recovery attempt and changes the literal architecture cutoff.

Synchronize ARCHITECTURE and CONTRACTS, and update MODULES and ACCEPTANCE for the affected proofs. No wire field or migration is proposed here. If the cutoff needs a trusted fact, later persistence must be able to derive it from the durable action journal. No permission change is effective before approval. Before implementation, reject or revise this proposal to roll it back.

Required regressions: allow the guarded return to investigation after confirmed no effect; deny that return for unknown effect, failed discard, exhausted budget or STOP; test the chosen second-candidate rule at the pure transition boundary and in later controller and broker admission. Keep the applied-effect rollback and unknown-effect fence cases.

## Operator approval

The operator selected the guarded retry alternative. The normative annex records all required guards. The blanket prohibition was rejected.
