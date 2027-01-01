# Firewall recovery decisions: findings are not authority

`torii_gateway::recovery_decision` is a **pure, offline** decision over an unresolved firewall apply. It takes the validated pending [`Journal`](../crates/torii-gateway/src/recovery.rs), the `(epoch, sequence)` attempt bound to the persisted uncertain-submission evidence, the `Classification` produced by [`uncertain::UncertainSubmission::classify`](uncertain-submission.md) for that same journal and attempt, and optionally one independently recorded restoration outcome. It returns an `Advice`: a **finding** about what the evidence shows, and a **step** it suggests. It performs no I/O, applies no nftables, writes no journal, and allocates no restore attempt.

## Decision table

| Classification | Verified restoration for this candidate | Finding | Step |
| --- | --- | --- | --- |
| `Quarantine` (missing, partial, stale, unquiescent, cross-operation) | any | `Unknown` | `Quarantine` |
| `BaselineObserved` | none | `Baseline` | `RetainBaseline` |
| `BaselineObserved` | exact candidate, nonzero attempt | `Restored { attempt }` | `RetainBaseline` |
| `CandidateObserved` | none or verified | `Candidate` | `PrepareRestore { target, candidate }` |

`target` and `candidate` are copied from the validated journal, not from the observation, so a recommendation cannot invent a revision. A restoration record is usable only when the caller marked it verified, its candidate equals the journal's candidate revision, and its attempt is nonzero; an unverified, mismatched or zero-attempt record quarantines even when the listing matched the baseline. A zero epoch or zero sequence quarantines unconditionally.

## Why findings stay separate from authority

- **A baseline match does not resolve the record.** The journal is still pending; concluding recovery, clearing or replacing that record is a separate, independently verified operation this module does not model.
- **A candidate match is not a rollback.** `PrepareRestore` is a suggestion to restore the recorded baseline under exclusion the caller must already hold, with the caller's own attempt allocation, apply and verification. It is not the `transaction::Action::Restore` instruction and carries no attempt number.
- **A restored finding is not proof of durability.** `Restored { attempt }` only restates that the caller verified a restoration of this candidate and that the current listing still matches the baseline bytes. It does not show an earlier write was durable, that the restoration was atomic, or that the host survived a crash afterwards.
- **Classification stays the caller's.** Quiescence, listing completeness, encoding, provenance, freshness and journal identity are established outside this crate. Any such failure must arrive as `Classification::Quarantine`; passing a fabricated `BaselineObserved` bypasses the classifier entirely, which is why the module is not wired into recovery.

The coordinator remains authoritative for phases and actions: it still restores on load and marks the attempt restored without this model, and no production executor or watchdog exists. See [transactions](transactions.md) and [policy update](policy-update.md).

## Verification

`cargo test --locked -p torii-gateway --test recovery_decision` builds real `UncertainSubmission` values from the fixture config and checks: unknown quiescence, partial and missing observations, a stale attempt and a moved journal all quarantine; exact baseline and candidate observations produce distinct findings with the journal's own revisions; unverified, mismatched and zero-attempt restoration records quarantine; and a verified restoration yields `Restored { attempt }` only while the listing matches the baseline, with a later candidate observation recommending another guarded restoration. Mutation-checked by hand: dropping the verified check, mapping `Quarantine` to a baseline finding, and removing the zero-attempt guard each failed a test.

These are deterministic in-memory tests on macOS. No live nftables listing, kernel state, process death, coordinator wiring, filesystem record, power loss or hosted run was exercised.
