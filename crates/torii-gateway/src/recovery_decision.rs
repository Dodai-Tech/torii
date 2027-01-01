//! Offline firewall recovery advice over persisted evidence; no I/O, no executor.
//!
//! The caller supplies a validated pending [`Journal`], the attempt bound to its
//! persisted uncertain-submission evidence, the [`Classification`] obtained from
//! that same journal and attempt, and optionally an independently recorded
//! restoration outcome. The result separates what the evidence **shows** from a
//! suggested **step**. Neither is authority: this module does not restore,
//! confirm, quarantine storage, or run nftables, and a caller that acts on a step
//! must still hold exclusion, stop in-flight work, and verify the result itself.

use crate::recovery::Journal;
use crate::transaction::Revision;
use crate::uncertain::{Attempt, Classification};

/// An independently recorded restore attempt for one candidate revision.
///
/// The attempt identifier is the coordinator's retry counter for this
/// candidate, not the evidence epoch/sequence. All fields are caller claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restoration {
    /// Candidate revision the restore was undoing.
    pub candidate: Revision,
    /// Restore attempt allocated by the coordinator; zero is invalid.
    pub attempt: u64,
    /// Whether the caller verified that the baseline was actually restored.
    pub verified: bool,
}

/// What the supplied evidence shows. No variant is permission to mutate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// The listing, correlation or quiescence is missing, partial, stale or
    /// otherwise unusable; the current owned policy is not established.
    Unknown,
    /// The complete owned policy exactly matched the recorded baseline bytes.
    Baseline,
    /// The complete owned policy exactly matched the recorded candidate bytes.
    Candidate,
    /// A recorded restore of this candidate was verified, and the complete
    /// owned policy still matched the recorded baseline bytes.
    Restored {
        /// Coordinator restore attempt that was verified.
        attempt: u64,
    },
}

/// A suggested next step. It is neither authorization nor an executed action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Keep forwarding policy and the pending record unchanged and keep the
    /// management path blocked until the ambiguity is resolved independently.
    Quarantine,
    /// No restoration is recommended now. The pending journal is still
    /// unresolved and needs its own independently verified resolution.
    RetainBaseline,
    /// Prepare a restoration of the journal's recorded baseline revision.
    ///
    /// The caller must still stop and quiesce in-flight work, allocate the
    /// restore attempt, apply and verify, then record the outcome.
    PrepareRestore {
        /// Baseline revision recorded in the validated journal.
        target: Revision,
        /// Candidate revision whose mutation is being undone.
        candidate: Revision,
    },
}

/// Evidence-derived finding and the step it suggests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advice {
    /// What the evidence shows; never authority to change the host.
    pub finding: Finding,
    /// Suggested next step; never executed here.
    pub step: Step,
}

const QUARANTINE: Advice = Advice {
    finding: Finding::Unknown,
    step: Step::Quarantine,
};

/// Advise on one pending firewall apply from persisted evidence and its
/// classification.
///
/// `journal` must be the trusted pending record, `attempt` the current
/// epoch/sequence bound to the persisted evidence, and `classification` the
/// result of classifying a fresh complete observation of that same journal and
/// attempt. Evidence that is missing, partial, stale, cross-operation or not
/// quiescent arrives here as [`Classification::Quarantine`] and is always
/// quarantined. A [`Restoration`] is only usable when verified, for this
/// journal's candidate and with a nonzero attempt; anything else is ambiguous.
///
/// Even a baseline, candidate or restored match is a finding: a candidate match
/// must still be undone under separately established exclusion, and a baseline
/// or restored match does not resolve the pending journal, prove durability of
/// an earlier write, or authorize reuse.
#[must_use]
pub fn recommend(
    journal: &Journal,
    attempt: Attempt,
    classification: Classification,
    restoration: Option<Restoration>,
) -> Advice {
    if attempt.epoch == 0 || attempt.sequence == 0 {
        return QUARANTINE;
    }
    let candidate = journal.candidate_revision();
    let target = journal.last_good_revision();
    let restored = match restoration {
        None => None,
        Some(record) => {
            if !record.verified || record.attempt == 0 || record.candidate != candidate {
                return QUARANTINE;
            }
            Some(record.attempt)
        }
    };
    let finding = match (classification, restored) {
        (Classification::BaselineObserved, Some(attempt)) => Finding::Restored { attempt },
        (Classification::BaselineObserved, None) => Finding::Baseline,
        (Classification::CandidateObserved, _) => Finding::Candidate,
        (Classification::Quarantine, _) => Finding::Unknown,
    };
    match finding {
        Finding::Unknown => QUARANTINE,
        Finding::Baseline | Finding::Restored { .. } => Advice {
            finding,
            step: Step::RetainBaseline,
        },
        Finding::Candidate => Advice {
            finding,
            step: Step::PrepareRestore { target, candidate },
        },
    }
}
