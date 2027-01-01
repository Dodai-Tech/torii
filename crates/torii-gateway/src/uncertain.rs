//! Offline classification of an uncertain submission; this performs no I/O.
//!
//! Evidence and quiescence are supplied by the caller, not established here.
//! No result authorizes applying, confirming, or exposing a management service.

use std::io;

use crate::recovery::Journal;

/// Maximum size of one complete owned-policy observation, in bytes.
pub const MAX_EVIDENCE_BYTES: usize = 256 * 1024;

/// A complete, consistently encoded listing of all policy owned by one executor.
///
/// The trusted caller defines and checks the scope and stable encoding. Partial
/// listings, omitted tables, unrelated namespaces, and hashes alone are not proof
/// of the complete owned policy. This type only bounds bytes; it cannot attest
/// their origin, freshness, completeness, namespace, or canonical form.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedPolicy(Vec<u8>);

impl std::fmt::Debug for OwnedPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedPolicy")
            .field("bytes", &self.0.len())
            .finish()
    }
}

impl OwnedPolicy {
    /// Retain bounded non-empty evidence supplied by the caller.
    ///
    /// # Errors
    /// Rejects empty and oversized evidence.
    pub fn new(bytes: Vec<u8>) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_EVIDENCE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid owned-policy evidence size",
            ));
        }
        Ok(Self(bytes))
    }
}

/// Identity of one apply attempt, unique within a trusted operation epoch.
///
/// The owner must make epochs unique across process restarts and discard stale
/// callbacks. The values are correlation only, not a fencing token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    /// Caller-established unique process/operation epoch, never zero.
    pub epoch: u64,
    /// Caller-established attempt identifier within that epoch, never zero.
    pub sequence: u64,
}

/// Independently established status of all operations affecting this scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quiescence {
    /// Quiescence has not been independently established, or is uncertain.
    Unknown,
    /// The caller established quiescence while retaining exclusive ownership.
    Established,
}

/// What an observation shows; no variant itself authorizes mutation or service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    /// Evidence is missing, stale, partial, unexpected, or quiescence is unknown.
    Quarantine,
    /// The complete observed owned policy exactly matched the recorded baseline.
    BaselineObserved,
    /// The complete observed owned policy exactly matched the candidate; the
    /// caller still needs a separately guarded, verified baseline restoration.
    CandidateObserved,
}

/// Bounded, in-memory evidence for one uncertain submission.
///
/// This is not a durable operation record, a policy snapshot store, a lock, or
/// a substitute for the coordinator journal. The caller must persist suitable
/// evidence before submission and validate journal/snapshot provenance itself.
pub struct UncertainSubmission {
    attempt: Attempt,
    journal: Journal,
    baseline: OwnedPolicy,
    candidate: OwnedPolicy,
}

impl std::fmt::Debug for UncertainSubmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UncertainSubmission")
            .field("attempt", &self.attempt)
            .field("baseline_revision", &self.journal.last_good_revision())
            .field("candidate_revision", &self.journal.candidate_revision())
            .finish_non_exhaustive()
    }
}

impl UncertainSubmission {
    /// Bind one attempt and its exact expected policy evidence to a validated
    /// pending journal. Baseline and candidate must be distinct.
    ///
    /// # Errors
    /// Rejects a zero attempt component or identical policy evidence.
    pub fn new(
        journal: &Journal,
        attempt: Attempt,
        baseline: OwnedPolicy,
        candidate: OwnedPolicy,
    ) -> io::Result<Self> {
        if attempt.epoch == 0 || attempt.sequence == 0 || baseline == candidate {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid attempt or ambiguous policy evidence",
            ));
        }
        Ok(Self {
            attempt,
            journal: journal.clone(),
            baseline,
            candidate,
        })
    }

    /// Classify a fresh complete observation made only after quiescence.
    ///
    /// `journal` must be the same trusted pending record, `attempt` the same
    /// current epoch/sequence, and `observed` a fresh complete owned-policy
    /// listing under retained exclusion. Missing/unknown inputs quarantine.
    /// Elapsed time, process exit, an advisory lock, or a successful write alone
    /// do not establish quiescence. Even a match is merely a classification:
    /// independently restore/verify the pending journal's baseline before reuse.
    #[must_use]
    pub fn classify(
        &self,
        journal: Option<&Journal>,
        attempt: Attempt,
        quiescence: Quiescence,
        observed: Option<&OwnedPolicy>,
    ) -> Classification {
        let Some(journal) = journal else {
            return Classification::Quarantine;
        };
        let Some(observed) = observed else {
            return Classification::Quarantine;
        };
        if quiescence != Quiescence::Established
            || attempt != self.attempt
            || journal != &self.journal
        {
            return Classification::Quarantine;
        }
        if observed == &self.baseline {
            Classification::BaselineObserved
        } else if observed == &self.candidate {
            Classification::CandidateObserved
        } else {
            Classification::Quarantine
        }
    }
}

#[cfg(unix)]
pub mod persistence;
