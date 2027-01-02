//! Read-only presentation of existing Incus audit and operation findings.
//!
//! The inputs are independent observations, not a coherent view of one
//! instance. There is no lifecycle verdict or mutation interface.

use super::audit::{Field, Issue, Report as Audit};
use super::inspection::{LifecycleBlocker, OperationObservation, OperationState};

/// Availability of one observation, independently of what it reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Evidence<T> {
    /// The caller did not request this observation.
    NotCollected,
    /// The caller tried to collect it but did not obtain a usable result.
    Unavailable,
    /// The supplied finding, which can itself describe an unknown state.
    Reported(T),
}

impl<T> Evidence<T> {
    fn map<U>(self, project: impl FnOnce(T) -> U) -> Evidence<U> {
        match self {
            Self::NotCollected => Evidence::NotCollected,
            Self::Unavailable => Evidence::Unavailable,
            Self::Reported(value) => Evidence::Reported(project(value)),
        }
    }
}

/// Fixed field categories from a supplied audit; no reported values are copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditFindings<'a> {
    /// Fields reported to match the plan or strict audit profile.
    pub matched: &'a [Field],
    /// Mismatch and unsupported-shape categories; empty does not imply safety.
    pub issues: &'a [Issue],
}

/// Prerequisites this report does not establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unresolved {
    /// No verified binding between inputs, target instance/project, and observation times.
    ObservationBinding,
    /// Effective profiles and project policy are not verified.
    ProfilesAndProjectPolicy,
    /// Image provenance and architecture are not verified.
    ImageProvenanceAndArchitecture,
    /// Application identity and health are not verified.
    ApplicationIdentityAndHealth,
    /// Host identity, kernel isolation and network reachability are not verified.
    HostIsolationAndReachability,
    /// A lifecycle prerequisite remains unmet by this evidence.
    Lifecycle(LifecycleBlocker),
}

const UNRESOLVED: &[Unresolved] = &[
    Unresolved::ObservationBinding,
    Unresolved::ProfilesAndProjectPolicy,
    Unresolved::ImageProvenanceAndArchitecture,
    Unresolved::ApplicationIdentityAndHealth,
    Unresolved::HostIsolationAndReachability,
    Unresolved::Lifecycle(LifecycleBlocker::QuiescenceNotEstablished),
    Unresolved::Lifecycle(LifecycleBlocker::AtomicStatePreconditionNotEstablished),
    Unresolved::Lifecycle(LifecycleBlocker::EffectiveIsolationNotEstablished),
];

/// Independent informational findings, never lifecycle authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report<'a> {
    audit: Evidence<AuditFindings<'a>>,
    operation: Evidence<OperationState>,
}

impl<'a> Report<'a> {
    /// Returns the audit findings without copying any configuration values.
    #[must_use]
    pub const fn audit(&self) -> Evidence<AuditFindings<'a>> {
        self.audit
    }

    /// Returns the reported operation status, not the instance's current state.
    #[must_use]
    pub const fn operation(&self) -> Evidence<OperationState> {
        self.operation
    }

    /// Returns the unconditional unresolved prerequisites in display order.
    #[must_use]
    pub const fn unresolved(&self) -> &'static [Unresolved] {
        UNRESOLVED
    }
}

/// Presents the supplied findings without contacting Incus or correlating them.
///
/// A matching audit and successful operation do not show that the same instance,
/// project or instant was observed. The unresolved list is fixed even when
/// given caller-constructed observations. Transport errors, raw daemon
/// metadata, and identifiers are not part of the report.
///
/// ```
/// use torii_apps::incus::report::{Evidence, summarize};
///
/// let report = summarize(Evidence::NotCollected, Evidence::Unavailable);
/// assert_eq!(report.audit(), Evidence::NotCollected);
/// assert_eq!(report.operation(), Evidence::Unavailable);
/// assert!(!report.unresolved().is_empty());
/// ```
#[must_use]
pub fn summarize<'a>(
    audit: Evidence<&'a Audit>,
    operation: Evidence<&OperationObservation>,
) -> Report<'a> {
    Report {
        audit: audit.map(|audit| AuditFindings {
            matched: &audit.matched,
            issues: &audit.issues,
        }),
        operation: operation.map(|operation| operation.state),
    }
}
