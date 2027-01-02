//! Deterministic tests for the informational Incus report; no socket is used.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use torii_apps::incus::audit::{Field, Issue, Report as Audit};
use torii_apps::incus::inspection::{
    EffectiveAssessment, LifecycleBlocker, OperationObservation, OperationState,
};
use torii_apps::incus::report::{AuditFindings, Evidence, Unresolved, summarize};

fn audit(matched: Vec<Field>, issues: Vec<Issue>) -> Audit {
    Audit {
        matched,
        issues,
        effective_isolation: EffectiveAssessment::Unsupported,
        // The report must keep its prerequisites even with fabricated inputs.
        unresolved: &[],
    }
}

fn operation(state: OperationState) -> OperationObservation {
    OperationObservation {
        state,
        // The fixed facts cannot be cleared by a caller-constructed observation.
        blockers: [LifecycleBlocker::QuiescenceNotEstablished; 3],
    }
}

#[test]
fn a_clean_audit_and_reported_success_do_not_clear_prerequisites() {
    let audit = audit(
        vec![
            Field::Instance,
            Field::State,
            Field::Privileged,
            Field::Nesting,
            Field::Cpu,
            Field::Memory,
            Field::RootType,
            Field::RootPath,
            Field::RootPool,
            Field::RootSize,
            Field::NetworkType,
            Field::NetworkName,
        ],
        vec![],
    );
    let report = summarize(
        Evidence::Reported(&audit),
        Evidence::Reported(&operation(OperationState::Succeeded)),
    );
    assert_eq!(
        report.audit(),
        Evidence::Reported(AuditFindings {
            matched: &audit.matched,
            issues: &[],
        }),
    );
    assert_eq!(
        report.operation(),
        Evidence::Reported(OperationState::Succeeded),
    );
    assert_eq!(
        report.unresolved(),
        [
            Unresolved::ObservationBinding,
            Unresolved::ProfilesAndProjectPolicy,
            Unresolved::ImageProvenanceAndArchitecture,
            Unresolved::ApplicationIdentityAndHealth,
            Unresolved::HostIsolationAndReachability,
            Unresolved::Lifecycle(LifecycleBlocker::QuiescenceNotEstablished),
            Unresolved::Lifecycle(LifecycleBlocker::AtomicStatePreconditionNotEstablished),
            Unresolved::Lifecycle(LifecycleBlocker::EffectiveIsolationNotEstablished),
        ],
    );
}

#[test]
fn missing_unavailable_and_reported_unknown_are_not_conflated() {
    let uncollected = summarize(Evidence::Unavailable, Evidence::NotCollected);
    assert_eq!(uncollected.audit(), Evidence::Unavailable);
    assert_eq!(uncollected.operation(), Evidence::NotCollected);

    let unavailable = summarize(Evidence::NotCollected, Evidence::Unavailable);
    assert_eq!(unavailable.audit(), Evidence::NotCollected);
    assert_eq!(unavailable.operation(), Evidence::Unavailable);

    let unknown = summarize(
        Evidence::NotCollected,
        Evidence::Reported(&operation(OperationState::Unknown)),
    );
    assert_eq!(
        unknown.operation(),
        Evidence::Reported(OperationState::Unknown)
    );
    assert_eq!(unknown.unresolved(), unavailable.unresolved());
    assert_eq!(unknown.unresolved(), uncollected.unresolved());
}

#[test]
fn audit_issues_remain_visible_independently_of_operation_status() {
    let audit = audit(
        vec![Field::State],
        vec![
            Issue::MissingOrMismatch(Field::Instance),
            Issue::UnknownDevice,
        ],
    );
    for state in [
        OperationState::InProgress,
        OperationState::Succeeded,
        OperationState::Failed,
        OperationState::Cancelled,
        OperationState::Unknown,
    ] {
        let report = summarize(
            Evidence::Reported(&audit),
            Evidence::Reported(&operation(state)),
        );
        assert_eq!(report.operation(), Evidence::Reported(state));
        assert_eq!(
            report.audit(),
            Evidence::Reported(AuditFindings {
                matched: &[Field::State],
                issues: &[
                    Issue::MissingOrMismatch(Field::Instance),
                    Issue::UnknownDevice,
                ],
            }),
        );
    }
}
