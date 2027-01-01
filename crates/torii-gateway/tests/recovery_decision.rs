//! Offline firewall recovery advice regressions; no I/O or host mutation.

use std::io;

use torii_gateway::recovery::Journal;
use torii_gateway::recovery_decision::{Advice, Finding, Restoration, Step, recommend};
use torii_gateway::uncertain::{
    Attempt, Classification, OwnedPolicy, Quiescence, UncertainSubmission,
};

const CONFIG: &str = include_str!("../../torii-config/assets/gateway.toml");
const ATTEMPT: Attempt = Attempt {
    epoch: 5,
    sequence: 7,
};
const QUARANTINED: Advice = Advice {
    finding: Finding::Unknown,
    step: Step::Quarantine,
};

fn evidence(value: &str) -> io::Result<OwnedPolicy> {
    OwnedPolicy::new(value.as_bytes().to_vec())
}

/// Classify one complete listing of the fixture's owned policy.
fn classify(
    journal: &Journal,
    baseline: &OwnedPolicy,
    candidate: &OwnedPolicy,
    observed: Option<&OwnedPolicy>,
) -> io::Result<Classification> {
    let record = UncertainSubmission::new(journal, ATTEMPT, baseline.clone(), candidate.clone())?;
    Ok(record.classify(Some(journal), ATTEMPT, Quiescence::Established, observed))
}

#[test]
fn unknown_partial_stale_and_uncorrelated_evidence_quarantines() -> io::Result<()> {
    let journal = Journal::prepare(10, 11, CONFIG.into())?;
    let baseline = evidence("table input baseline\ntable forward baseline\n")?;
    let candidate = evidence("table input candidate\ntable forward candidate\n")?;
    let partial = evidence("table input candidate\n")?;
    let record = UncertainSubmission::new(&journal, ATTEMPT, baseline.clone(), candidate.clone())?;

    // Unestablished quiescence, a partial listing, no listing, an earlier
    // attempt and an earlier journal all arrive as Quarantine and stay blocked.
    let unquiescent = record.classify(
        Some(&journal),
        ATTEMPT,
        Quiescence::Unknown,
        Some(&baseline),
    );
    let stale = record.classify(
        Some(&journal),
        Attempt {
            epoch: 4,
            sequence: 7,
        },
        Quiescence::Established,
        Some(&baseline),
    );
    let moved = record.classify(Some(&journal), ATTEMPT, Quiescence::Established, None);
    for classification in [
        unquiescent,
        stale,
        moved,
        classify(&journal, &baseline, &candidate, Some(&partial))?,
    ] {
        assert_eq!(
            recommend(&journal, ATTEMPT, classification, None),
            QUARANTINED
        );
    }

    // A zero attempt can never correlate the persisted evidence.
    for attempt in [
        Attempt {
            epoch: 0,
            sequence: 7,
        },
        Attempt {
            epoch: 5,
            sequence: 0,
        },
    ] {
        assert_eq!(
            recommend(&journal, attempt, Classification::BaselineObserved, None),
            QUARANTINED
        );
    }
    Ok(())
}

#[test]
fn exact_baseline_and_candidate_findings_are_distinguished() -> io::Result<()> {
    let journal = Journal::prepare(10, 11, CONFIG.into())?;
    let baseline = evidence("table input baseline\ntable forward baseline\n")?;
    let candidate = evidence("table input candidate\ntable forward candidate\n")?;

    let observed_baseline = classify(&journal, &baseline, &candidate, Some(&baseline))?;
    assert_eq!(observed_baseline, Classification::BaselineObserved);
    assert_eq!(
        recommend(&journal, ATTEMPT, observed_baseline, None),
        Advice {
            finding: Finding::Baseline,
            step: Step::RetainBaseline,
        }
    );

    // The candidate names the journal's own revisions; the recommendation
    // supplies no revision of its own and authorizes nothing.
    let observed_candidate = classify(&journal, &baseline, &candidate, Some(&candidate))?;
    assert_eq!(observed_candidate, Classification::CandidateObserved);
    assert_eq!(
        recommend(&journal, ATTEMPT, observed_candidate, None),
        Advice {
            finding: Finding::Candidate,
            step: Step::PrepareRestore {
                target: journal.last_good_revision(),
                candidate: journal.candidate_revision(),
            },
        }
    );
    Ok(())
}

#[test]
fn restoration_must_be_verified_and_bound_to_this_candidate() -> io::Result<()> {
    let journal = Journal::prepare(10, 11, CONFIG.into())?;
    for record in [
        Restoration {
            candidate: 11,
            attempt: 3,
            verified: false,
        },
        Restoration {
            candidate: 11,
            attempt: 0,
            verified: true,
        },
        Restoration {
            candidate: 12,
            attempt: 3,
            verified: true,
        },
    ] {
        assert_eq!(
            recommend(
                &journal,
                ATTEMPT,
                Classification::BaselineObserved,
                Some(record)
            ),
            QUARANTINED
        );
    }
    Ok(())
}

#[test]
fn verified_restoration_is_a_finding_and_new_candidate_work_recommends_restore() -> io::Result<()> {
    let journal = Journal::prepare(10, 11, CONFIG.into())?;
    let restored = Restoration {
        candidate: 11,
        attempt: 3,
        verified: true,
    };
    assert_eq!(
        recommend(
            &journal,
            ATTEMPT,
            Classification::BaselineObserved,
            Some(restored)
        ),
        Advice {
            finding: Finding::Restored { attempt: 3 },
            step: Step::RetainBaseline,
        }
    );
    // A candidate listing after a verified restore means the host was mutated
    // again; the suggestion is another guarded restoration, not confirmation.
    assert_eq!(
        recommend(
            &journal,
            ATTEMPT,
            Classification::CandidateObserved,
            Some(restored)
        ),
        Advice {
            finding: Finding::Candidate,
            step: Step::PrepareRestore {
                target: 10,
                candidate: 11,
            },
        }
    );
    // An unknown current listing is never rescued by a past restoration.
    assert_eq!(
        recommend(
            &journal,
            ATTEMPT,
            Classification::Quarantine,
            Some(restored)
        ),
        QUARANTINED
    );
    Ok(())
}
