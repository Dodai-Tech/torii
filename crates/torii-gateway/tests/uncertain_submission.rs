//! Offline uncertain-submission evidence regressions.

use std::io;

use torii_gateway::recovery::Journal;
use torii_gateway::uncertain::{
    Attempt, Classification, MAX_EVIDENCE_BYTES, OwnedPolicy, Quiescence, UncertainSubmission,
};

const CONFIG: &str = include_str!("../../torii-config/assets/gateway.toml");
const ATTEMPT: Attempt = Attempt {
    epoch: 5,
    sequence: 7,
};

fn evidence(value: &str) -> io::Result<OwnedPolicy> {
    OwnedPolicy::new(value.as_bytes().to_vec())
}

#[test]
fn crash_windows_require_fresh_complete_evidence_and_quiescence() -> io::Result<()> {
    let journal = Journal::prepare(10, 11, CONFIG.into())?;
    let baseline = evidence("table input baseline\ntable forward baseline\n")?;
    let candidate = evidence("table input candidate\ntable forward candidate\n")?;
    let partial = evidence("table input candidate\n")?;
    let record = UncertainSubmission::new(&journal, ATTEMPT, baseline.clone(), candidate.clone())?;

    // Crash before apply, after apply, or after a partial effect: without an
    // independent quiescence proof none of these observations can be used.
    for observed in [&baseline, &candidate, &partial] {
        assert_eq!(
            record.classify(Some(&journal), ATTEMPT, Quiescence::Unknown, Some(observed)),
            Classification::Quarantine
        );
    }
    assert_eq!(
        record.classify(
            Some(&journal),
            ATTEMPT,
            Quiescence::Established,
            Some(&baseline)
        ),
        Classification::BaselineObserved
    );
    assert_eq!(
        record.classify(
            Some(&journal),
            ATTEMPT,
            Quiescence::Established,
            Some(&candidate)
        ),
        Classification::CandidateObserved
    );
    assert_eq!(
        record.classify(
            Some(&journal),
            ATTEMPT,
            Quiescence::Established,
            Some(&partial)
        ),
        Classification::Quarantine
    );
    assert_eq!(
        record.classify(Some(&journal), ATTEMPT, Quiescence::Established, None),
        Classification::Quarantine
    );
    assert_eq!(
        record.classify(None, ATTEMPT, Quiescence::Established, Some(&baseline)),
        Classification::Quarantine
    );
    Ok(())
}

#[test]
fn stale_epoch_sequence_revision_and_changed_config_fail_closed() -> io::Result<()> {
    let journal = Journal::prepare(10, 11, CONFIG.into())?;
    let baseline = evidence("baseline")?;
    let record =
        UncertainSubmission::new(&journal, ATTEMPT, baseline.clone(), evidence("candidate")?)?;
    for attempt in [
        Attempt {
            epoch: 4,
            sequence: 7,
        },
        Attempt {
            epoch: 5,
            sequence: 6,
        },
    ] {
        assert_eq!(
            record.classify(
                Some(&journal),
                attempt,
                Quiescence::Established,
                Some(&baseline)
            ),
            Classification::Quarantine
        );
    }
    let different_revision = Journal::prepare(10, 12, CONFIG.into())?;
    let different_config = Journal::prepare(10, 11, format!("{CONFIG}\n# changed"))?;
    for other in [&different_revision, &different_config] {
        assert_eq!(
            record.classify(
                Some(other),
                ATTEMPT,
                Quiescence::Established,
                Some(&baseline)
            ),
            Classification::Quarantine
        );
    }
    Ok(())
}

#[test]
fn bounds_and_ambiguous_evidence_are_rejected() -> io::Result<()> {
    let journal = Journal::prepare(10, 11, CONFIG.into())?;
    assert!(OwnedPolicy::new(vec![]).is_err());
    assert!(OwnedPolicy::new(vec![b'x'; MAX_EVIDENCE_BYTES + 1]).is_err());
    assert!(OwnedPolicy::new(vec![b'x'; MAX_EVIDENCE_BYTES]).is_ok());
    let policy = evidence("same")?;
    assert!(UncertainSubmission::new(&journal, ATTEMPT, policy.clone(), policy.clone()).is_err());
    assert!(
        UncertainSubmission::new(
            &journal,
            Attempt {
                epoch: 0,
                sequence: 1
            },
            policy.clone(),
            evidence("other")?
        )
        .is_err()
    );
    assert!(
        UncertainSubmission::new(
            &journal,
            Attempt {
                epoch: 1,
                sequence: 0
            },
            policy,
            evidence("other")?
        )
        .is_err()
    );
    Ok(())
}
