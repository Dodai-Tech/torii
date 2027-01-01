#![cfg(unix)]
//! Offline bundle fixtures and attempt evidence across observer process restarts.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use torii_gateway::recovery::Journal;
use torii_gateway::uncertain::{
    Attempt, Classification, OwnedPolicy, Quiescence, UncertainSubmission, persistence::AttemptFile,
};
use torii_linux::{input_policy::InputPolicy, policy_bundle, policy_evidence, policy_update};

const CONFIG: &str = include_str!("../../../examples/gateway.toml");
const ATTEMPT: Attempt = Attempt {
    epoch: 9,
    sequence: 3,
};
// Synthetic listings, not output captured from nft. All three are needed.
const BASELINE: [&str; 3] = [
    "table ip torii_gateway {\n chain forward { counter }\n}\n",
    "table ip torii_input {\n chain input { counter }\n}\n",
    "table ip6 torii_ipv6_block {\n chain input { drop }\n}\n",
];
const CANDIDATE: [&str; 3] = [
    "table ip torii_gateway {\n chain forward { drop }\n}\n",
    "table ip torii_input {\n chain input { drop }\n}\n",
    "table ip6 torii_ipv6_block {\n chain input { drop }\n}\n",
];
static NEXT: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "torii-bundle-attempt-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const BINDING: policy_evidence::Binding = policy_evidence::Binding {
    baseline_revision: 10,
    candidate_revision: 11,
    epoch: ATTEMPT.epoch,
    sequence: ATTEMPT.sequence,
};
fn tables<'a>(listings: &'a [&str; 3]) -> [policy_evidence::Table<'a>; 3] {
    [
        policy_evidence::Table {
            family: "ip",
            name: "torii_gateway",
            listing: listings[0],
        },
        policy_evidence::Table {
            family: "ip",
            name: "torii_input",
            listing: listings[1],
        },
        policy_evidence::Table {
            family: "ip6",
            name: "torii_ipv6_block",
            listing: listings[2],
        },
    ]
}
fn evidence(listings: &[&str; 3]) -> io::Result<OwnedPolicy> {
    OwnedPolicy::new(policy_evidence::encode(&tables(listings)).map_err(io::Error::other)?)
}
fn snapshot<'a>(tables: &'a [&str; 3]) -> policy_update::Snapshot<'a> {
    policy_update::Snapshot {
        gateway: Some(tables[0]),
        input: Some(tables[1]),
        ipv6_block: Some(tables[2]),
    }
}
fn journal() -> io::Result<Journal> {
    Journal::prepare(10, 11, CONFIG.into())
}
fn bundle(candidate: bool) -> Result<policy_bundle::Bundle, Box<dyn std::error::Error>> {
    let text = if candidate {
        CONFIG.replace("192.168.10.1", "192.168.11.1")
    } else {
        CONFIG.to_owned()
    };
    let config = torii::parse_config(&text)?;
    Ok(policy_bundle::plan(
        &config,
        &policy_bundle::Options {
            forwarding: policy_bundle::Forwarding::Standalone,
            ipv6: policy_bundle::Ipv6::Block,
            input: InputPolicy {
                wan_dhcp_client: true,
                ..InputPolicy::default()
            },
        },
    )?)
}

// Invoked as a separate test process; an ordinary test-runner invocation is a no-op.
#[test]
fn bundle_observer_helper() -> Result<(), Box<dyn std::error::Error>> {
    let Some(dir) = std::env::var_os("TORII_BUNDLE_ATTEMPT_TEST_DIR") else {
        return Ok(());
    };
    let stored = AttemptFile::reopen(&PathBuf::from(dir))?;
    let current = journal()?; // Fixture's independently supplied current journal.
    let baseline = evidence(&BASELINE)?;
    let candidate = evidence(&CANDIDATE)?;
    let partial = OwnedPolicy::new(b"table ip torii_gateway { }".to_vec())?;
    for observation in [&baseline, &candidate, &partial] {
        assert_eq!(
            stored.evidence().classify(
                Some(&current),
                ATTEMPT,
                Quiescence::Unknown,
                Some(observation)
            ),
            Classification::Quarantine
        );
    }
    // Established is supplied by the test. Process exit and this file lock do
    // not establish quiescence, observation freshness, or policy ownership.
    for (observation, expected) in [
        (&baseline, Classification::BaselineObserved),
        (&candidate, Classification::CandidateObserved),
        (&partial, Classification::Quarantine),
    ] {
        assert_eq!(
            stored.evidence().classify(
                Some(&current),
                ATTEMPT,
                Quiescence::Established,
                Some(observation)
            ),
            expected
        );
    }
    assert_eq!(
        stored.evidence().classify(
            Some(&current),
            Attempt {
                epoch: 8,
                sequence: 3
            },
            Quiescence::Established,
            Some(&candidate)
        ),
        Classification::Quarantine
    );
    assert_eq!(
        stored
            .evidence()
            .classify(Some(&current), ATTEMPT, Quiescence::Established, None),
        Classification::Quarantine
    );
    // The classification does not itself authorize this separate offline preview.
    let baseline_target = bundle(false)?;
    let candidate_target = bundle(true)?;
    assert_ne!(baseline_target.batch(), candidate_target.batch());
    assert!(
        policy_update::plan(
            &candidate_target,
            &snapshot(&BASELINE),
            &snapshot(&BASELINE)
        )
        .is_ok()
    );
    assert!(
        policy_update::plan(
            &baseline_target,
            &snapshot(&CANDIDATE),
            &snapshot(&CANDIDATE)
        )
        .is_ok()
    );
    assert!(
        policy_update::plan(
            &baseline_target,
            &snapshot(&BASELINE),
            &snapshot(&CANDIDATE)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn acknowledged_bundle_attempt_survives_two_observer_restarts()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TestDir::new()?;
    // The test supplies trusted operation and revision labels; framing validates
    // table membership but does not attest those labels or establish quiescence.
    let baseline_tables = tables(&BASELINE);
    let candidate_tables = tables(&CANDIDATE);
    let bound = policy_evidence::bind(
        BINDING,
        policy_evidence::Snapshot {
            binding: BINDING,
            revision: 10,
            tables: &baseline_tables,
        },
        policy_evidence::Snapshot {
            binding: BINDING,
            revision: 11,
            tables: &candidate_tables,
        },
    )
    .map_err(io::Error::other)?;
    let record = UncertainSubmission::new(
        &journal()?,
        ATTEMPT,
        OwnedPolicy::new(bound.baseline(BINDING).ok_or("baseline binding")?.to_vec())?,
        OwnedPolicy::new(
            bound
                .candidate(BINDING)
                .ok_or("candidate binding")?
                .to_vec(),
        )?,
    )?;
    let stored = AttemptFile::create(&dir.0, record)?;
    drop(stored); // Successful creation completed before either observer starts.
    for _ in 0..2 {
        let output = Command::new(std::env::current_exe()?)
            .args(["--exact", "bundle_observer_helper"])
            .env("TORII_BUNDLE_ATTEMPT_TEST_DIR", &dir.0)
            .output()?;
        assert!(
            output.status.success(),
            "observer failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}
