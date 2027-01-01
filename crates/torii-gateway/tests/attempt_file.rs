#![cfg(unix)]
//! Same-directory persistence, interruption and stale evidence regressions.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use torii_gateway::recovery::Journal;
use torii_gateway::uncertain::{
    Attempt, Classification, OwnedPolicy, Quiescence, UncertainSubmission, persistence::AttemptFile,
};

const CONFIG: &str = include_str!("../../torii-config/assets/gateway.toml");
const ATTEMPT: Attempt = Attempt {
    epoch: 5,
    sequence: 7,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct TestDir(PathBuf);
impl TestDir {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "torii-attempt-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self(path))
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn record() -> io::Result<UncertainSubmission> {
    UncertainSubmission::new(
        &Journal::prepare(10, 11, CONFIG.into())?,
        ATTEMPT,
        OwnedPolicy::new(b"baseline".to_vec())?,
        OwnedPolicy::new(b"candidate".to_vec())?,
    )
}
#[test]
fn reopen_requires_independent_quiescence_and_matching_current_attempt() -> io::Result<()> {
    let dir = TestDir::new()?;
    let stored = AttemptFile::create(&dir.0, record()?)?;
    assert!(AttemptFile::reopen(&dir.0).is_err(), "lock retained");
    drop(stored);
    let reopened = AttemptFile::reopen(&dir.0)?;
    let j = Journal::prepare(10, 11, CONFIG.into())?;
    let observed = OwnedPolicy::new(b"candidate".to_vec())?;
    assert_eq!(
        reopened
            .evidence()
            .classify(Some(&j), ATTEMPT, Quiescence::Unknown, Some(&observed)),
        Classification::Quarantine
    );
    assert_eq!(
        reopened.evidence().classify(
            Some(&j),
            Attempt {
                epoch: 6,
                sequence: 7
            },
            Quiescence::Established,
            Some(&observed)
        ),
        Classification::Quarantine
    );
    assert_eq!(
        reopened.evidence().classify(
            Some(&Journal::prepare(11, 12, CONFIG.into())?),
            ATTEMPT,
            Quiescence::Established,
            Some(&observed)
        ),
        Classification::Quarantine
    );
    assert_eq!(
        reopened
            .evidence()
            .classify(Some(&j), ATTEMPT, Quiescence::Established, Some(&observed)),
        Classification::CandidateObserved
    );
    drop(reopened);
    assert!(AttemptFile::create(&dir.0, record()?).is_err());
    Ok(())
}
#[test]
fn missing_partial_pending_and_corrupt_fail_closed() -> io::Result<()> {
    let dir = TestDir::new()?;
    assert!(AttemptFile::reopen(&dir.0).is_err());
    for name in ["attempt.pending", "attempt.tmp"] {
        fs::write(dir.0.join(name), b"interrupted")?;
        assert!(AttemptFile::reopen(&dir.0).is_err());
        assert!(AttemptFile::create(&dir.0, record()?).is_err());
        fs::remove_file(dir.0.join(name))?;
    }
    drop(AttemptFile::create(&dir.0, record()?)?);
    let path = dir.0.join("attempt");
    let original = fs::read(&path)?;
    for name in ["attempt.pending", "attempt.tmp"] {
        fs::write(dir.0.join(name), b"interrupted after rename")?;
        assert!(AttemptFile::reopen(&dir.0).is_err());
        fs::remove_file(dir.0.join(name))?;
    }
    for contents in [
        vec![],
        original[..original.len() / 2].to_vec(),
        {
            let mut v = original.clone();
            v[12] ^= 1;
            v
        },
        vec![1; 800_000],
    ] {
        fs::write(&path, contents)?;
        assert!(AttemptFile::reopen(&dir.0).is_err());
    }
    Ok(())
}
