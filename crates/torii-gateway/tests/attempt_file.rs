#![cfg(unix)]
//! Same-directory persistence, interruption and stale evidence regressions.

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::Duration;
use torii_gateway::exclusion::GatewayLock;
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
// A concurrent child spawn can inherit unrelated flock descriptors until exec,
// even with CLOEXEC. Keep these tests' lock lifetimes and spawns disjoint.
static TEST_LOCK: Mutex<()> = Mutex::new(());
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
    let _serial = TEST_LOCK.lock().expect("attempt test lock");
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
    let _serial = TEST_LOCK.lock().expect("attempt test lock");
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

// A real process and kernel lock, but the pending state is deliberately constructed
// after create has returned; it is not an interruption inside AttemptFile::create.
#[test]
fn subprocess_attempt_helper() -> io::Result<()> {
    let Ok(role) = std::env::var("TORII_ATTEMPT_CHILD") else {
        return Ok(());
    };
    let dir = PathBuf::from(
        std::env::var_os("TORII_ATTEMPT_DIR")
            .ok_or_else(|| io::Error::other("missing test directory"))?,
    );
    let guard = AttemptFile::create(&dir, record()?)?;
    if role == "constructed-pending" {
        let mut pending = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("attempt.pending"))?;
        pending.write_all(b"pending\n")?;
        pending.sync_all()?;
        fs::File::open(&dir)?.sync_all()?;
    } else if role != "acknowledged" {
        return Err(io::Error::other("unknown child role"));
    }
    eprintln!("ATTEMPT_READY");
    // Keep the guard and lock alive until the parent sends SIGKILL.
    loop {
        std::hint::black_box(&guard);
        std::thread::park();
    }
}

struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn held_child(dir: &TestDir, role: &str) -> io::Result<KillOnDrop> {
    let mut child = KillOnDrop(
        Command::new(std::env::current_exe()?)
            .args(["--exact", "subprocess_attempt_helper", "--nocapture"])
            .env("TORII_ATTEMPT_CHILD", role)
            .env("TORII_ATTEMPT_DIR", &dir.0)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let stderr = child
        .0
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing child stderr"))?;
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stderr).read_line(&mut line).map(|_| line);
        let _ = sender.send(result);
    });
    let line = receiver
        .recv_timeout(Duration::from_secs(10))
        .map_err(io::Error::other)??;
    if line.trim() != "ATTEMPT_READY" {
        return Err(io::Error::other("child failed before readiness"));
    }
    Ok(child)
}

fn kill_and_reap(child: &mut KillOnDrop) -> io::Result<()> {
    child.0.kill()?; // Unix Child::kill sends SIGKILL.
    assert_eq!(child.0.wait()?.signal(), Some(nix::libc::SIGKILL));
    Ok(())
}

#[test]
fn acknowledged_record_reopens_after_writer_sigkill_but_still_requires_quiescence() -> io::Result<()>
{
    let _serial = TEST_LOCK.lock().expect("attempt test lock");
    let dir = TestDir::new()?;
    let mut child = held_child(&dir, "acknowledged")?;
    let lock = dir.0.join(".torii-gateway.lock");
    let inode = fs::metadata(&lock)?.ino();
    assert_eq!(
        AttemptFile::reopen(&dir.0)
            .expect_err("writer holds lock")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    kill_and_reap(&mut child)?;
    let reopened = AttemptFile::reopen(&dir.0)?;
    assert_eq!(
        fs::metadata(lock)?.ino(),
        inode,
        "lock inode must remain stable"
    );
    let journal = Journal::prepare(10, 11, CONFIG.into())?;
    let observed = OwnedPolicy::new(b"candidate".to_vec())?;
    assert_eq!(
        reopened.evidence().classify(
            Some(&journal),
            ATTEMPT,
            Quiescence::Unknown,
            Some(&observed)
        ),
        Classification::Quarantine
    );
    // Established is supplied by the test only; SIGKILL and record reopening do not establish it.
    assert_eq!(
        reopened.evidence().classify(
            Some(&journal),
            ATTEMPT,
            Quiescence::Established,
            Some(&observed)
        ),
        Classification::CandidateObserved
    );
    Ok(())
}

#[test]
fn sigkill_with_constructed_pending_marker_releases_lock_but_refuses_reopen() -> io::Result<()> {
    let _serial = TEST_LOCK.lock().expect("attempt test lock");
    let dir = TestDir::new()?;
    let mut child = held_child(&dir, "constructed-pending")?;
    assert_eq!(
        AttemptFile::reopen(&dir.0)
            .expect_err("writer holds lock")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    kill_and_reap(&mut child)?;
    // Separately demonstrate lock release; pending rejection must not be a lock failure.
    drop(GatewayLock::acquire(&dir.0, &dir.0.join("attempt"))?);
    assert_eq!(fs::read(dir.0.join("attempt.pending"))?, b"pending\n");
    assert_eq!(
        AttemptFile::reopen(&dir.0)
            .expect_err("pending must quarantine")
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(AttemptFile::create(&dir.0, record()?).is_err());
    Ok(())
}
