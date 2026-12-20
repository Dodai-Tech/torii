//! Coordinator tests use only a temporary journal and an in-memory executor.
#![cfg(unix)]
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use torii::Config;
use torii::coordinator::{Clock, Coordinator, Executor};
use torii::transaction::Phase;

const CONFIG: &str = include_str!("../../../examples/gateway.toml");
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct State {
    calls: usize,
    failures: VecDeque<bool>,
    calls_before_journal: bool,
    path: Option<PathBuf>,
    plans: Vec<String>,
}
#[derive(Clone, Default)]
struct Fake(Rc<RefCell<State>>);
impl Executor for Fake {
    fn apply(&mut self, config: &Config) -> io::Result<()> {
        let mut state = self.0.borrow_mut();
        state.calls += 1;
        state.plans.push(torii::plan(config));
        if state.path.as_ref().is_some_and(|path| !path.exists()) {
            state.calls_before_journal = true;
        }
        if state.failures.pop_front().unwrap_or(false) {
            Err(io::Error::other("simulated partial write"))
        } else {
            Ok(())
        }
    }
}
struct FakeClock(VecDeque<u64>);
impl Clock for FakeClock {
    fn now(&mut self) -> u64 {
        self.0.pop_front().unwrap_or(0)
    }
}
fn clock(ticks: &[u64]) -> FakeClock {
    FakeClock(ticks.iter().copied().collect())
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "torii-coordinator-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
    fn journal(&self) -> PathBuf {
        self.0.join("journal.toml")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn timeout_restores_known_good_after_write_ahead() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    fake.0.borrow_mut().path = Some(tmp.journal());
    let mut c = Coordinator::initialize(
        tmp.journal(),
        1,
        CONFIG.into(),
        fake.clone(),
        clock(&[1, 1, 2, 10]),
    )?;
    let candidate = CONFIG.replace("192.168.10.1", "192.168.20.1");
    c.begin(1, 2, &candidate, 10)?;
    assert_eq!(c.phase(), Phase::AwaitingConfirmation);
    c.tick()?;
    assert_eq!(c.phase(), Phase::Idle);
    assert_eq!(fake.0.borrow().calls, 2);
    assert!(fake.0.borrow().plans[0].contains("192.168.20.1"));
    assert!(fake.0.borrow().plans[1].contains("192.168.10.1"));
    assert!(!fake.0.borrow().calls_before_journal);
    Ok(())
}

#[test]
fn confirmation_is_not_a_durable_checkpoint_and_seals_new_changes() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    let mut c = Coordinator::initialize(
        tmp.journal(),
        1,
        CONFIG.into(),
        fake.clone(),
        clock(&[1, 1, 2, 3]),
    )?;
    c.begin(1, 2, CONFIG, 10)?;
    c.confirm(2)?;
    assert!(c.is_sealed());
    assert!(c.begin(2, 3, CONFIG, 20).is_err());
    drop(c);
    let restored = Coordinator::recover(tmp.journal(), fake.clone(), clock(&[]))?;
    assert_eq!(restored.phase(), Phase::Idle);
    assert_eq!(fake.0.borrow().calls, 2);
    Ok(())
}

#[test]
fn partial_apply_and_failed_restore_block_until_retry() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    fake.0.borrow_mut().failures = [true, true, false].into();
    let mut c = Coordinator::initialize(
        tmp.journal(),
        1,
        CONFIG.into(),
        fake,
        clock(&[1, 1, 2, 3, 4]),
    )?;
    assert!(c.begin(1, 2, CONFIG, 10).is_err());
    assert_eq!(c.phase(), Phase::Degraded);
    assert!(c.begin(1, 3, CONFIG, 10).is_err());
    c.retry_restore()?;
    assert_eq!(c.phase(), Phase::Idle);
    Ok(())
}

#[test]
fn journal_failure_prevents_apply_and_seals() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    let mut c =
        Coordinator::initialize(tmp.journal(), 1, CONFIG.into(), fake.clone(), clock(&[1]))?;
    std::fs::remove_dir_all(&tmp.0)?;
    assert!(c.begin(1, 2, CONFIG, 10).is_err());
    assert!(c.is_sealed());
    assert_eq!(fake.0.borrow().calls, 0);
    Ok(())
}

#[test]
fn recovery_never_treats_missing_or_corrupt_journal_as_safe() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    assert!(Coordinator::recover(tmp.journal(), fake.clone(), clock(&[])).is_err());
    std::fs::write(tmp.journal(), "not valid")?;
    assert!(Coordinator::recover(tmp.journal(), fake.clone(), clock(&[])).is_err());
    assert_eq!(fake.0.borrow().calls, 0);
    Ok(())
}

#[test]
fn late_apply_and_clock_regression_restore_not_confirm() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    let mut c = Coordinator::initialize(
        tmp.journal(),
        1,
        CONFIG.into(),
        fake.clone(),
        clock(&[1, 1, 10, 11, 10]),
    )?;
    assert_eq!(
        c.begin(1, 2, CONFIG, 10).expect_err("expired").kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(fake.0.borrow().calls, 2);
    assert!(c.begin(1, 3, CONFIG, 20).is_err());
    assert!(c.is_sealed());
    Ok(())
}

#[test]
fn deadline_during_journal_write_never_applies_candidate() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    let mut c = Coordinator::initialize(
        tmp.journal(),
        1,
        CONFIG.into(),
        fake.clone(),
        clock(&[1, 10]),
    )?;
    let candidate = CONFIG.replace("192.168.10.1", "192.168.20.1");
    assert_eq!(
        c.begin(1, 2, &candidate, 10).expect_err("expired").kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(fake.0.borrow().calls, 1);
    assert!(fake.0.borrow().plans[0].contains("192.168.10.1"));
    Ok(())
}

#[test]
fn expired_confirmation_restores_and_wrong_revision_does_nothing() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    let mut c = Coordinator::initialize(
        tmp.journal(),
        1,
        CONFIG.into(),
        fake.clone(),
        clock(&[1, 1, 2, 3, 10]),
    )?;
    c.begin(1, 2, CONFIG, 10)?;
    assert!(c.confirm(9).is_err());
    assert_eq!(fake.0.borrow().calls, 1);
    assert_eq!(
        c.confirm(2).expect_err("expired").kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(c.phase(), Phase::Idle);
    assert_eq!(fake.0.borrow().calls, 2);
    Ok(())
}

#[test]
fn crash_after_journal_before_apply_still_restores() -> io::Result<()> {
    let tmp = Temp::new()?;
    let record = torii::recovery::Journal::prepare(1, 2, CONFIG.into())?;
    torii::recovery::store(&tmp.journal(), &record)?;
    let fake = Fake::default();
    let recovered = Coordinator::recover(tmp.journal(), fake.clone(), clock(&[]))?;
    assert_eq!(recovered.phase(), Phase::Idle);
    assert_eq!(fake.0.borrow().calls, 1);
    Ok(())
}

#[test]
fn recover_rejects_reuse_of_aborted_candidate_revision() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    let mut c = Coordinator::initialize(
        tmp.journal(),
        1,
        CONFIG.into(),
        fake.clone(),
        clock(&[1, 1, 2]),
    )?;
    c.begin(1, 2, CONFIG, 10)?;
    drop(c);
    let mut reopened = Coordinator::recover(tmp.journal(), fake, clock(&[3]))?;
    assert!(reopened.begin(1, 2, CONFIG, 10).is_err());
    Ok(())
}
