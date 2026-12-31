//! Offline startup recovery admission and lifetime tests.
#![cfg(unix)]
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use torii_gateway::{
    Config,
    coordinator::{Clock, Coordinator, Executor},
    transaction::Phase,
};

const CONFIG: &str = include_str!("../../torii-config/assets/gateway.toml");
static NEXT: AtomicU64 = AtomicU64::new(0);
#[derive(Default)]
struct State {
    calls: usize,
    failures: VecDeque<bool>,
}
#[derive(Clone, Default)]
struct Fake(Rc<RefCell<State>>);
impl Executor for Fake {
    fn apply(&mut self, _: &Config) -> io::Result<()> {
        let mut state = self.0.borrow_mut();
        state.calls += 1;
        if state.failures.pop_front().unwrap_or(false) {
            Err(io::Error::other("simulated partial write"))
        } else {
            Ok(())
        }
    }
}
struct FakeClock;
impl Clock for FakeClock {
    fn now(&mut self) -> u64 {
        0
    }
}
fn clock(_: &[u64]) -> FakeClock {
    FakeClock
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "torii-startup-{}-{}",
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

struct TestGuard(Rc<Cell<bool>>);
impl Drop for TestGuard {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

fn acquire_test_guard(held: &Rc<Cell<bool>>) -> io::Result<TestGuard> {
    if held.replace(true) {
        return Err(io::Error::other("guard already held"));
    }
    Ok(TestGuard(Rc::clone(held)))
}

#[test]
fn guarded_initialization_holds_guard_and_releases_it_on_error() -> io::Result<()> {
    let tmp = Temp::new()?;
    let held = Rc::new(Cell::new(false));
    let initialized = Coordinator::initialize_guarded(
        tmp.journal(),
        1,
        CONFIG.into(),
        Fake::default(),
        clock(&[]),
        || acquire_test_guard(&held),
    )?;
    assert!(held.get());
    assert!(
        Coordinator::initialize_guarded(
            tmp.journal(),
            1,
            CONFIG.into(),
            Fake::default(),
            clock(&[]),
            || acquire_test_guard(&held),
        )
        .is_err()
    );
    drop(initialized);
    assert!(!held.get());
    assert!(
        Coordinator::initialize_guarded(
            tmp.journal(),
            1,
            "invalid".into(),
            Fake::default(),
            clock(&[]),
            || acquire_test_guard(&held),
        )
        .is_err()
    );
    assert!(!held.get());
    Ok(())
}

#[test]
fn guarded_startup_keeps_exclusive_guard_until_drop() -> io::Result<()> {
    let tmp = Temp::new()?;
    let journal = torii_gateway::recovery::Journal::prepare(1, 2, CONFIG.into())?;
    torii_gateway::recovery::store(&tmp.journal(), &journal)?;
    let fake = Fake::default();
    let held = Rc::new(Cell::new(false));
    let mut recovered =
        Coordinator::recover_guarded(tmp.journal(), fake.clone(), clock(&[0, 0, 0]), || {
            acquire_test_guard(&held)
        })?;
    assert!(held.get());
    assert_eq!(fake.0.borrow().calls, 1);
    assert_eq!(recovered.phase(), Phase::Idle);
    assert!(
        Coordinator::recover_guarded(tmp.journal(), fake.clone(), clock(&[]), || {
            acquire_test_guard(&held)
        },)
        .is_err()
    );
    assert_eq!(
        fake.0.borrow().calls,
        1,
        "failed acquisition must not apply"
    );
    assert!(
        recovered.begin(1, 2, CONFIG, 10).is_err(),
        "aborted revision is not reusable"
    );
    drop(recovered);
    assert!(!held.get());
    Ok(())
}

struct DropCheckedExecutor {
    held: Rc<Cell<bool>>,
    dropped_while_held: Rc<Cell<bool>>,
}
impl Executor for DropCheckedExecutor {
    fn apply(&mut self, _: &Config) -> io::Result<()> {
        if !self.held.get() {
            return Err(io::Error::other("guard was not acquired"));
        }
        Ok(())
    }
}
impl Drop for DropCheckedExecutor {
    fn drop(&mut self) {
        self.dropped_while_held.set(self.held.get());
    }
}

#[test]
fn guarded_startup_drops_executor_before_guard() -> io::Result<()> {
    let tmp = Temp::new()?;
    let journal = torii_gateway::recovery::Journal::prepare(1, 2, CONFIG.into())?;
    torii_gateway::recovery::store(&tmp.journal(), &journal)?;
    let held = Rc::new(Cell::new(false));
    let dropped_while_held = Rc::new(Cell::new(false));
    let executor = DropCheckedExecutor {
        held: Rc::clone(&held),
        dropped_while_held: Rc::clone(&dropped_while_held),
    };
    let recovered = Coordinator::recover_guarded(tmp.journal(), executor, clock(&[]), || {
        acquire_test_guard(&held)
    })?;
    drop(recovered);
    assert!(dropped_while_held.get());
    assert!(!held.get());
    Ok(())
}

#[test]
fn guarded_startup_releases_guard_on_missing_journal_and_restore_failure() -> io::Result<()> {
    let tmp = Temp::new()?;
    let fake = Fake::default();
    let held = Rc::new(Cell::new(false));
    assert!(
        Coordinator::recover_guarded(tmp.journal(), fake.clone(), clock(&[]), || {
            acquire_test_guard(&held)
        },)
        .is_err()
    );
    assert!(!held.get());
    assert_eq!(fake.0.borrow().calls, 0);
    std::fs::write(tmp.journal(), "corrupt")?;
    assert!(
        Coordinator::recover_guarded(tmp.journal(), fake.clone(), clock(&[]), || {
            acquire_test_guard(&held)
        })
        .is_err()
    );
    assert!(!held.get());
    assert_eq!(fake.0.borrow().calls, 0);

    let journal = torii_gateway::recovery::Journal::prepare(1, 2, CONFIG.into())?;
    torii_gateway::recovery::store(&tmp.journal(), &journal)?;
    let before = std::fs::read(tmp.journal())?;
    fake.0.borrow_mut().failures = [true, false].into();
    assert!(
        Coordinator::recover_guarded(tmp.journal(), fake.clone(), clock(&[]), || {
            acquire_test_guard(&held)
        },)
        .is_err()
    );
    assert!(!held.get());
    assert_eq!(std::fs::read(tmp.journal())?, before);
    let recovered = Coordinator::recover_guarded(tmp.journal(), fake.clone(), clock(&[]), || {
        acquire_test_guard(&held)
    })?;
    assert_eq!(recovered.phase(), Phase::Idle);
    assert_eq!(fake.0.borrow().calls, 2);
    assert!(held.get());
    drop(recovered);
    assert!(!held.get());
    Ok(())
}
