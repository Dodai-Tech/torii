//! Opt-in checkpoint and conservative recovery; no real network operations.
#![cfg(unix)]
use std::cell::{Cell, RefCell};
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
#[derive(Clone, Default)]
struct Fake(Rc<RefCell<Vec<String>>>);
impl Executor for Fake {
    fn apply(&mut self, config: &Config) -> io::Result<()> {
        self.0.borrow_mut().push(config.lan_address().to_owned());
        Ok(())
    }
}
#[derive(Clone, Default)]
struct TestClock(Rc<Cell<u64>>);
impl Clock for TestClock {
    fn now(&mut self) -> u64 {
        self.0.get()
    }
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "torii-confirm-{}-{}",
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
fn changed(ip: &str) -> String {
    CONFIG.replace("192.168.10.1", ip)
}

#[test]
fn pending_crash_restores_old_and_confirmed_crash_restores_new() -> io::Result<()> {
    let tmp = Temp::new()?;
    let exec = Fake::default();
    let clock = TestClock::default();
    let mut c =
        Coordinator::initialize(tmp.journal(), 1, CONFIG.into(), exec.clone(), clock.clone())?;
    c.begin(1, 2, &changed("192.168.10.2"), 100)?;
    drop(c); // before the atomic promotion
    let mut c = Coordinator::recover_durable(tmp.journal(), exec.clone(), clock.clone())?;
    assert_eq!(
        exec.0.borrow().last().map(String::as_str),
        Some("192.168.10.1")
    );
    assert!(c.begin(1, 2, &changed("192.168.10.2"), 100).is_err());
    c.begin(1, 3, &changed("192.168.10.3"), 100)?;
    c.confirm_durable(3)?;
    assert!(!c.is_sealed());
    drop(c); // after atomic promotion
    assert!(Coordinator::recover(tmp.journal(), exec.clone(), clock.clone()).is_err());
    let mut c = Coordinator::recover_durable(tmp.journal(), exec.clone(), clock)?;
    assert_eq!(
        exec.0.borrow().last().map(String::as_str),
        Some("192.168.10.3")
    );
    assert!(c.begin(3, 3, CONFIG, 100).is_err());
    c.begin(3, 4, &changed("192.168.10.4"), 100)?;
    drop(c);
    let _c = Coordinator::recover_durable(tmp.journal(), exec.clone(), TestClock::default())?;
    assert_eq!(
        exec.0.borrow().last().map(String::as_str),
        Some("192.168.10.3")
    );
    Ok(())
}

#[test]
fn failed_commit_seals_and_reopen_restores_surviving_pending_record() -> io::Result<()> {
    let tmp = Temp::new()?;
    let exec = Fake::default();
    let mut c = Coordinator::initialize(
        tmp.journal(),
        1,
        CONFIG.into(),
        exec.clone(),
        TestClock::default(),
    )?;
    c.begin(1, 2, &changed("192.168.10.2"), 100)?;
    // Force rename failure while retaining the complete pending record.
    let pending = std::fs::read(tmp.journal())?;
    std::fs::remove_file(tmp.journal())?;
    std::fs::create_dir(tmp.journal())?;
    assert!(c.confirm_durable(2).is_err());
    assert!(c.is_sealed());
    assert!(c.begin(2, 3, CONFIG, 100).is_err());
    assert!(c.confirm_durable(2).is_err());
    drop(c);
    std::fs::remove_dir(tmp.journal())?;
    std::fs::write(tmp.journal(), pending)?;
    let _c = Coordinator::recover_durable(tmp.journal(), exec.clone(), TestClock::default())?;
    assert_eq!(
        exec.0.borrow().last().map(String::as_str),
        Some("192.168.10.1")
    );
    Ok(())
}

#[test]
fn bad_revision_and_expiry_do_not_commit_and_legacy_behavior_is_unchanged() -> io::Result<()> {
    let tmp = Temp::new()?;
    let exec = Fake::default();
    let clock = TestClock::default();
    let mut c =
        Coordinator::initialize(tmp.journal(), 1, CONFIG.into(), exec.clone(), clock.clone())?;
    c.begin(1, 2, &changed("192.168.10.2"), 10)?;
    assert!(c.confirm_durable(3).is_err());
    assert_eq!(c.phase(), Phase::AwaitingConfirmation);
    clock.0.set(10);
    assert_eq!(
        c.confirm_durable(2).expect_err("expired").kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        exec.0.borrow().last().map(String::as_str),
        Some("192.168.10.1")
    );
    c.begin(1, 3, &changed("192.168.10.3"), 20)?;
    c.confirm(3)?; // the original API remains intentionally non-durable
    assert!(c.is_sealed());
    drop(c);
    let _c = Coordinator::recover_durable(tmp.journal(), exec.clone(), clock)?;
    assert_eq!(
        exec.0.borrow().last().map(String::as_str),
        Some("192.168.10.1")
    );
    Ok(())
}

#[test]
fn unknown_corrupt_and_mixed_records_fail_closed_without_apply() -> io::Result<()> {
    let tmp = Temp::new()?;
    let exec = Fake::default();
    for contents in [
        "version = 2\nrevision = 2\nconfig = 'bad'\n",
        "version = 3\nrevision = 2\nconfig = 'bad'\n",
        "version = 2\nrevision = 2\nconfig = 'bad'\ncandidate_revision = 3\n",
        "version = 2\nrevision = 2\n",
    ] {
        std::fs::write(tmp.journal(), contents)?;
        assert!(
            Coordinator::recover_durable(tmp.journal(), exec.clone(), TestClock::default())
                .is_err()
        );
        assert!(exec.0.borrow().is_empty());
    }
    Ok(())
}

#[test]
fn subprocess_confirmation_helper() -> io::Result<()> {
    use std::io::Write;
    let Ok(path) = std::env::var("TORII_DURABLE_HELPER_JOURNAL") else {
        return Ok(());
    };
    let mut c = Coordinator::initialize(
        path,
        1,
        CONFIG.into(),
        Fake::default(),
        TestClock::default(),
    )?;
    c.begin(1, 2, &changed("192.168.10.2"), 100)?;
    if std::env::var_os("TORII_DURABLE_HELPER_CONFIRM").is_some() {
        c.confirm_durable(2)?;
    }
    println!("durable_helper_ready");
    io::stdout().flush()?;
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

#[test]
fn sigkill_before_and_after_successful_commit_restores_recorded_snapshot() -> io::Result<()> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    for confirmed in [false, true] {
        let tmp = Temp::new()?;
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.args(["--exact", "subprocess_confirmation_helper", "--nocapture"])
            .env("TORII_DURABLE_HELPER_JOURNAL", tmp.journal())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if confirmed {
            cmd.env("TORII_DURABLE_HELPER_CONFIRM", "yes");
        }
        let mut child = cmd.spawn()?;
        let output = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?;
        let mut ready = false;
        for line in BufReader::new(output).lines() {
            if line?.contains("durable_helper_ready") {
                ready = true;
                break;
            }
        }
        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("helper failed before readiness"));
        }
        child.kill()?; // Unix Child::kill sends SIGKILL.
        child.wait()?;
        let exec = Fake::default();
        let _c = Coordinator::recover_durable(tmp.journal(), exec.clone(), TestClock::default())?;
        let expected = if confirmed {
            "192.168.10.2"
        } else {
            "192.168.10.1"
        };
        assert_eq!(exec.0.borrow().last().map(String::as_str), Some(expected));
    }
    Ok(())
}

#[test]
fn guarded_durable_recovery_keeps_guard_through_confirm_and_release() -> io::Result<()> {
    struct Guard(Rc<Cell<bool>>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }
    let tmp = Temp::new()?;
    let clock = TestClock::default();
    let exec = Fake::default();
    let mut c =
        Coordinator::initialize(tmp.journal(), 1, CONFIG.into(), exec.clone(), clock.clone())?;
    c.begin(1, 2, &changed("192.168.10.2"), 100)?;
    c.confirm_durable(2)?;
    drop(c);
    let held = Rc::new(Cell::new(false));
    let marker = held.clone();
    let mut c = Coordinator::recover_durable_guarded(tmp.journal(), exec, clock, move || {
        marker.set(true);
        Ok(Guard(marker))
    })?;
    assert!(held.get());
    c.begin(2, 3, &changed("192.168.10.3"), 100)?;
    c.confirm_durable(3)?;
    assert!(held.get());
    drop(c);
    assert!(!held.get());
    Ok(())
}
