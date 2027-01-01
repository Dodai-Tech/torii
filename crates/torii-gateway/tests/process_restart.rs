//! Unprivileged restart experiment. The executor writes a regular file, not nftables.
#![cfg(unix)]

use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
use torii_gateway::{
    Config,
    coordinator::{Clock, Coordinator, Executor},
    exclusion::GatewayLock,
    recovery,
    transaction::Phase,
};

const BASELINE: &str = include_str!("../../torii-config/assets/gateway.toml");
const BASELINE_ADDRESS: &str = "192.168.10.1";
const CANDIDATE_ADDRESS: &str = "192.168.11.1";
const WAIT: Duration = Duration::from_secs(30);

struct Temp(PathBuf);
impl Temp {
    fn new() -> io::Result<Self> {
        let path =
            std::env::temp_dir().join(format!("torii-service-restart-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn journal(&self) -> PathBuf {
        self.0.join("journal.toml")
    }
    fn state(&self) -> PathBuf {
        self.0.join("executor-state")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The executor is synchronous and has no descendants or operations after return.
/// Its file is a stand-in for externally visible state, not a firewall table.
struct FileExecutor(PathBuf);
impl Executor for FileExecutor {
    fn apply(&mut self, config: &Config) -> io::Result<()> {
        let mut file = File::create(&self.0)?;
        file.write_all(config.lan_address().as_bytes())?;
        file.sync_all()?;
        if fs::read_to_string(&self.0)? != config.lan_address() {
            return Err(io::Error::other("executor state did not match"));
        }
        Ok(())
    }
}
struct FixedClock;
impl Clock for FixedClock {
    fn now(&mut self) -> u64 {
        0
    }
}

#[test]
fn restart_process_helper() -> io::Result<()> {
    let Ok(role) = std::env::var("TORII_RESTART_TEST_ROLE") else {
        return Ok(());
    };
    let dir = PathBuf::from(
        std::env::var_os("TORII_RESTART_TEST_DIR")
            .ok_or_else(|| io::Error::other("missing test directory"))?,
    );
    let journal = dir.join("journal.toml");
    let executor = FileExecutor(dir.join("executor-state"));
    match role.as_str() {
        "apply" => {
            let mut coordinator = Coordinator::initialize_guarded(
                &journal,
                1,
                BASELINE.into(),
                executor,
                FixedClock,
                || GatewayLock::acquire(&dir, &journal),
            )?;
            coordinator.begin(
                1,
                2,
                &BASELINE.replace(BASELINE_ADDRESS, CANDIDATE_ADDRESS),
                10,
            )?;
            assert_eq!(coordinator.phase(), Phase::AwaitingConfirmation);
            eprintln!("APPLIED");
            // Parent kills the entire process after checking file state and journal.
            loop {
                std::thread::park();
            }
        }
        "blocked-recovery" => {
            let result = Coordinator::recover_guarded(&journal, executor, FixedClock, || {
                GatewayLock::acquire(&dir, &journal)
            });
            assert_eq!(
                result.expect_err("running service must hold lock").kind(),
                io::ErrorKind::WouldBlock
            );
        }
        "recover" => {
            let coordinator = Coordinator::recover_guarded(&journal, executor, FixedClock, || {
                GatewayLock::acquire(&dir, &journal)
            })?;
            assert_eq!(coordinator.phase(), Phase::Idle);
            eprintln!("RECOVERED");
            // Keep the new service and its guard alive until the parent inspects state.
            let mut byte = [0];
            io::stdin().read_exact(&mut byte)?;
            assert_eq!(byte, [1]);
            drop(coordinator);
        }
        _ => return Err(io::Error::other("unexpected helper role")),
    }
    Ok(())
}

struct Process {
    child: Child,
    lines: Receiver<io::Result<String>>,
}
impl Process {
    fn spawn(role: &str, dir: &Path) -> io::Result<Self> {
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--exact", "restart_process_helper", "--nocapture"])
            .env("TORII_RESTART_TEST_ROLE", role)
            .env("TORII_RESTART_TEST_DIR", dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("missing stderr"))?;
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self { child, lines })
    }
    fn expect(&self, expected: &str) -> io::Result<()> {
        let line = self.lines.recv_timeout(WAIT).map_err(io::Error::other)??;
        if line != expected {
            return Err(io::Error::other(format!("expected {expected}, got {line}")));
        }
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        let status = self.child.wait()?;
        if !status.success() {
            return Err(io::Error::other(format!("helper failed: {status}")));
        }
        Ok(())
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

#[test]
fn entire_service_restart_restores_file_state_under_same_lock() -> io::Result<()> {
    let tmp = Temp::new()?;
    // Coordinator initialization requires an independently verified baseline.
    fs::write(tmp.state(), BASELINE_ADDRESS)?;
    let mut service = Process::spawn("apply", &tmp.0)?;
    service.expect("APPLIED")?;
    assert_eq!(fs::read_to_string(tmp.state())?, CANDIDATE_ADDRESS);
    let pending = recovery::load(&tmp.journal())?;
    assert_eq!(pending.last_good_revision(), 1);
    assert_eq!(pending.candidate_revision(), 2);
    assert_eq!(pending.last_good_config(), BASELINE);

    // A competing startup must not call its executor while the original is alive.
    Process::spawn("blocked-recovery", &tmp.0)?.finish()?;
    assert_eq!(fs::read_to_string(tmp.state())?, CANDIDATE_ADDRESS);
    service.child.kill()?;
    assert_eq!(service.child.wait()?.signal(), Some(9));
    assert_eq!(fs::read_to_string(tmp.state())?, CANDIDATE_ADDRESS);
    assert_eq!(recovery::load(&tmp.journal())?.last_good_config(), BASELINE);

    let mut restarted = Process::spawn("recover", &tmp.0)?;
    restarted.expect("RECOVERED")?;
    assert_eq!(fs::read_to_string(tmp.state())?, BASELINE_ADDRESS);
    Process::spawn("blocked-recovery", &tmp.0)?.finish()?;
    restarted
        .child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing stdin"))?
        .write_all(&[1])?;
    restarted.finish()?;
    let _guard = GatewayLock::acquire(&tmp.0, &tmp.journal())?;
    Ok(())
}
