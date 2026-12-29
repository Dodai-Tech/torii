//! Process-death integration fixture. The parent owns every namespace.

use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
use torii::Config;
use torii::coordinator::{Clock, Coordinator, Executor};
use torii::lab_firewall::LabFirewall;
use torii::transaction::Phase;

use super::fixture_check::{verify_fixture_table, verify_worker_message};

const SOURCE: &str = include_str!("../../../../examples/gateway.toml");
const DEADLINE: u64 = 10;
const WAIT: Duration = Duration::from_secs(30);

fn journal_dir(parent: u32) -> PathBuf {
    std::env::temp_dir().join(format!("torii-crash-lab-{parent}"))
}

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> io::Result<Self> {
        let path = journal_dir(std::process::id());
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn journal(&self) -> PathBuf {
        self.0.join("journal.toml")
    }
    fn close(self) -> io::Result<()> {
        match std::fs::remove_file(self.journal()) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        std::fs::remove_dir(&self.0)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.journal());
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// The child cannot select a namespace or supply arbitrary configuration.
struct Broker;
impl Executor for Broker {
    fn apply(&mut self, config: &Config) -> io::Result<()> {
        let kind = if config.lan_interface() == "eth1"
            && config.wan_interface() == "eth0"
            && config.lan_prefix() == 24
        {
            match config.lan_address() {
                "192.168.10.1" => "baseline",
                "192.168.11.1" => "candidate",
                _ => return Err(io::Error::other("unexpected lab subnet")),
            }
        } else {
            return Err(io::Error::other("unexpected lab config"));
        };
        println!("apply-{kind}");
        io::stdout().flush()?;
        let mut reply = [0; 3];
        io::stdin().read_exact(&mut reply)?;
        if reply != *b"ok\n" {
            return Err(io::Error::other("lab broker rejected apply"));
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

// A child is spawned only by the lab example and uses a parent-specific,
// root-owned directory created exclusively before launch. The child never
// accepts a path or namespace argument from its command line.
fn child_journal() -> io::Result<PathBuf> {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
        || std::env::var("GITHUB_EVENT_NAME").as_deref() != Ok("workflow_dispatch")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "requires hosted manual VM",
        ));
    }
    let status = std::fs::read_to_string("/proc/self/status")?;
    let parent: u32 = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:")?.trim().parse().ok())
        .ok_or_else(|| io::Error::other("missing parent pid"))?;
    if parent <= 1 || std::fs::read_link(format!("/proc/{parent}/exe"))? != std::env::current_exe()?
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "requires lab parent",
        ));
    }
    let dir = journal_dir(parent);
    let metadata = std::fs::symlink_metadata(&dir)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted journal directory",
        ));
    }
    Ok(dir.join("journal.toml"))
}

pub(super) fn worker(mode: &str) -> io::Result<()> {
    let path = child_journal()?;
    match mode {
        "candidate" => {
            let mut coordinator =
                Coordinator::initialize(path, 1, SOURCE.to_owned(), Broker, FixedClock)?;
            let candidate = SOURCE.replace("192.168.10.1", "192.168.11.1");
            coordinator.begin(1, 2, &candidate, DEADLINE)?;
            if coordinator.phase() != Phase::AwaitingConfirmation {
                return Err(io::Error::other("candidate not awaiting confirmation"));
            }
            println!("ready");
            io::stdout().flush()?;
            // Parent kills this exact process once the candidate is verified.
            loop {
                std::thread::park();
            }
        }
        "recover" => {
            let coordinator = Coordinator::recover(path, Broker, FixedClock)?;
            if coordinator.phase() != Phase::Idle {
                return Err(io::Error::other("recovery not idle"));
            }
            println!("recovered");
            Ok(())
        }
        _ => Err(io::Error::other("unknown worker")),
    }
}

struct Worker {
    child: Child,
    input: ChildStdin,
    output: Receiver<io::Result<String>>,
}
impl Worker {
    fn spawn(mode: &str) -> io::Result<Self> {
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--internal-crash-worker", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing worker stdin"))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing worker stdout"))?;
        let (sender, output) = mpsc::channel();
        std::thread::spawn(move || {
            loop {
                let mut line = Vec::new();
                let result = loop {
                    let mut byte = [0];
                    match stdout.read(&mut byte) {
                        Ok(0) => {
                            break Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "worker exited",
                            ));
                        }
                        Ok(_) if byte[0] == b'\n' => {
                            break String::from_utf8(line).map_err(io::Error::other);
                        }
                        Ok(_) if line.len() < 64 => line.push(byte[0]),
                        Ok(_) => break Err(io::Error::other("worker message too long")),
                        Err(error) => break Err(error),
                    }
                };
                let done = result.is_err();
                if sender.send(result).is_err() || done {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            input,
            output,
        })
    }
    fn expect(&self, expected: &str) -> io::Result<()> {
        let line = self.output.recv_timeout(WAIT).map_err(io::Error::other)??;
        verify_worker_message(&line, expected)
    }
    fn acknowledge(&mut self) -> io::Result<()> {
        self.input.write_all(b"ok\n")
    }
    fn kill_and_wait(&mut self) -> io::Result<()> {
        self.child.kill()?;
        let status = self.child.wait()?;
        if status.signal() != Some(9) {
            return Err(io::Error::other("worker was not killed by SIGKILL"));
        }
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        let status = self.child.wait()?;
        if !status.success() {
            return Err(io::Error::other("recovery worker failed"));
        }
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

pub(super) fn run(lab: &mut LabFirewall) -> io::Result<()> {
    let temp = TempDir::new()?;
    let result = lab.with_fixture(|lab, probes| {
        let baseline = torii::parse_config(SOURCE).map_err(io::Error::other)?;
        let candidate = torii::parse_config(&SOURCE.replace("192.168.10.1", "192.168.11.1"))
            .map_err(io::Error::other)?;
        lab.apply(&baseline)?;
        let known_table = lab.table_snapshot()?;
        verify_fixture_table(&known_table, "192.168.10.0/24")?;
        probes.gateway()?;
        probes.wan_denied()?;
        probes.forwarding(true)?;
        println!("lab_crash_baseline=passed");

        let mut worker = Worker::spawn("candidate")?;
        worker.expect("apply-candidate")?;
        // Coordinator stores the journal before requesting this apply.
        let journal = torii::recovery::load(&temp.journal())?;
        if journal.last_good_revision() != 1
            || journal.candidate_revision() != 2
            || journal.last_good_config() != SOURCE
        {
            return Err(io::Error::other("unexpected persisted recovery journal"));
        }
        lab.apply(&candidate)?;
        verify_fixture_table(&lab.table_snapshot()?, "192.168.11.0/24")?;
        worker.acknowledge()?;
        worker.expect("ready")?;
        probes.gateway()?;
        probes.wan_denied()?;
        probes.forwarding(false)?;
        println!("lab_crash_candidate_disrupted=passed");
        worker.kill_and_wait()?;
        let persisted = torii::recovery::load(&temp.journal())?;
        if persisted.last_good_revision() != 1
            || persisted.candidate_revision() != 2
            || persisted.last_good_config() != SOURCE
        {
            return Err(io::Error::other("journal changed after SIGKILL"));
        }
        println!("lab_crash_sigkill=passed");
        probes.forwarding(false)?;

        let mut recovery = Worker::spawn("recover")?;
        recovery.expect("apply-baseline")?;
        lab.apply(&baseline)?;
        if lab.table_snapshot()? != known_table {
            return Err(io::Error::other("baseline table differs"));
        }
        recovery.acknowledge()?;
        recovery.expect("recovered")?;
        recovery.finish()?;
        probes.gateway()?;
        probes.wan_denied()?;
        probes.forwarding(true)?;
        println!("lab_crash_recovery=passed");
        Ok(())
    });
    let cleanup = temp.close();
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
            "lab failed: {error}; journal cleanup failed: {cleanup}"
        ))),
    }
}
