//! Namespace names, commands, policies, and journal location are fixed by the harness.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use torii::coordinator::{Clock, Coordinator, Executor};
use torii::transaction::Phase;

const SOURCE: &str = include_str!("../../../../examples/gateway.toml");
const IP: &str = "/usr/sbin/ip";
const NFT: &str = "/usr/sbin/nft";
const WAIT: Duration = Duration::from_secs(30);

fn guard() -> io::Result<()> {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
        || std::env::var("GITHUB_EVENT_NAME").as_deref() != Ok("workflow_dispatch")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "requires manually dispatched hosted disposable VM",
        ));
    }
    Ok(())
}
fn namespace(id: u32) -> String {
    format!("torii-startup-{id}")
}
fn directory(id: u32) -> PathBuf {
    std::env::temp_dir().join(format!("torii-startup-{id}"))
}
fn run(program: &str, args: &[&str], input: &str) -> io::Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(input.as_bytes()),
        None => Err(io::Error::other("missing stdin")),
    };
    let result = child.wait_with_output()?;
    written?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    String::from_utf8(result.stdout).map_err(io::Error::other)
}
fn ip(args: &[&str]) -> io::Result<String> {
    run(IP, args, "")
}
fn nft(ns: &str, args: &[&str], input: &str) -> io::Result<String> {
    let mut cmd = vec!["netns", "exec", ns, NFT];
    cmd.extend_from_slice(args);
    run(IP, &cmd, input)
}
fn table(ns: &str) -> io::Result<String> {
    nft(ns, &["list", "table", "ip", "torii_gateway"], "")
}
fn verify_target(id: u32) -> io::Result<()> {
    let expected = std::fs::metadata(format!("/var/run/netns/{}", namespace(id)))?;
    let current = std::fs::metadata("/proc/self/ns/net")?;
    if (expected.dev(), expected.ino()) == (current.dev(), current.ino()) {
        return Err(io::Error::other(
            "target must differ from harness namespace",
        ));
    }
    Ok(())
}
fn verify_worker(id: u32) -> io::Result<PathBuf> {
    guard()?;
    if id <= 1 || std::fs::read_link(format!("/proc/{id}/exe"))? != std::env::current_exe()? {
        return Err(io::Error::other("missing owning harness"));
    }
    let target = std::fs::metadata(format!("/var/run/netns/{}", namespace(id)))?;
    let current = std::fs::metadata("/proc/self/ns/net")?;
    let host = std::fs::metadata(format!("/proc/{id}/ns/net"))?;
    if (target.dev(), target.ino()) != (current.dev(), current.ino())
        || (host.dev(), host.ino()) == (current.dev(), current.ino())
    {
        return Err(io::Error::other(
            "worker is not in the owning harness namespace",
        ));
    }
    let dir = directory(id);
    let meta = std::fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o777 != 0o700 {
        return Err(io::Error::other("untrusted journal directory"));
    }
    Ok(dir)
}
struct FixedClock;
impl Clock for FixedClock {
    fn now(&mut self) -> u64 {
        0
    }
}
fn fixed_batch(config: &torii::Config) -> io::Result<String> {
    let actual = torii::firewall::render(config).map_err(io::Error::other)?;
    let baseline = torii::parse_config(SOURCE).map_err(io::Error::other)?;
    let candidate = torii::parse_config(&SOURCE.replace("192.168.10.1", "192.168.11.1"))
        .map_err(io::Error::other)?;
    let allowed = [
        torii::firewall::render(&baseline),
        torii::firewall::render(&candidate),
    ];
    if !allowed
        .into_iter()
        .any(|p| p.as_deref() == Ok(actual.as_str()))
    {
        return Err(io::Error::other("unexpected policy"));
    }
    Ok(format!("delete table ip torii_gateway\n{actual}"))
}
struct FixedExecutor;
impl Executor for FixedExecutor {
    fn apply(&mut self, config: &torii::Config) -> io::Result<()> {
        let batch = fixed_batch(config)?;
        run(NFT, &["--check", "-f", "-"], &batch)?;
        // Synchronous wait reaps nft after the netlink ACK, before the service announces ready.
        run(NFT, &["-f", "-"], &batch)?;
        Ok(())
    }
}
fn worker(mode: &str) -> io::Result<()> {
    let id: u32 = std::env::var("TORII_LAB_OWNER")
        .map_err(io::Error::other)?
        .parse()
        .map_err(io::Error::other)?;
    let dir = verify_worker(id)?;
    let journal = dir.join("journal.toml");
    let lock = || torii_gateway::exclusion::GatewayLock::acquire(&dir, &journal);
    match mode {
        "candidate" => {
            let mut coordinator = Coordinator::initialize_guarded(
                &journal,
                1,
                SOURCE.to_owned(),
                FixedExecutor,
                FixedClock,
                lock,
            )?;
            let candidate = SOURCE.replace("192.168.10.1", "192.168.11.1");
            coordinator.begin(1, 2, &candidate, 10)?;
            if coordinator.phase() != Phase::AwaitingConfirmation {
                return Err(io::Error::other("candidate not awaiting confirmation"));
            }
            println!("service_candidate_ready");
            io::stdout().flush()?;
            loop {
                std::thread::park();
            }
        }
        "recover" => {
            let coordinator =
                Coordinator::recover_guarded(&journal, FixedExecutor, FixedClock, lock)?;
            if coordinator.phase() != Phase::Idle {
                return Err(io::Error::other("recovery not idle"));
            }
            println!("service_recovered");
            Ok(())
        }
        _ => Err(io::Error::other("invalid service mode")),
    }
}

struct Service {
    child: Child,
    lines: mpsc::Receiver<io::Result<String>>,
}
impl Service {
    fn spawn(ns: &str, mode: &str) -> io::Result<Self> {
        let mut child = Command::new(IP)
            .args(["netns", "exec", ns])
            .arg(std::env::current_exe()?)
            .args(["--internal-fixed-service", mode])
            .env("TORII_LAB_OWNER", std::process::id().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()?;
        let Some(stdout) = child.stdout.take() else {
            let _ = run(
                "/bin/kill",
                &["-KILL", "--", &format!("-{}", child.id())],
                "",
            );
            let _ = child.wait();
            return Err(io::Error::other("missing service stdout"));
        };
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = String::new();
            let result = BufReader::new(stdout)
                .take(129)
                .read_line(&mut buf)
                .and_then(|n| {
                    if n == 0 || n > 128 {
                        Err(io::Error::other("invalid service marker"))
                    } else {
                        Ok(buf.trim_end().to_owned())
                    }
                });
            let _ = tx.send(result);
        });
        Ok(Self { child, lines })
    }
    fn expect(&self, expected: &str) -> io::Result<()> {
        let got = self.lines.recv_timeout(WAIT).map_err(io::Error::other)??;
        fixture_check::verify_worker_message(&got, expected)
    }
    fn kill(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_some() {
            return Err(io::Error::other("service exited before SIGKILL"));
        }
        // Dedicated process group contains the service and its nft children.
        run(
            "/bin/kill",
            &["-KILL", "--", &format!("-{}", self.child.id())],
            "",
        )?;
        let status = self.child.wait()?;
        if status.signal() != Some(9) {
            return Err(io::Error::other("service was not SIGKILLed"));
        }
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        if !self.child.wait()?.success() {
            return Err(io::Error::other("recovery service failed"));
        }
        Ok(())
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = run(
                "/bin/kill",
                &["-KILL", "--", &format!("-{}", self.child.id())],
                "",
            );
            let _ = self.child.wait();
        }
    }
}
fn ping(ns: &str, addr: &str, success: bool) -> io::Result<()> {
    let status = Command::new(IP)
        .args([
            "netns",
            "exec",
            ns,
            "/usr/bin/ping",
            "-n",
            "-c",
            "1",
            "-W",
            "2",
            addr,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.code() == Some(if success { 0 } else { 1 }) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "unexpected ping status: {status}"
        )))
    }
}
fn wan_denied(wan: &str) -> io::Result<()> {
    ip(&[
        "-n",
        wan,
        "route",
        "add",
        "192.168.10.0/24",
        "via",
        "198.18.0.1",
    ])?;
    let result = ping(wan, "192.168.10.2", false);
    let cleanup = ip(&[
        "-n",
        wan,
        "route",
        "del",
        "192.168.10.0/24",
        "via",
        "198.18.0.1",
    ]);
    result?;
    cleanup.map(|_| ())
}
struct Fixture {
    created: Vec<String>,
    dir: PathBuf,
}
impl Fixture {
    fn cleanup(&mut self) -> io::Result<()> {
        // Never unlink the lock or namespace while any fixture process survives.
        for ns in &self.created {
            if !ip(&["netns", "pids", ns])?.trim().is_empty() {
                return Err(io::Error::other(
                    "fixture processes remain; refusing cleanup",
                ));
            }
        }
        while let Some(ns) = self.created.last() {
            ip(&["netns", "del", ns])?;
            self.created.pop();
        }
        for file in ["journal.toml", ".torii-gateway.lock"] {
            match std::fs::remove_file(self.dir.join(file)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        std::fs::remove_dir(&self.dir)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

#[path = "../lab_firewall/fixture_check.rs"]
mod fixture_check;
fn scenario(f: &mut Fixture, id: u32) -> io::Result<()> {
    let gateway = namespace(id);
    let lan = format!("{gateway}-lan");
    let wan = format!("{gateway}-wan");
    for name in [&gateway, &lan, &wan] {
        ip(&["netns", "add", name])?;
        f.created.push(name.clone());
        ip(&["-n", name, "link", "set", "lo", "up"])?;
    }
    verify_target(id)?;
    for args in [
        vec![
            "-n", &gateway, "link", "add", "eth1", "type", "veth", "peer", "name", "lc",
        ],
        vec!["-n", &gateway, "link", "set", "lc", "netns", &lan],
        vec![
            "-n", &gateway, "link", "add", "eth0", "type", "veth", "peer", "name", "wc",
        ],
        vec!["-n", &gateway, "link", "set", "wc", "netns", &wan],
        vec![
            "-n",
            &gateway,
            "addr",
            "add",
            "192.168.10.1/24",
            "dev",
            "eth1",
        ],
        vec![
            "-n",
            &gateway,
            "addr",
            "add",
            "198.18.0.1/24",
            "dev",
            "eth0",
        ],
        vec!["-n", &lan, "addr", "add", "192.168.10.2/24", "dev", "lc"],
        vec!["-n", &wan, "addr", "add", "198.18.0.2/24", "dev", "wc"],
        vec!["-n", &gateway, "link", "set", "eth1", "up"],
        vec!["-n", &gateway, "link", "set", "eth0", "up"],
        vec!["-n", &lan, "link", "set", "lc", "up"],
        vec!["-n", &wan, "link", "set", "wc", "up"],
        vec!["-n", &lan, "route", "add", "default", "via", "192.168.10.1"],
        vec![
            "netns",
            "exec",
            &gateway,
            "/usr/sbin/sysctl",
            "-q",
            "-w",
            "net.ipv4.ip_forward=1",
        ],
    ] {
        ip(&args)?;
    }
    let initial = torii::parse_config(SOURCE).map_err(io::Error::other)?;
    let preview = torii::firewall::render(&initial).map_err(io::Error::other)?;
    nft(&gateway, &["--check", "-f", "-"], &preview)?;
    nft(&gateway, &["-f", "-"], &preview)?;
    let baseline = table(&gateway)?;
    fixture_check::verify_fixture_table(&baseline, "192.168.10.0/24")?;
    ping(&lan, "192.168.10.1", true)?;
    ping(&lan, "198.18.0.2", true)?;
    wan_denied(&wan)?;
    println!("lab_service_baseline=passed");

    let mut service = Service::spawn(&gateway, "candidate")?;
    service.expect("service_candidate_ready")?;
    let persisted = torii::recovery::load(&f.dir.join("journal.toml"))?;
    if persisted.last_good_revision() != 1
        || persisted.candidate_revision() != 2
        || persisted.last_good_config() != SOURCE
    {
        return Err(io::Error::other("unexpected recovery journal"));
    }
    let candidate = table(&gateway)?;
    fixture_check::verify_fixture_table(&candidate, "192.168.11.0/24")?;
    ping(&lan, "192.168.10.1", true)?;
    ping(&lan, "198.18.0.2", false)?;
    wan_denied(&wan)?;
    println!("lab_service_candidate=passed");

    // Ready means the only nft command was synchronously acknowledged and reaped;
    // the service is parked and cannot submit more requests. Kill the full group,
    // reap the leader and refuse recovery unless the namespace has no processes.
    service.kill()?;
    let pids = ip(&["netns", "pids", &gateway])?;
    if !pids.trim().is_empty() {
        return Err(io::Error::other("old service namespace is not quiescent"));
    }
    if table(&gateway)? != candidate {
        return Err(io::Error::other("candidate changed after service death"));
    }
    if torii::recovery::load(&f.dir.join("journal.toml"))? != persisted {
        return Err(io::Error::other("journal changed after service death"));
    }
    println!("lab_service_quiescent=passed");

    let mut recovery = Service::spawn(&gateway, "recover")?;
    recovery.expect("service_recovered")?;
    recovery.finish()?;
    if !ip(&["netns", "pids", &gateway])?.trim().is_empty() {
        return Err(io::Error::other("recovery processes remain"));
    }
    if table(&gateway)? != baseline {
        return Err(io::Error::other("baseline table differs after recovery"));
    }
    ping(&lan, "192.168.10.1", true)?;
    ping(&lan, "198.18.0.2", true)?;
    wan_denied(&wan)?;
    println!("lab_service_startup_recovery=passed");
    Ok(())
}
pub(super) fn main() -> io::Result<()> {
    guard()?;
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [flag, mode] = args.as_slice()
        && flag == "--internal-fixed-service"
    {
        return worker(mode);
    }
    if args != ["--disposable-ci-vm"] {
        return Err(io::Error::other("requires --disposable-ci-vm"));
    }
    let id = std::process::id();
    let dir = directory(id);
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let mut fixture = Fixture {
        created: Vec::new(),
        dir,
    };
    let result = scenario(&mut fixture, id);
    let cleanup = fixture.cleanup();
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
        (Err(e), Err(c)) => Err(io::Error::other(format!(
            "lab failed: {e}; cleanup failed: {c}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::{SOURCE, fixed_batch};

    #[test]
    fn executor_accepts_only_the_two_fixed_rendered_policies()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = torii::parse_config(SOURCE)?;
        let candidate = torii::parse_config(&SOURCE.replace("192.168.10.1", "192.168.11.1"))?;
        let other = torii::parse_config(&SOURCE.replace("192.168.10.1", "192.168.12.1"))?;
        let baseline_batch = fixed_batch(&base)?;
        assert!(baseline_batch.starts_with("delete table ip torii_gateway\n"));
        assert!(fixed_batch(&candidate)?.contains("192.168.11.0/24"));
        assert!(fixed_batch(&other).is_err());
        Ok(())
    }
}
