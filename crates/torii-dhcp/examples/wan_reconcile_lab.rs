//! Fixed hosted-fixture executor; never use as a general network executor.
#[cfg(any(target_os = "linux", test))]
use std::io::{self, BufRead};

#[cfg(any(target_os = "linux", test))]
// Bound the bytes before UTF-8 conversion and never accept a partial final line.
fn read_record(reader: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::other("truncated producer record"))
            };
        }
        let end = buf.iter().position(|byte| *byte == b'\n');
        let count = end.map_or(buf.len(), |index| index + 1);
        if line.len() + count > 1025 {
            return Err(io::Error::other("producer record too large"));
        }
        line.extend_from_slice(&buf[..count]);
        reader.consume(count);
        if end.is_some() {
            line.pop();
            return String::from_utf8(line).map(Some).map_err(io::Error::other);
        }
    }
}

// Restore only the fixed fixture route, never an unexpected or duplicate route.
#[cfg(any(target_os = "linux", test))]
fn fixture_broadcast_route(listing: &str) -> io::Result<bool> {
    match listing.trim() {
        "" => Ok(false),
        "broadcast 255.255.255.255 dev eth0 scope link" => Ok(true),
        _ => Err(io::Error::other("unexpected broadcast route")),
    }
}

#[cfg(test)]
mod tests {
    use super::{fixture_broadcast_route, read_record};
    use std::io::{BufReader, Cursor};

    #[test]
    fn broadcast_route_recreation_rejects_foreign_or_duplicate_routes() {
        assert_eq!(fixture_broadcast_route("").ok(), Some(false));
        let expected = "broadcast 255.255.255.255 dev eth0 scope link\n";
        assert_eq!(fixture_broadcast_route(expected).ok(), Some(true));
        assert!(fixture_broadcast_route("broadcast 255.255.255.255 dev eth1 scope link").is_err());
        assert!(fixture_broadcast_route(&format!("{expected}{expected}")).is_err());
        assert!(fixture_broadcast_route("unicast 255.255.255.255 dev eth0 scope link").is_err());
    }

    #[test]
    fn bounded_records_reject_oversize_and_partial_lines() {
        let mut input = BufReader::new(Cursor::new(b"first\nsecond\n"));
        assert_eq!(
            read_record(&mut input).ok().flatten().as_deref(),
            Some("first")
        );
        assert_eq!(
            read_record(&mut input).ok().flatten().as_deref(),
            Some("second")
        );
        assert!(read_record(&mut input).is_ok_and(|v| v.is_none()));
        assert!(read_record(&mut BufReader::new(Cursor::new(vec![b'x'; 1025]))).is_err());
        assert!(read_record(&mut BufReader::new(Cursor::new(b"partial"))).is_err());
        assert!(read_record(&mut BufReader::new(Cursor::new([0xff, b'\n']))).is_err());
        let mut max = vec![b'x'; 1024];
        max.push(b'\n');
        assert_eq!(
            read_record(&mut BufReader::new(Cursor::new(max)))
                .ok()
                .flatten()
                .map(|s| s.len()),
            Some(1024)
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{fixture_broadcast_route, read_record};
    use std::{
        cell::RefCell,
        io::{self, BufReader, Read, Write},
        net::Ipv4Addr,
        os::unix::process::ExitStatusExt,
        path::Path,
        process::{Child, Command, Stdio},
        rc::Rc,
        sync::mpsc::{self, Receiver, TrySendError},
        time::Duration,
    };
    use torii_dhcp::wan_reconcile::{Configuration, Executor, Reconciler, Scope};

    const ADDRESS: &str = "198.18.0.20/24";
    const ROUTER: &str = "198.18.0.1";
    const UNRELATED: &str = "203.0.113.5/32";

    fn ip(args: &[&str]) -> io::Result<String> {
        let output = Command::new("ip").args(args).output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "fixed ip command failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        String::from_utf8(output.stdout).map_err(io::Error::other)
    }

    fn state(present: bool) -> io::Result<()> {
        let addresses = ip(&["-4", "-o", "address", "show", "dev", "eth0"])?;
        let unrelated = ip(&["-4", "-o", "address", "show", "dev", "lo"])?;
        let owned_route = ip(&["-4", "route", "show", "table", "all"])?;
        let other_route = ip(&["-4", "route", "show", "table", "101"])?;
        let route_expected = "default via 198.18.0.1 dev eth0";
        let scoped: Vec<_> = owned_route
            .lines()
            .filter(|line| {
                line.split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|pair| pair == ["table", "100"])
            })
            .collect();
        let route_correct = if present {
            scoped.len() == 1 && scoped[0].starts_with(route_expected)
        } else {
            scoped.is_empty()
        };
        if addresses.contains(ADDRESS) != present
            || !route_correct
            || !unrelated.contains(UNRELATED)
            || !other_route.contains("blackhole 203.0.113.0/24")
        {
            return Err(io::Error::other(format!(
                "unexpected fixture state: {addresses:?} {owned_route:?} {unrelated:?} {other_route:?}"
            )));
        }
        Ok(())
    }

    struct FixedExecutor {
        index: u32,
        address_added: bool,
        route_added: bool,
        dns: Rc<RefCell<Vec<Ipv4Addr>>>,
    }
    impl Executor for FixedExecutor {
        fn replace(&mut self, scope: &Scope, desired: Option<&Configuration>) -> io::Result<()> {
            if scope.interface_index != self.index
                || nix::net::if_::if_nametoindex("eth0").map_err(io::Error::other)? != self.index
                || scope.route_table != 100
                || scope.dns_slot != "fixture"
            {
                return Err(io::Error::other("fixture scope changed"));
            }
            // Never delete an unowned route/address, even when constructor requests cleanup.
            if self.route_added {
                ip(&[
                    "-4", "route", "del", "default", "via", ROUTER, "dev", "eth0", "table", "100",
                ])?;
                self.route_added = false;
            }
            if self.address_added {
                ip(&["-4", "address", "del", ADDRESS, "dev", "eth0"])?;
                self.address_added = false;
            }
            self.dns.borrow_mut().clear();
            if let Some(config) = desired {
                if config.address != Ipv4Addr::new(198, 18, 0, 20)
                    || config.prefix != 24
                    || config.router != Some(Ipv4Addr::new(198, 18, 0, 1))
                    || config.dns != [Ipv4Addr::new(198, 18, 0, 53)]
                {
                    return Err(io::Error::other("unexpected fixture lease"));
                }
                state(false)?;
                ip(&[
                    "-4",
                    "address",
                    "add",
                    ADDRESS,
                    "dev",
                    "eth0",
                    "noprefixroute",
                ])?;
                self.address_added = true;
                ip(&[
                    "-4", "route", "add", "default", "via", ROUTER, "dev", "eth0", "table", "100",
                    "onlink",
                ])?;
                self.route_added = true;
                self.dns.borrow_mut().clone_from(&config.dns);
            }
            Ok(())
        }
    }
    // Linux uptime's first field includes suspended time (CLOCK_BOOTTIME).
    fn boot_seconds() -> io::Result<u64> {
        let uptime = std::fs::read_to_string("/proc/uptime")?;
        let whole = uptime
            .split_whitespace()
            .next()
            .and_then(|v| v.split('.').next());
        whole
            .ok_or_else(|| io::Error::other("missing boot clock"))?
            .parse()
            .map_err(io::Error::other)
    }

    enum Message {
        Line(u64, String),
        Eof,
        Invalid,
    }

    fn read_producer(input: impl Read + Send + 'static) -> Receiver<Message> {
        let (sender, receiver) = mpsc::sync_channel(4);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(input);
            loop {
                let message = match read_record(&mut reader) {
                    Ok(Some(line)) => match boot_seconds() {
                        Ok(now) => Message::Line(now, line),
                        Err(_) => Message::Invalid,
                    },
                    Ok(None) => Message::Eof,
                    Err(_) => Message::Invalid,
                };
                let done = !matches!(message, Message::Line(..));
                match sender.try_send(message) {
                    Ok(()) if !done => (),
                    Ok(()) | Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                        break;
                    }
                }
            }
        });
        receiver
    }

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Only the compiled-in binary and fixed lab arguments may be launched.
    // The local reader detects gross queue delays, but the fixture cannot prove
    // a hard producer-to-reader scheduling bound under arbitrary host stalls.
    fn live_producer(index: u32) -> io::Result<()> {
        let binary = std::env::current_exe()?
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| io::Error::other("missing target directory"))?
            .join("torii-wan-dhcp");
        let mut child = KillOnDrop(
            Command::new(binary)
                .args(["eth0", "02:54:00:12:34:56", "--link-layer"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let output = child
            .0
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?;
        let receiver = read_producer(output);
        let dns = Rc::new(RefCell::new(Vec::new()));
        let executor = FixedExecutor {
            index,
            address_added: false,
            route_added: false,
            dns: dns.clone(),
        };
        let start = boot_seconds()?;
        let mut reconciler = Reconciler::new(
            executor,
            Scope {
                interface_index: index,
                route_table: 100,
                dns_slot: "fixture".into(),
            },
            vec![],
            start,
            5,
            5,
            30,
        )?;
        let result = (|| -> io::Result<()> {
            let mut startup = false;
            loop {
                let now = boot_seconds()?;
                let alive = child.0.try_wait()?.is_none();
                reconciler.tick(now, alive)?;
                if now.saturating_sub(start) > 25 {
                    return Err(io::Error::other("live producer acquisition timed out"));
                }
                match receiver.recv_timeout(Duration::from_millis(50)) {
                    Ok(Message::Line(read_at, line)) => {
                        let now = boot_seconds()?;
                        if now.saturating_sub(read_at) > 2 || child.0.try_wait()?.is_some() {
                            return Err(io::Error::other("late record or dead producer"));
                        }
                        if line == "withdraw reason=startup" && !startup {
                            reconciler.record(now, true, &line)?;
                            startup = true;
                        } else if startup && line.starts_with("lease ") {
                            reconciler.record(now, true, &line)?;
                            break;
                        } else {
                            return Err(io::Error::other("unexpected producer record"));
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => (),
                    _ => return Err(io::Error::other("producer stream ended or overflowed")),
                }
            }
            state(true)?;
            if *dns.borrow() != [Ipv4Addr::new(198, 18, 0, 53)] {
                return Err(io::Error::other("live DNS slot mismatch"));
            }
            println!("wan_reconcile_live_apply=passed");
            io::stdout().flush()?;
            // SIGKILL prevents the producer's orderly shutdown record. Reap it
            // before treating liveness as false; stdin remains open throughout.
            child.0.kill()?;
            if child.0.wait()?.signal() != Some(nix::libc::SIGKILL) {
                return Err(io::Error::other("producer was not killed"));
            }
            if reconciler.tick(boot_seconds()?, false).is_ok() {
                return Err(io::Error::other("producer loss was not fenced"));
            }
            state(false)?;
            if !dns.borrow().is_empty() {
                return Err(io::Error::other("DNS slot not cleared on producer death"));
            }
            match receiver.recv_timeout(Duration::from_secs(3)) {
                Ok(Message::Eof) => (),
                _ => return Err(io::Error::other("unexpected record after producer death")),
            }
            println!("wan_reconcile_live_sigkill_withdrawal=passed");
            Ok(())
        })();
        // Explicit cleanup even on an earlier fixture error; Drop is not enough.
        match (result, reconciler.shutdown()) {
            (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
                "live fixture failed: {error}; cleanup failed: {cleanup}"
            ))),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    pub(super) fn run() -> Result<(), Box<dyn std::error::Error>> {
        if std::env::args().skip(1).collect::<Vec<_>>() != ["--disposable-ci-vm"]
            || std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
            || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
            || std::env::var("GITHUB_EVENT_NAME").as_deref() != Ok("workflow_dispatch")
            || std::fs::read_link("/proc/self/ns/net")? == std::fs::read_link("/proc/1/ns/net")?
        {
            return Err(
                io::Error::other("requires disposable hosted VM and separate namespace").into(),
            );
        }
        let mut input = String::new();
        io::stdin().take(4097).read_to_string(&mut input)?;
        if input.len() > 4096 {
            return Err(io::Error::other("fixture input too large").into());
        }
        let lines: Vec<_> = input.lines().collect();
        if lines.len() != 3
            || lines[0] != "withdraw reason=startup"
            || !lines[1].starts_with("lease ")
            || lines[2] != "withdraw reason=shutdown"
        {
            return Err(io::Error::other("missing actual supervisor records").into());
        }
        let expires: u64 = lines[1]
            .split(' ')
            .find_map(|v| v.strip_prefix("expires_in="))
            .ok_or_else(|| io::Error::other("expiry absent"))?
            .parse()?;
        if !(10..=120).contains(&expires) {
            return Err(io::Error::other("unexpected fixture expiry").into());
        }
        state(false)?;
        let index = nix::net::if_::if_nametoindex("eth0").map_err(io::Error::other)?;
        let dns = Rc::new(RefCell::new(Vec::new()));
        let executor = FixedExecutor {
            index,
            address_added: false,
            route_added: false,
            dns: dns.clone(),
        };
        let mut reconciler = Reconciler::new(
            executor,
            Scope {
                interface_index: index,
                route_table: 100,
                dns_slot: "fixture".into(),
            },
            vec![],
            0,
            1,
            2,
            200,
        )?;
        reconciler.record(0, true, lines[0])?;
        reconciler.record(1, true, lines[1])?;
        state(true)?;
        if *dns.borrow() != [Ipv4Addr::new(198, 18, 0, 53)] {
            return Err(io::Error::other("DNS slot mismatch").into());
        }
        println!("wan_reconcile_apply=passed");
        for now in 2..expires {
            reconciler.tick(now, true)?;
        }
        if reconciler.tick(expires, true).is_ok() {
            return Err(io::Error::other("expiry not fenced").into());
        }
        state(false)?;
        if !dns.borrow().is_empty() {
            return Err(io::Error::other("DNS slot not cleared").into());
        }
        println!("wan_reconcile_expiry=passed");
        reconciler.record(expires + 1, true, lines[0])?;
        reconciler.record(expires + 2, true, lines[1])?;
        state(true)?;
        reconciler.record(expires + 3, true, lines[2])?;
        state(false)?;
        if !dns.borrow().is_empty() {
            return Err(io::Error::other("DNS slot not cleared on withdrawal").into());
        }
        println!("wan_reconcile_eof_withdrawal=passed");
        // Linux can remove the fixture's limited-broadcast route when the last
        // eth0 IPv4 address is deleted during replay. Restore only that fixed
        // route, without replacing an unexpected route or installing a server
        // reverse route. This is a lab prerequisite, not WAN provisioning.
        let route = || {
            ip(&[
                "-4",
                "route",
                "show",
                "table",
                "local",
                "exact",
                "255.255.255.255/32",
            ])
        };
        if !fixture_broadcast_route(&route()?)? {
            ip(&[
                "-4",
                "route",
                "add",
                "broadcast",
                "255.255.255.255/32",
                "dev",
                "eth0",
            ])?;
        }
        if !fixture_broadcast_route(&route()?)? {
            return Err(io::Error::other("fixture broadcast route missing").into());
        }
        let server_route = Command::new("ip")
            .args(["-4", "route", "get", ROUTER])
            .output()?;
        if server_route.status.code() != Some(2)
            || !String::from_utf8_lossy(&server_route.stderr).contains("Network is unreachable")
        {
            return Err(io::Error::other("server route lookup did not report unreachable").into());
        }
        state(false)?;
        println!("wan_reconcile_live_broadcast_route=passed");
        live_producer(index)?;
        Ok(())
    }
}
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::run()
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
}
