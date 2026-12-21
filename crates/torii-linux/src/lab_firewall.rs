//! Disposable GitHub-hosted Linux namespace firewall experiment.
//!
//! This is not a gateway apply or rollback implementation. It only creates its
//! own empty network namespace and manages one Torii table in that namespace.

use std::io;

/// Results from testing nftables atomic rejection of a deliberately invalid batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicRejection {
    /// Whether `nft --check` rejected the deliberately invalid batch.
    pub check_rejected: bool,
    /// Whether submitting the invalid batch was rejected.
    pub apply_rejected: bool,
    /// Whether the table listing remained identical after rejection.
    pub table_unchanged: bool,
}

/// An executor owning a freshly created, isolated network namespace.
///
/// This is deliberately unavailable in ordinary deployment. Its environment
/// checks guard against accidents, not a hostile root user or spoofed environment.
#[derive(Debug)]
pub struct LabFirewall {
    #[cfg(target_os = "linux")]
    namespace: Option<String>,
    #[cfg(target_os = "linux")]
    state: TableState,
}

impl LabFirewall {
    /// Create a new empty lab namespace on a manually dispatched GitHub runner.
    ///
    /// The caller must pass `true` to explicitly opt in. This does not attach
    /// interfaces, enable forwarding, alter the host ruleset, or start a timer.
    ///
    /// # Errors
    /// Returns an error on non-Linux hosts, without explicit opt-in, outside a
    /// GitHub-hosted manual workflow, or if namespace creation fails.
    pub fn create(disposable_vm: bool) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux::create(disposable_vm)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = disposable_vm;
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    /// Atomically create or replace the lab namespace's Torii IPv4 table.
    ///
    /// The first call creates the table; later calls delete and recreate only
    /// that table in one nftables transaction. No arbitrary commands are accepted.
    /// This does not protect router-local services, IPv6, or configure interfaces.
    ///
    /// # Errors
    /// Returns an error if rendering, namespace verification, or nft fails.
    pub fn apply(&mut self, config: &crate::Config) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let preview = crate::firewall::render(config).map_err(io::Error::other)?;
            let namespace = self.namespace.as_deref().ok_or_else(closed)?;
            linux::verify_namespace(namespace)?;
            apply_batch(&mut self.state, &preview, |check, batch| {
                let args: &[&str] = if check {
                    &["--check", "-f", "-"]
                } else {
                    &["-f", "-"]
                };
                linux::nft(namespace, args, batch).map(|_| ())
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    /// Read the owned table for lab-only before/after comparisons.
    ///
    /// # Errors
    /// Returns an error if no table has been applied or it cannot be inspected.
    pub fn table_snapshot(&self) -> io::Result<String> {
        #[cfg(target_os = "linux")]
        {
            if self.state != TableState::Applied {
                return Err(io::Error::other("apply a table before inspecting it"));
            }
            let namespace = self.namespace.as_deref().ok_or_else(closed)?;
            linux::verify_namespace(namespace)?;
            linux::nft(namespace, &["list", "table", "ip", "torii_gateway"], "")
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    /// Run an experiment with a fixed, disconnected LAN/WAN peer topology.
    ///
    /// The callback has no access to the namespace names or arbitrary commands.
    /// The topology is removed on return or error, with a best-effort drop fallback.
    ///
    /// # Errors
    /// Returns an error if topology setup, the callback, or cleanup fails.
    pub fn with_fixture(
        &mut self,
        test: impl FnOnce(&mut Self, &LabProbes) -> io::Result<()>,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let namespace = self.namespace.as_deref().ok_or_else(closed)?;
            linux::verify_namespace(namespace)?;
            let probes = LabProbes {
                fixture: linux::Fixture::create(namespace)?,
            };
            let result = test(self, &probes);
            let cleanup = probes.fixture.close();
            combine_results(result, cleanup)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = test;
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    /// Verify a deliberately invalid batch is rejected without changing the table.
    ///
    /// This is a lab self-test, not a general arbitrary-rules interface. No other
    /// process should modify the namespace while the test runs.
    ///
    /// # Errors
    /// Returns an error if no table has been applied or it cannot be inspected.
    pub fn verify_atomic_rejection(&self) -> io::Result<AtomicRejection> {
        #[cfg(target_os = "linux")]
        {
            if self.state != TableState::Applied {
                return Err(io::Error::other("apply a table before testing rejection"));
            }
            let namespace = self.namespace.as_deref().ok_or_else(closed)?;
            linux::verify_namespace(namespace)?;
            let before = linux::nft(namespace, &["list", "table", "ip", "torii_gateway"], "")?;
            // Valid mutation first, invalid command second. The batch must be atomic.
            let invalid = "add rule ip torii_gateway forward counter\nadd rule ip torii_gateway nonexistent counter\n";
            let check_rejected =
                expected_rejection(linux::nft(namespace, &["--check", "-f", "-"], invalid))?;
            let apply_rejected = expected_rejection(linux::nft(namespace, &["-f", "-"], invalid))?;
            let after = linux::nft(namespace, &["list", "table", "ip", "torii_gateway"], "")?;
            Ok(AtomicRejection {
                check_rejected,
                apply_rejected,
                table_unchanged: before == after,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    /// Exercise a valid disruptive candidate and explicit restoration in a fixed fixture.
    ///
    /// Creates two disposable peer namespaces owned by this lab. A LAN-to-WAN
    /// ping must succeed, fail after a valid subnet change, and succeed after
    /// restoring the original config; the local gateway IP remains reachable.
    /// No watchdog, recovery journal, or management service is involved.
    ///
    /// # Errors
    /// Returns an error if fixture setup, a probe, application, or cleanup fails.
    pub fn verify_valid_restoration(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let known_text = include_str!("../assets/gateway.toml");
            let candidate_text = known_text.replace("192.168.10.1", "192.168.11.1");
            let known = crate::parse_config(known_text).map_err(io::Error::other)?;
            let candidate = crate::parse_config(&candidate_text).map_err(io::Error::other)?;
            self.with_fixture(|lab, probes| {
                lab.apply(&known)?;
                probes.gateway()?;
                probes.forwarding(true)?;
                lab.apply(&candidate)?;
                probes.gateway()?;
                probes.forwarding(false)?;
                lab.apply(&known)?;
                probes.gateway()?;
                probes.forwarding(true)
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    /// Remove the owned namespace. Errors are surfaced to the caller.
    ///
    /// # Errors
    /// Returns an error if deletion fails. Drop also makes a best-effort attempt.
    pub fn close(mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            if let Some(namespace) = &self.namespace {
                linux::remove(namespace)?;
                self.namespace = None;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &mut self;
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }
}

/// Fixed ICMP probes for the disconnected lab topology; not a management check.
#[derive(Debug)]
pub struct LabProbes {
    #[cfg(target_os = "linux")]
    fixture: linux::Fixture,
}

impl LabProbes {
    /// Check LAN and WAN peers can reach their gateway IPs.
    ///
    /// # Errors
    /// Returns an error if either local gateway sentinel is unreachable.
    pub fn gateway(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.fixture.probe_gateway()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    /// Require the LAN-to-WAN ICMP roundtrip to match `expected`.
    ///
    /// # Errors
    /// Returns an error on unexpected probe results or execution failures.
    pub fn forwarding(&self, expected: bool) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.fixture.probe_forwarding(expected)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = expected;
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }

    /// Check that an unsolicited WAN-to-LAN probe is denied with a return route.
    ///
    /// # Errors
    /// Returns an error on unexpected probe results, route setup, or cleanup.
    pub fn wan_denied(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.fixture.probe_wan_denied()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(io::ErrorKind::Unsupported, "requires Linux"))
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn combine_results(result: io::Result<()>, cleanup: io::Result<()>) -> io::Result<()> {
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
            "lab failed: {error}; cleanup failed: {cleanup}"
        ))),
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableState {
    Empty,
    Applied,
    Unknown,
}

#[cfg(any(target_os = "linux", test))]
fn apply_batch(
    state: &mut TableState,
    preview: &str,
    mut run: impl FnMut(bool, &str) -> io::Result<()>,
) -> io::Result<()> {
    if *state == TableState::Unknown {
        return Err(io::Error::other(
            "previous apply result uncertain; destroy the lab",
        ));
    }
    let batch = replacement(*state == TableState::Applied, preview);
    run(true, &batch)?;
    // Once submission begins, an I/O failure cannot establish whether it committed.
    *state = TableState::Unknown;
    run(false, &batch)?;
    *state = TableState::Applied;
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn replacement(applied: bool, preview: &str) -> String {
    if applied {
        format!("delete table ip torii_gateway\n{preview}")
    } else {
        preview.to_owned()
    }
}

#[cfg(any(target_os = "linux", test))]
fn expected_rejection(result: io::Result<String>) -> io::Result<bool> {
    match result {
        Ok(_) => Ok(false),
        Err(error)
            if error.to_string().contains("nonexistent")
                && error.to_string().contains("No such file or directory") =>
        {
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn closed() -> io::Error {
    io::Error::other("lab namespace is closed")
}

#[cfg(target_os = "linux")]
impl Drop for LabFirewall {
    fn drop(&mut self) {
        if let Some(namespace) = &self.namespace {
            let _ = linux::remove(namespace);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::LabFirewall;
    use std::io::{self, Write};
    use std::os::unix::fs::MetadataExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    const IP: &str = "/usr/sbin/ip";
    const NFT: &str = "/usr/sbin/nft";

    pub(super) fn create(opt_in: bool) -> io::Result<LabFirewall> {
        if !opt_in
            || std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
            || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
            || std::env::var("GITHUB_EVENT_NAME").as_deref() != Ok("workflow_dispatch")
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "requires explicit opt-in on a manually dispatched disposable GitHub-hosted VM",
            ));
        }
        let name = format!(
            "torii-lab-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        run(IP, &["netns", "add", &name], "")?;
        let lab = LabFirewall {
            namespace: Some(name),
            state: super::TableState::Empty,
        };
        verify_namespace(lab.namespace.as_deref().ok_or_else(super::closed)?)?;
        Ok(lab)
    }

    pub(super) fn verify_namespace(name: &str) -> io::Result<()> {
        let host = std::fs::metadata("/proc/self/ns/net")?;
        let target = std::fs::metadata(format!("/var/run/netns/{name}"))?;
        if host.dev() == target.dev() && host.ino() == target.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing current network namespace",
            ));
        }
        Ok(())
    }

    /// Fixed topology only: peers cannot be provided by callers.
    #[derive(Debug)]
    pub(super) struct Fixture {
        lan: Option<String>,
        wan: Option<String>,
    }

    impl Fixture {
        pub(super) fn create(gateway: &str) -> io::Result<Self> {
            let mut fixture = Self {
                lan: None,
                wan: None,
            };
            let lan = format!("{gateway}-lan");
            let wan = format!("{gateway}-wan");
            run(IP, &["netns", "add", &lan], "")?;
            fixture.lan = Some(lan.clone());
            run(IP, &["netns", "add", &wan], "")?;
            fixture.wan = Some(wan.clone());
            for ns in [gateway, lan.as_str(), wan.as_str()] {
                run(IP, &["-n", ns, "link", "set", "lo", "up"], "")?;
            }
            for args in [
                vec![
                    "-n", gateway, "link", "add", "eth1", "type", "veth", "peer", "name", "lc",
                ],
                vec!["-n", gateway, "link", "set", "lc", "netns", &lan],
                vec![
                    "-n", gateway, "link", "add", "eth0", "type", "veth", "peer", "name", "wc",
                ],
                vec!["-n", gateway, "link", "set", "wc", "netns", &wan],
                vec![
                    "-n",
                    gateway,
                    "addr",
                    "add",
                    "192.168.10.1/24",
                    "dev",
                    "eth1",
                ],
                vec!["-n", gateway, "addr", "add", "198.18.0.1/24", "dev", "eth0"],
                vec!["-n", &lan, "addr", "add", "192.168.10.2/24", "dev", "lc"],
                vec!["-n", &wan, "addr", "add", "198.18.0.2/24", "dev", "wc"],
                vec!["-n", gateway, "link", "set", "eth1", "up"],
                vec!["-n", gateway, "link", "set", "eth0", "up"],
                vec!["-n", &lan, "link", "set", "lc", "up"],
                vec!["-n", &wan, "link", "set", "wc", "up"],
                vec!["-n", &lan, "route", "add", "default", "via", "192.168.10.1"],
                vec![
                    "netns",
                    "exec",
                    gateway,
                    "/usr/sbin/sysctl",
                    "-q",
                    "-w",
                    "net.ipv4.ip_forward=1",
                ],
            ] {
                run(IP, &args, "")?;
            }
            Ok(fixture)
        }

        pub(super) fn probe_gateway(&self) -> io::Result<()> {
            let lan = self.lan.as_deref().ok_or_else(super::closed)?;
            let wan = self.wan.as_deref().ok_or_else(super::closed)?;
            Self::ping(lan, "192.168.10.1", true)?;
            Self::ping(wan, "198.18.0.1", true)
        }

        pub(super) fn probe_forwarding(&self, expected: bool) -> io::Result<()> {
            let lan = self.lan.as_deref().ok_or_else(super::closed)?;
            Self::ping(lan, "198.18.0.2", expected)
        }

        pub(super) fn probe_wan_denied(&self) -> io::Result<()> {
            let wan = self.wan.as_deref().ok_or_else(super::closed)?;
            let args = [
                "-n",
                wan,
                "route",
                "add",
                "192.168.10.0/24",
                "via",
                "198.18.0.1",
            ];
            run(IP, &args, "")?;
            let probe = Self::ping(wan, "192.168.10.2", false);
            let cleanup = run(
                IP,
                &[
                    "-n",
                    wan,
                    "route",
                    "del",
                    "192.168.10.0/24",
                    "via",
                    "198.18.0.1",
                ],
                "",
            );
            super::combine_results(probe, cleanup.map(|_| ()))
        }

        fn ping(namespace: &str, address: &str, expected: bool) -> io::Result<()> {
            let status = Command::new(IP)
                .args([
                    "netns",
                    "exec",
                    namespace,
                    "/usr/bin/ping",
                    "-n",
                    "-c",
                    "1",
                    "-W",
                    "2",
                    address,
                ])
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            if status.code() == Some(if expected { 0 } else { 1 }) {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "unexpected ping result for {address}: {status}"
                )))
            }
        }

        pub(super) fn close(mut self) -> io::Result<()> {
            let mut first_error = None;
            for peer in [&mut self.wan, &mut self.lan] {
                if let Some(name) = peer.as_deref() {
                    match remove(name) {
                        Ok(()) => *peer = None,
                        Err(error) => {
                            if first_error.is_none() {
                                first_error = Some(error);
                            }
                        }
                    }
                }
            }
            first_error.map_or(Ok(()), Err)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for name in [&self.wan, &self.lan].into_iter().flatten() {
                let _ = remove(name);
            }
        }
    }

    pub(super) fn nft(name: &str, args: &[&str], input: &str) -> io::Result<String> {
        let mut command = vec!["netns", "exec", name, NFT];
        command.extend_from_slice(args);
        run(IP, &command, input)
    }

    pub(super) fn remove(name: &str) -> io::Result<()> {
        run(IP, &["netns", "delete", name], "").map(|_| ())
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
            None => Err(io::Error::other("child stdin unavailable")),
        };
        let output = child.wait_with_output()?;
        written?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "{program} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        String::from_utf8(output.stdout).map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::{TableState, apply_batch, combine_results, expected_rejection, replacement};
    use std::io;

    #[test]
    fn fixture_cleanup_failure_is_reported_even_when_probe_fails() {
        let error = combine_results(
            Err(io::Error::other("probe failure")),
            Err(io::Error::other("cleanup failure")),
        )
        .expect_err("both failures must be surfaced");
        assert!(error.to_string().contains("probe failure"));
        assert!(error.to_string().contains("cleanup failure"));
        assert!(combine_results(Ok(()), Ok(())).is_ok());
        assert!(combine_results(Ok(()), Err(io::Error::other("cleanup"))).is_err());
        assert!(combine_results(Err(io::Error::other("probe")), Ok(())).is_err());
    }

    #[test]
    fn restoration_fixture_candidate_is_valid_and_changes_forwarding_subnet()
    -> Result<(), Box<dyn std::error::Error>> {
        let source = include_str!("../assets/gateway.toml");
        let original = crate::parse_config(source)?;
        let candidate = crate::parse_config(&source.replace("192.168.10.1", "192.168.11.1"))?;
        let initial_rules = crate::firewall::render(&original)?;
        let candidate_rules = crate::firewall::render(&candidate)?;
        assert!(initial_rules.contains("ip saddr 192.168.10.0/24"));
        assert!(candidate_rules.contains("ip saddr 192.168.11.0/24"));
        assert!(initial_rules.contains("iifname \"eth1\" oifname \"eth0\""));
        assert!(candidate_rules.contains("iifname \"eth1\" oifname \"eth0\""));
        Ok(())
    }

    #[test]
    fn first_and_replacement_are_limited_to_owned_table() {
        let preview = "table ip torii_gateway { }\n";
        assert_eq!(replacement(false, preview), preview);
        assert_eq!(
            replacement(true, preview),
            "delete table ip torii_gateway\ntable ip torii_gateway { }\n"
        );
    }

    #[test]
    fn rejection_test_never_mistakes_io_failures_for_expected_rule_error() {
        assert!(
            expected_rejection(Err(io::Error::other(
                "nonexistent: No such file or directory"
            )))
            .expect("expected")
        );
        assert!(expected_rejection(Err(io::Error::other("permission denied"))).is_err());
        assert!(!expected_rejection(Ok(String::new())).expect("accepted"));
    }

    #[test]
    fn mocked_checks_gate_submissions_and_unknown_outcomes_block_retries() {
        let mut state = TableState::Empty;
        let mut calls = Vec::new();
        apply_batch(&mut state, "preview", |check, batch| {
            calls.push((check, batch.to_owned()));
            Ok(())
        })
        .expect("first apply");
        assert_eq!(state, TableState::Applied);
        assert_eq!(
            calls,
            [(true, "preview".to_owned()), (false, "preview".to_owned())]
        );
        calls.clear();
        let failure = apply_batch(&mut state, "next", |check, batch| {
            calls.push((check, batch.to_owned()));
            Err(io::Error::other("rejected"))
        });
        assert!(failure.is_err());
        assert_eq!(
            calls,
            [(true, "delete table ip torii_gateway\nnext".to_owned())]
        );
        assert_eq!(state, TableState::Applied);
        let failure = apply_batch(&mut state, "next", |check, _| {
            if check {
                Ok(())
            } else {
                Err(io::Error::other("lost response"))
            }
        });
        assert!(failure.is_err());
        assert_eq!(state, TableState::Unknown);
        assert!(apply_batch(&mut state, "next", |_, _| panic!("must not execute")).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_opt_in_is_required_before_any_command() {
        assert_eq!(
            super::LabFirewall::create(false)
                .expect_err("opt-in required")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_is_explicitly_unsupported() {
        assert_eq!(
            super::LabFirewall::create(true)
                .expect_err("non-Linux")
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}
