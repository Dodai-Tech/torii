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
    use super::{TableState, apply_batch, expected_rejection, replacement};
    use std::io;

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
