//! Fixture-only separate-UID snapshot handoff for the disposable Linux lab.
//!
//! `publish-private` calls the unchanged [`torii::status_publish::publish`], so
//! the lab observes the current private-directory contract. `publish-handoff`
//! models *any* proposed mode matrix: it creates a new temporary file with an
//! explicit mode in the destination directory, syncs it, renames it over the
//! destination and syncs the directory. `publish-handoff-descriptor` (Linux)
//! calls the real experimental [`torii::status_handoff_publish::Publisher`],
//! which publishes exactly one least-privilege shape from a verified directory
//! descriptor. `read` and `probe-write` measure what a distinct reader UID may
//! do. `supervise-inert` (Linux) is the smallest falsifiable supervision shape:
//! it spawns its own immediate `Child` plus a same-executable decoy, requires a
//! bounded readiness report that proves closed stdin, signals the recorded
//! `/proc` identity only, and reaps with bounded waits. `inert-child` is the
//! child side of that proof. Nothing here is shipped, wired to the CLI, starts a
//! service, or is permission to change the publisher.

#[cfg(unix)]
mod handoff {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    const OP_PRIVATE: &str = "publish-private";
    const OP_HANDOFF: &str = "publish-handoff";
    const OP_DESCRIPTOR: &str = "publish-handoff-descriptor";
    const OP_READ: &str = "read";
    const OP_PROBE: &str = "probe-write";
    const OP_SUPERVISE: &str = "supervise-inert";
    const OP_INERT: &str = "inert-child";
    const ID: &str = "fixture";
    const OBSERVED_MS: u64 = 1_700_000_000_000;
    const MAX_SNAPSHOT: u64 = 65_536;
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    #[derive(Debug)]
    pub(super) struct Denial {
        pub(super) op: &'static str,
        pub(super) error: io::Error,
    }

    fn deny<T>(op: &'static str, error: io::Error) -> Result<T, Denial> {
        Err(Denial { op, error })
    }

    fn invalid(op: &'static str, message: &str) -> Denial {
        Denial {
            op,
            error: io::Error::new(io::ErrorKind::InvalidInput, message.to_owned()),
        }
    }

    /// A fixed observation: this lab measures access, never freshness.
    fn payload() -> Vec<u8> {
        use prost::Message;
        torii::status::observed(ID.to_owned(), Some(OBSERVED_MS), &[]).encode_to_vec()
    }

    /// One labelled observation. The service phase needs a distinguishable id
    /// per publication and a fresh timestamp for its own age check; nothing
    /// about this value is authenticated.
    #[cfg(target_os = "linux")]
    fn labelled(id: &str, observed: u64) -> Vec<u8> {
        use prost::Message;
        torii::status::observed(id.to_owned(), Some(observed), &[]).encode_to_vec()
    }

    #[cfg(target_os = "linux")]
    fn label(text: &str) -> Option<&str> {
        (!text.is_empty()
            && text.len() <= 16
            && text
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
        .then_some(text)
    }

    /// `now` or an explicit millisecond value; the caller owns the clock.
    #[cfg(target_os = "linux")]
    fn observation(text: &str) -> Option<u64> {
        if text == "now" {
            use std::time::{SystemTime, UNIX_EPOCH};
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
            return u64::try_from(now.as_millis()).ok();
        }
        text.parse().ok()
    }

    fn mode_of(path: &Path) -> io::Result<u32> {
        Ok(std::fs::metadata(path)?.permissions().mode() & 0o7777)
    }

    fn publish_private(file: &str) -> Result<String, Denial> {
        let op = OP_PRIVATE;
        let bytes = payload();
        torii::status_publish::publish(Path::new(file), &bytes)
            .map_err(|error| Denial { op, error })?;
        let file_mode = mode_of(Path::new(file)).map_err(|error| Denial { op, error })?;
        Ok(format!("bytes={} file_mode={file_mode:03o}", bytes.len()))
    }

    fn publish_handoff(directory: &str, file: &str, requested: &str) -> Result<String, Denial> {
        let op = OP_HANDOFF;
        let Some(requested) = u32::from_str_radix(requested, 8)
            .ok()
            .filter(|m| *m <= 0o777)
        else {
            return deny(
                op,
                invalid(op, "octal file mode without special bits required").error,
            );
        };
        let directory = Path::new(directory);
        let file = Path::new(file);
        if !directory.is_absolute() || !file.is_absolute() {
            return deny(op, invalid(op, "absolute paths required").error);
        }
        if !std::fs::symlink_metadata(directory)
            .map_err(|error| Denial { op, error })?
            .is_dir()
        {
            return deny(op, invalid(op, "destination is not a directory").error);
        }
        let temporary = directory.join(format!(
            ".status-handoff-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let bytes = payload();
        // The mode is set at creation: a later chmod leaves a readable window.
        let mut handle = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(requested)
            .open(&temporary)
            .map_err(|error| Denial { op, error })?;
        let cleanup = Temp(temporary);
        handle
            .write_all(&bytes)
            .and_then(|()| handle.sync_all())
            .map_err(|error| Denial { op, error })?;
        drop(handle);
        std::fs::rename(&cleanup.0, file).map_err(|error| Denial { op, error })?;
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| Denial { op, error })?;
        let file_mode = mode_of(file).map_err(|error| Denial { op, error })?;
        Ok(format!("bytes={} file_mode={file_mode:03o}", bytes.len()))
    }

    /// Exercise the real descriptor-backed prototype, not a mode matrix model.
    #[cfg(target_os = "linux")]
    fn publish_descriptor(
        directory: &str,
        file: &str,
        owner: &str,
        group: &str,
        id: Option<&str>,
        observed: Option<&str>,
    ) -> Result<String, Denial> {
        use torii::status_handoff_publish::{Expected, Publisher};
        let op = OP_DESCRIPTOR;
        let id = match id {
            None => ID,
            Some(text) => label(text).ok_or_else(|| invalid(op, "unsafe snapshot label"))?,
        };
        let observed = match observed {
            None => OBSERVED_MS,
            Some(text) => {
                observation(text).ok_or_else(|| invalid(op, "unreadable observation time"))?
            }
        };
        let number = |text: &str| -> Result<u32, Denial> {
            text.parse::<u32>()
                .map_err(|_| invalid(op, "decimal uid and gid required"))
        };
        let directory = Path::new(directory);
        let name = Path::new(file)
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| invalid(op, "absolute file path required"))?;
        if !directory.is_absolute() || !Path::new(file).is_absolute() {
            return deny(op, invalid(op, "absolute paths required").error);
        }
        let publisher = Publisher::open(
            directory,
            Expected {
                owner: number(owner)?,
                group: number(group)?,
            },
        )
        .map_err(|error| Denial { op, error })?;
        let report = publisher
            .publish(name, &labelled(id, observed))
            .map_err(|error| Denial { op, error })?;
        Ok(format!(
            "bytes={} id={id} observed={observed}",
            report.bytes
        ))
    }

    #[cfg(not(target_os = "linux"))]
    fn publish_descriptor(
        _directory: &str,
        _file: &str,
        _owner: &str,
        _group: &str,
        _id: Option<&str>,
        _observed: Option<&str>,
    ) -> Result<String, Denial> {
        deny(
            OP_DESCRIPTOR,
            invalid(OP_DESCRIPTOR, "the descriptor prototype is Linux only").error,
        )
    }

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Bounded read and decode: access plus a usable snapshot, not access alone.
    fn read(file: &str) -> Result<String, Denial> {
        use prost::Message;
        let op = OP_READ;
        let mut bytes = Vec::new();
        File::open(file)
            .and_then(|file| file.take(MAX_SNAPSHOT + 1).read_to_end(&mut bytes))
            .map_err(|error| Denial { op, error })?;
        if bytes.len() as u64 > MAX_SNAPSHOT {
            return deny(op, invalid(op, "snapshot exceeds 65536 bytes").error);
        }
        let status =
            torii::status::v1::GatewayStatus::decode(bytes.as_slice()).map_err(|error| Denial {
                op,
                error: io::Error::new(io::ErrorKind::InvalidData, error),
            })?;
        let observed = status.observed_at_unix_ms.ok_or_else(|| Denial {
            op,
            error: io::Error::new(io::ErrorKind::InvalidData, "observation time missing"),
        })?;
        Ok(format!(
            "bytes={} id={} observed={observed}",
            bytes.len(),
            status.gateway_id
        ))
    }

    /// Every escape a reader could try must be denied; a success fails the lab.
    fn probe_write(directory: &str, file: &str) -> Result<String, Denial> {
        let op = OP_PROBE;
        let directory = Path::new(directory);
        let file = Path::new(file);
        let created = directory.join("reader-created");
        if OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&created)
            .is_ok()
        {
            let _ = std::fs::remove_file(&created);
            return deny(op, invalid(op, "reader created a file").error);
        }
        let scratch = std::env::temp_dir().join(format!(
            ".status-probe-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&scratch, b"probe").map_err(|error| Denial { op, error })?;
        let replaced = std::fs::rename(&scratch, file);
        let _ = std::fs::remove_file(&scratch);
        if replaced.is_ok() {
            return deny(op, invalid(op, "reader replaced the snapshot").error);
        }
        if std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o666)).is_ok() {
            return deny(op, invalid(op, "reader changed the mode").error);
        }
        Ok("create=denied replace=denied chmod=denied".to_owned())
    }

    /// Inert child supervision: the smallest falsifiable shape a status
    /// supervisor needs, without a service, certificate or socket.
    ///
    /// The parent spawns its own immediate `Child`, never a process it found by
    /// name, and signals that pid only after re-reading its `/proc` identity. A
    /// pid alone is not an identity: the kernel can reuse it, so the recorded
    /// start time must still match before a signal is sent.
    #[cfg(target_os = "linux")]
    mod supervise {
        use std::io::{self, Read, Write};
        use std::os::unix::process::ExitStatusExt;
        use std::path::{Path, PathBuf};
        use std::process::{Child, Command, ExitStatus, Stdio};
        use std::time::{Duration, Instant};

        use rustix::process::{Pid, Signal};

        use super::{Denial, OP_INERT, OP_SUPERVISE};

        /// Poll interval for readiness, liveness and reaping.
        const POLL: Duration = Duration::from_millis(10);
        /// Largest accepted readiness or shutdown window, in milliseconds.
        const MAX_WINDOW_MS: u64 = 60_000;
        /// A broken run must not leave an unreaped inert child forever.
        const CHILD_LIFETIME: Duration = Duration::from_secs(120);

        /// A live process as `/proc` describes it: pid, start time and executable.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub(super) struct Identity {
            /// The pid the kernel reported.
            pub(super) pid: u32,
            /// Field 22 of `/proc/<pid>/stat`: start time in clock ticks.
            pub(super) start: u64,
            /// The executable the process is running, as resolved by the kernel.
            pub(super) exe: PathBuf,
        }

        /// Start time from a raw `/proc/<pid>/stat` line.
        ///
        /// The command name is parenthesised and may itself contain spaces and
        /// parentheses, so fields are counted from the last `)`.
        fn start_field(stat: &str) -> Option<u64> {
            let after = &stat[stat.rfind(')')? + 1..];
            after.split_whitespace().nth(19)?.parse().ok()
        }

        /// Read the current identity of `pid`, or `None` when it is gone.
        pub(super) fn identify(pid: u32) -> Option<Identity> {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            Some(Identity {
                pid,
                start: start_field(&stat)?,
                exe: std::fs::read_link(format!("/proc/{pid}/exe")).ok()?,
            })
        }

        fn fail(kind: io::ErrorKind, message: impl Into<String>) -> Denial {
            Denial {
                op: OP_SUPERVISE,
                error: io::Error::new(kind, message.into()),
            }
        }

        /// Wait for a complete readiness report, bounded by `deadline`.
        fn await_ready(ready: &Path, deadline: Instant) -> Result<String, Denial> {
            loop {
                if let Ok(text) = std::fs::read_to_string(ready)
                    && text.starts_with("ready ")
                {
                    return Ok(text);
                }
                if Instant::now() >= deadline {
                    return Err(fail(
                        io::ErrorKind::TimedOut,
                        "no readiness report within the deadline",
                    ));
                }
                std::thread::sleep(POLL);
            }
        }

        /// Reap the child, bounded by `deadline`; `Ok(None)` if it still runs.
        fn reap(child: &mut Child, deadline: Instant) -> Result<Option<ExitStatus>, Denial> {
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => return Ok(Some(status)),
                    Ok(None) => {}
                    Err(error) => return Err(fail(error.kind(), error.to_string())),
                }
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                std::thread::sleep(POLL);
            }
        }

        /// Signal exactly `identity`, refusing a pid whose identity changed.
        fn signal_exact(child: &Child, identity: &Identity, signal: Signal) -> Result<(), Denial> {
            if child.id() != identity.pid || identify(identity.pid).as_ref() != Some(identity) {
                return Err(fail(
                    io::ErrorKind::InvalidData,
                    "the child identity changed; refusing to signal a possibly reused pid",
                ));
            }
            let pid = i32::try_from(identity.pid)
                .ok()
                .and_then(Pid::from_raw)
                .ok_or_else(|| fail(io::ErrorKind::InvalidInput, "pid out of range"))?;
            rustix::process::kill_process(pid, signal)
                .map_err(|error| fail(io::ErrorKind::Other, error.to_string()))
        }

        /// Terminate and reap one child, escalating once if the deadline passes.
        pub(super) fn stop(
            child: &mut Child,
            identity: &Identity,
            window: Duration,
        ) -> Result<ExitStatus, Denial> {
            signal_exact(child, identity, Signal::TERM)?;
            if let Some(status) = reap(child, Instant::now() + window)? {
                return Ok(status);
            }
            // Escalate exactly once. The child may also have exited on its own
            // between the timeout and the signal: keep reaping so it is still
            // collected, but report a failed escalation rather than hiding it.
            let escalated = signal_exact(child, identity, Signal::KILL);
            if let Some(status) = reap(child, Instant::now() + window)? {
                escalated?;
                return Ok(status);
            }
            escalated?;
            Err(fail(
                io::ErrorKind::TimedOut,
                "the child survived SIGTERM and SIGKILL without being reaped",
            ))
        }

        /// A child that has reported readiness, with the identity captured first.
        pub(super) struct Supervised {
            pub(super) child: Child,
            pub(super) identity: Identity,
        }

        /// Spawn the fixture as an inert child and wait for its bounded report.
        fn start(exe: &Path, ready: &Path, window: Duration) -> Result<Supervised, Denial> {
            let mut child = Command::new(exe)
                .arg(OP_INERT)
                .arg(ready)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|error| fail(error.kind(), error.to_string()))?;
            let Some(identity) = identify(child.id()) else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(fail(
                    io::ErrorKind::Other,
                    "the spawned child has no readable identity",
                ));
            };
            let report = match await_ready(ready, Instant::now() + window) {
                Ok(report) => report,
                Err(error) => {
                    let _ = stop(&mut child, &identity, window);
                    return Err(error);
                }
            };
            let reported = report
                .split_whitespace()
                .find_map(|token| token.strip_prefix("pid="))
                .and_then(|value| value.parse::<u32>().ok());
            let problems = [
                (reported != Some(identity.pid)).then_some("the report names another pid"),
                (!report.split_whitespace().any(|token| token == "stdin=eof"))
                    .then_some("the child did not see closed stdin"),
            ];
            if let Some(problem) = problems.into_iter().flatten().next() {
                let _ = stop(&mut child, &identity, window);
                return Err(fail(io::ErrorKind::InvalidData, problem));
            }
            Ok(Supervised { child, identity })
        }

        /// The inert child: report closed stdin, then wait to be signalled.
        pub(super) fn inert_child(ready: &str) -> Result<String, Denial> {
            let ready = Path::new(ready);
            if !ready.is_absolute() {
                return Err(Denial {
                    op: OP_INERT,
                    error: io::Error::new(io::ErrorKind::InvalidInput, "absolute path required"),
                });
            }
            let mut input = Vec::new();
            // A supervisor that holds stdin open blocks here and never reports
            // readiness, which is the deterministic difference this measures.
            let stdin = io::stdin().take(4096).read_to_end(&mut input);
            let state = match stdin {
                Ok(0) => "eof".to_owned(),
                Ok(read) => format!("bytes={read}"),
                Err(error) => format!("error={:?}", error.kind()),
            };
            let report = format!("ready stdin={state} pid={}\n", std::process::id());
            let temporary = ready.with_extension("tmp");
            std::fs::write(&temporary, report.as_bytes())
                .and_then(|()| std::fs::rename(&temporary, ready))
                .and_then(|()| {
                    std::fs::File::open(ready.parent().unwrap_or(ready))
                        .and_then(|directory| directory.sync_all())
                })
                .map_err(|error| Denial {
                    op: OP_INERT,
                    error,
                })?;
            let deadline = Instant::now() + CHILD_LIFETIME;
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            let mut out = io::stdout();
            let _ = writeln!(out, "inert child expired unreaped");
            Ok(format!("stdin={state} lifetime=expired"))
        }

        /// Window in milliseconds, bounded so a lab run cannot hang the runner.
        fn window(text: &str) -> Result<Duration, Denial> {
            text.parse::<u64>()
                .ok()
                .filter(|millis| (1..=MAX_WINDOW_MS).contains(millis))
                .map(Duration::from_millis)
                .ok_or_else(|| {
                    fail(
                        io::ErrorKind::InvalidInput,
                        "millisecond deadlines from 1 to 60000 required",
                    )
                })
        }

        /// Supervise one primary plus one same-executable decoy end to end.
        ///
        /// A cleanup failure never replaces the primary failure: the primary is
        /// returned first and the decoy's own error only if the primary passed.
        pub(super) fn supervise_inert(
            directory: &str,
            ready_ms: &str,
            stop_ms: &str,
        ) -> Result<String, Denial> {
            let ready_window = window(ready_ms)?;
            let stop_window = window(stop_ms)?;
            let directory = Path::new(directory);
            if !directory.is_absolute() || !directory.is_dir() {
                return Err(fail(
                    io::ErrorKind::InvalidInput,
                    "an absolute existing directory is required",
                ));
            }
            let exe =
                std::env::current_exe().map_err(|error| fail(error.kind(), error.to_string()))?;
            // The decoy is the same executable with the same name: any kill by
            // name or by process group would take it too.
            let mut decoy = start(&exe, &directory.join("decoy.ready"), ready_window)?;
            let primary = (|| {
                let mut primary = start(&exe, &directory.join("primary.ready"), ready_window)?;
                let pid = primary.identity.pid;
                let status = stop(&mut primary.child, &primary.identity, stop_window)?;
                if status.signal() != Some(Signal::TERM.as_raw()) {
                    return Err(fail(
                        io::ErrorKind::Other,
                        format!("the primary ended as {status:?}, not by SIGTERM"),
                    ));
                }
                if identify(decoy.identity.pid).as_ref() != Some(&decoy.identity) {
                    return Err(fail(
                        io::ErrorKind::Other,
                        "the scoped termination also affected the decoy",
                    ));
                }
                Ok(pid)
            })();
            let decoy_status = stop(&mut decoy.child, &decoy.identity, stop_window);
            let primary_pid = primary?;
            let decoy_status = decoy_status?;
            Ok(format!(
                "children=2 stdin=eof identity=verified primary=signalled decoy=intact reaped=2 stopped={} primary_pid={primary_pid} decoy_pid={}",
                if decoy_status.signal() == Some(Signal::TERM.as_raw()) {
                    "signalled"
                } else {
                    "exited"
                },
                decoy.identity.pid,
            ))
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            fn sleeping_child() -> Child {
                Command::new("sleep")
                    .arg("30")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn a sleeping child")
            }

            #[test]
            fn start_time_is_counted_after_the_command_name() {
                let zeros = (0..18).map(|_| "0").collect::<Vec<_>>().join(" ");
                let stat = format!("42 (a b) (c)) R {zeros} 12345 0");
                assert_eq!(start_field(&stat), Some(12_345));
                assert_eq!(start_field("42 (x) R"), None);
                assert_eq!(start_field("no parentheses at all"), None);
            }

            #[test]
            fn a_changed_identity_is_never_signalled() {
                let mut child = sleeping_child();
                let actual = identify(child.id()).expect("read the child identity");
                let mut stale = actual.clone();
                stale.start += 1;
                let error = signal_exact(&child, &stale, Signal::TERM)
                    .expect_err("a stale identity must refuse");
                assert_eq!(error.op, OP_SUPERVISE);
                assert_eq!(error.error.kind(), io::ErrorKind::InvalidData);
                assert!(
                    child.try_wait().expect("poll the child").is_none(),
                    "the unrelated process was signalled anyway"
                );
                stop(&mut child, &actual, Duration::from_secs(10)).expect("stop the child");
            }

            #[test]
            fn readiness_and_reaping_are_bounded() {
                let missing = std::env::temp_dir()
                    .join(format!("torii-ready-missing-{}", std::process::id()));
                let _ = std::fs::remove_file(&missing);
                let started = Instant::now();
                let error = await_ready(&missing, started + Duration::from_millis(80))
                    .expect_err("no report was written");
                assert_eq!(error.error.kind(), io::ErrorKind::TimedOut);
                assert!(started.elapsed() >= Duration::from_millis(80));
                assert!(started.elapsed() < Duration::from_secs(5));

                let mut child = sleeping_child();
                let identity = identify(child.id()).expect("read the child identity");
                assert!(
                    reap(&mut child, Instant::now() + Duration::from_millis(60))
                        .expect("poll the child")
                        .is_none(),
                    "a sleeping child was reported as already reaped"
                );
                stop(&mut child, &identity, Duration::from_secs(10)).expect("stop the child");
            }
        }
    }

    pub(super) fn run() -> Result<(&'static str, String), Denial> {
        let args = std::env::args().skip(1).collect::<Vec<_>>();
        let strings = args.iter().map(String::as_str).collect::<Vec<_>>();
        match strings.as_slice() {
            ["publish-private", file] => Ok((OP_PRIVATE, publish_private(file)?)),
            ["publish-handoff", directory, file, requested] => {
                Ok((OP_HANDOFF, publish_handoff(directory, file, requested)?))
            }
            ["publish-handoff-descriptor", directory, file, owner, group] => Ok((
                OP_DESCRIPTOR,
                publish_descriptor(directory, file, owner, group, None, None)?,
            )),
            ["publish-handoff-descriptor", directory, file, owner, group, id] => Ok((
                OP_DESCRIPTOR,
                publish_descriptor(directory, file, owner, group, Some(id), None)?,
            )),
            ["publish-handoff-descriptor", directory, file, owner, group, id, observed] => Ok((
                OP_DESCRIPTOR,
                publish_descriptor(directory, file, owner, group, Some(id), Some(observed))?,
            )),
            ["read", file] => Ok((OP_READ, read(file)?)),
            ["probe-write", directory, file] => Ok((OP_PROBE, probe_write(directory, file)?)),
            #[cfg(target_os = "linux")]
            ["inert-child", ready] => Ok((OP_INERT, supervise::inert_child(ready)?)),
            #[cfg(target_os = "linux")]
            ["supervise-inert", directory, ready_ms, stop_ms] => Ok((
                OP_SUPERVISE,
                supervise::supervise_inert(directory, ready_ms, stop_ms)?,
            )),
            #[cfg(not(target_os = "linux"))]
            ["inert-child", ..] => deny(
                OP_INERT,
                invalid(OP_INERT, "child supervision is Linux only").error,
            ),
            #[cfg(not(target_os = "linux"))]
            ["supervise-inert", ..] => deny(
                OP_SUPERVISE,
                invalid(OP_SUPERVISE, "child supervision is Linux only").error,
            ),
            _ => deny(
                OP_PRIVATE,
                invalid(
                    OP_PRIVATE,
                    "usage: status_handoff_fixture publish-private FILE | publish-handoff DIR FILE MODE | publish-handoff-descriptor DIR FILE UID GID [ID [OBSERVED]] | read FILE | probe-write DIR FILE | supervise-inert DIR READY_MS STOP_MS",
                )
                .error,
            ),
        }
    }
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    match handoff::run() {
        Ok((op, fields)) => {
            println!("status_handoff_fixture op={op} ok {fields}");
            std::process::ExitCode::SUCCESS
        }
        Err(denial) => {
            eprintln!(
                "status_handoff_fixture op={} denied kind={:?} message={}",
                denial.op,
                denial.error.kind(),
                denial.error
            );
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("status_handoff_fixture requires Unix");
    std::process::ExitCode::FAILURE
}
