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
//! do. Nothing here is shipped, wired to the CLI, or permission to change the
//! publisher.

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
    const ID: &str = "fixture";
    const OBSERVED_MS: u64 = 1_700_000_000_000;
    const MAX_SNAPSHOT: u64 = 65_536;
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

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

    /// A fixed observation: this lab measures access and freshness separately.
    fn payload_at(observed_ms: u64) -> Vec<u8> {
        use prost::Message;
        torii::status::observed(ID.to_owned(), Some(observed_ms), &[]).encode_to_vec()
    }

    fn payload() -> Vec<u8> {
        payload_at(OBSERVED_MS)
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
        observed_ms: Option<u64>,
    ) -> Result<String, Denial> {
        use torii::status_handoff_publish::{Expected, Publisher};
        let op = OP_DESCRIPTOR;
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
            .publish(name, &payload_at(observed_ms.unwrap_or(OBSERVED_MS)))
            .map_err(|error| Denial { op, error })?;
        Ok(format!("bytes={}", report.bytes))
    }

    #[cfg(not(target_os = "linux"))]
    fn publish_descriptor(
        _directory: &str,
        _file: &str,
        _owner: &str,
        _group: &str,
        _observed_ms: Option<u64>,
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
                publish_descriptor(directory, file, owner, group, None)?,
            )),
            ["publish-handoff-descriptor", directory, file, owner, group, observed] => {
                let observed = observed
                    .parse::<u64>()
                    .map_err(|_| invalid(OP_DESCRIPTOR, "decimal observation time required"))?;
                Ok((
                    OP_DESCRIPTOR,
                    publish_descriptor(directory, file, owner, group, Some(observed))?,
                ))
            }
            ["read", file] => Ok((OP_READ, read(file)?)),
            ["probe-write", directory, file] => Ok((OP_PROBE, probe_write(directory, file)?)),
            _ => deny(
                OP_PRIVATE,
                invalid(
                    OP_PRIVATE,
                    "usage: status_handoff_fixture publish-private FILE | publish-handoff DIR FILE MODE | publish-handoff-descriptor DIR FILE UID GID [OBSERVED_MS] | read FILE | probe-write DIR FILE",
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
