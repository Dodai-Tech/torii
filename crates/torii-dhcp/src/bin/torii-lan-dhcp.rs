//! Explicit, experimental LAN DHCP foreground process. No service is installed.

// Fixed guidance is deliberately independent of the filesystem, configuration and
// checkpoint contents. The codes are for human/operator diagnostics, not control.
const CHECKPOINT_GUIDANCE: &str = "\
LAN_CHECKPOINT_WRITER_BUSY: A cooperating writer holds the lock; establish quiescence.\n\
LAN_CHECKPOINT_AMBIGUOUS: Pending or temporary state requires quarantine.\n\
LAN_CHECKPOINT_MALFORMED: Checkpoint is malformed or corrupt; keep the pool quarantined.\n\
LAN_CHECKPOINT_DIFFERENT_BOOT: Cross-boot restoration is not supported; keep the pool quarantined.\n\
LAN_CHECKPOINT_CONFIG_MISMATCH: Check the intended configuration without changing checkpoint state.\n\
LAN_CHECKPOINT_CLOCK_REGRESSION: Clock evidence is inconsistent; keep the pool quarantined.\n\
LAN_CHECKPOINT_UNCLASSIFIED: The failure is not classified; keep the pool quarantined.\n\
Guidance is not authorization to reset, replace, repair or reopen state. Preserve the trusted directory and lock inode; do not assume leases have expired.\n";

fn guidance_requested() -> bool {
    std::env::args_os().skip(1).eq(["--checkpoint-guidance"])
}

#[cfg(target_os = "linux")]
fn checkpoint_error(error: std::io::Error) -> std::io::Error {
    use torii_dhcp::same_boot_store::ReopenError;
    let Some(reason) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<ReopenError>())
    else {
        return error;
    };
    let (code, message) = match reason {
        ReopenError::WriterBusy => (
            "LAN_CHECKPOINT_WRITER_BUSY",
            "same-boot checkpoint writer lock is busy",
        ),
        ReopenError::AmbiguousCheckpoint => (
            "LAN_CHECKPOINT_AMBIGUOUS",
            "same-boot checkpoint contains pending or temporary state",
        ),
        ReopenError::MalformedCheckpoint => (
            "LAN_CHECKPOINT_MALFORMED",
            "same-boot checkpoint is malformed or corrupt",
        ),
        ReopenError::DifferentBoot => (
            "LAN_CHECKPOINT_DIFFERENT_BOOT",
            "same-boot checkpoint belongs to a different boot",
        ),
        ReopenError::ConfigurationMismatch => (
            "LAN_CHECKPOINT_CONFIG_MISMATCH",
            "same-boot checkpoint configuration mismatch",
        ),
        ReopenError::ClockRegression => (
            "LAN_CHECKPOINT_CLOCK_REGRESSION",
            "same-boot checkpoint clock regression",
        ),
        _ => (
            "LAN_CHECKPOINT_UNCLASSIFIED",
            "same-boot checkpoint failure",
        ),
    };
    std::io::Error::new(
        error.kind(),
        format!("{code}: {message}; see --checkpoint-guidance"),
    )
}

// Fenced sessions are Unix-only; portable CLI tests live in checkpoint_guidance.rs.
#[cfg(any(target_os = "linux", all(unix, test)))]
mod linux {
    #[cfg(target_os = "linux")]
    use std::io::Write;
    use std::io::{self, Read};
    use std::path::Path;
    #[cfg(target_os = "linux")]
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    #[cfg(target_os = "linux")]
    use std::time::Instant;
    use torii_dhcp::configured;
    #[cfg(target_os = "linux")]
    use torii_dhcp::linux_transport::LinuxTransport;

    const MAX_CONFIG: u64 = 65_536;
    // At most 100 receive attempts per second, including dropped input.
    const POLL_INTERVAL: Duration = Duration::from_millis(10);

    fn load(path: &Path) -> io::Result<(torii_dhcp::Config, torii_dhcp::dhcp_session::Sessions)> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "config path must be absolute",
            ));
        }
        let mut data = Vec::new();
        std::fs::File::open(path)?
            .take(MAX_CONFIG + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > MAX_CONFIG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "config exceeds 65536 bytes",
            ));
        }
        let text = std::str::from_utf8(&data).map_err(io::Error::other)?;
        let config = torii_config::parse_config(text).map_err(io::Error::other)?;
        let sessions = configured::sessions(&config)
            .map_err(io::Error::other)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "[lan.dhcp] must be explicitly configured",
                )
            })?;
        Ok((config, sessions))
    }

    fn service_loop(
        mut poll: impl FnMut(u64) -> io::Result<()>,
        stop: &AtomicBool,
        mut wait: impl FnMut(Duration),
        mut now: impl FnMut() -> u64,
    ) -> io::Result<()> {
        while !stop.load(Ordering::Acquire) {
            poll(now())?;
            // Deliberately rate-limit processing even when the receive queue is full.
            wait(POLL_INTERVAL);
        }
        Ok(())
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Mode {
        Ephemeral,
        FreshFenced(std::path::PathBuf),
        #[cfg(target_os = "linux")]
        FreshSameBoot(std::path::PathBuf),
        #[cfg(target_os = "linux")]
        ReopenSameBoot(std::path::PathBuf),
    }

    fn parse_args(args: &[std::ffi::OsString]) -> io::Result<(&Path, Mode)> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: torii-lan-dhcp --ephemeral CONFIG | --fresh-fenced DIR --i-verified-unused-pool CONFIG | --fresh-same-boot DIR --i-verified-unused-pool CONFIG | --reopen-same-boot DIR CONFIG",
            )
        };
        match args {
            [config] if !config.to_string_lossy().starts_with('-') => {
                Ok((Path::new(config), Mode::Ephemeral))
            }
            [mode, config] if mode == "--ephemeral" => Ok((Path::new(config), Mode::Ephemeral)),
            [mode, directory, ack, config]
                if mode == "--fresh-fenced" && ack == "--i-verified-unused-pool" =>
            {
                Ok((Path::new(config), Mode::FreshFenced(directory.into())))
            }
            #[cfg(target_os = "linux")]
            [mode, directory, ack, config]
                if mode == "--fresh-same-boot" && ack == "--i-verified-unused-pool" =>
            {
                Ok((Path::new(config), Mode::FreshSameBoot(directory.into())))
            }
            #[cfg(target_os = "linux")]
            [mode, directory, config] if mode == "--reopen-same-boot" => {
                Ok((Path::new(config), Mode::ReopenSameBoot(directory.into())))
            }
            _ => Err(invalid()),
        }
    }

    #[derive(Debug)]
    enum Prepared {
        Ephemeral(torii_dhcp::dhcp_session::Sessions),
        Fenced(torii_dhcp::fenced_sessions::FencedSessions),
        #[cfg(target_os = "linux")]
        SameBoot(torii_dhcp::same_boot_store::SameBootStore),
    }

    fn prepare(path: &Path, mode: Mode) -> io::Result<(torii_dhcp::Config, Prepared)> {
        let (config, sessions) = load(path)?;
        let prepared = match mode {
            Mode::Ephemeral => Prepared::Ephemeral(sessions),
            Mode::FreshFenced(directory) => Prepared::Fenced(
                torii_dhcp::fenced_sessions::FencedSessions::bootstrap(sessions, &directory)?,
            ),
            #[cfg(target_os = "linux")]
            Mode::FreshSameBoot(directory) => Prepared::SameBoot(
                torii_dhcp::same_boot_store::SameBootStore::bootstrap(sessions, &directory)?,
            ),
            #[cfg(target_os = "linux")]
            Mode::ReopenSameBoot(directory) => Prepared::SameBoot(
                torii_dhcp::same_boot_store::SameBootStore::reopen(sessions, &directory)?,
            ),
        };
        Ok((config, prepared))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn run() -> io::Result<()> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let (path, mode) = parse_args(&args)?;
        let reopen = matches!(mode, Mode::ReopenSameBoot(_));
        let (config, prepared) = prepare(path, mode).map_err(|error| {
            if reopen {
                super::checkpoint_error(error)
            } else {
                error
            }
        })?;
        let (mut socket, mode_name) = match prepared {
            Prepared::Ephemeral(sessions) => (
                LinuxTransport::bind(&config, sessions)?,
                "ephemeral; no restart safety",
            ),
            Prepared::Fenced(sessions) => (
                LinuxTransport::bind_fenced(&config, sessions)?,
                "fresh-fenced; all restarts quarantined",
            ),
            Prepared::SameBoot(sessions) => (
                LinuxTransport::bind_same_boot(&config, sessions)?,
                "same-boot; explicit reopen required",
            ),
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&shutdown);
        std::thread::Builder::new()
            .name("torii-lan-stdin".into())
            .spawn(move || {
                let _ = io::stdin().read(&mut [0u8; 1]);
                signal.store(true, Ordering::Release);
            })?;
        println!(
            "experimental LAN DHCP on {} (stdin byte or EOF stops)",
            config.lan_interface()
        );
        println!("LAN DHCP mode: {mode_name}");
        io::stdout().flush()?;
        let start = Instant::now();
        service_loop(
            |now| match socket.try_receive_once(now) {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
                Err(e) => Err(e),
            },
            &shutdown,
            std::thread::sleep,
            || start.elapsed().as_secs(),
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::Cell;

        #[test]
        fn bounded_loop_waits_after_every_poll_and_observes_shutdown() -> io::Result<()> {
            let stop = AtomicBool::new(false);
            let polls = Cell::new(0);
            let waits = Cell::new(0);
            service_loop(
                |now| {
                    assert_eq!(now, 7);
                    polls.set(polls.get() + 1);
                    Ok(())
                },
                &stop,
                |duration| {
                    assert_eq!(duration, POLL_INTERVAL);
                    waits.set(waits.get() + 1);
                    if waits.get() == 3 {
                        stop.store(true, Ordering::Release);
                    }
                },
                || 7,
            )?;
            assert_eq!(polls.get(), 3);
            assert_eq!(waits.get(), 3);
            Ok(())
        }

        #[test]
        fn socket_failure_stops_loop_without_retry() {
            let polls = Cell::new(0);
            let result = service_loop(
                |_| {
                    polls.set(polls.get() + 1);
                    Err(io::Error::other("failed"))
                },
                &AtomicBool::new(false),
                |_| panic!("must not wait"),
                || 0,
            );
            assert!(result.is_err());
            assert_eq!(polls.get(), 1);
        }

        #[test]
        fn config_rejects_missing_dhcp_and_oversize_before_binding() -> io::Result<()> {
            let path =
                std::env::temp_dir().join(format!("torii-lan-config-{}", std::process::id()));
            let base = include_str!("../../../torii-config/assets/gateway.toml");
            std::fs::write(&path, base)?;
            assert!(load(&path).is_err());
            let dhcp = "\n[lan.dhcp]\npool_start='192.168.10.20'\npool_end='192.168.10.30'\ndns=['192.168.10.53']\ncapacity=11\noffer_seconds=30\nlease_seconds=600\n";
            std::fs::write(&path, format!("{base}{dhcp}"))?;
            let (config, _) = load(&path)?;
            assert_eq!(config.lan_interface(), "eth1");
            std::fs::write(
                &path,
                format!("{base}{}", dhcp.replace("capacity=11", "capacity=0")),
            )?;
            assert!(load(&path).is_err());
            std::fs::write(&path, vec![b' '; (MAX_CONFIG + 1) as usize])?;
            assert_eq!(
                load(&path).expect_err("oversize").kind(),
                io::ErrorKind::InvalidData
            );
            std::fs::remove_file(path)?;
            Ok(())
        }

        #[test]
        fn explicit_modes_and_existing_fence_fail_before_socket_binding() -> io::Result<()> {
            let strings = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
            assert_eq!(parse_args(&strings(&["/config.toml"]))?.1, Mode::Ephemeral);
            assert!(parse_args(&strings(&["--fresh-fenced", "/state", "/config.toml"])).is_err());
            assert_eq!(
                parse_args(&strings(&["--ephemeral", "/config.toml"]))?.1,
                Mode::Ephemeral
            );
            let base =
                std::env::temp_dir().join(format!("torii-lan-fence-mode-{}", std::process::id()));
            std::fs::create_dir(&base)?;
            let path = base.join("config.toml");
            let config = include_str!("../../../../scripts/ci/fixtures/dhcp-lab.toml");
            std::fs::write(&path, config)?;
            let fence = base.join("fresh");
            let (_, ephemeral) = prepare(&path, Mode::Ephemeral)?;
            match &ephemeral {
                Prepared::Ephemeral(sessions) => {
                    std::hint::black_box(sessions);
                }
                Prepared::Fenced(_) => panic!("expected ephemeral"),
                #[cfg(target_os = "linux")]
                Prepared::SameBoot(_) => panic!("expected ephemeral"),
            }
            let (_, prepared) = prepare(&path, Mode::FreshFenced(fence.clone()))?;
            match &prepared {
                Prepared::Fenced(sessions) => {
                    std::hint::black_box(sessions);
                }
                Prepared::Ephemeral(_) => panic!("expected fence"),
                #[cfg(target_os = "linux")]
                Prepared::SameBoot(_) => panic!("expected fence"),
            }
            assert!(fence.join("dirty.log").exists());
            drop(prepared);
            assert_eq!(
                prepare(&path, Mode::FreshFenced(fence))
                    .expect_err("existing fence")
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
            std::fs::remove_dir_all(base)?;
            Ok(())
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn same_boot_modes_fail_closed_before_bind() -> io::Result<()> {
            let strings = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
            assert!(parse_args(&strings(&["--fresh-same-boot", "/state", "/config"])).is_err());
            assert_eq!(
                parse_args(&strings(&["--reopen-same-boot", "/state", "/config"]))?.1,
                Mode::ReopenSameBoot("/state".into())
            );
            let base =
                std::env::temp_dir().join(format!("torii-same-boot-mode-{}", std::process::id()));
            std::fs::create_dir(&base)?;
            let path = base.join("config.toml");
            std::fs::write(
                &path,
                include_str!("../../../../scripts/ci/fixtures/dhcp-lab.toml"),
            )?;
            let store = base.join("store");
            assert!(prepare(&path, Mode::ReopenSameBoot(store.clone())).is_err());
            let (_, active) = prepare(&path, Mode::FreshSameBoot(store.clone()))?;
            let busy = prepare(&path, Mode::ReopenSameBoot(store.clone()))
                .expect_err("writer must remain exclusive");
            assert!(
                super::super::checkpoint_error(busy)
                    .to_string()
                    .contains("LAN_CHECKPOINT_WRITER_BUSY")
            );
            drop(active);
            let (_, reopened) = prepare(&path, Mode::ReopenSameBoot(store.clone()))?;
            drop(reopened);
            std::fs::write(store.join("pending"), b"uncertain")?;
            let pending = prepare(&path, Mode::ReopenSameBoot(store))
                .expect_err("pending must remain quarantined");
            assert!(
                super::super::checkpoint_error(pending)
                    .to_string()
                    .contains("LAN_CHECKPOINT_AMBIGUOUS")
            );
            std::fs::remove_dir_all(base)?;
            Ok(())
        }

        #[test]
        fn config_path_must_be_absolute() {
            assert_eq!(
                load(Path::new("relative.toml"))
                    .expect_err("relative")
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    if guidance_requested() {
        print!("{CHECKPOINT_GUIDANCE}");
        return Ok(());
    }
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    if guidance_requested() {
        print!("{CHECKPOINT_GUIDANCE}");
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Linux only",
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod checkpoint_diagnostic_tests {
    use super::{CHECKPOINT_GUIDANCE, checkpoint_error};
    use std::io;
    use torii_dhcp::same_boot_store::ReopenError;

    #[test]
    fn typed_reopen_errors_have_fixed_guidance_codes() {
        let cases = [
            (ReopenError::WriterBusy, "LAN_CHECKPOINT_WRITER_BUSY"),
            (ReopenError::AmbiguousCheckpoint, "LAN_CHECKPOINT_AMBIGUOUS"),
            (ReopenError::MalformedCheckpoint, "LAN_CHECKPOINT_MALFORMED"),
            (ReopenError::DifferentBoot, "LAN_CHECKPOINT_DIFFERENT_BOOT"),
            (
                ReopenError::ConfigurationMismatch,
                "LAN_CHECKPOINT_CONFIG_MISMATCH",
            ),
            (
                ReopenError::ClockRegression,
                "LAN_CHECKPOINT_CLOCK_REGRESSION",
            ),
        ];
        for (reason, code) in cases {
            let diagnostic = checkpoint_error(io::Error::new(io::ErrorKind::InvalidData, reason));
            assert_eq!(diagnostic.kind(), io::ErrorKind::InvalidData);
            let message = diagnostic.to_string();
            assert!(message.starts_with(code));
            assert!(CHECKPOINT_GUIDANCE.contains(code));
            assert!(!message.contains("boot-id-secret"));
            assert!(!message.contains("lease-identity-secret"));
        }
        let unclassified = io::Error::new(io::ErrorKind::NotFound, "not found");
        assert_eq!(
            checkpoint_error(unclassified).kind(),
            io::ErrorKind::NotFound
        );
    }
}
