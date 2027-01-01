//! Explicit, experimental LAN DHCP foreground process. No service is installed.

#[cfg(any(target_os = "linux", test))]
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

    #[cfg(target_os = "linux")]
    pub(super) fn run() -> io::Result<()> {
        let mut args = std::env::args_os().skip(1);
        let path = args.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: torii-lan-dhcp /absolute/path/gateway.toml",
            )
        })?;
        if args.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected exactly one config path",
            ));
        }
        let (config, sessions) = load(Path::new(&path))?;
        let mut socket = LinuxTransport::bind(&config, sessions)?;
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
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Linux only",
    ))
}
