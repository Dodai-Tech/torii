//! Explicit foreground localhost status service; see docs/controller-status.md.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

use prost::Message;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use torii_controller::{StatusEndpoint, service::StatusService, snapshot::FileSnapshot};
use torii_protocol::v1::GatewayStatus;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    max_workers: usize,
    server_cert_der: PathBuf,
    server_key_pkcs8_der: PathBuf,
    client_ca_der: Vec<PathBuf>,
    snapshot_protobuf: PathBuf,
    snapshot_max_age_secs: Option<u64>,
}

fn bounded_read(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "all paths must be absolute",
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input exceeds size limit",
        ));
    }
    Ok(bytes)
}

fn run() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: torii-status [--sigterm] /absolute/path/config.toml",
        )
    })?;
    let sigterm = first == "--sigterm";
    let config = if sigterm {
        args.next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing config path"))?
    } else {
        first
    };
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected exactly one config path",
        ));
    }
    // Block before initializing TLS or starting any worker: all future threads
    // inherit the mask and a pending SIGTERM is consumed by the waiter.
    #[cfg(target_os = "linux")]
    let signal_set = if sigterm {
        let mut set = nix::sys::signal::SigSet::empty();
        set.add(nix::sys::signal::Signal::SIGTERM);
        set.thread_block().map_err(io::Error::other)?;
        Some(set)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    if sigterm {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "--sigterm is supported only on Linux",
        ));
    }
    let text = bounded_read(Path::new(&config), 16_384)?;
    let config: Config = toml::from_str(std::str::from_utf8(&text).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    if config.client_ca_der.is_empty() || config.client_ca_der.len() > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "1..=16 client CAs required",
        ));
    }
    let cert = CertificateDer::from(bounded_read(&config.server_cert_der, 65_536)?);
    let key: PrivateKeyDer<'static> =
        PrivatePkcs8KeyDer::from(bounded_read(&config.server_key_pkcs8_der, 65_536)?).into();
    let roots = config
        .client_ca_der
        .iter()
        .map(|p| bounded_read(p, 65_536).map(CertificateDer::from))
        .collect::<io::Result<Vec<_>>>()?;
    let (status, source) = if let Some(max_age) = config.snapshot_max_age_secs {
        (
            GatewayStatus::default(),
            Some(FileSnapshot::new(
                config.snapshot_protobuf,
                Duration::from_secs(max_age),
            )?),
        )
    } else {
        (
            GatewayStatus::decode(bounded_read(&config.snapshot_protobuf, 65_536)?.as_slice())
                .map_err(io::Error::other)?,
            None,
        )
    };
    let mut endpoint = StatusEndpoint::new(vec![cert], key, roots, &status)?;
    if let Some(source) = source {
        endpoint = endpoint.with_file_snapshot(source);
    }
    let service = StatusService::bind(config.listen, config.max_workers, endpoint)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&shutdown);
    #[cfg(target_os = "linux")]
    let waiter = if let Some(set) = signal_set {
        Some(
            thread::Builder::new()
                .name("torii-sigterm".into())
                .spawn(move || {
                    let result = set.wait().map_err(io::Error::other);
                    signal.store(true, Ordering::Release);
                    result.map(|_| ())
                })?,
        )
    } else {
        spawn_stdin_waiter(signal)?;
        None
    };
    #[cfg(not(target_os = "linux"))]
    spawn_stdin_waiter(signal)?;
    println!(
        "listening on {} ({})",
        service.local_addr()?,
        if sigterm {
            "SIGTERM to stop"
        } else {
            "press Enter or close stdin to stop"
        }
    );
    io::stdout().flush()?;
    let result = service.run(&shutdown);
    #[cfg(target_os = "linux")]
    if result.is_ok()
        && let Some(waiter) = waiter
    {
        waiter
            .join()
            .map_err(|_| io::Error::other("signal waiter panicked"))??;
    }
    result
}

fn spawn_stdin_waiter(signal: Arc<AtomicBool>) -> io::Result<()> {
    thread::Builder::new()
        .name("torii-stdin".into())
        .spawn(move || {
            let _ = io::stdin().read(&mut [0u8; 1]);
            signal.store(true, Ordering::Release);
        })?;
    Ok(())
}

fn main() -> io::Result<()> {
    run()
}

#[cfg(test)]
mod tests {
    use super::{Config, bounded_read};
    use std::path::Path;

    #[test]
    fn config_requires_all_fields_and_rejects_unknown_fields() {
        let valid = "listen='127.0.0.1:1234'\nmax_workers=2\nserver_cert_der='/cert'\nserver_key_pkcs8_der='/key'\nclient_ca_der=['/ca']\nsnapshot_protobuf='/status'\n";
        assert!(toml::from_str::<Config>(valid).is_ok());
        let dynamic: Config =
            toml::from_str(&format!("{valid}snapshot_max_age_secs=30\n")).expect("dynamic config");
        assert_eq!(dynamic.snapshot_max_age_secs, Some(30));
        assert!(toml::from_str::<Config>(&format!("{valid}snapshot_max_age_secs=-1\n")).is_err());
        assert!(toml::from_str::<Config>(&format!("{valid}typo=true\n")).is_err());
        assert!(toml::from_str::<Config>("listen='127.0.0.1:1234'").is_err());
    }

    #[test]
    fn relative_input_paths_are_rejected_before_open() {
        assert_eq!(
            bounded_read(Path::new("relative"), 4)
                .expect_err("relative path")
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}
