//! Bounded, explicit local status snapshot publication.
//!
//! The output directory and all ancestors must be trusted and local. This does
//! not fence malicious concurrent filesystem writers or authenticate inventory.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{Config, inventory::Interface, status};
use prost::Message;

const MAX_SNAPSHOT: usize = 65_536;
const MAX_INTERFACES: usize = 1024;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Encode an observation from validated desired configuration and inventory.
///
/// The config is a validity precondition, not evidence that it is applied; it
/// is deliberately not included in the snapshot. Identity is operator-supplied.
/// The caller must propagate inventory collection errors, not substitute an
/// empty inventory. Individual sysfs attributes may still be unavailable.
///
/// # Errors
/// Rejects invalid IDs, excessive inventory or a snapshot exceeding 65536 bytes.
pub fn encode(
    _config: &Config,
    gateway_id: &str,
    observed_at_unix_ms: u64,
    interfaces: &[Interface],
) -> io::Result<Vec<u8>> {
    if gateway_id.is_empty()
        || gateway_id.len() > 128
        || !gateway_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || interfaces.len() > MAX_INTERFACES
        || interfaces
            .iter()
            .any(|i| i.name.is_empty() || i.name.as_encoded_bytes().len() > 255)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid snapshot identity or inventory bounds",
        ));
    }
    let mut interfaces = interfaces.to_vec();
    interfaces.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let status = status::observed(
        gateway_id.to_owned(),
        Some(observed_at_unix_ms),
        &interfaces,
    );
    if status.encoded_len() > MAX_SNAPSHOT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot exceeds 65536 bytes",
        ));
    }
    Ok(status.encode_to_vec())
}

/// Atomically publish previously encoded status in a trusted private directory.
///
/// The directory must exist and disallow group/other access. Its entire path
/// must be trusted and local; this API is not race-safe against hostile writers.
/// Files are created with at most mode 0600 (subject to umask) and renamed in the same
/// directory. The caller must serialize producers and must not target config or
/// other important files. A sync failure after rename can leave the new file in
/// place even though this function returns an error.
///
/// # Errors
/// Rejects unsafe paths, existing non-regular output, and oversized payloads.
/// Returns I/O errors; no prior destination is removed before successful rename.
pub fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if !path.is_absolute() || path.file_name().is_none() || bytes.len() > MAX_SNAPSHOT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute file path and bounded snapshot required",
        ));
    }
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent"))?;
    let metadata = std::fs::symlink_metadata(dir)?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "snapshot directory must be private and not a symlink",
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() || m.nlink() != 1 => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "snapshot destination must be a regular singly linked file",
            ));
        }
        Ok(_) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let temp = dir.join(format!(
        ".torii-status-{}-{}",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    if temp == path {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot conflicts with temporary path",
        ));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let cleanup = TempFile(temp);
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&cleanup.0, path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn config() -> Config {
        crate::parse_config(include_str!("../../../examples/gateway.toml")).expect("config")
    }

    fn interface(name: &str) -> Interface {
        Interface {
            name: name.into(),
            index: Some(5),
            mtu: Some(1500),
            state: Some("up".into()),
            address: Some("aa:bb".into()),
        }
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "torii-status-test-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).expect("temp dir");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("mode");
            Self(path)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn deterministic_bounded_snapshot_preserves_expected_wire_fields() {
        let a = interface("eth0");
        let b = interface("eth1");
        let bytes = encode(&config(), "router-1", 123, &[b.clone(), a.clone()]).expect("snapshot");
        assert_eq!(
            bytes,
            encode(&config(), "router-1", 123, &[a, b]).expect("snapshot")
        );
        let status = status::v1::GatewayStatus::decode(bytes.as_slice()).expect("decode");
        assert_eq!(status.gateway_id, "router-1");
        assert_eq!(status.observed_at_unix_ms, Some(123));
        assert_eq!(status.interfaces[0].name, b"eth0");
        assert!(!bytes.windows(5).any(|w| w == b"aa:bb"));
        assert!(encode(&config(), "", 0, &[]).is_err());
        assert!(encode(&config(), "a/../b", 0, &[]).is_err());
        assert!(encode(&config(), &"x".repeat(129), 0, &[]).is_err());
        assert!(encode(&config(), "ok", 0, &vec![interface("eth0"); 1025]).is_err());
        assert!(encode(&config(), "ok", 0, &[interface(&"x".repeat(256))]).is_err());
        assert!(encode(&config(), "ok", 0, &vec![interface(&"x".repeat(255)); 1024]).is_err());
    }

    #[test]
    fn atomic_replacement_private_mode_and_failure_preserves_previous() {
        let d = Dir::new();
        let path = d.0.join("snapshot.pb");
        publish(&path, b"first").expect("first");
        let old = File::open(&path).expect("old file");
        publish(&path, b"second").expect("second");
        assert_eq!(std::fs::read(&path).expect("read"), b"second");
        assert_ne!(
            old.metadata().expect("metadata").ino(),
            std::fs::metadata(&path).expect("metadata").ino()
        );
        assert_eq!(
            std::fs::metadata(&path).expect("metadata").mode() & 0o077,
            0
        );
        assert!(publish(&path, &vec![0; MAX_SNAPSHOT + 1]).is_err());
        assert_eq!(std::fs::read(&path).expect("read"), b"second");
        assert_eq!(std::fs::read_dir(&d.0).expect("read dir").count(), 1);
    }

    #[test]
    fn rejects_relative_untrusted_directory_and_symlink() {
        let d = Dir::new();
        let target = d.0.join("target");
        std::fs::write(&target, b"unchanged").expect("file");
        let link = d.0.join("snapshot");
        symlink(&target, &link).expect("link");
        assert!(publish(&link, b"new").is_err());
        assert_eq!(std::fs::read(&target).expect("read"), b"unchanged");
        assert!(publish(Path::new("relative"), b"new").is_err());
        std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o755)).expect("mode");
        assert!(publish(&d.0.join("other"), b"new").is_err());
    }
}
