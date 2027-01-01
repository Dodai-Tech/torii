//! Explicit Linux same-boot session persistence for the opt-in LAN service.
//!
//! This store assumes an operator-established unused pool and a trusted, stable,
//! private local directory. All writers must cooperate; it does not prevent other
//! DHCP servers, authenticate clients, or provide cross-boot restoration.
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::dhcp_session::{CheckpointRestoreError, Sessions};

const MAX_SNAPSHOT: u64 = 16 * 1024 * 1024;
const MAGIC: &[u8] = b"TORII-LAN-SNAPSHOT\x01";

/// A conservative reason why same-boot reopening was refused.
///
/// These diagnostics are observations, not proof of provenance or permission to
/// repair, replace, reset, or use a store. Other I/O errors remain unchanged.
/// The reason can be obtained by downcasting [`io::Error::get_ref`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReopenError {
    /// A cooperating process currently holds the writer lock.
    WriterBusy,
    /// An interrupted write or temporary snapshot requires quarantine.
    AmbiguousCheckpoint,
    /// A bounded checkpoint was malformed or failed its integrity check.
    MalformedCheckpoint,
    /// The saved boot identifier does not match the current boot.
    DifferentBoot,
    /// The supplied session configuration does not match the checkpoint.
    ConfigurationMismatch,
    /// Current boot time is earlier than the checkpoint's captured time.
    ClockRegression,
}

impl std::fmt::Display for ReopenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::WriterBusy => "same-boot checkpoint writer lock is busy",
            Self::AmbiguousCheckpoint => "same-boot checkpoint contains pending or temporary state",
            Self::MalformedCheckpoint => "same-boot checkpoint is malformed or corrupt",
            Self::DifferentBoot => "same-boot checkpoint belongs to a different boot",
            Self::ConfigurationMismatch => "same-boot checkpoint configuration mismatch",
            Self::ClockRegression => "same-boot checkpoint clock regression",
        })
    }
}

impl std::error::Error for ReopenError {}

/// A single writer retaining a stable advisory lock until the store drops.
///
/// The trusted directory and lock inode must never be renamed or removed, and
/// all ancestors and writers must be controlled by the caller. A fork can retain
/// the lock; processes with in-flight sends must be quiesced before reopening.
#[derive(Debug)]
pub struct SameBootStore {
    sessions: Sessions,
    directory: PathBuf,
    _lock: File,
    boot_id: String,
    sealed: bool,
}

fn now() -> io::Result<u64> {
    let t =
        nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME).map_err(io::Error::other)?;
    u64::try_from(t.tv_sec()).map_err(io::Error::other)
}

fn boot_id() -> io::Result<String> {
    let mut value = String::new();
    File::open("/proc/sys/kernel/random/boot_id")?
        .take(64)
        .read_to_string(&mut value)?;
    let value = value.trim();
    if value.len() != 36
        || !value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Linux boot ID",
        ));
    }
    Ok(value.to_owned())
}

fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn lock(directory: &Path, create: bool) -> io::Result<File> {
    let metadata = fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private non-symlink directory required",
        ));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    if create {
        options.create_new(true);
    }
    let file = options.open(directory.join("writer.lock"))?;
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != metadata.uid() || m.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe lock file",
        ));
    }
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}

fn read_snapshot(directory: &Path) -> io::Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(directory.join("snapshot"))?;
    let m = file.metadata()?;
    let d = fs::symlink_metadata(directory)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != d.uid()
        || m.mode() & 0o077 != 0
        || m.len() > MAX_SNAPSHOT
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsafe snapshot",
        ));
    }
    let mut data = Vec::new();
    (&mut file).take(MAX_SNAPSHOT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_SNAPSHOT || data.len() < MAGIC.len() + 4 || !data.starts_with(MAGIC)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid snapshot envelope",
        ));
    }
    let checksum = u32::from_be_bytes(
        data[MAGIC.len()..MAGIC.len() + 4]
            .try_into()
            .map_err(io::Error::other)?,
    );
    let body = &data[MAGIC.len() + 4..];
    if crc32fast::hash(body) != checksum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot checksum mismatch",
        ));
    }
    Ok(body.to_vec())
}

impl SameBootStore {
    pub(crate) fn matches_gateway(&self, gateway: std::net::Ipv4Addr, prefix: u8) -> bool {
        self.sessions.matches_gateway(gateway, prefix)
    }

    /// Create a new store only for an operator-verified unused pool.
    ///
    /// This creates a fresh directory, never resets an existing one. The caller
    /// must ensure no prior lease or writer exists and use reliable local storage.
    /// # Errors
    /// Rejects non-pristine sessions, existing paths, lock or synchronization errors.
    pub fn bootstrap(sessions: Sessions, directory: &Path) -> io::Result<Self> {
        if !sessions.is_pristine() || !directory.is_absolute() || directory.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pristine sessions and absolute fresh directory required",
            ));
        }
        let parent = directory
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?;
        let mut builder = DirBuilder::new();
        builder.mode(0o700).create(directory)?;
        sync_dir(parent)?;
        let lock = lock(directory, true)?;
        lock.sync_all()?;
        sync_dir(directory)?;
        let mut store = Self {
            sessions,
            directory: directory.to_owned(),
            _lock: lock,
            boot_id: boot_id()?,
            sealed: false,
        };
        store.persist(now()?)?;
        Ok(store)
    }

    /// Reopen only a complete checkpoint from the current Linux boot.
    ///
    /// No pending marker or temporary snapshot may exist. The supplied sessions
    /// must be pristine and configured identically, including reservations.
    /// # Errors
    /// Rejects missing, invalid, different-boot or ambiguous state, lock conflicts,
    /// time regression and mismatched configuration. No reset is attempted.
    pub fn reopen(sessions: Sessions, directory: &Path) -> io::Result<Self> {
        if !directory.is_absolute() || !sessions.is_pristine() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute path and pristine sessions required",
            ));
        }
        let lock = lock(directory, false).map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(io::ErrorKind::WouldBlock, ReopenError::WriterBusy)
            } else {
                error
            }
        })?;
        for name in ["pending", "snapshot.tmp"] {
            match fs::symlink_metadata(directory.join(name)) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        ReopenError::AmbiguousCheckpoint,
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        let boot_id = boot_id()?;
        let bytes = read_snapshot(directory).map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                io::Error::new(io::ErrorKind::InvalidData, ReopenError::MalformedCheckpoint)
            } else {
                error
            }
        })?;
        let sessions = sessions
            .restore_checkpoint(&bytes, &boot_id, now()?)
            .map_err(|error| {
                let reason = match error {
                    CheckpointRestoreError::Malformed => ReopenError::MalformedCheckpoint,
                    CheckpointRestoreError::DifferentBoot => ReopenError::DifferentBoot,
                    CheckpointRestoreError::ConfigurationMismatch => {
                        ReopenError::ConfigurationMismatch
                    }
                    CheckpointRestoreError::ClockRegression => ReopenError::ClockRegression,
                };
                io::Error::new(io::ErrorKind::InvalidData, reason)
            })?;
        Ok(Self {
            sessions,
            directory: directory.to_owned(),
            _lock: lock,
            boot_id,
            sealed: false,
        })
    }

    /// Process one already ingress-validated packet. The caller must send a
    /// returned reply only after this method succeeds; it must not bypass the store.
    /// The store syncs a pending marker, complete snapshot, rename and directory
    /// before releasing an OFFER or ACK. On any failure it seals itself.
    /// # Errors
    /// Rejects invalid packets, regressed time, checkpoint bounds or I/O errors;
    /// uncertain writes require manual quarantine, not automatic reset.
    pub fn handle(&mut self, packet: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if self.sealed {
            return Err(io::Error::other("store sealed"));
        }
        let result = (|| {
            let now = now()?;
            let response = self
                .sessions
                .handle(packet, now)
                .map_err(io::Error::other)?;
            if response.is_some() {
                self.persist(now)?;
            }
            Ok(response)
        })();
        if result.is_err() {
            self.sealed = true;
        }
        result
    }

    fn persist(&mut self, now: u64) -> io::Result<()> {
        let body = self
            .sessions
            .checkpoint(&self.boot_id, now)
            .map_err(io::Error::other)?;
        if body.len() as u64 > MAX_SNAPSHOT - MAGIC.len() as u64 - 4 {
            return Err(io::Error::other("snapshot too large"));
        }
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW);
        let mut marker = options.open(self.directory.join("pending"))?;
        marker.write_all(b"pending\n")?;
        marker.sync_all()?;
        sync_dir(&self.directory)?;
        let mut temp = options.open(self.directory.join("snapshot.tmp"))?;
        temp.write_all(MAGIC)?;
        temp.write_all(&crc32fast::hash(&body).to_be_bytes())?;
        temp.write_all(&body)?;
        temp.sync_all()?;
        fs::rename(
            self.directory.join("snapshot.tmp"),
            self.directory.join("snapshot"),
        )?;
        sync_dir(&self.directory)?;
        fs::remove_file(self.directory.join("pending"))?;
        sync_dir(&self.directory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhcp::Pool;
    use crate::dhcp_session::{Reservation, ReservationIdentity, Settings};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn root() -> PathBuf {
        std::env::temp_dir().join(format!(
            "torii-sameboot-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
    fn sessions(reserved: bool) -> Sessions {
        let config =
            torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))
                .expect("gateway");
        let pool = Pool::from_gateway(
            &config,
            Ipv4Addr::new(192, 168, 10, 2),
            Ipv4Addr::new(192, 168, 10, 4),
        )
        .expect("pool");
        let s = Sessions::new(
            pool,
            Settings {
                server: Ipv4Addr::new(192, 168, 10, 1),
                capacity: 4,
                offer_seconds: 10,
                lease_seconds: 60,
            },
        )
        .expect("settings");
        if reserved {
            s.with_reservations(vec![Reservation {
                identity: ReservationIdentity::Mac([2, 0, 0, 0, 0, 1]),
                address: Ipv4Addr::new(192, 168, 10, 2),
            }])
            .expect("reservations")
        } else {
            s
        }
    }
    fn packet(mac: u8, selecting: bool) -> Vec<u8> {
        let mut p = vec![0; 240];
        p[..4].copy_from_slice(&[1, 1, 6, 0]);
        p[7] = 1;
        p[28..34].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
        p[236..240].copy_from_slice(&[99, 130, 83, 99]);
        p.extend_from_slice(&[53, 1, if selecting { 3 } else { 1 }]);
        if selecting {
            p.extend_from_slice(&[50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1]);
        }
        p.push(255);
        p
    }
    #[test]
    fn lock_restore_reservation_and_corruption_fail_closed() -> io::Result<()> {
        let dir = root();
        let mut s = SameBootStore::bootstrap(sessions(true), &dir)?;
        assert!(SameBootStore::reopen(sessions(true), &dir).is_err());
        assert_eq!(
            &s.handle(&packet(1, false))?
                .ok_or_else(|| io::Error::other("offer"))?[16..20],
            &[192, 168, 10, 2]
        );
        assert!(s.handle(&packet(1, true))?.is_some());
        drop(s);
        assert!(SameBootStore::reopen(sessions(false), &dir).is_err());
        let mut recovered = SameBootStore::reopen(sessions(true), &dir)?;
        assert_eq!(
            &recovered
                .handle(&packet(2, false))?
                .ok_or_else(|| io::Error::other("offer"))?[16..20],
            &[192, 168, 10, 3]
        );
        drop(recovered);
        let mut data = fs::read(dir.join("snapshot"))?;
        let index = data.len() - 1;
        data[index] ^= 1;
        fs::write(dir.join("snapshot"), data)?;
        assert!(SameBootStore::reopen(sessions(true), &dir).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
    #[test]
    fn reopen_diagnostics_refuse_without_resetting_state() -> io::Result<()> {
        fn reason(error: &io::Error) -> Option<ReopenError> {
            error.get_ref()?.downcast_ref::<ReopenError>().copied()
        }
        let dir = root();
        let active = SameBootStore::bootstrap(sessions(true), &dir)?;
        let snapshot = fs::read(dir.join("snapshot"))?;
        let error = SameBootStore::reopen(sessions(true), &dir).expect_err("busy");
        assert_eq!(reason(&error), Some(ReopenError::WriterBusy));
        drop(active);
        fs::write(dir.join("pending"), b"pending")?;
        let error = SameBootStore::reopen(sessions(true), &dir).expect_err("pending");
        assert_eq!(reason(&error), Some(ReopenError::AmbiguousCheckpoint));
        assert_eq!(fs::read(dir.join("snapshot"))?, snapshot);
        fs::remove_file(dir.join("pending"))?;
        let error = SameBootStore::reopen(sessions(false), &dir).expect_err("config");
        assert_eq!(reason(&error), Some(ReopenError::ConfigurationMismatch));
        let mut body: serde_json::Value = serde_json::from_slice(&snapshot[MAGIC.len() + 4..])?;
        body["boot_id"] = serde_json::Value::String("00000000-0000-0000-0000-000000000000".into());
        let body = serde_json::to_vec(&body)?;
        let mut other_boot = MAGIC.to_vec();
        other_boot.extend_from_slice(&crc32fast::hash(&body).to_be_bytes());
        other_boot.extend_from_slice(&body);
        fs::write(dir.join("snapshot"), &other_boot)?;
        let error = SameBootStore::reopen(sessions(true), &dir).expect_err("boot");
        assert_eq!(reason(&error), Some(ReopenError::DifferentBoot));
        assert_eq!(fs::read(dir.join("snapshot"))?, other_boot);
        fs::write(dir.join("snapshot"), b"broken")?;
        let error = SameBootStore::reopen(sessions(true), &dir).expect_err("malformed");
        assert_eq!(reason(&error), Some(ReopenError::MalformedCheckpoint));
        assert_eq!(fs::read(dir.join("snapshot"))?, b"broken");
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn restored_unreserved_lease_survives_another_client_then_renews() -> io::Result<()> {
        let dir = root();
        let mut original = SameBootStore::bootstrap(sessions(false), &dir)?;
        assert_eq!(
            &original
                .handle(&packet(1, false))?
                .ok_or_else(|| io::Error::other("offer"))?[16..20],
            &[192, 168, 10, 2]
        );
        assert!(original.handle(&packet(1, true))?.is_some());
        drop(original);
        let mut reopened = SameBootStore::reopen(sessions(false), &dir)?;
        let mut alternate = packet(2, false);
        alternate.pop();
        alternate.extend_from_slice(&[50, 4, 192, 168, 10, 2, 255]);
        assert_eq!(
            &reopened
                .handle(&alternate)?
                .ok_or_else(|| io::Error::other("alternate offer"))?[16..20],
            &[192, 168, 10, 3]
        );
        let mut renew = packet(1, false);
        renew[12..16].copy_from_slice(&[192, 168, 10, 2]);
        renew[242] = 3;
        let ack = reopened
            .handle(&renew)?
            .ok_or_else(|| io::Error::other("renew ACK"))?;
        assert_eq!(&ack[16..20], &[192, 168, 10, 2]);
        assert_eq!(&ack[240..243], &[53, 1, 5]);
        drop(reopened);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn pending_or_temp_and_missing_state_reject_restart() -> io::Result<()> {
        let dir = root();
        drop(SameBootStore::bootstrap(sessions(false), &dir)?);
        for name in ["pending", "snapshot.tmp"] {
            fs::write(dir.join(name), b"interrupted")?;
            assert!(SameBootStore::reopen(sessions(false), &dir).is_err());
            fs::remove_file(dir.join(name))?;
        }
        fs::remove_file(dir.join("snapshot"))?;
        assert!(SameBootStore::reopen(sessions(false), &dir).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
    #[test]
    fn write_failure_seals_before_returning_reply() -> io::Result<()> {
        let dir = root();
        let mut store = SameBootStore::bootstrap(sessions(false), &dir)?;
        fs::write(dir.join("pending"), b"uncertain")?;
        assert!(store.handle(&packet(1, false)).is_err());
        assert!(store.handle(&packet(2, false)).is_err());
        drop(store);
        assert!(SameBootStore::reopen(sessions(false), &dir).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
    #[test]
    #[ignore = "subprocess helper"]
    fn child() -> io::Result<()> {
        let dir = PathBuf::from(
            std::env::var_os("TORII_SAMEBOOT_DIR")
                .ok_or_else(|| io::Error::other("missing dir"))?,
        );
        let mut store = SameBootStore::bootstrap(sessions(true), &dir)?;
        assert!(store.handle(&packet(1, false))?.is_some());
        assert!(store.handle(&packet(1, true))?.is_some());
        if std::env::var_os("TORII_SAMEBOOT_PENDING").is_some() {
            let mut pending = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join("pending"))?;
            pending.write_all(b"pending\n")?;
            pending.sync_all()?;
            sync_dir(&dir)?;
        }
        fs::write(dir.join("ready"), b"ok")?;
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    #[test]
    fn killed_after_pending_marker_remains_quarantined() -> io::Result<()> {
        let dir = root();
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args(["--ignored", "--exact", "same_boot_store::tests::child"])
            .env("TORII_SAMEBOOT_DIR", &dir)
            .env("TORII_SAMEBOOT_PENDING", "1")
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !dir.join("ready").exists() && Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                return Err(io::Error::other("child exited"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        child.wait()?;
        if !dir.join("ready").exists() {
            return Err(io::Error::other("child timed out"));
        }
        assert!(SameBootStore::reopen(sessions(true), &dir).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn acknowledged_lease_survives_killed_writer() -> io::Result<()> {
        let dir = root();
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args(["--ignored", "--exact", "same_boot_store::tests::child"])
            .env("TORII_SAMEBOOT_DIR", &dir)
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !dir.join("ready").exists() && Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                return Err(io::Error::other("child exited"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        child.wait()?;
        if !dir.join("ready").exists() {
            return Err(io::Error::other("child timed out"));
        }
        let mut recovered = SameBootStore::reopen(sessions(true), &dir)?;
        assert_eq!(
            &recovered
                .handle(&packet(2, false))?
                .ok_or_else(|| io::Error::other("offer"))?[16..20],
            &[192, 168, 10, 3]
        );
        drop(recovered);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
