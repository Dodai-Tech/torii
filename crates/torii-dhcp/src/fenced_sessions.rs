//! Opt-in fail-closed persistence fence. This is not a lease journal or daemon.
//!
//! This adapter persists only evidence that a pool may have issued replies. It
//! deliberately cannot reconstruct leases, and thus never permits restart.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use crate::dhcp_session::Sessions;

const HEADER: &[u8] = b"TORII-DHCP-DIRTY\x01\n";
const MAX_RECORDS: u64 = 4096;

/// Experimental single-process responder fenced by an append-only dirty marker.
///
/// This does not persist leases, prove delivery, authenticate clients, or stop
/// noncooperating DHCP servers. The
/// adapter must never be cloned across `fork`; lock and directory are never
/// renamed, deleted or replaced. Its parent and all ancestors must be trusted,
/// stable, local and private. Every cooperating writer must use the same path.
#[derive(Debug)]
pub struct FencedSessions {
    sessions: Sessions,
    journal: File,
    _lock: File,
    count: u64,
    sealed: bool,
}

impl FencedSessions {
    /// Bootstrap only in a freshly created directory. Never use to restart.
    ///
    /// The caller must establish that *no prior DHCP server or unexpired client
    /// lease exists for the pool*, quiesce all old writers/operations, serialize
    /// ownership, and choose a durable local filesystem. Merely choosing a new
    /// path cannot prove any of these conditions. Directory and lock must remain
    /// unchanged for the entire pool lifetime. The caller must use a continuous
    /// nondecreasing clock, including suspension, for all session operations.
    ///
    /// # Errors
    /// Rejects an existing or relative directory and any file/locking/sync error.
    /// A partial bootstrap leaves the directory in place; do not retry elsewhere.
    pub fn bootstrap(sessions: Sessions, directory: &Path) -> io::Result<Self> {
        if !sessions.is_pristine() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "session store must be pristine",
            ));
        }
        if !directory.is_absolute() || directory.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute fresh directory required",
            ));
        }
        let parent = directory
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent"))?;
        let mut builder = DirBuilder::new();
        builder.mode(0o700).create(directory)?;
        // Persist the directory entry before allowing any externally visible reply.
        File::open(parent)?.sync_all()?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join("writer.lock"))?;
        lock.try_lock().map_err(io::Error::from)?;
        let mut journal = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join("dirty.log"))?;
        journal.write_all(HEADER)?;
        journal.sync_all()?;
        lock.sync_all()?;
        File::open(directory)?.sync_all()?;
        Ok(Self {
            sessions,
            journal,
            _lock: lock,
            count: 0,
            sealed: false,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_gateway(&self, gateway: std::net::Ipv4Addr, prefix: u8) -> bool {
        self.sessions.matches_gateway(gateway, prefix)
    }

    /// Reject all restarts, including missing, corrupt and different-boot state.
    ///
    /// No bytes are interpreted as proof of lease completeness, and no new pool
    /// may be served until an independently established safe recovery procedure.
    ///
    /// # Errors
    /// Always returns [`io::ErrorKind::PermissionDenied`].
    pub fn restart(_directory: &Path) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "lease state cannot be restored; pool remains quarantined",
        ))
    }

    /// Prepare one direct-client reply after durably recording pool activity.
    ///
    /// This does not validate network ingress or send packets. The caller must
    /// validate ingress and egress, invoke this before every reply and ensure no
    /// other path can use the underlying session store. `now` must use the same
    /// continuous nondecreasing clock. Replies are not returned if sync fails.
    ///
    /// # Errors
    /// Session errors, exhausted journal, or write/sync failure permanently seal
    /// this adapter. A failed write is ambiguous and must never be retried by
    /// constructing a fresh server for this pool.
    pub fn handle(&mut self, packet: &[u8], now: u64) -> io::Result<Option<Vec<u8>>> {
        if self.sealed {
            return Err(io::Error::other("lease fence is sealed"));
        }
        let response = match self.sessions.handle(packet, now) {
            Ok(response) => response,
            Err(error) => {
                self.sealed = true;
                return Err(io::Error::other(error));
            }
        };
        if response.is_some() {
            if self.count >= MAX_RECORDS {
                self.sealed = true;
                return Err(io::Error::other("lease fence journal exhausted"));
            }
            let next = self.count + 1;
            if let Err(error) = self
                .journal
                .write_all(&next.to_be_bytes())
                .and_then(|()| self.journal.sync_data())
            {
                self.sealed = true;
                return Err(error);
            }
            self.count = next;
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhcp::Pool;
    use crate::dhcp_session::Settings;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn root() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "torii-fenced-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
    fn sessions() -> Sessions {
        let c = torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))
            .expect("config");
        let pool = Pool::from_gateway(
            &c,
            Ipv4Addr::new(192, 168, 10, 2),
            Ipv4Addr::new(192, 168, 10, 3),
        )
        .expect("pool");
        Sessions::new(
            pool,
            Settings {
                server: Ipv4Addr::new(192, 168, 10, 1),
                capacity: 4,
                offer_seconds: 10,
                lease_seconds: 60,
            },
        )
        .expect("settings")
    }
    fn packet(id: u8, selecting: bool) -> Vec<u8> {
        let mut p = vec![0; 240];
        p[..4].copy_from_slice(&[1, 1, 6, 0]);
        p[7] = 1;
        p[10] = 128;
        p[28..34].copy_from_slice(&[2, 0, 0, 0, 0, id]);
        p[236..240].copy_from_slice(&[99, 130, 83, 99]);
        p.extend_from_slice(&[53, 1, if selecting { 3 } else { 1 }]);
        if selecting {
            p.extend_from_slice(&[50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1]);
        }
        p.push(255);
        p
    }
    #[test]
    fn lock_and_dirty_records_precede_reply_and_restart_fails_closed() -> io::Result<()> {
        let path = root();
        let mut s = FencedSessions::bootstrap(sessions(), &path)?;
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join("writer.lock"))?;
        assert!(contender.try_lock().is_err());
        let offer = s.handle(&packet(1, false), 1)?.expect("offer");
        assert_eq!(&offer[16..20], &[192, 168, 10, 2]);
        assert!(s.handle(&packet(1, true), 2)?.is_some());
        let bytes = std::fs::read(path.join("dirty.log"))?;
        assert_eq!(&bytes[..HEADER.len()], HEADER);
        assert_eq!(
            &bytes[HEADER.len()..],
            &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        assert_eq!(
            FencedSessions::restart(&path)
                .expect_err("running restart")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(s);
        assert!(contender.try_lock().is_ok());
        assert_eq!(
            FencedSessions::restart(&path).expect_err("restart").kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(FencedSessions::bootstrap(sessions(), &path).is_err());
        std::fs::write(path.join("dirty.log"), b"corrupt")?;
        assert!(FencedSessions::restart(&path).is_err());
        std::fs::remove_file(path.join("dirty.log"))?;
        assert!(FencedSessions::restart(&path).is_err());
        std::fs::remove_dir_all(path)?;
        Ok(())
    }
    #[test]
    fn scoped_fence_admits_before_mutation_and_syncs_before_exposing_reply() -> io::Result<()> {
        use crate::dhcp_runtime::{Ingress, fenced_scoped};
        use std::net::{Ipv4Addr, SocketAddrV4};
        let path = root();
        let mut fence = FencedSessions::bootstrap(sessions(), &path)?;
        let gateway = Ipv4Addr::new(192, 168, 10, 1);
        let mut ingress = Ingress {
            peer: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
            received_index: 2,
            index: 3,
            destination: Ipv4Addr::BROADCAST,
            local: gateway,
            gateway,
        };
        let header_len = std::fs::metadata(path.join("dirty.log"))?.len();
        assert!(fenced_scoped(&mut fence, &packet(1, false), 100, ingress)?.is_none());
        assert_eq!(std::fs::metadata(path.join("dirty.log"))?.len(), header_len);
        ingress.received_index = 3;
        let offer = fenced_scoped(&mut fence, &packet(1, false), 1, ingress)?.expect("offer");
        assert_eq!(
            offer.destination,
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 68)
        );
        assert_eq!(
            std::fs::metadata(path.join("dirty.log"))?.len(),
            header_len + 8
        );
        fence.journal = File::open(path.join("dirty.log"))?;
        assert!(fenced_scoped(&mut fence, &packet(1, true), 2, ingress).is_err());
        assert!(fenced_scoped(&mut fence, &packet(2, false), 3, ingress).is_err());
        drop(fence);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn failed_write_after_ack_preparation_never_returns_ack_and_seals_store() -> io::Result<()> {
        let path = root();
        let mut s = FencedSessions::bootstrap(sessions(), &path)?;
        assert!(s.handle(&packet(1, false), 1)?.is_some());
        s.journal = File::open(path.join("dirty.log"))?;
        assert!(s.handle(&packet(1, true), 2).is_err());
        assert!(s.handle(&packet(2, false), 3).is_err());
        drop(s);
        assert!(FencedSessions::restart(&path).is_err());
        std::fs::remove_dir_all(path)?;
        Ok(())
    }
    #[test]
    #[ignore = "subprocess helper"]
    fn killed_writer_child() -> io::Result<()> {
        let path = std::env::var_os("TORII_FENCE_CHILD")
            .ok_or_else(|| io::Error::other("missing path"))?;
        let path = std::path::PathBuf::from(path);
        let mut store = FencedSessions::bootstrap(sessions(), &path)?;
        assert!(store.handle(&packet(1, false), 1)?.is_some());
        assert!(store.handle(&packet(1, true), 2)?.is_some());
        std::fs::write(path.join("ready"), b"ok")?;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }

    #[test]
    fn killed_writer_restart_stays_quarantined() -> io::Result<()> {
        let path = root();
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "fenced_sessions::tests::killed_writer_child",
            ])
            .env("TORII_FENCE_CHILD", &path)
            .spawn()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !path.join("ready").exists() && std::time::Instant::now() < deadline {
            if child.try_wait()?.is_some() {
                return Err(io::Error::other("child exited early"));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if !path.join("ready").exists() {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::other("child timed out"));
        }
        child.kill()?;
        child.wait()?;
        assert!(FencedSessions::restart(&path).is_err());
        assert!(FencedSessions::bootstrap(sessions(), &path).is_err());
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn bootstrap_rejects_a_store_that_has_already_processed_a_packet() -> io::Result<()> {
        let path = root();
        let mut store = sessions();
        assert!(store.handle(&packet(1, false), 1).expect("offer").is_some());
        assert!(FencedSessions::bootstrap(store, &path).is_err());
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn exhaustion_and_bad_packet_fail_closed() -> io::Result<()> {
        let path = root();
        let mut s = FencedSessions::bootstrap(sessions(), &path)?;
        s.count = MAX_RECORDS;
        assert!(s.handle(&packet(1, false), 1).is_err());
        assert!(s.handle(&packet(1, false), 2).is_err());
        drop(s);
        let _ = std::fs::remove_dir_all(&path);
        let path = root();
        let mut s = FencedSessions::bootstrap(sessions(), &path)?;
        assert!(s.handle(&[0], 1).is_err());
        assert!(s.handle(&packet(1, false), 2).is_err());
        drop(s);
        std::fs::remove_dir_all(path)?;
        Ok(())
    }
}
