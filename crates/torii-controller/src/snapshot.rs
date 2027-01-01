//! Bounded operator-provided snapshots; paths and producers are trusted.

use std::io::{self, Read};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message;
use torii_protocol::v1::GatewayStatus;

use crate::MAX_STATUS;

/// Opt-in local file source, refreshed once per authenticated status request.
///
/// The file and all ancestor directories must be trusted, local and controlled
/// by a producer that writes a complete regular file and atomically renames it
/// over the configured path. Filesystem reads are not subject to socket deadlines.
#[derive(Debug)]
pub struct FileSnapshot {
    path: PathBuf,
    max_age: Duration,
}

impl FileSnapshot {
    /// Configure an absolute path and an observation age from 1 to 86400 seconds.
    /// No file is opened here. Failures on reads produce HTTP 503, not old data.
    ///
    /// # Errors
    /// Returns an error for relative paths or unsupported age limits.
    pub fn new(path: PathBuf, max_age: Duration) -> io::Result<Self> {
        if !path.is_absolute()
            || !(1..=86_400).contains(&max_age.as_secs())
            || max_age.subsec_nanos() != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute path and whole-second max age 1..=86400 required",
            ));
        }
        Ok(Self { path, max_age })
    }

    pub(crate) fn read(&self) -> io::Result<Vec<u8>> {
        self.read_at(SystemTime::now())
    }

    fn read_at(&self, now: SystemTime) -> io::Result<Vec<u8>> {
        // Preflight prevents ordinary accidental FIFO/device paths from blocking.
        // Only trusted writers may change the path: preflight is not a security fence.
        if !std::fs::metadata(&self.path)?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot is not a regular file",
            ));
        }
        let file = std::fs::File::open(&self.path)?;
        let before = file.metadata()?;
        if !before.is_file() || before.len() > MAX_STATUS as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid snapshot file",
            ));
        }
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_STATUS as u64 + 1)
            .read_to_end(&mut bytes)?;
        let after = file.metadata()?;
        if bytes.len() > MAX_STATUS
            || before.len() != after.len()
            || before.modified()? != after.modified()?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot changed while reading",
            ));
        }
        let status = GatewayStatus::decode(bytes.as_slice()).map_err(crate::invalid_data)?;
        let observed = status.observed_at_unix_ms.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "observation time missing")
        })?;
        let timestamp = UNIX_EPOCH
            .checked_add(Duration::from_millis(observed))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "observation time out of range")
            })?;
        let age = now.duration_since(timestamp).map_err(crate::invalid_data)?;
        if age > self.max_age {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "snapshot stale"));
        }
        Ok(status.encode_to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn validates_freshness_and_fails_closed_on_invalid_inputs() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "torii-snapshot-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)?;
        let path = dir.join("status.pb");
        let source = FileSnapshot::new(path.clone(), Duration::from_secs(10))?;
        let now = UNIX_EPOCH + Duration::from_secs(100);
        assert!(source.read_at(now).is_err());
        std::fs::write(&path, [0xff])?;
        assert!(source.read_at(now).is_err());
        std::fs::write(&path, vec![0; MAX_STATUS + 1])?;
        assert!(source.read_at(now).is_err());
        for (observed, valid) in [
            (None, false),
            (Some(89_999), false),
            (Some(90_000), true),
            (Some(100_000), true),
            (Some(100_001), false),
        ] {
            let status = GatewayStatus {
                observed_at_unix_ms: observed,
                ..Default::default()
            };
            std::fs::write(&path, status.encode_to_vec())?;
            assert_eq!(source.read_at(now).is_ok(), valid, "{observed:?}");
        }
        assert!(FileSnapshot::new(PathBuf::from("relative"), Duration::from_secs(1)).is_err());
        assert!(FileSnapshot::new(path.clone(), Duration::ZERO).is_err());
        assert!(FileSnapshot::new(path, Duration::from_secs(86_401)).is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
