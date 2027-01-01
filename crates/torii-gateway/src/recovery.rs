//! Bounded write-ahead recovery intent; this module never changes networking.
//!
//! Store a validated last-known-good configuration before mutating the host.
//! Every loaded record requires restoration, even if an apply had completed.
//! A caller must serialize writers and quiesce in-flight operations first.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
#[cfg(unix)]
use std::{
    fs::OpenOptions,
    io::Write,
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};

const FORMAT_VERSION: u8 = 1;
const CONFIRMED_VERSION: u8 = 2;
const MAX_JOURNAL_BYTES: u64 = 256 * 1024;
#[cfg(unix)]
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Validated write-ahead recovery record. A record always requires restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    version: u8,
    last_good_revision: u64,
    candidate_revision: u64,
    last_good_config: String,
}

impl Journal {
    /// Validate a snapshot before storing the intent to apply a candidate.
    ///
    /// # Errors
    /// Rejects invalid configuration and a candidate not newer than known-good.
    pub fn prepare(
        last_good_revision: u64,
        candidate_revision: u64,
        last_good_config: String,
    ) -> io::Result<Self> {
        let record = Self {
            version: FORMAT_VERSION,
            last_good_revision,
            candidate_revision,
            last_good_config,
        };
        record.validate()?;
        Ok(record)
    }

    fn validate(&self) -> io::Result<()> {
        if self.version != FORMAT_VERSION || self.candidate_revision <= self.last_good_revision {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid recovery journal version or revisions",
            ));
        }
        crate::parse_config(&self.last_good_config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(())
    }

    /// Confirmed revision to restore, not proof of actual host state.
    #[must_use]
    pub const fn last_good_revision(&self) -> u64 {
        self.last_good_revision
    }
    /// The candidate that may have partially modified the host.
    #[must_use]
    pub const fn candidate_revision(&self) -> u64 {
        self.candidate_revision
    }
    /// Validated last-known-good desired configuration text.
    #[must_use]
    pub fn last_good_config(&self) -> &str {
        &self.last_good_config
    }
}

/// A validated, atomically committed snapshot, not proof of host state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Confirmed {
    version: u8,
    revision: u64,
    config: String,
}

impl Confirmed {
    pub(crate) fn new(revision: u64, config: String) -> io::Result<Self> {
        let record = Self {
            version: CONFIRMED_VERSION,
            revision,
            config,
        };
        record.validate()?;
        Ok(record)
    }

    fn validate(&self) -> io::Result<()> {
        if self.version != CONFIRMED_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid confirmed journal version",
            ));
        }
        crate::parse_config(&self.config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(())
    }

    pub(crate) const fn revision(&self) -> u64 {
        self.revision
    }
    pub(crate) fn config(&self) -> &str {
        &self.config
    }
}

pub(crate) enum Loaded {
    Pending(Journal),
    Confirmed(Confirmed),
}

pub(crate) fn load_either(path: &Path) -> io::Result<Loaded> {
    let text = read_text(path)?;
    // Strict full decoding for each version, not a permissive migration.
    if let Ok(record) = toml::from_str::<Journal>(&text) {
        record.validate()?;
        return Ok(Loaded::Pending(record));
    }
    let record: Confirmed =
        toml::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    record.validate()?;
    Ok(Loaded::Confirmed(record))
}

/// Load a bounded journal. Missing, invalid, unknown-version and truncated files
/// are errors; no such case implies that the host is safe or idle.
///
/// # Errors
/// Returns an I/O or invalid-data error; callers must block mutations.
pub fn load(path: &Path) -> io::Result<Journal> {
    let text = read_text(path)?;
    let record: Journal =
        toml::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    record.validate()?;
    Ok(record)
}

fn read_text(path: &Path) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovery journal too large",
        ));
    }
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Atomically replace the journal after writing and syncing a same-directory
/// temporary file. Call and check this **before** any host mutation.
///
/// The parent directory must already exist and be trusted, and callers must
/// provide a single serialized writer. If an error occurs, disk state may have
/// changed; stop applying and reopen/reconcile rather than assuming success.
/// Power-loss guarantees depend on filesystem, hardware and directory sync.
///
/// # Errors
/// Returns an error on unsupported platforms or on any validation, write,
/// sync, rename, or directory-sync failure.
#[cfg(unix)]
pub fn store(path: &Path, record: &Journal) -> io::Result<()> {
    record.validate()?;
    let text = toml::to_string(record).map_err(io::Error::other)?;
    atomic_store(path, &text)
}

#[cfg(unix)]
pub(crate) fn store_confirmed(path: &Path, record: &Confirmed) -> io::Result<()> {
    record.validate()?;
    let text = toml::to_string(record).map_err(io::Error::other)?;
    atomic_store(path, &text)
}

#[cfg(not(unix))]
pub(crate) fn store_confirmed(_path: &Path, _record: &Confirmed) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "journal storage requires Unix",
    ))
}

#[cfg(unix)]
fn atomic_store(path: &Path, text: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if text.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovery journal too large",
        ));
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let temp = dir.join(format!(".torii-recovery-{}-{id}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Journal persistence is not implemented for non-Unix hosts.
///
/// # Errors
/// Always returns [`io::ErrorKind::Unsupported`].
#[cfg(not(unix))]
pub fn store(_path: &Path, _record: &Journal) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "journal storage requires Unix",
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::store;
    use super::{Journal, load};
    use std::io;
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID: AtomicU64 = AtomicU64::new(0);
    const CONFIG: &str = include_str!("../../../examples/gateway.toml");

    #[test]
    #[cfg(unix)]
    fn crash_restart_requires_restore_and_replacement_is_atomic() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "torii-journal-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)?;
        let path = dir.join("recovery.toml");
        let record = Journal::prepare(1, 2, CONFIG.into())?;
        store(&path, &record)?;
        assert_eq!(load(&path)?, record);
        let next = Journal::prepare(2, 3, CONFIG.into())?;
        store(&path, &next)?;
        assert_eq!(load(&path)?, next);
        assert_eq!(std::fs::read_dir(&dir)?.count(), 1);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn failed_rename_preserves_target_and_removes_temporary_file() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "torii-journal-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)?;
        let target = dir.join("existing-directory");
        std::fs::create_dir(&target)?;
        let record = Journal::prepare(1, 2, CONFIG.into())?;
        assert!(store(&target, &record).is_err());
        assert!(target.is_dir());
        assert_eq!(std::fs::read_dir(&dir)?.count(), 1);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn rejects_bad_configuration_and_stale_candidate() {
        assert!(Journal::prepare(1, 2, "bad".into()).is_err());
        assert!(Journal::prepare(2, 2, CONFIG.into()).is_err());
    }

    #[test]
    fn missing_corrupt_and_oversized_are_not_safe() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "torii-journal-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)?;
        let path = dir.join("recovery.toml");
        assert_eq!(
            load(&path).expect_err("missing journal").kind(),
            io::ErrorKind::NotFound
        );
        for content in [
            "version = 1\nlast_good_revision = 1\n",
            "version = 99\nlast_good_revision = 1\ncandidate_revision = 2\nlast_good_config = 'bad'\n",
        ] {
            std::fs::write(&path, content)?;
            assert_eq!(
                load(&path).expect_err("invalid journal").kind(),
                io::ErrorKind::InvalidData
            );
        }
        std::fs::write(&path, vec![b'x'; 256 * 1024 + 1])?;
        assert_eq!(
            load(&path).expect_err("oversized").kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
