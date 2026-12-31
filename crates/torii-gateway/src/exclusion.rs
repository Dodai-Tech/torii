//! Advisory, nonblocking cross-process admission for cooperating gateway writers.
//!
//! This does not stop non-cooperating writers or fence operations left running by
//! a previous process. The caller must own the directory and all its ancestors,
//! and ensure no actor replaces the directory or the lock file while in use.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const LOCK_FILE: &str = ".torii-gateway.lock";

/// Held exclusive advisory lock on a stable inode in a trusted directory.
///
/// All processes managing one gateway must use the same local directory. The
/// lock file must never be renamed or removed, including when releasing it.
/// Rust opens the descriptor close-on-exec; a fork without exec can still inherit
/// it, so callers must not fork while a guard is held. Do not use shared or
/// network filesystems without independently establishing their lock semantics.
#[derive(Debug)]
pub struct GatewayLock {
    _file: File,
}

impl GatewayLock {
    /// Acquire the directory's stable lock without waiting.
    ///
    /// `directory` must be an absolute, existing private trusted directory with
    /// trusted, non-replaceable ancestors. Its owner must own the lock file.
    /// `journal` must be a distinct direct child of that directory. The caller
    /// must pass that same journal to the coordinator. Never use the journal
    /// itself as a lock: journal writes replace its inode.
    /// This guard only excludes other cooperating lock holders; callers must
    /// separately quiesce previous executor operations before recovering.
    ///
    /// # Errors
    /// Rejects non-private directories, symlink or multiply linked lock files,
    /// invalid ownership/mode, I/O errors, and a lock already held by a peer.
    pub fn acquire(directory: &Path, journal: &Path) -> io::Result<Self> {
        if !directory.is_absolute()
            || journal.parent() != Some(directory)
            || journal.file_name() == Some(std::ffi::OsStr::new(LOCK_FILE))
            || journal.file_name().is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal must be a distinct direct child of the absolute lock directory",
            ));
        }
        let dir = std::fs::symlink_metadata(directory)?;
        if !dir.is_dir() || dir.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lock directory must be private and not a symlink",
            ));
        }
        let path = directory.join(LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != dir.uid()
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lock file must be private, regular, singly linked, and owned by directory owner",
            ));
        }
        file.try_lock().map_err(io::Error::from)?;
        let current = std::fs::symlink_metadata(path)?;
        if !current.is_file()
            || metadata.dev() != current.dev()
            || metadata.ino() != current.ino()
            || current.nlink() != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lock inode changed during acquisition",
            ));
        }
        Ok(Self { _file: file })
    }
}
