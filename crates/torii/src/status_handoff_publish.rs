//! Experimental descriptor-backed publication of a group-readable snapshot.
//!
//! This is an opt-in Linux prototype for a *separate unprivileged reader*: the
//! directory is opened once, verified, and then used as the only handle for
//! creation, atomic replacement and cleanup, so a moved ancestor or a swapped
//! path cannot redirect publication. The default [`crate::status_publish`]
//! contract (private directory, `0600`) is unchanged and still the only path
//! the CLI uses.
//!
//! The prototype publishes exactly one tested least-privilege shape:
//! a directory owned by the publisher with mode `0750` and a replacement file
//! owned by the publisher with mode `0640`, both in the publisher's group. It
//! never calls `chmod` or `chown`, so it cannot broaden access; when the
//! created mode is not exactly `0640` (for example because of a restrictive
//! umask) it fails closed. Any extended attribute, which includes POSIX ACLs,
//! makes both the directory and the file unusable.
//!
//! Nothing here authenticates the snapshot, establishes the reader's identity,
//! proves freshness, or authorizes deployment. Possession of a descriptor is
//! not authorization: the caller must verify the configured identity and the
//! directory contract, and must serialize publishers.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

/// Directory mode this prototype requires and never changes.
pub const DIRECTORY_MODE: u32 = 0o750;
/// Replacement-file mode this prototype creates and never changes.
pub const FILE_MODE: u32 = 0o640;
/// Maximum snapshot size, matching [`crate::status_publish`].
const MAX_SNAPSHOT: usize = 65_536;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Numeric identities the caller asserts for the pre-provisioned directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expected {
    /// Owner of the directory and of every replacement file.
    pub owner: u32,
    /// Group that may traverse and read: the intended reader's group.
    pub group: u32,
}

/// What one successful publication produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    /// Number of bytes published.
    pub bytes: usize,
}

/// The metadata a decision depends on, copied out of `stat` for testability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Fields {
    kind: FileType,
    mode: u32,
    links: u64,
    owner: u32,
    group: u32,
    size: i64,
}

impl Fields {
    fn of(stat: &rustix::fs::Stat) -> Self {
        Self {
            kind: FileType::from_raw_mode(stat.st_mode),
            mode: stat.st_mode & 0o7777,
            links: stat.st_nlink,
            owner: stat.st_uid,
            group: stat.st_gid,
            size: stat.st_size,
        }
    }
}

/// A verified directory descriptor: the only handle publication uses.
#[derive(Debug)]
pub struct Publisher {
    directory: OwnedFd,
    expected: Expected,
}

impl Publisher {
    /// Open a configured directory without following a final symlink and verify it.
    ///
    /// The whole path must be trusted and local, and every ancestor must be
    /// stable while it is opened. Only the resulting descriptor is retained, so
    /// a later move or replacement of the path does not redirect publication.
    ///
    /// # Errors
    /// Rejects relative paths, a symlink or non-directory at the final component,
    /// an identity or mode that does not match the contract, or any extended
    /// attribute (including an ACL) that would make the mode bits unreliable.
    pub fn open(path: &Path, expected: Expected) -> io::Result<Self> {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute directory path required",
            ));
        }
        let directory = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Self::from_descriptor(directory, expected)
    }

    /// Adopt an already opened descriptor after verifying the same contract.
    ///
    /// A supervisor or privilege-separated helper may pass the descriptor
    /// instead of a path. The caller must independently establish that the
    /// descriptor is the intended directory; the checks here only refuse
    /// descriptors that do not match the published contract.
    ///
    /// # Errors
    /// As [`Self::open`], for the descriptor's own metadata.
    pub fn from_descriptor(directory: OwnedFd, expected: Expected) -> io::Result<Self> {
        check_directory(&directory.as_fd(), expected)?;
        Ok(Self {
            directory,
            expected,
        })
    }

    /// Atomically replace `name` in the verified directory with `bytes`.
    ///
    /// The temporary file is created with [`FILE_MODE`] at creation time, so no
    /// readable window exists with a broader mode, and it is renamed over
    /// `name` in the same directory. Group readers must open only `name`; a
    /// reader that opens temporary entries may see incomplete bytes. A failure before the rename removes the
    /// temporary file and leaves any previous snapshot in place. A failure after
    /// a successful rename can leave the new file visible even though this
    /// returns an error; that uncertainty is not a claim of durability.
    ///
    /// # Errors
    /// Rejects an unsafe name, an oversized payload, a directory whose contract
    /// no longer holds, a created file whose mode, owner, group or link count
    /// differs from the contract, and any resulting extended attribute.
    pub fn publish(&self, name: &str, bytes: &[u8]) -> io::Result<Report> {
        check_name(name)?;
        if bytes.len() > MAX_SNAPSHOT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot exceeds 65536 bytes",
            ));
        }
        // Re-verify: the descriptor pins the directory, but its mode or
        // attributes may have been changed since it was opened.
        check_directory(&self.directory.as_fd(), self.expected)?;
        let temporary = format!(
            ".torii-status-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let created = rustix::fs::openat(
            &self.directory,
            temporary.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(FILE_MODE),
        )?;
        let mut guard = Temp {
            directory: &self.directory,
            name: temporary.as_str(),
            committed: false,
        };
        let mut file = File::from(created);
        let size = i64::try_from(bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "snapshot too large"))?;
        check_file(&stat_of(&file)?, self.expected, None)?;
        check_no_xattrs(&file)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let staged = rustix::fs::fstat(&file)?;
        rustix::fs::renameat(&self.directory, temporary.as_str(), &self.directory, name)?;
        guard.committed = true;
        rustix::fs::fsync(&self.directory)?;
        // Observe the destination without opening an unexpected device or pipe.
        let published = rustix::fs::statat(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if (staged.st_dev, staged.st_ino) != (published.st_dev, published.st_ino) {
            return Err(io::Error::other("snapshot entry changed after replacement"));
        }
        check_file(&Fields::of(&published), self.expected, Some(size))?;
        check_no_xattrs(&file)?;
        Ok(Report { bytes: bytes.len() })
    }
}

struct Temp<'a> {
    directory: &'a OwnedFd,
    name: &'a str,
    committed: bool,
}

impl Drop for Temp<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = rustix::fs::unlinkat(self.directory, self.name, AtFlags::empty());
        }
    }
}

fn stat_of(file: &File) -> io::Result<Fields> {
    Ok(Fields::of(&rustix::fs::fstat(file)?))
}

fn check_directory(directory: &std::os::fd::BorrowedFd<'_>, expected: Expected) -> io::Result<()> {
    let fields = Fields::of(&rustix::fs::fstat(directory)?);
    if fields.kind != FileType::Directory {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "handoff descriptor is not a directory",
        ));
    }
    if fields.owner != expected.owner || fields.group != expected.group {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "handoff directory owner or group does not match the expected identity",
        ));
    }
    if fields.mode != DIRECTORY_MODE {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "handoff directory mode must be exactly 0750 without special bits",
        ));
    }
    check_no_xattrs(directory)
}

fn check_file(fields: &Fields, expected: Expected, size: Option<i64>) -> io::Result<()> {
    if fields.kind != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handoff snapshot must be a regular file",
        ));
    }
    if fields.links != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "handoff snapshot must be a singly linked file",
        ));
    }
    if fields.owner != expected.owner || fields.group != expected.group {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "handoff snapshot owner or group does not match the expected identity",
        ));
    }
    if fields.mode != FILE_MODE {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "handoff snapshot mode is not exactly 0640; an inherited mode or a restrictive umask is refused",
        ));
    }
    if size.is_some_and(|expected| fields.size != expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handoff snapshot size does not match what was written",
        ));
    }
    Ok(())
}

/// Any extended attribute may change effective access, so refuse all of them.
///
/// This includes POSIX ACLs and, on a labelled system, the mandatory
/// `security.selinux` label, so those setups are unsupported rather than
/// assumed safe.
fn check_no_xattrs<Fd: AsFd>(file: Fd) -> io::Result<()> {
    match rustix::fs::flistxattr_query(file) {
        Ok(0) => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "extended attributes, including ACLs, are not supported by this prototype",
        )),
        Err(error) => Err(io::Error::new(
            error.kind(),
            "cannot verify extended attributes on the handoff file",
        )),
    }
}

fn check_name(name: &str) -> io::Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot name must be one plain component without a leading dot",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    fn directory() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "torii-handoff-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).expect("directory");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(DIRECTORY_MODE))
            .expect("mode");
        path
    }

    fn identity(path: &Path) -> Expected {
        let metadata = std::fs::metadata(path).expect("metadata");
        Expected {
            owner: metadata.uid(),
            group: metadata.gid(),
        }
    }

    #[test]
    fn publishes_exactly_the_tested_group_readable_shape() {
        let path = directory();
        let expected = identity(&path);
        let publisher = Publisher::open(&path, expected).expect("publisher");
        let report = publisher
            .publish("status.pb", b"snapshot")
            .expect("publish");
        assert_eq!(report, Report { bytes: 8 });
        let file = path.join("status.pb");
        assert_eq!(std::fs::read(&file).expect("read"), b"snapshot");
        let metadata = std::fs::metadata(&file).expect("metadata");
        assert_eq!(metadata.mode() & 0o7777, FILE_MODE);
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(metadata.uid(), expected.owner);
        assert_eq!(metadata.gid(), expected.group);
        assert_eq!(
            std::fs::metadata(&path).expect("metadata").mode() & 0o7777,
            DIRECTORY_MODE
        );
        // No temporary file survives a successful publication.
        assert_eq!(std::fs::read_dir(&path).expect("read dir").count(), 1);
        // A second publication replaces the first one in place.
        publisher.publish("status.pb", b"newer").expect("replace");
        assert_eq!(std::fs::read(&file).expect("read"), b"newer");
        assert_eq!(std::fs::read_dir(&path).expect("read dir").count(), 1);
        std::fs::remove_dir_all(path).expect("cleanup");
    }

    #[test]
    fn refuses_any_other_directory_mode_identity_or_kind() {
        let path = directory();
        let expected = identity(&path);
        for mode in [0o700, 0o755, 0o770, 0o750 | 0o2000, 0o750 | 0o1000] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("mode");
            let refused = Publisher::open(&path, expected).expect_err("mode must be refused");
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(DIRECTORY_MODE))
            .expect("mode");
        for other in [
            Expected {
                owner: expected.owner.wrapping_add(1),
                group: expected.group,
            },
            Expected {
                owner: expected.owner,
                group: expected.group.wrapping_add(1),
            },
        ] {
            assert_eq!(
                Publisher::open(&path, other)
                    .expect_err("identity must be refused")
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        let file = path.join("plain");
        std::fs::write(&file, b"x").expect("file");
        let descriptor =
            rustix::fs::open(&file, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).expect("open");
        assert_eq!(
            Publisher::from_descriptor(descriptor, expected)
                .expect_err("regular file must be refused")
                .kind(),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(
            Publisher::open(Path::new("relative"), expected)
                .expect_err("relative path must be refused")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        std::fs::remove_dir_all(path).expect("cleanup");
    }

    #[test]
    fn refuses_unsafe_names_and_oversized_payloads_without_writing() {
        let path = directory();
        let expected = identity(&path);
        let publisher = Publisher::open(&path, expected).expect("publisher");
        for name in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "../escape",
            "space name",
            &"x".repeat(256),
        ] {
            assert_eq!(
                publisher
                    .publish(name, b"snapshot")
                    .expect_err("name must be refused")
                    .kind(),
                io::ErrorKind::InvalidInput,
                "{name:?}"
            );
        }
        assert!(
            publisher
                .publish("status.pb", &vec![0; MAX_SNAPSHOT + 1])
                .is_err()
        );
        assert_eq!(std::fs::read_dir(&path).expect("read dir").count(), 0);
        std::fs::remove_dir_all(path).expect("cleanup");
    }

    #[test]
    fn replaces_a_pre_existing_symlink_without_writing_through_it() {
        let path = directory();
        let expected = identity(&path);
        let publisher = Publisher::open(&path, expected).expect("publisher");
        let outside = path.parent().expect("parent").join(format!(
            "torii-handoff-outside-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&outside, b"untouched").expect("outside");
        symlink(&outside, path.join("status.pb")).expect("link");
        publisher
            .publish("status.pb", b"snapshot")
            .expect("publish");
        assert_eq!(std::fs::read(&outside).expect("read"), b"untouched");
        let metadata = std::fs::metadata(path.join("status.pb")).expect("metadata");
        assert_eq!(metadata.mode() & 0o7777, FILE_MODE);
        std::fs::remove_file(outside).expect("cleanup");
        std::fs::remove_dir_all(path).expect("cleanup");
    }

    #[test]
    fn a_failed_rename_removes_the_temporary_file_and_keeps_the_previous() {
        let path = directory();
        let expected = identity(&path);
        let publisher = Publisher::open(&path, expected).expect("publisher");
        publisher.publish("status.pb", b"first").expect("publish");
        // A directory cannot be replaced by a file rename.
        std::fs::create_dir(path.join("blocked")).expect("dir");
        assert!(publisher.publish("blocked", b"second").is_err());
        assert_eq!(
            std::fs::read(path.join("status.pb")).expect("read"),
            b"first"
        );
        assert_eq!(std::fs::read_dir(&path).expect("read dir").count(), 2);
        std::fs::remove_dir_all(path).expect("cleanup");
    }

    #[test]
    fn verification_refuses_modes_links_identities_and_sizes() {
        let good = Fields {
            kind: FileType::RegularFile,
            mode: FILE_MODE,
            links: 1,
            owner: 1000,
            group: 1001,
            size: 4,
        };
        let expected = Expected {
            owner: 1000,
            group: 1001,
        };
        assert!(check_file(&good, expected, Some(4)).is_ok());
        for fields in [
            Fields {
                mode: 0o600,
                ..good
            },
            Fields {
                mode: 0o644,
                ..good
            },
            Fields {
                mode: 0o660,
                ..good
            },
            Fields { links: 2, ..good },
            Fields { owner: 0, ..good },
            Fields { group: 0, ..good },
            Fields {
                kind: FileType::Directory,
                ..good
            },
            Fields { size: 3, ..good },
        ] {
            assert!(
                check_file(&fields, expected, Some(4)).is_err(),
                "{fields:?} must be refused"
            );
        }
    }
}
