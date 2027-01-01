//! Opt-in, single-use, bounded attempt evidence storage. Never changes policy.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::{Attempt, MAX_EVIDENCE_BYTES, OwnedPolicy, UncertainSubmission};
use crate::{exclusion::GatewayLock, recovery::Journal};

const MAGIC: &[u8; 8] = b"TORATT01";
const MAX_CONFIG: usize = 256 * 1024;
const MAX_RECORD: u64 = (MAX_CONFIG + 2 * MAX_EVIDENCE_BYTES + 128) as u64;
const RECORD: &str = "attempt";
const PENDING: &str = "attempt.pending";
const TEMP: &str = "attempt.tmp";

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// Accidental corruption detection only; neither authentication nor rollback protection.
fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8], max: usize) -> io::Result<()> {
    if value.is_empty() || value.len() > max {
        return Err(invalid("attempt field size invalid"));
    }
    let len = u32::try_from(value.len()).map_err(|_| invalid("attempt field too large"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn encode(record: &UncertainSubmission) -> io::Result<Vec<u8>> {
    let mut out = MAGIC.to_vec();
    for value in [
        record.attempt.epoch,
        record.attempt.sequence,
        record.journal.last_good_revision(),
        record.journal.candidate_revision(),
    ] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    put_bytes(
        &mut out,
        record.journal.last_good_config().as_bytes(),
        MAX_CONFIG,
    )?;
    put_bytes(&mut out, &record.baseline.0, MAX_EVIDENCE_BYTES)?;
    put_bytes(&mut out, &record.candidate.0, MAX_EVIDENCE_BYTES)?;
    out.extend_from_slice(&checksum(&out).to_le_bytes());
    Ok(out)
}

fn fixed<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
    if input.len() < N {
        return Err(invalid("truncated attempt record"));
    }
    let (value, rest) = input.split_at(N);
    *input = rest;
    value
        .try_into()
        .map_err(|_| invalid("invalid attempt record"))
}
fn field(input: &mut &[u8], max: usize) -> io::Result<Vec<u8>> {
    let len = u32::from_le_bytes(fixed(input)?) as usize;
    if len == 0 || len > max || input.len() < len {
        return Err(invalid("invalid attempt field length"));
    }
    let (value, rest) = input.split_at(len);
    *input = rest;
    Ok(value.to_vec())
}
fn decode(bytes: &[u8]) -> io::Result<UncertainSubmission> {
    if bytes.len() < 16 || bytes.len() as u64 > MAX_RECORD {
        return Err(invalid("invalid attempt record size"));
    }
    let (payload, sum) = bytes.split_at(bytes.len() - 8);
    if checksum(payload)
        != u64::from_le_bytes(sum.try_into().map_err(|_| invalid("missing checksum"))?)
    {
        return Err(invalid("attempt checksum mismatch"));
    }
    let mut input = payload;
    if &fixed::<8>(&mut input)? != MAGIC {
        return Err(invalid("unknown attempt format"));
    }
    let attempt = Attempt {
        epoch: u64::from_le_bytes(fixed(&mut input)?),
        sequence: u64::from_le_bytes(fixed(&mut input)?),
    };
    let last = u64::from_le_bytes(fixed(&mut input)?);
    let candidate = u64::from_le_bytes(fixed(&mut input)?);
    let config = String::from_utf8(field(&mut input, MAX_CONFIG)?)
        .map_err(|_| invalid("invalid configuration encoding"))?;
    let baseline = OwnedPolicy::new(field(&mut input, MAX_EVIDENCE_BYTES)?)?;
    let proposed = OwnedPolicy::new(field(&mut input, MAX_EVIDENCE_BYTES)?)?;
    if !input.is_empty() {
        return Err(invalid("trailing attempt data"));
    }
    UncertainSubmission::new(
        &Journal::prepare(last, candidate, config)?,
        attempt,
        baseline,
        proposed,
    )
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn sync_dir(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}
fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
}

/// Held cooperating-writer lock and one immutable attempt record.
///
/// This does not hold a gateway/executor lock and does not establish quiescence.
/// Use a distinct private local directory with trusted, non-replaceable ancestors;
/// retain separate scope-wide gateway exclusion throughout submission and recovery.
/// All evidence-store users must retain this guard and never replace the directory
/// or lock inode. The checksum is not authentication or rollback protection.
#[derive(Debug)]
pub struct AttemptFile {
    _lock: GatewayLock,
    evidence: UncertainSubmission,
}

impl AttemptFile {
    /// Persist one new attempt before submitting. The directory is single-use:
    /// existing final, pending, or temp files are always rejected, never reset.
    ///
    /// # Errors
    /// Returns an error on conflicts, invalid evidence, or any write/sync failure.
    /// On any failure do not submit; the directory may require quarantine.
    pub fn create(directory: &Path, evidence: UncertainSubmission) -> io::Result<Self> {
        let bytes = encode(&evidence)?;
        let lock = GatewayLock::acquire(directory, &directory.join(RECORD))?;
        for name in [RECORD, PENDING, TEMP] {
            if exists(&directory.join(name))? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "attempt directory already used",
                ));
            }
        }
        let mut pending = new_file(&directory.join(PENDING))?;
        pending.write_all(b"pending\n")?;
        pending.sync_all()?;
        sync_dir(directory)?;
        let mut file = new_file(&directory.join(TEMP))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(directory.join(TEMP), directory.join(RECORD))?;
        sync_dir(directory)?;
        fs::remove_file(directory.join(PENDING))?;
        sync_dir(directory)?;
        Ok(Self {
            _lock: lock,
            evidence,
        })
    }

    /// Reopen existing evidence without assuming it belongs to the current epoch.
    /// The caller must pass the independently trusted current journal and attempt
    /// to `classify`, and establish quiescence separately under gateway exclusion.
    ///
    /// # Errors
    /// Missing, pending, temporary, malformed, corrupt, or oversized state fails closed.
    pub fn reopen(directory: &Path) -> io::Result<Self> {
        let lock = GatewayLock::acquire(directory, &directory.join(RECORD))?;
        if exists(&directory.join(PENDING))? || exists(&directory.join(TEMP))? {
            return Err(invalid("interrupted attempt write"));
        }
        let mut bytes = Vec::new();
        OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(directory.join(RECORD))?
            .take(MAX_RECORD + 1)
            .read_to_end(&mut bytes)?;
        let evidence = decode(&bytes)?;
        Ok(Self {
            _lock: lock,
            evidence,
        })
    }

    /// Access evidence for classification; no stored quiescence or authorization exists.
    #[must_use]
    pub const fn evidence(&self) -> &UncertainSubmission {
        &self.evidence
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = include_str!("../../../torii-config/assets/gateway.toml");

    fn encoded() -> io::Result<Vec<u8>> {
        encode(&UncertainSubmission::new(
            &Journal::prepare(10, 11, CONFIG.into())?,
            Attempt {
                epoch: 5,
                sequence: 7,
            },
            OwnedPolicy::new(b"baseline".to_vec())?,
            OwnedPolicy::new(b"candidate".to_vec())?,
        )?)
    }

    fn resign(bytes: &mut [u8]) {
        let at = bytes.len() - 8;
        let sum = checksum(&bytes[..at]).to_le_bytes();
        bytes[at..].copy_from_slice(&sum);
    }

    #[test]
    fn rejects_unknown_version_and_semantically_invalid_records_even_with_checksum()
    -> io::Result<()> {
        let original = encoded()?;
        let mut unknown = original.clone();
        unknown[7] = b'2';
        resign(&mut unknown);
        assert!(decode(&unknown).is_err());
        let mut zero_attempt = original.clone();
        zero_attempt[8..16].fill(0);
        resign(&mut zero_attempt);
        assert!(decode(&zero_attempt).is_err());
        let mut invalid_length = original.clone();
        invalid_length[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
        resign(&mut invalid_length);
        assert!(decode(&invalid_length).is_err());
        let mut trailing = original;
        trailing.insert(trailing.len() - 8, 0);
        resign(&mut trailing);
        assert!(decode(&trailing).is_err());
        Ok(())
    }
}
