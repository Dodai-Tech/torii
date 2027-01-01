//! Offline bounded envelope framing and sender-side sequencing for WAN lease
//! records. Framing is not authentication; no runtime producer uses this yet.

use std::fmt;

use crate::wan_record_admission::Evidence;

/// Version and field prefix of one envelope line, including its trailing space.
pub const PREFIX: &str = "torii-wan/1 ";

/// Longest accepted record payload, shared with the reconcile parser's bound.
pub const MAX_RECORD: usize = crate::wan_reconcile::MAX_RECORD;

/// Longest accepted envelope, in bytes, excluding the consumer's line terminator.
pub const MAX_ENVELOPE: usize = 1152;

/// The only first record of a sequenced stream.
const STARTUP: &str = "withdraw reason=startup";

// Longest possible line: prefix, three fields, separators and a maximum record.
const LONGEST: usize = PREFIX.len()
    + "epoch=".len()
    + "sequence=".len()
    + "sampled_at=".len()
    + 3
    + 3 * 20
    + MAX_RECORD;
const _: () = assert!(LONGEST <= MAX_ENVELOPE);

/// Unauthenticated stream labels carried by one envelope.
///
/// A decoded value proves only that the sender wrote these digits in canonical
/// form within the framing bounds. It does not prove who sent them, that the
/// epoch was ever allocated once, that the sequence is contiguous over the
/// whole stream, that the sampling clock is continuous, or how long delivery
/// took. The caller must establish those separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Provenance {
    /// Nonzero producer epoch, allocated by an independently verified source.
    pub epoch: u64,
    /// Stream position; the first record of a stream is `1`.
    pub sequence: u64,
    /// Producer's lease-sampling second on its continuous clock.
    pub sampled_at: u64,
}

impl Provenance {
    /// Pair these labels with caller observations for `wan_record_admission`.
    ///
    /// `now` must be the caller's own continuous-clock reading and
    /// `producer_alive` an independent liveness observation. Neither is carried
    /// by the envelope, and the result still authenticates nothing.
    #[must_use]
    pub const fn evidence(self, now: u64, producer_alive: bool) -> Evidence {
        Evidence {
            epoch: self.epoch,
            sequence: self.sequence,
            sampled_at: self.sampled_at,
            now,
            producer_alive,
        }
    }
}

/// One decoded or to-be-written envelope. It is not authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    /// Unauthenticated stream labels.
    pub provenance: Provenance,
    /// Existing supervisor record text, unmodified.
    pub record: &'a str,
}

/// Rejection reason for a malformed, out-of-bound or wrong-version line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    /// Longer than [`MAX_ENVELOPE`].
    TooLong,
    /// Contains a non-ASCII byte.
    NotAscii,
    /// Missing or different version prefix.
    WrongVersion,
    /// Missing, reordered, duplicated or unterminated `key=value` field.
    MalformedField,
    /// A field is not canonical decimal, exceeds 20 digits, or is a zero epoch.
    InvalidNumber,
    /// The record is empty, oversized, non-printable, non-canonical or unknown.
    InvalidRecord,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::TooLong => "envelope exceeds its length bound",
            Self::NotAscii => "envelope contains a non-ASCII byte",
            Self::WrongVersion => "envelope version prefix is missing or unsupported",
            Self::MalformedField => "envelope field is missing, reordered or unterminated",
            Self::InvalidNumber => "envelope number is not canonical or is a zero epoch",
            Self::InvalidRecord => "record is empty, oversized or non-canonical",
        };
        f.write_str(text)
    }
}

impl std::error::Error for DecodeError {}

/// Rejection reason for a frame the sender must not emit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeError {
    /// The epoch is zero, which cannot name a stream.
    InvalidEpoch,
    /// The record fails the framing checks in [`decode`].
    InvalidRecord,
    /// `sampled_at` went backwards; a forward jump is accepted, not inferred.
    ClockRegressed,
    /// The stream position would overflow; unreachable below 2^64 frames.
    SequenceOverflow,
    /// The first record is not the startup withdrawal.
    MissingStartup,
    /// A later record repeats the startup withdrawal.
    DuplicateStartup,
    /// This writer already emitted a terminal withdrawal or a failed frame.
    Sealed,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidEpoch => "epoch must be nonzero",
            Self::InvalidRecord => "record is empty, oversized or non-canonical",
            Self::ClockRegressed => "sampling clock regressed",
            Self::SequenceOverflow => "stream position overflowed",
            Self::MissingStartup => "the first record must be the startup withdrawal",
            Self::DuplicateStartup => "the startup withdrawal must appear once",
            Self::Sealed => "this writer is sealed",
        };
        f.write_str(text)
    }
}

impl std::error::Error for EncodeError {}

impl fmt::Display for Frame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Provenance {
            epoch,
            sequence,
            sampled_at,
        } = self.provenance;
        write!(
            f,
            "{PREFIX}epoch={epoch} sequence={sequence} sampled_at={sampled_at} {}",
            self.record
        )
    }
}

/// Parse one envelope line, without its newline, into labels and record text.
///
/// Only framing, canonical-digit and length rules are checked here. The record
/// is not parsed, protected subnets are not consulted, and nothing is
/// authenticated; a valid frame may still be a forgery or a replay. Hand the
/// result to `wan_record_admission::Gate` only with independently established
/// clock, liveness, delivery and ownership evidence.
///
/// # Errors
/// [`DecodeError`] names the first violated framing rule; every rejection is
/// final and no partial frame is returned.
pub fn decode(line: &str) -> Result<Frame<'_>, DecodeError> {
    if line.len() > MAX_ENVELOPE {
        return Err(DecodeError::TooLong);
    }
    if !line.is_ascii() {
        return Err(DecodeError::NotAscii);
    }
    let rest = line.strip_prefix(PREFIX).ok_or(DecodeError::WrongVersion)?;
    let (epoch, rest) = field(rest, "epoch")?;
    let (sequence, rest) = field(rest, "sequence")?;
    let (sampled_at, record) = field(rest, "sampled_at")?;
    let epoch = number(epoch).filter(|value| *value != 0);
    let sequence = number(sequence).filter(|value| *value != 0);
    let sampled_at = number(sampled_at);
    let (Some(epoch), Some(sequence), Some(sampled_at)) = (epoch, sequence, sampled_at) else {
        return Err(DecodeError::InvalidNumber);
    };
    check_record(record)?;
    Ok(Frame {
        provenance: Provenance {
            epoch,
            sequence,
            sampled_at,
        },
        record,
    })
}

fn field<'a>(rest: &'a str, name: &str) -> Result<(&'a str, &'a str), DecodeError> {
    let rest = rest
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or(DecodeError::MalformedField)?;
    rest.split_once(' ').ok_or(DecodeError::MalformedField)
}

fn number(value: &str) -> Option<u64> {
    let digits = value.as_bytes();
    // Canonical decimal only: no sign, no leading zero, at most 20 digits.
    if digits.is_empty()
        || digits.len() > 20
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits[0] == b'0')
    {
        return None;
    }
    value.parse().ok()
}

fn check_record(record: &str) -> Result<(), DecodeError> {
    let printable = record
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ');
    if record.is_empty()
        || record.len() > MAX_RECORD
        || !printable
        || record.starts_with(' ')
        || record.ends_with(' ')
        || record.contains("  ")
        || !(record.starts_with("withdraw ") || record.starts_with("lease "))
    {
        return Err(DecodeError::InvalidRecord);
    }
    Ok(())
}

/// Sender-side sequencing for one epoch. This is not a producer and holds no lock.
///
/// The epoch must come from an independently verified, never-reused source;
/// this type only refuses zero and cannot detect a reused value. The first
/// frame must be the startup withdrawal at sequence one, later frames carry
/// contiguous positions, and `sampled_at` may not regress. A forward jump is
/// accepted deliberately: the writer neither infers suspend nor adjusts a
/// lifetime, so the consumer's delivery bound and the admission gate decide
/// whether the stream is still trustworthy.
///
/// Any failing frame seals the writer, as do the terminal
/// `withdraw reason=shutdown` and `withdraw reason=error` records. A sealed
/// writer emits nothing more; restart means a new producer instance with a new
/// verified epoch and a fresh startup, never a reset of this value.
#[derive(Debug)]
pub struct Writer {
    epoch: u64,
    sequence: u64,
    last_sampled: Option<u64>,
    sealed: bool,
}

impl Writer {
    /// Begin a stream at sequence zero; the first frame must be the startup.
    ///
    /// # Errors
    /// Rejects a zero epoch.
    pub fn new(epoch: u64) -> Result<Self, EncodeError> {
        if epoch == 0 {
            return Err(EncodeError::InvalidEpoch);
        }
        Ok(Self {
            epoch,
            sequence: 0,
            last_sampled: None,
            sealed: false,
        })
    }

    /// Epoch this stream writes; it never changes for a given writer.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Number of frames already emitted.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Whether this writer refuses all further frames.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Build the next frame, sealing this writer if the record is unsafe.
    ///
    /// The caller must write the frame within its own strict delivery budget and
    /// must not present a frame as authenticated or authorized. `sampled_at` is
    /// the producer's own continuous-clock second for this record.
    ///
    /// # Errors
    /// [`EncodeError`] on a sealed writer, a record outside the framing rules, a
    /// missing or repeated startup, a regressing sampling clock, or sequence
    /// overflow. Framing bounds the record, so every emitted line fits
    /// [`MAX_ENVELOPE`].
    pub fn frame<'a>(
        &mut self,
        sampled_at: u64,
        record: &'a str,
    ) -> Result<Frame<'a>, EncodeError> {
        if self.sealed {
            return Err(EncodeError::Sealed);
        }
        if check_record(record).is_err() {
            return self.seal(EncodeError::InvalidRecord);
        }
        if self.sequence == 0 && record != STARTUP {
            return self.seal(EncodeError::MissingStartup);
        }
        if self.sequence > 0 && record == STARTUP {
            return self.seal(EncodeError::DuplicateStartup);
        }
        if self.last_sampled.is_some_and(|last| sampled_at < last) {
            return self.seal(EncodeError::ClockRegressed);
        }
        let Some(sequence) = self.sequence.checked_add(1) else {
            return self.seal(EncodeError::SequenceOverflow);
        };
        let frame = Frame {
            provenance: Provenance {
                epoch: self.epoch,
                sequence,
                sampled_at,
            },
            record,
        };
        self.sequence = sequence;
        self.last_sampled = Some(sampled_at);
        if matches!(record, "withdraw reason=shutdown" | "withdraw reason=error") {
            self.sealed = true;
        }
        Ok(frame)
    }

    fn seal<T>(&mut self, error: EncodeError) -> Result<T, EncodeError> {
        self.sealed = true;
        Err(error)
    }
}
