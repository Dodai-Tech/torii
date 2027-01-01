//! Bounded, pure admission of one received DNS datagram for a known upstream.
//!
//! This is the validation seam the orchestration contract already demands: it
//! decides whether bytes arriving from a configured upstream are a usable reply
//! to one previously registered question. It opens no socket, sends nothing,
//! keeps no resolver state and holds no payload. A successful verdict is not
//! DNSSEC validation, not proof that the record answers the client's real
//! intent, and not evidence about the upstream's health beyond this datagram.
//!
//! The rules are the ordinary structural ones from [RFC 1035 §4] and the
//! response-matching guidance of [RFC 5452 §9]: the datagram must come from the
//! address the attempt was sent to, carry the attempt's transaction ID, be a
//! standard query response, echo exactly one question identical to the
//! registered one (ASCII case-insensitively, [RFC 4343]), and be structurally
//! consistent throughout. Anything else is dropped rather than reported as a
//! transport failure, so a forged or damaged datagram cannot drive failover.
//!
//! [RFC 1035 §4]: https://www.rfc-editor.org/rfc/rfc1035#section-4
//! [RFC 4343]: https://www.rfc-editor.org/rfc/rfc4343
//! [RFC 5452 §9]: https://www.rfc-editor.org/rfc/rfc5452#section-9

use std::net::Ipv4Addr;

use crate::dns_proxy_orchestrator::Reply;
use crate::dns_proxy_policy::Answer;

/// Largest datagram inspected, in bytes. Larger datagrams are refused unread.
pub const MAX_DATAGRAM: usize = 4096;

/// Largest encoded domain name, including its length octets (RFC 1035 §2.3.4).
const MAX_NAME: usize = 255;

/// Most resource records parsed in one reply before it is refused. A legitimate
/// large reply can exceed this; the bound exists so one datagram cannot cost
/// unbounded work.
const MAX_RECORDS: usize = 64;

/// Fixed header length of every DNS message (RFC 1035 §4.1.1).
const HEADER: usize = 12;

const QR: u16 = 0x8000;
const OPCODE: u16 = 0x7800;
const TC: u16 = 0x0200;
const Z: u16 = 0x0040;
const RCODE: u16 = 0x000f;

const RCODE_NOERROR: u8 = 0;
const RCODE_NXDOMAIN: u8 = 3;

/// The single question of a client query, in canonical wire form.
///
/// The stored name is lowercased and keeps its length octets and root octet, so
/// comparing two names is a byte comparison. Case is insignificant in DNS names
/// but not in the stored form, so both sides are folded once at registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    name: Vec<u8>,
    qtype: u16,
    qclass: u16,
}

impl Question {
    /// Register the one question of an unauthenticated client query.
    ///
    /// Returns `None` rather than an answer when the bytes are not exactly one
    /// standard query, so a malformed client query can be refused with a local
    /// error instead of being forwarded.
    #[must_use]
    pub fn from_query(datagram: &[u8]) -> Option<Self> {
        if datagram.len() < HEADER || datagram.len() > MAX_DATAGRAM {
            return None;
        }
        let flags = u16_at(datagram, 2)?;
        if flags & QR != 0 || flags & OPCODE != 0 {
            return None;
        }
        if u16_at(datagram, 4)? != 1 {
            return None;
        }
        let (name, after_name) = read_name(datagram, HEADER)?;
        Some(Self {
            name,
            qtype: u16_at(datagram, after_name)?,
            qclass: u16_at(datagram, after_name.checked_add(2)?)?,
        })
    }

    /// The registered query type.
    #[must_use]
    pub const fn qtype(&self) -> u16 {
        self.qtype
    }

    /// The registered query class.
    #[must_use]
    pub const fn qclass(&self) -> u16 {
        self.qclass
    }
}

/// One forwarded question waiting for a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outstanding {
    question: Question,
    id: u16,
    upstream: Ipv4Addr,
}

impl Outstanding {
    /// Pair a registered question with the forwarded transaction ID and upstream.
    ///
    /// The caller must choose an unpredictable [`Self::id`], keep the source port
    /// and address unpredictable, and forget the value once the attempt ends.
    /// Reusing an ID or a socket across questions weakens the matching below.
    #[must_use]
    pub const fn new(question: Question, id: u16, upstream: Ipv4Addr) -> Self {
        Self {
            question,
            id,
            upstream,
        }
    }

    /// The registered question this reply must echo.
    #[must_use]
    pub const fn question(&self) -> &Question {
        &self.question
    }

    /// The transmitted transaction ID this reply must carry.
    #[must_use]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// The upstream address this reply must come from.
    #[must_use]
    pub const fn upstream(&self) -> Ipv4Addr {
        self.upstream
    }
}

/// Classification of one received datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A structurally valid reply to this exact question from the expected peer.
    ///
    /// `answers` counts the answer section only; it is not a count of records the
    /// client can use, since names, types and chains are not interpreted here.
    Answer {
        /// Answer or negative-answer category, as the policy expects.
        answer: Answer,
        /// Response code, kept so the caller can answer `SERVFAIL` and the like.
        rcode: u8,
        /// Answer records present in the reply.
        answers: u16,
    },
    /// A reply to this question carrying the truncated marker. It is not usable
    /// here and must not be reported as a transport failure: answer the client
    /// locally, or let the attempt reach its deadline.
    Truncated,
    /// Not evidence about this question: another source, ID or question. Drop it
    /// without touching attempt state, health or history.
    Unrelated,
    /// Structurally invalid or beyond the bounds above. Drop it silently.
    Malformed,
}

impl Verdict {
    /// The policy answer this verdict supplies, if any.
    #[must_use]
    pub fn answer(&self) -> Option<Answer> {
        match self {
            Self::Answer { answer, .. } => Some(*answer),
            Self::Truncated | Self::Unrelated | Self::Malformed => None,
        }
    }

    /// The orchestrator reply this verdict supplies, if any.
    ///
    /// `None` means "no event": the caller must not call it a transport failure.
    /// A transport failure is a timeout or socket error observed by the adapter,
    /// never a datagram this module refused.
    #[must_use]
    pub fn reply(&self) -> Option<Reply> {
        self.answer().map(Reply::Answer)
    }
}

/// Validate one received datagram against the registered outstanding question.
///
/// `from` is the peer address the adapter observed, not one taken from payload.
/// A returned [`Verdict::Answer`] still needs the caller to hold the reply bytes
/// against the returned token, decide what to send to the client, and forget
/// both afterwards; this module stores neither.
#[must_use]
pub fn admit(outstanding: &Outstanding, from: Ipv4Addr, datagram: &[u8]) -> Verdict {
    if datagram.len() < HEADER || datagram.len() > MAX_DATAGRAM {
        return Verdict::Malformed;
    }
    // The cheap, high-signal matches come first: a datagram for another attempt
    // is not parsed at all.
    if from != outstanding.upstream || u16_at(datagram, 0) != Some(outstanding.id) {
        return Verdict::Unrelated;
    }
    let Some(flags) = u16_at(datagram, 2) else {
        return Verdict::Malformed;
    };
    if flags & QR == 0 || flags & OPCODE != 0 || flags & Z != 0 {
        return Verdict::Malformed;
    }
    if flags & TC != 0 {
        return Verdict::Truncated;
    }
    let Ok(rcode) = u8::try_from(flags & RCODE) else {
        return Verdict::Malformed;
    };
    match inspect(datagram, outstanding, rcode) {
        Parsed::Reply { answers, rcode } => Verdict::Answer {
            answer: classify(rcode, answers),
            rcode,
            answers,
        },
        Parsed::Unrelated => Verdict::Unrelated,
        Parsed::Malformed => Verdict::Malformed,
    }
}

/// Outcome of checking the question echo and the record structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parsed {
    Reply { answers: u16, rcode: u8 },
    Unrelated,
    Malformed,
}

/// Check the echoed question and walk every section inside the message bounds.
fn inspect(datagram: &[u8], outstanding: &Outstanding, rcode: u8) -> Parsed {
    if u16_at(datagram, 4) != Some(1) {
        return Parsed::Malformed;
    }
    let Some((name, after_name)) = read_name(datagram, HEADER) else {
        return Parsed::Malformed;
    };
    let (Some(qtype), Some(qclass)) = (
        u16_at(datagram, after_name),
        after_name
            .checked_add(2)
            .and_then(|at| u16_at(datagram, at)),
    ) else {
        return Parsed::Malformed;
    };
    let question = outstanding.question();
    if name != question.name || qtype != question.qtype || qclass != question.qclass {
        return Parsed::Unrelated;
    }
    let (Some(answers), Some(authority), Some(additional)) = (
        u16_at(datagram, 6),
        u16_at(datagram, 8),
        u16_at(datagram, 10),
    ) else {
        return Parsed::Malformed;
    };
    let total = usize::from(answers) + usize::from(authority) + usize::from(additional);
    if total > MAX_RECORDS {
        return Parsed::Malformed;
    }
    let Some(mut offset) = after_name.checked_add(4) else {
        return Parsed::Malformed;
    };
    for _ in 0..total {
        let Some(next) = record_end(datagram, offset) else {
            return Parsed::Malformed;
        };
        offset = next;
    }
    if offset != datagram.len() {
        return Parsed::Malformed;
    }
    Parsed::Reply { answers, rcode }
}

/// Answer or negative-answer category for an admitted reply.
///
/// `NXDOMAIN`, and `NOERROR` with an empty answer section (NODATA), are negative
/// answers. Every other accepted response code, `SERVFAIL` and `REFUSED`
/// included, is still a response: the upstream answered and the client gets the
/// code it sent.
const fn classify(rcode: u8, answers: u16) -> Answer {
    if rcode == RCODE_NXDOMAIN || (rcode == RCODE_NOERROR && answers == 0) {
        Answer::Negative
    } else {
        Answer::Response
    }
}

/// One resource record: name, fixed 10 octets, then `rdlength` octets.
fn record_end(datagram: &[u8], offset: usize) -> Option<usize> {
    let (_, after_name) = read_name(datagram, offset)?;
    let rdata = usize::from(u16_at(datagram, after_name.checked_add(8)?)?);
    let end = after_name.checked_add(10)?.checked_add(rdata)?;
    (end <= datagram.len()).then_some(end)
}

/// Read a possibly compressed name, returning it lowercased and its own end.
///
/// A pointer must target a strictly earlier offset; after following it, the
/// referenced name must end before that pointer. This prevents revisiting the
/// pointer by walking labels forward. The 255-octet name limit also applies. Label types
/// that mark a pointer or are reserved are the only way a length octet can
/// exceed 63, so a label cannot overrun by more than the message check below.
fn read_name(datagram: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut pos = start;
    let mut ceiling = datagram.len();
    let mut after: Option<usize> = None;
    loop {
        let length = usize::from(*datagram.get(..ceiling)?.get(pos)?);
        if length & 0xc0 == 0xc0 {
            let low = usize::from(*datagram.get(..ceiling)?.get(pos.checked_add(1)?)?);
            let target = (length & 0x3f) << 8 | low;
            if target >= pos {
                return None;
            }
            if after.is_none() {
                after = Some(pos.checked_add(2)?);
            }
            ceiling = pos;
            pos = target;
            continue;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        if length == 0 {
            name.push(0);
            return Some((name, after.unwrap_or(pos.checked_add(1)?)));
        }
        let end = pos.checked_add(1)?.checked_add(length)?;
        let label = datagram.get(..ceiling)?.get(pos.checked_add(1)?..end)?;
        if name
            .len()
            .checked_add(1)?
            .checked_add(length)?
            .checked_add(1)?
            > MAX_NAME
        {
            return None;
        }
        name.push(u8::try_from(length).ok()?);
        name.extend(label.iter().map(u8::to_ascii_lowercase));
        pos = end;
    }
}

/// Read a big-endian 16-bit field, refusing an out-of-bounds offset.
fn u16_at(datagram: &[u8], at: usize) -> Option<u16> {
    let high = *datagram.get(at)?;
    let low = *datagram.get(at.checked_add(1)?)?;
    Some(u16::from(high) << 8 | u16::from(low))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client query and the reply that echoes it, without sockets.
    fn query(name: &[u8], qtype: u16) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend(name);
        bytes.extend(qtype.to_be_bytes());
        bytes.extend(1_u16.to_be_bytes());
        bytes
    }

    fn question() -> Question {
        Question::from_query(&query(b"\x03www\x07example\x03com\x00", 1)).expect("valid query")
    }

    #[test]
    fn registered_question_keeps_type_class_and_folded_name() {
        let question = question();
        assert_eq!(question.qtype(), 1);
        assert_eq!(question.qclass(), 1);
        assert_eq!(
            question,
            Question::from_query(&query(b"\x03WWW\x07Example\x03COM\x00", 1)).expect("case")
        );
    }

    #[test]
    fn registration_refuses_anything_but_one_plain_query() {
        let name = b"\x03www\x07example\x03com\x00";
        assert!(Question::from_query(&[]).is_none());
        assert!(Question::from_query(&query(name, 1)[..11]).is_none());
        let mut response = query(name, 1);
        response[2] |= 0x80;
        assert!(Question::from_query(&response).is_none());
        let mut notify = query(name, 1);
        notify[2] = 0x20;
        assert!(Question::from_query(&notify).is_none());
        let mut two = query(name, 1);
        two[5] = 2;
        assert!(Question::from_query(&two).is_none());
        let mut truncated_name = query(b"\x03www\x00", 1);
        truncated_name.truncate(HEADER + 3);
        assert!(Question::from_query(&truncated_name).is_none());
    }

    #[test]
    fn malformed_names_are_refused() {
        // A pointer that targets itself never terminates; one that points forward
        // would let a message describe bytes it has not reached yet.
        assert!(Question::from_query(&query(b"\xc0\x0c\x00", 1)).is_none());
        assert!(Question::from_query(&query(b"\xc0\x20\x00", 1)).is_none());
        // A reserved label type.
        assert!(Question::from_query(&query(b"\x40a\x00", 1)).is_none());
        // Four full labels need 257 octets, so the name is refused.
        let mut long = vec![];
        for _ in 0..4 {
            long.push(63);
            long.extend([b'a'; 63]);
        }
        long.push(0);
        assert_eq!(long.len(), 257);
        assert!(Question::from_query(&query(&long, 1)).is_none());
        // Three full labels need 193 octets and are accepted.
        let mut fits = long[..192].to_vec();
        fits.push(0);
        assert_eq!(fits.len(), 193);
        assert!(Question::from_query(&query(&fits, 1)).is_some());
    }
}
