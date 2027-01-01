//! Fixed, benign DNS fixtures for reply admission. No sockets, no payloads that
//! implement an attack, no resolver.
use std::net::Ipv4Addr;

use torii_apps::dns_proxy_orchestrator::Reply;
use torii_apps::dns_proxy_policy::Answer;
use torii_apps::dns_reply_admission::{self, Outstanding, Question, Verdict};

const NAME: &[u8] = b"\x03www\x07example\x03com\x00";
const ID: u16 = 0x1234;

fn upstream() -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 10, 2)
}

/// A client query for `www.example.com` A IN.
fn query() -> Vec<u8> {
    let mut bytes = vec![
        ID.to_be_bytes()[0],
        ID.to_be_bytes()[1],
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    bytes.extend(NAME);
    bytes.extend(2_u16.to_be_bytes());
    bytes.extend(1_u16.to_be_bytes());
    bytes
}

fn outstanding() -> Outstanding {
    let question = Question::from_query(&query()).expect("registered query");
    Outstanding::new(question, ID, upstream())
}

/// The reply header that echoes the query with `rcode` and no records.
fn response(rcode: u8) -> Vec<u8> {
    let mut bytes = query();
    bytes[2] = 0x81;
    bytes[3] = 0x80 | rcode;
    bytes
}

/// One answer record whose owner name is a compression pointer to the question.
fn push_answer(bytes: &mut Vec<u8>, address: [u8; 4]) {
    bytes.extend([0xc0, 0x0c]);
    bytes.extend(1_u16.to_be_bytes());
    bytes.extend(1_u16.to_be_bytes());
    bytes.extend(60_u32.to_be_bytes());
    bytes.extend(4_u16.to_be_bytes());
    bytes.extend(address);
}

#[test]
fn benign_a_reply_from_the_expected_upstream_is_answered() {
    let mut bytes = response(0);
    bytes[6..8].copy_from_slice(&1_u16.to_be_bytes());
    push_answer(&mut bytes, [192, 168, 10, 53]);
    let verdict = dns_reply_admission::admit(&outstanding(), upstream(), &bytes);
    assert_eq!(
        verdict,
        Verdict::Answer {
            answer: Answer::Response,
            rcode: 0,
            answers: 1,
        }
    );
    assert_eq!(verdict.reply(), Some(Reply::Answer(Answer::Response)));
}

#[test]
fn negative_answers_are_answers_and_never_failovers() {
    let nxdomain = dns_reply_admission::admit(&outstanding(), upstream(), &response(3));
    assert_eq!(
        nxdomain.answer(),
        Some(Answer::Negative),
        "NXDOMAIN is an answer"
    );
    let nodata = dns_reply_admission::admit(&outstanding(), upstream(), &response(0));
    assert_eq!(nodata.answer(), Some(Answer::Negative), "empty answer");
    assert_eq!(
        nodata.reply(),
        Some(Reply::Answer(Answer::Negative)),
        "a negative answer must reach the policy as an answer"
    );
}

#[test]
fn an_upstream_error_code_is_still_a_response() {
    let verdict = dns_reply_admission::admit(&outstanding(), upstream(), &response(2));
    assert_eq!(
        verdict,
        Verdict::Answer {
            answer: Answer::Response,
            rcode: 2,
            answers: 0,
        }
    );
}

#[test]
fn an_echoed_name_matches_regardless_of_ascii_case() {
    let mut bytes = response(0);
    bytes[13..16].copy_from_slice(b"WWW");
    bytes[17..24].copy_from_slice(b"Example");
    assert_eq!(
        dns_reply_admission::admit(&outstanding(), upstream(), &bytes).answer(),
        Some(Answer::Negative)
    );
}

#[test]
fn another_source_id_or_question_is_unrelated() {
    let registered = outstanding();
    let mut other_id = response(0);
    other_id[1] ^= 0x01;
    let mut other_name = response(0);
    other_name[13] = b'x';
    let mut other_type = response(0);
    other_type[29..31].copy_from_slice(&28_u16.to_be_bytes());
    let cases = [
        (Ipv4Addr::new(192, 168, 10, 3), response(0), "other source"),
        (upstream(), other_id, "other transaction id"),
        (upstream(), other_name, "other name"),
        (upstream(), other_type, "other type"),
    ];
    for (from, datagram, label) in cases {
        let verdict = dns_reply_admission::admit(&registered, from, &datagram);
        assert_eq!(verdict, Verdict::Unrelated, "{label}");
        assert_eq!(verdict.reply(), None, "{label} must not reach the policy");
    }
}

#[test]
fn a_truncated_reply_is_unusable_and_not_a_failure() {
    let mut bytes = response(0);
    bytes[2] |= 0x02;
    let verdict = dns_reply_admission::admit(&outstanding(), upstream(), &bytes);
    assert_eq!(verdict, Verdict::Truncated);
    assert_eq!(verdict.answer(), None);
    assert_eq!(verdict.reply(), None, "truncation must not force failover");
}

#[test]
fn structurally_invalid_replies_are_malformed() {
    let registered = outstanding();
    let malformed = |bytes: Vec<u8>| {
        assert_eq!(
            dns_reply_admission::admit(&registered, upstream(), &bytes),
            Verdict::Malformed
        );
    };
    malformed(Vec::new());
    malformed(vec![0; 11]);
    malformed(vec![0; dns_reply_admission::MAX_DATAGRAM + 1]);
    // A query sent back at us is not a response.
    malformed(query());
    // A non-QUERY opcode.
    let mut opcode = response(0);
    opcode[2] = 0x91;
    malformed(opcode);
    // The reserved Z bit.
    let mut reserved = response(0);
    reserved[3] |= 0x40;
    malformed(reserved);
    // Two questions cannot be the one we asked.
    let mut two = response(0);
    two[5] = 2;
    malformed(two);
    // Unclaimed bytes after the declared question are not a record.
    let mut trailing = response(0);
    trailing.push(0);
    malformed(trailing);
    // A record body past the end of the message.
    let mut overrun = response(0);
    overrun[6..8].copy_from_slice(&1_u16.to_be_bytes());
    push_answer(&mut overrun, [192, 168, 10, 53]);
    let length = overrun.len();
    overrun[length - 6..length - 4].copy_from_slice(&200_u16.to_be_bytes());
    malformed(overrun);
}

#[test]
fn compressed_owner_names_may_chain_backwards() {
    let mut bytes = response(0);
    bytes[6..8].copy_from_slice(&1_u16.to_be_bytes());
    push_answer(&mut bytes, [192, 168, 10, 53]);
    // An authority record whose owner points at the answer's owner field, which
    // is itself a pointer to the question: a two-step backwards chain.
    bytes[8..10].copy_from_slice(&1_u16.to_be_bytes());
    let answer_owner = 33_u16;
    bytes.extend(answer_owner.to_be_bytes());
    let pointer = bytes.len() - 2;
    bytes[pointer] |= 0xc0;
    bytes.extend(2_u16.to_be_bytes());
    bytes.extend(1_u16.to_be_bytes());
    bytes.extend(60_u32.to_be_bytes());
    bytes.extend(4_u16.to_be_bytes());
    bytes.extend([192, 168, 10, 53]);
    assert_eq!(
        dns_reply_admission::admit(&outstanding(), upstream(), &bytes).answer(),
        Some(Answer::Response),
        "a backwards pointer chain must be followed"
    );
    // A pointer that reaches past the message end is refused.
    let mut dangling = response(0);
    dangling[6..8].copy_from_slice(&1_u16.to_be_bytes());
    dangling.extend([0x3f, 0xf0]);
    dangling.extend([0; 10]);
    assert_eq!(
        dns_reply_admission::admit(&outstanding(), upstream(), &dangling),
        Verdict::Malformed
    );
}

#[test]
fn the_record_bound_is_enforced() {
    let records = |count: u16| {
        let mut bytes = response(0);
        bytes[6..8].copy_from_slice(&count.to_be_bytes());
        for _ in 0..count {
            push_answer(&mut bytes, [192, 168, 10, 53]);
        }
        bytes
    };
    assert_eq!(
        dns_reply_admission::admit(&outstanding(), upstream(), &records(64)).answer(),
        Some(Answer::Response),
        "the bound itself is accepted"
    );
    assert_eq!(
        dns_reply_admission::admit(&outstanding(), upstream(), &records(65)),
        Verdict::Malformed,
        "one record past the bound is refused"
    );
}

#[test]
fn only_an_answer_becomes_an_orchestrator_reply() {
    assert_eq!(Verdict::Unrelated.reply(), None);
    assert_eq!(Verdict::Malformed.reply(), None);
    assert_eq!(Verdict::Truncated.reply(), None);
    assert_eq!(Verdict::Unrelated.answer(), None);
    assert_eq!(Verdict::Malformed.answer(), None);
    assert_eq!(Verdict::Truncated.answer(), None);
}
