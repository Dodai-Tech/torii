//! Envelope framing and sender sequencing are deterministic, and neither
//! authenticates a producer. All time here is synthetic.
use torii_dhcp::wan_record_admission::{Failure, Gate, Intent};
use torii_dhcp::wan_record_envelope::{
    DecodeError, EncodeError, MAX_ENVELOPE, MAX_RECORD, Provenance, Writer, decode,
};

const STARTUP: &str = "withdraw reason=startup";
const LEASE: &str = "lease address=192.0.2.10 netmask=255.255.255.0 router=192.0.2.1 dns=192.0.2.53 server=192.0.2.2 renew_in=20 rebind_in=30 expires_in=40";

#[test]
fn round_trip_keeps_labels_and_record_text() -> Result<(), Box<dyn std::error::Error>> {
    let mut writer = Writer::new(7)?;
    assert_eq!(writer.epoch(), 7);
    assert_eq!(writer.sequence(), 0);
    let startup = writer.frame(100, STARTUP)?;
    assert_eq!(
        startup.provenance,
        Provenance {
            epoch: 7,
            sequence: 1,
            sampled_at: 100
        }
    );
    let line = startup.to_string();
    assert_eq!(
        line,
        "torii-wan/1 epoch=7 sequence=1 sampled_at=100 withdraw reason=startup"
    );
    assert_eq!(decode(&line)?, startup);
    let lease = writer.frame(101, LEASE)?;
    assert_eq!(lease.provenance.sequence, 2);
    let line = lease.to_string();
    let decoded = decode(&line)?;
    assert_eq!(decoded, lease);
    assert_eq!(decoded.record, LEASE);
    assert_eq!(writer.sequence(), 2);
    assert!(!writer.is_sealed());
    Ok(())
}

#[test]
fn framing_rejects_reordered_noncanonical_and_oversize_input() {
    let mut cases: Vec<(String, DecodeError)> = [
        ("", DecodeError::WrongVersion),
        (
            "torii-wan/2 epoch=1 sequence=1 sampled_at=0 withdraw reason=startup",
            DecodeError::WrongVersion,
        ),
        (
            "torii-wan/1 sequence=1 epoch=1 sampled_at=0 withdraw reason=startup",
            DecodeError::MalformedField,
        ),
        (
            "torii-wan/1 epoch=1 epoch=1 sampled_at=0 withdraw reason=startup",
            DecodeError::MalformedField,
        ),
        (
            "torii-wan/1 epoch=1 sequence=1 sampled_at=0",
            DecodeError::MalformedField,
        ),
        (
            "torii-wan/1 epoch=01 sequence=1 sampled_at=0 withdraw reason=startup",
            DecodeError::InvalidNumber,
        ),
        (
            "torii-wan/1 epoch=+1 sequence=1 sampled_at=0 withdraw reason=startup",
            DecodeError::InvalidNumber,
        ),
        (
            "torii-wan/1 epoch=0 sequence=1 sampled_at=0 withdraw reason=startup",
            DecodeError::InvalidNumber,
        ),
        (
            "torii-wan/1 epoch=1 sequence=0 sampled_at=0 withdraw reason=startup",
            DecodeError::InvalidNumber,
        ),
        (
            "torii-wan/1 epoch=1 sequence=1 sampled_at=18446744073709551616 withdraw reason=startup",
            DecodeError::InvalidNumber,
        ),
        (
            "torii-wan/1 epoch=1 sequence=1 sampled_at=0 notice hello",
            DecodeError::InvalidRecord,
        ),
        (
            "torii-wan/1 epoch=1 sequence=1 sampled_at=0 lease  address=1",
            DecodeError::InvalidRecord,
        ),
        (
            "torii-wan/1 epoch=1 sequence=1 sampled_at=0 lease address=1 ",
            DecodeError::InvalidRecord,
        ),
        (
            "torii-wan/1 epoch=1 sequence=1 sampled_at=0 lease address=1\n",
            DecodeError::InvalidRecord,
        ),
        (
            "torii-wan/1 epoch=1 sequence=1 sampled_at=0 lease address=\u{7f}",
            DecodeError::InvalidRecord,
        ),
        (
            "torii-wan/1 epoch=1 sequence=1 sampled_at=0 lease address=é",
            DecodeError::NotAscii,
        ),
    ]
    .map(|(line, error)| (line.to_owned(), error))
    .to_vec();
    cases.push((
        format!(
            "torii-wan/1 epoch=1 sequence=1 sampled_at=0 lease {}",
            "a".repeat(MAX_RECORD)
        ),
        DecodeError::InvalidRecord,
    ));
    cases.push((
        "torii-wan/1 ".to_owned() + &"a".repeat(MAX_ENVELOPE),
        DecodeError::TooLong,
    ));
    for (line, expected) in cases {
        assert_eq!(decode(&line), Err(expected), "{line:?}");
    }
}

#[test]
fn framing_accepts_the_largest_canonical_line() -> Result<(), Box<dyn std::error::Error>> {
    // 20 digits is the u64 maximum: the widest field the framing allows.
    let widest = "torii-wan/1 epoch=18446744073709551615 sequence=18446744073709551615 sampled_at=18446744073709551615 withdraw reason=startup";
    let frame = decode(widest)?;
    assert_eq!(frame.provenance.epoch, u64::MAX);
    assert_eq!(frame.provenance.sequence, u64::MAX);
    let record = format!("lease {}", "b".repeat(MAX_RECORD - "lease ".len()));
    assert_eq!(record.len(), MAX_RECORD);
    let mut writer = Writer::new(1)?;
    writer.frame(0, STARTUP)?;
    let frame = writer.frame(0, &record)?;
    let line = frame.to_string();
    assert!(line.len() <= MAX_ENVELOPE);
    assert_eq!(decode(&line)?.record, record);
    Ok(())
}

#[test]
fn sequencing_requires_one_startup_and_a_new_writer_after_failure()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        Writer::new(0).expect_err("zero epoch"),
        EncodeError::InvalidEpoch
    );
    let mut writer = Writer::new(3)?;
    assert_eq!(
        writer.frame(0, LEASE).expect_err("no startup"),
        EncodeError::MissingStartup
    );
    assert!(writer.is_sealed());
    assert_eq!(writer.sequence(), 0);
    assert_eq!(
        writer.frame(0, STARTUP).expect_err("sealed"),
        EncodeError::Sealed
    );
    // A sealed writer never produces the startup that would satisfy a gate.
    let mut fresh = Writer::new(4)?;
    fresh.frame(0, STARTUP)?;
    assert_eq!(
        fresh.frame(1, STARTUP).expect_err("repeat startup"),
        EncodeError::DuplicateStartup
    );
    assert!(fresh.is_sealed());
    let mut regressed = Writer::new(5)?;
    regressed.frame(10, STARTUP)?;
    assert_eq!(
        regressed.frame(9, LEASE).expect_err("clock regressed"),
        EncodeError::ClockRegressed
    );
    assert_eq!(
        regressed.frame(11, LEASE).expect_err("sealed"),
        EncodeError::Sealed
    );
    // Only the exact startup satisfies the first record; a transient
    // withdrawal at sequence one cannot open a stream.
    let mut nak_first = Writer::new(6)?;
    assert_eq!(
        nak_first
            .frame(0, "withdraw reason=nak")
            .expect_err("nak first"),
        EncodeError::MissingStartup
    );
    // A non-decreasing clock is allowed: equal seconds are not a regression.
    let mut flat = Writer::new(7)?;
    flat.frame(5, STARTUP)?;
    assert_eq!(flat.frame(5, LEASE)?.provenance.sequence, 2);
    let mut invalid = Writer::new(6)?;
    invalid.frame(0, STARTUP)?;
    assert_eq!(
        invalid
            .frame(1, "lease address=1\n")
            .expect_err("bad record"),
        EncodeError::InvalidRecord
    );
    assert!(invalid.is_sealed());
    Ok(())
}

#[test]
fn terminal_withdrawals_seal_but_transient_ones_do_not() -> Result<(), Box<dyn std::error::Error>> {
    for terminal in ["withdraw reason=shutdown", "withdraw reason=error"] {
        let mut writer = Writer::new(1)?;
        writer.frame(0, STARTUP)?;
        writer.frame(1, LEASE)?;
        assert_eq!(writer.frame(2, terminal)?.provenance.sequence, 3);
        assert!(writer.is_sealed(), "{terminal}");
        assert_eq!(
            writer.frame(3, LEASE).expect_err("sealed"),
            EncodeError::Sealed
        );
    }
    for transient in ["withdraw reason=nak", "withdraw reason=expired"] {
        let mut writer = Writer::new(1)?;
        writer.frame(0, STARTUP)?;
        writer.frame(1, LEASE)?;
        assert_eq!(writer.frame(2, transient)?.provenance.sequence, 3);
        assert!(!writer.is_sealed(), "{transient}");
        assert_eq!(writer.frame(3, LEASE)?.provenance.sequence, 4);
    }
    Ok(())
}

#[test]
fn producer_restart_needs_a_new_epoch_and_a_fresh_startup() -> Result<(), Box<dyn std::error::Error>>
{
    let mut first = Writer::new(11)?;
    let startup = first.frame(0, STARTUP)?;
    let lease = first.frame(1, LEASE)?;
    let mut gate = Gate::new(11, 0, 2, 10, &[]).expect("gate setup");
    assert_eq!(
        gate.record(startup.provenance.evidence(0, true), startup.record)
            .expect("startup admitted"),
        Intent::Withdraw
    );
    assert!(matches!(
        gate.record(lease.provenance.evidence(2, true), lease.record)
            .expect("lease admitted"),
        Intent::Lease { deadline: 40, .. }
    ));
    // Restart: a new producer instance, a new verified epoch, sequence back to 1.
    let mut second = Writer::new(12)?;
    let restart = second.frame(3, STARTUP)?;
    assert_eq!(
        restart.provenance,
        Provenance {
            epoch: 12,
            sequence: 1,
            sampled_at: 3
        }
    );
    let line = restart.to_string();
    let restart = decode(&line)?;
    assert_eq!(
        gate.record(restart.provenance.evidence(3, true), restart.record),
        Err(Failure::UntrustedRecord)
    );
    assert_eq!(
        gate.record(restart.provenance.evidence(3, true), restart.record),
        Err(Failure::Fenced)
    );
    // The restarted stream is only usable by a gate bound to its epoch.
    let mut other = Gate::new(12, 3, 2, 10, &[]).expect("gate setup");
    assert_eq!(
        other
            .record(restart.provenance.evidence(3, true), restart.record)
            .expect("fresh epoch admitted"),
        Intent::Withdraw
    );
    Ok(())
}

#[test]
fn synthetic_suspend_is_framed_and_only_the_gate_fences_it()
-> Result<(), Box<dyn std::error::Error>> {
    let mut writer = Writer::new(21)?;
    let startup = writer.frame(10, STARTUP)?;
    let before = writer.frame(11, LEASE)?;
    // A forward jump is framed unchanged: the writer infers neither suspend nor expiry.
    let after = writer.frame(11 + 3600, LEASE)?;
    assert_eq!(after.provenance.sampled_at, 3611);
    assert_eq!(after.record, before.record);
    assert_eq!(decode(&after.to_string())?, after);
    let mut gate = Gate::new(21, 10, 4, 10_000, &[]).expect("gate setup");
    gate.record(startup.provenance.evidence(10, true), startup.record)
        .expect("startup admitted");
    gate.record(before.provenance.evidence(12, true), before.record)
        .expect("lease admitted");
    // Sampling happened 5 s before admission, beyond the 4 s delivery budget.
    assert_eq!(
        gate.record(after.provenance.evidence(3616, true), after.record),
        Err(Failure::TimeUnsafe)
    );
    Ok(())
}

#[test]
fn hand_assembled_framing_is_admitted_because_the_codec_is_not_authentication()
-> Result<(), Box<dyn std::error::Error>> {
    let mut gate = Gate::new(31, 0, 2, 10, &[]).expect("gate setup");
    let startup = "torii-wan/1 epoch=31 sequence=1 sampled_at=0 withdraw reason=startup";
    let startup = decode(startup)?;
    gate.record(startup.provenance.evidence(0, true), startup.record)
        .expect("startup admitted");
    // Written by hand, never by `Writer`: framing accepts it and the gate admits it.
    let mut line = format!("torii-wan/1 epoch=31 sequence=2 sampled_at=1 {LEASE}");
    let forged = decode(&line)?;
    assert!(matches!(
        gate.record(forged.provenance.evidence(1, true), forged.record)
            .expect("hand-written lease admitted"),
        Intent::Lease { .. }
    ));
    // A reused epoch from a different instance is likewise indistinguishable.
    line = "torii-wan/1 epoch=31 sequence=3 sampled_at=2 withdraw reason=expired".to_owned();
    let reused = decode(&line)?;
    assert!(
        gate.record(reused.provenance.evidence(2, true), reused.record)
            .is_ok()
    );
    Ok(())
}
