//! Offline provenance assertions are not producer authentication.
use torii_dhcp::wan_record_admission::{Evidence, Failure, Gate, Intent};

const START: &str = "withdraw reason=startup";
const LEASE: &str = "lease address=192.0.2.10 netmask=255.255.255.0 router=192.0.2.1 dns=192.0.2.53 server=192.0.2.2 renew_in=20 rebind_in=30 expires_in=40";
fn ev(epoch: u64, sequence: u64, sampled_at: u64, now: u64) -> Evidence {
    Evidence {
        epoch,
        sequence,
        sampled_at,
        now,
        producer_alive: true,
    }
}

#[test]
fn startup_then_lease_uses_full_bound_and_poll_expires() -> Result<(), Failure> {
    let mut g = Gate::new(1, 100, 4, 10, &[])?;
    assert_eq!(g.record(ev(1, 1, 100, 101), START)?, Intent::Withdraw);
    let result = g.record(ev(1, 2, 102, 104), LEASE)?;
    assert!(matches!(result, Intent::Lease { deadline: 140, .. }));
    for t in [110, 120, 130, 139] {
        assert_eq!(g.poll(t, true)?, Intent::Hold);
    }
    assert_eq!(g.poll(140, true), Err(Failure::TimeUnsafe));
    assert_eq!(g.record(ev(1, 3, 140, 140), LEASE), Err(Failure::Fenced));
    Ok(())
}

#[test]
fn startup_replay_epoch_restart_and_gaps_are_fenced() -> Result<(), Failure> {
    let mut gate = Gate::new(7, 0, 3, 10, &[])?;
    assert_eq!(gate.record(ev(7, 1, 0, 0), START)?, Intent::Withdraw);
    assert_eq!(
        gate.record(ev(7, 2, 1, 1), START),
        Err(Failure::UntrustedRecord)
    );
    assert_eq!(gate.record(ev(7, 2, 1, 1), LEASE), Err(Failure::Fenced));
    let mut restart = Gate::new(8, 1, 3, 10, &[])?;
    assert_eq!(
        restart.record(ev(7, 1, 1, 1), START),
        Err(Failure::UntrustedRecord)
    );
    let mut fresh = Gate::new(8, 1, 3, 10, &[])?;
    assert_eq!(fresh.record(ev(8, 1, 1, 1), START)?, Intent::Withdraw);
    assert_eq!(
        fresh.record(ev(8, 3, 2, 2), LEASE),
        Err(Failure::UntrustedRecord)
    );
    Ok(())
}

#[test]
fn lateness_producer_loss_bad_payload_and_no_startup_fence() -> Result<(), Failure> {
    for (e, line, failure) in [
        (ev(1, 1, 0, 0), LEASE, Failure::UntrustedRecord),
        (ev(1, 1, 0, 4), START, Failure::TimeUnsafe),
        (ev(1, 1, 3, 2), START, Failure::TimeUnsafe),
        (
            ev(1, 1, 0, 0),
            "withdraw reason=startup\n",
            Failure::UntrustedRecord,
        ),
    ] {
        let mut g = Gate::new(1, 0, 3, 10, &[])?;
        assert_eq!(g.record(e, line), Err(failure));
        assert_eq!(g.poll(4, true), Err(Failure::Fenced));
    }
    let mut g = Gate::new(1, 0, 3, 10, &[])?;
    assert_eq!(g.poll(11, true), Err(Failure::TimeUnsafe));
    let mut g = Gate::new(1, 0, 3, 10, &[])?;
    assert_eq!(g.poll(0, false), Err(Failure::UntrustedRecord));
    Ok(())
}

#[test]
fn malformed_short_lived_and_withdrawals() -> Result<(), Failure> {
    let mut g = Gate::new(1, 0, 3, 10, &[])?;
    g.record(ev(1, 1, 0, 0), START)?;
    assert_eq!(
        g.record(ev(1, 2, 1, 1), "withdraw reason=nak")?,
        Intent::Withdraw
    );
    assert!(matches!(
        g.record(ev(1, 3, 2, 2), LEASE)?,
        Intent::Lease { .. }
    ));
    assert_eq!(
        g.record(ev(1, 4, 3, 3), "withdraw reason=shutdown")?,
        Intent::Withdraw
    );
    assert_eq!(g.poll(3, true), Err(Failure::Fenced));
    let mut g = Gate::new(2, 0, 40, 10, &[])?;
    g.record(ev(2, 1, 0, 0), START)?;
    assert_eq!(g.record(ev(2, 2, 1, 1), LEASE), Err(Failure::TimeUnsafe));
    Ok(())
}

#[test]
fn clock_regression_invalid_setup_and_parser_checks() -> Result<(), Failure> {
    assert!(matches!(
        Gate::new(0, 0, 1, 1, &[]),
        Err(Failure::InvalidSetup)
    ));
    assert!(matches!(
        Gate::new(1, 0, 0, 1, &[]),
        Err(Failure::InvalidSetup)
    ));
    assert!(matches!(
        Gate::new(1, 0, 1, 0, &[]),
        Err(Failure::InvalidSetup)
    ));
    let mut g = Gate::new(3, 5, 5, 5, &[])?;
    g.record(ev(3, 1, 5, 5), START)?;
    assert_eq!(g.record(ev(3, 2, 4, 6), LEASE), Err(Failure::TimeUnsafe));
    let mut g = Gate::new(3, 5, 5, 5, &[])?;
    g.record(ev(3, 1, 5, 5), START)?;
    assert_eq!(g.poll(4, true), Err(Failure::TimeUnsafe));
    let mut g = Gate::new(3, 5, 5, 5, &[])?;
    g.record(ev(3, 1, 5, 5), START)?;
    assert_eq!(
        g.record(ev(3, 2, 6, 6), &LEASE.replace("192.0.2.10", "127.0.0.1")),
        Err(Failure::UntrustedRecord)
    );
    Ok(())
}
