//! Offline reconciliation with a fault-injected executor.
use std::cell::RefCell;
use std::io;
use std::net::Ipv4Addr;
use std::rc::Rc;
use torii_dhcp::wan_reconcile::{Configuration, Executor, ProtectedSubnet, Reconciler, Scope};

const LEASE: &str = "lease address=192.0.2.20 netmask=255.255.255.0 router=192.0.2.1 dns=192.0.2.53,198.51.100.53 server=192.0.2.1 renew_in=30 rebind_in=50 expires_in=60";
#[derive(Debug, Default)]
struct State {
    calls: Vec<Option<Configuration>>,
    failures: usize,
}
#[derive(Debug, Clone)]
struct Fake(Rc<RefCell<State>>);
impl Executor for Fake {
    fn replace(&mut self, _: &Scope, desired: Option<&Configuration>) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        s.calls.push(desired.cloned());
        if s.failures > 0 {
            s.failures -= 1;
            return Err(io::Error::other("injected partial write"));
        }
        Ok(())
    }
}
type Fixture = (Reconciler<Fake>, Rc<RefCell<State>>);
fn setup() -> Result<Fixture, Box<dyn std::error::Error>> {
    let state = Rc::new(RefCell::new(State::default()));
    let scope = Scope {
        interface_index: 2,
        route_table: 100,
        dns_slot: "wan_dns".into(),
    };
    let protected = vec![ProtectedSubnet::new(Ipv4Addr::new(192, 168, 10, 0), 24)?];
    Ok((
        Reconciler::new(Fake(state.clone()), scope, protected, 0, 2, 5, 120)?,
        state,
    ))
}
#[test]
fn scoped_lease_expiry_and_renewal_are_conservative() -> Result<(), Box<dyn std::error::Error>> {
    let (mut r, s) = setup()?;
    r.record(0, true, "withdraw reason=startup")?;
    r.record(1, true, LEASE)?;
    {
        let state = s.borrow();
        let calls = &state.calls;
        let config = calls
            .last()
            .and_then(Option::as_ref)
            .ok_or("missing config")?;
        assert_eq!(config.address, Ipv4Addr::new(192, 0, 2, 20));
        assert_eq!(config.prefix, 24);
        assert_eq!(config.router, Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(config.dns.len(), 2);
    }
    for t in (6..=56).step_by(5) {
        r.tick(t, true)?;
    }
    assert!(r.tick(59, true).is_err()); // 1 + (60 - 2)
    assert!(s.borrow().calls.last().is_some_and(Option::is_none));
    assert!(r.record(60, true, LEASE).is_err()); // no stale replay after expiry
    r.record(61, true, "withdraw reason=startup")?;
    r.record(62, true, LEASE)?;
    r.record(63, true, "withdraw reason=nak")?;
    r.record(64, true, LEASE)?; // supervisor reacquires after NAK without restarting
    Ok(())
}
#[test]
fn loss_poll_gap_bad_data_and_clock_regression_fence_state()
-> Result<(), Box<dyn std::error::Error>> {
    for bad in [
        "lease",
        "withdraw reason=unknown",
        "lease address=1.2.3.4\n",
        "",
    ] {
        let (mut r, s) = setup()?;
        r.record(0, true, "withdraw reason=startup")?;
        r.record(1, true, LEASE)?;
        assert!(r.record(2, true, bad).is_err());
        assert!(s.borrow().calls.last().is_some_and(Option::is_none));
        assert!(r.record(3, true, LEASE).is_err());
    }
    for (time, alive) in [(2, false), (7, true), (0, true)] {
        let (mut r, s) = setup()?;
        r.record(0, true, "withdraw reason=startup")?;
        r.record(1, true, LEASE)?;
        assert!(r.tick(time, alive).is_err());
        assert!(s.borrow().calls.last().is_some_and(Option::is_none));
    }
    Ok(())
}
#[test]
fn invalid_leases_and_scope_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    for bad in [
        LEASE.replace("192.0.2.20", "192.168.10.20"),
        LEASE.replace("192.0.2.1 dns", "198.51.100.1 dns"),
        LEASE.replace("255.255.255.0", "255.0.255.0"),
        LEASE.replace("expires_in=60", "expires_in=2"),
        format!("{LEASE} address=192.0.2.21"),
        LEASE.replace("192.0.2.53,198.51.100.53", "192.0.2.53,192.0.2.53"),
    ] {
        let (mut r, s) = setup()?;
        r.record(0, true, "withdraw reason=startup")?;
        assert!(r.record(1, true, &bad).is_err());
        assert!(s.borrow().calls.last().is_some_and(Option::is_none));
    }
    assert!(ProtectedSubnet::new(Ipv4Addr::new(192, 168, 10, 1), 24).is_err());
    let (_, s) = setup()?;
    let invalid_scope = Scope {
        interface_index: 1,
        route_table: 254,
        dns_slot: "../etc".into(),
    };
    assert!(Reconciler::new(Fake(s), invalid_scope, vec![], 0, 1, 1, 1).is_err());
    Ok(())
}
#[test]
fn partial_executor_failure_triggers_cleanup_and_fences_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut r, s) = setup()?;
    r.record(0, true, "withdraw reason=startup")?;
    s.borrow_mut().failures = 2; // application and first cleanup both uncertain
    assert!(r.record(1, true, LEASE).is_err());
    assert!(r.record(2, true, LEASE).is_err()); // retries cleanup, never applies
    assert!(s.borrow().calls.last().is_some_and(Option::is_none));
    r.record(3, true, "withdraw reason=startup")?;
    r.record(4, true, LEASE)?;
    assert!(s.borrow().calls.last().is_some_and(Option::is_some));
    Ok(())
}

#[test]
fn live_but_silent_producer_is_withdrawn_before_lease_expiry()
-> Result<(), Box<dyn std::error::Error>> {
    let state = Rc::new(RefCell::new(State::default()));
    let scope = Scope {
        interface_index: 2,
        route_table: 100,
        dns_slot: "wan".into(),
    };
    let mut r = Reconciler::new(Fake(state.clone()), scope, vec![], 0, 2, 5, 10)?;
    r.record(0, true, "withdraw reason=startup")?;
    r.record(1, true, LEASE)?;
    r.tick(6, true)?;
    assert!(r.tick(11, true).is_err());
    assert!(state.borrow().calls.last().is_some_and(Option::is_none));
    assert!(r.record(12, true, LEASE).is_err());
    Ok(())
}

#[test]
fn orderly_shutdown_withdraws_and_can_retry_a_failed_cleanup()
-> Result<(), Box<dyn std::error::Error>> {
    let (mut r, s) = setup()?;
    r.record(0, true, "withdraw reason=startup")?;
    r.record(1, true, LEASE)?;
    s.borrow_mut().failures = 1;
    assert!(r.shutdown().is_err());
    r.shutdown()?;
    assert!(s.borrow().calls.last().is_some_and(Option::is_none));
    assert!(r.record(2, true, LEASE).is_err());
    Ok(())
}
