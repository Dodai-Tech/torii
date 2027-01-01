//! Offline WAN DHCP client wire and lifecycle regressions.
use std::net::Ipv4Addr;
use torii_dhcp::wan_dhcp::{Client, Event};

const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
const XID: [u8; 4] = [1, 2, 3, 4];
const NEW_XID: [u8; 4] = [5, 6, 7, 8];
const SERVER: [u8; 4] = [192, 0, 2, 1];
const ASSIGNED: [u8; 4] = [192, 0, 2, 10];

fn reply(kind: u8, xid: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0; 240];
    p[..4].copy_from_slice(&[2, 1, 6, 0]);
    p[4..8].copy_from_slice(&xid);
    p[16..20].copy_from_slice(&ASSIGNED);
    p[28..34].copy_from_slice(&MAC);
    p[236..].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, kind, 54, 4]);
    p.extend_from_slice(&SERVER);
    if kind == 5 {
        p.extend_from_slice(&[
            51, 4, 0, 0, 0, 80, 1, 4, 255, 255, 255, 0, 3, 4, 192, 0, 2, 1, 6, 4, 192, 0, 2, 53,
        ]);
    }
    p.push(255);
    p
}
fn payload(event: Event) -> (Ipv4Addr, Vec<u8>) {
    match event {
        Event::Send {
            destination,
            packet,
        } => (destination, packet),
        _ => panic!("expected send"),
    }
}
fn bound() -> Client {
    let mut c = Client::new(MAC).expect("valid MAC");
    let (to, p) = payload(c.start(1, XID).expect("start"));
    assert_eq!(to, Ipv4Addr::BROADCAST);
    assert_eq!(&p[240..243], &[53, 1, 1]);
    let (_, p) = payload(
        c.receive(2, &reply(2, XID))
            .expect("offer")
            .expect("request"),
    );
    assert_eq!(&p[240..243], &[53, 1, 3]);
    assert!(p.windows(6).any(|w| w == [50, 4, 192, 0, 2, 10]));
    let Event::Lease(l) = c.receive(3, &reply(5, XID)).expect("ack").expect("lease") else {
        panic!("lease expected")
    };
    assert_eq!(l.renew_at, 43);
    assert_eq!(l.rebind_at, 73);
    assert_eq!(l.expires_at, 83);
    assert_eq!(l.dns, vec![Ipv4Addr::new(192, 0, 2, 53)]);
    c
}
#[test]
fn acquire_renew_rebind_expire() {
    let mut c = bound();
    assert_eq!(c.tick(42, NEW_XID).expect("tick"), None);
    let (to, p) = payload(c.tick(43, NEW_XID).expect("tick").expect("renew"));
    assert_eq!(to, Ipv4Addr::from(SERVER));
    assert_eq!(&p[12..16], &ASSIGNED);
    assert_eq!(p[10], 0);
    let (to, p) = payload(c.tick(73, NEW_XID).expect("tick").expect("rebind"));
    assert_eq!(to, Ipv4Addr::BROADCAST);
    assert_eq!(&p[4..8], &NEW_XID);
    assert_eq!(p[10], 128);
    assert_eq!(
        c.receive(83, &reply(5, NEW_XID)).expect("expired"),
        Some(Event::Expired)
    );
    assert!(c.receive(84, &reply(5, NEW_XID)).is_err());
}
#[test]
fn renewal_ack_changes_deadlines_and_rejects_mismatched_address() {
    let mut c = bound();
    c.tick(43, NEW_XID).expect("tick");
    let mut bad = reply(5, NEW_XID);
    bad[19] = 11;
    assert!(c.receive(44, &bad).is_err());
    let mut good = reply(5, NEW_XID);
    good[16..20].copy_from_slice(&[0; 4]);
    let Some(Event::Lease(l)) = c.receive(45, &good).expect("ack") else {
        panic!("lease")
    };
    assert_eq!(l.address, Ipv4Addr::from(ASSIGNED));
    assert_eq!(l.expires_at, 125);
}
#[test]
fn reject_malformed_duplicate_conflicts_and_clock_regressions() {
    let mut c = Client::new(MAC).expect("MAC");
    c.start(5, XID).expect("start");
    let mut bad = reply(2, XID);
    bad.truncate(239);
    assert!(c.receive(5, &bad).is_err());
    let mut oversized = reply(2, XID);
    oversized.resize(1501, 0);
    assert!(c.receive(5, &oversized).is_err());
    let mut duplicate = reply(2, XID);
    duplicate.pop();
    duplicate.extend_from_slice(&[53, 1, 2, 255]);
    assert!(c.receive(5, &duplicate).is_err());
    let mut wrong = reply(2, XID);
    wrong[4] = 9;
    assert!(c.receive(5, &wrong).is_err());
    let mut overloaded = reply(2, XID);
    overloaded.pop();
    overloaded.extend_from_slice(&[52, 1, 1, 255]);
    assert!(c.receive(5, &overloaded).is_err());
    c.receive(5, &reply(2, XID)).expect("offer");
    let mut wrong_server = reply(5, XID);
    wrong_server[248] = 3;
    assert!(c.receive(5, &wrong_server).is_err());
    let mut mask = reply(5, XID);
    let mask_pos = mask
        .windows(6)
        .position(|w| w == [1, 4, 255, 255, 255, 0])
        .expect("mask");
    mask[mask_pos + 4] = 127;
    assert!(c.receive(5, &mask).is_err());
    assert!(c.tick(4, NEW_XID).is_err());
    assert!(c.receive(6, &reply(5, XID)).is_ok());
}
#[test]
fn reject_bad_timers_and_honor_nak() {
    let mut c = Client::new(MAC).expect("MAC");
    c.start(0, XID).expect("start");
    c.receive(1, &reply(2, XID)).expect("offer");
    let mut bad = reply(5, XID);
    bad.pop();
    bad.extend_from_slice(&[58, 4, 0, 0, 0, 75, 59, 4, 0, 0, 0, 70, 255]);
    assert!(c.receive(2, &bad).is_err());
    assert_eq!(c.receive(2, &reply(6, XID)).expect("nak"), Some(Event::Nak));
    assert!(c.start(3, NEW_XID).is_ok());
}

#[test]
fn rebinding_accepts_new_server_and_retains_absent_configuration() {
    let mut c = bound();
    let (to, _) = payload(c.tick(73, NEW_XID).expect("tick").expect("rebind"));
    assert_eq!(to, Ipv4Addr::BROADCAST);
    let mut p = reply(5, NEW_XID);
    p[248] = 2;
    p.truncate(255); // remove mask, router and DNS, retain the lease duration
    p.push(255);
    let Some(Event::Lease(l)) = c.receive(74, &p).expect("ack") else {
        panic!("lease")
    };
    assert_eq!(l.server, Ipv4Addr::new(192, 0, 2, 2));
    assert_eq!(l.router, Some(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(l.netmask, Ipv4Addr::new(255, 255, 255, 0));
}
#[test]
fn bounded_parser_rejects_malformed_tlvs_and_overflowing_deadlines() {
    let mut c = Client::new(MAC).expect("mac");
    c.start(1, XID).expect("start");
    let mut p = reply(2, XID);
    p.pop();
    assert!(c.receive(1, &p).is_err());
    p.extend_from_slice(&[42, 5, 1, 2]);
    assert!(c.receive(1, &p).is_err());
    c.receive(1, &reply(2, XID)).expect("offer");
    assert!(c.receive(u64::MAX - 10, &reply(5, XID)).is_err());
}
#[test]
fn delayed_poll_expires_without_sending_and_prevents_reused_renewal_xid() {
    let mut c = bound();
    assert!(c.tick(43, XID).is_err());
    assert_eq!(c.tick(83, NEW_XID).expect("expired"), Some(Event::Expired));
    assert_eq!(c.tick(84, NEW_XID).expect("idle"), None);
}
