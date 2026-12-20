//! Offline end-to-end DHCP session wire fixtures.

use std::net::Ipv4Addr;
use torii::dhcp::Pool;
use torii::dhcp_session::{MAX_SESSIONS, SessionError, Sessions, Settings};

fn settings(capacity: usize) -> Settings {
    Settings {
        server: Ipv4Addr::new(192, 168, 10, 1),
        capacity,
        offer_seconds: 10,
        lease_seconds: 60,
    }
}
fn pool() -> Result<Pool, Box<dyn std::error::Error>> {
    let c = torii::parse_config(include_str!("../../../examples/gateway.toml"))?;
    Ok(Pool::from_gateway(
        &c,
        Ipv4Addr::new(192, 168, 10, 2),
        Ipv4Addr::new(192, 168, 10, 3),
    )?)
}
fn packet(mac: u8, xid: u8, options: &[u8]) -> Vec<u8> {
    let mut p = vec![0; 240];
    p[..4].copy_from_slice(&[1, 1, 6, 0]);
    p[7] = xid;
    p[28..34].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(options);
    p
}
fn discover(mac: u8, xid: u8) -> Vec<u8> {
    packet(mac, xid, &[53, 1, 1, 255])
}
fn select(mac: u8, xid: u8, address: u8, server: u8) -> Vec<u8> {
    packet(
        mac,
        xid,
        &[
            53, 1, 3, 50, 4, 192, 168, 10, address, 54, 4, 192, 168, 10, server, 255,
        ],
    )
}

#[test]
fn offer_ack_retransmit_does_not_extend_lease() -> Result<(), Box<dyn std::error::Error>> {
    let mut s = Sessions::new(pool()?, settings(2))?;
    let first = s.handle(&discover(1, 1), 0)?.ok_or("offer")?;
    assert_eq!(&first[16..20], &[192, 168, 10, 2]);
    assert_eq!(first[242], 2);
    assert_eq!(Some(first), s.handle(&discover(1, 1), 1)?);
    let ack = s.handle(&select(1, 1, 2, 1), 2)?.ok_or("ack")?;
    assert_eq!(ack[242], 5);
    let again = s.handle(&select(1, 1, 2, 1), 3)?.ok_or("retry")?;
    assert_eq!(&again[251..255], &59u32.to_be_bytes());
    assert!(s.handle(&select(1, 1, 2, 1), 62)?.is_none());
    Ok(())
}

#[test]
fn offers_hold_addresses_and_invalid_selection_never_commits()
-> Result<(), Box<dyn std::error::Error>> {
    let mut s = Sessions::new(pool()?, settings(2))?;
    assert!(s.handle(&discover(1, 1), 0)?.is_some());
    let second = s.handle(&discover(2, 2), 0)?.ok_or("second offer")?;
    assert_eq!(&second[16..20], &[192, 168, 10, 3]);
    assert!(s.handle(&discover(3, 3), 0)?.is_none());
    assert!(s.handle(&select(1, 1, 2, 2), 1)?.is_none());
    assert!(s.handle(&select(1, 2, 2, 1), 1)?.is_none());
    assert!(s.handle(&select(1, 1, 3, 1), 1)?.is_none());
    assert!(s.handle(&select(1, 1, 2, 1), 10)?.is_none());
    let recycled = s.handle(&discover(3, 3), 10)?.ok_or("expired slot")?;
    assert_eq!(&recycled[16..20], &[192, 168, 10, 2]);
    Ok(())
}

#[test]
fn malformed_packets_regressed_time_and_limits_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(Sessions::new(pool()?, settings(0)).is_err());
    assert!(Sessions::new(pool()?, settings(MAX_SESSIONS + 1)).is_err());
    let mut s = Sessions::new(pool()?, settings(1))?;
    assert!(matches!(s.handle(&[0], 0), Err(SessionError::Packet)));
    assert!(s.handle(&discover(1, 1), 20)?.is_some());
    assert!(s.handle(&select(1, 1, 2, 2), 22)?.is_none());
    assert_eq!(
        s.handle(&select(1, 1, 2, 1), 21),
        Err(SessionError::ClockRegression)
    );
    assert!(s.handle(&select(1, 1, 2, 1), 22)?.is_some());
    Ok(())
}

#[test]
fn exhausted_pool_and_overflow_do_not_create_bindings() -> Result<(), Box<dyn std::error::Error>> {
    let mut s = Sessions::new(pool()?, settings(3))?;
    assert!(s.handle(&discover(1, 1), 0)?.is_some());
    assert!(s.handle(&discover(2, 2), 0)?.is_some());
    assert!(s.handle(&discover(3, 3), 0)?.is_none());
    assert_eq!(
        s.handle(&discover(3, 3), u64::MAX),
        Err(SessionError::InvalidSettings)
    );
    Ok(())
}

#[test]
fn maximum_identifier_does_not_break_allocator() -> Result<(), Box<dyn std::error::Error>> {
    let mut s = Sessions::new(pool()?, settings(2))?;
    let mut options = vec![53, 1, 1, 61, 255];
    options.extend_from_slice(&[42; 255]);
    options.push(255);
    let first = s.handle(&packet(1, 1, &options), 0)?.ok_or("offer")?;
    assert_eq!(&first[16..20], &[192, 168, 10, 2]);
    let second = s.handle(&discover(2, 2), 0)?.ok_or("second offer")?;
    assert_eq!(&second[16..20], &[192, 168, 10, 3]);
    Ok(())
}
