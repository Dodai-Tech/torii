//! Offline bound-request regression tests; no LAN traffic.
use std::net::Ipv4Addr;
use torii_dhcp::dhcp::Pool;
use torii_dhcp::dhcp_runtime::DatagramBridge;
use torii_dhcp::dhcp_session::{SessionError, Sessions, Settings};
use torii_dhcp::dhcp_wire::{self, Kind, ReplySettings};

fn sessions() -> Result<Sessions, Box<dyn std::error::Error>> {
    let config =
        torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))?;
    let pool = Pool::from_gateway(
        &config,
        Ipv4Addr::new(192, 168, 10, 2),
        Ipv4Addr::new(192, 168, 10, 3),
    )?;
    Ok(Sessions::new(
        pool,
        Settings {
            server: Ipv4Addr::new(192, 168, 10, 1),
            capacity: 2,
            offer_seconds: 10,
            lease_seconds: 60,
        },
    )?)
}
fn packet(mac: u8, xid: u8, address: Option<u8>, options: &[u8]) -> Vec<u8> {
    let mut p = vec![0; 240];
    p[..4].copy_from_slice(&[1, 1, 6, 0]);
    p[7] = xid;
    p[28..34].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
    if let Some(address) = address {
        p[12..16].copy_from_slice(&[192, 168, 10, address]);
    }
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(options);
    p
}
fn discover(mac: u8) -> Vec<u8> {
    packet(mac, 1, None, &[53, 1, 1, 255])
}
fn select(mac: u8) -> Vec<u8> {
    packet(
        mac,
        1,
        None,
        &[
            53, 1, 3, 50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1, 255,
        ],
    )
}
fn bound(mac: u8, xid: u8, address: u8) -> Vec<u8> {
    packet(mac, xid, Some(address), &[53, 1, 3, 255])
}

#[test]
fn matching_active_lease_renews_once_per_recent_xid() -> Result<(), Box<dyn std::error::Error>> {
    let mut s = sessions()?;
    assert!(s.handle(&discover(1), 0)?.is_some());
    assert!(s.handle(&bound(1, 2, 2), 1)?.is_none()); // offer is not a lease
    assert!(s.handle(&select(1), 1)?.is_some());
    let ack = s.handle(&bound(1, 2, 2), 30)?.ok_or("bound ack")?;
    assert_eq!(&ack[12..16], &[192, 168, 10, 2]);
    assert_eq!(&ack[16..20], &[192, 168, 10, 2]);
    assert_eq!(ack[242], 5);
    assert_eq!(&ack[251..255], &60u32.to_be_bytes());
    let retry = s.handle(&bound(1, 2, 2), 40)?.ok_or("retry")?;
    assert_eq!(&retry[251..255], &50u32.to_be_bytes());
    assert!(s.handle(&bound(1, 2, 2), 90)?.is_none()); // expiry is exclusive
    Ok(())
}

#[test]
fn unknown_identity_wrong_address_and_expired_lease_are_not_adopted()
-> Result<(), Box<dyn std::error::Error>> {
    let mut s = sessions()?;
    assert!(s.handle(&discover(1), 0)?.is_some());
    assert!(s.handle(&select(1), 1)?.is_some());
    assert!(s.handle(&bound(2, 2, 2), 2)?.is_none());
    assert!(s.handle(&bound(1, 2, 3), 2)?.is_none());
    assert!(s.handle(&bound(1, 2, 2), 61)?.is_none());
    Ok(())
}

#[test]
fn wire_accepts_only_unambiguous_bound_form_and_rejects_bad_ack_values()
-> Result<(), Box<dyn std::error::Error>> {
    let p = bound(1, 2, 2);
    let r = dhcp_wire::parse(&p)?;
    assert_eq!(r.kind, Kind::BoundRequest);
    assert_eq!(r.client_address, Some(Ipv4Addr::new(192, 168, 10, 2)));
    assert!(
        dhcp_wire::reply(
            &r,
            ReplySettings {
                address: Ipv4Addr::new(192, 168, 10, 3),
                server: Ipv4Addr::new(192, 168, 10, 1),
                lease_seconds: 60
            }
        )
        .is_err()
    );
    for options in [
        &[53, 1, 3, 50, 4, 192, 168, 10, 2, 255][..],
        &[53, 1, 3, 54, 4, 192, 168, 10, 1, 255][..],
        &[
            53, 1, 3, 50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1, 255,
        ][..],
        &[53, 1, 1, 255][..],
    ] {
        assert!(dhcp_wire::parse(&packet(1, 2, Some(2), options)).is_err());
    }
    let mut bad = p;
    bad[24] = 1;
    assert!(dhcp_wire::parse(&bad).is_err());
    Ok(())
}

#[test]
fn broadcast_bridge_rejects_bound_form_before_mutating_time()
-> Result<(), Box<dyn std::error::Error>> {
    let mut bridge = DatagramBridge::new(sessions()?);
    let mut p = bound(1, 2, 2);
    p[10] = 128;
    assert_eq!(bridge.handle(&p, 10), Err(SessionError::Packet));
    let mut d = discover(1);
    d[10] = 128;
    assert!(bridge.handle(&d, 0)?.is_some());
    Ok(())
}

#[test]
fn client_identifier_is_required_for_same_lease_and_bad_time_does_not_extend()
-> Result<(), Box<dyn std::error::Error>> {
    let mut s = sessions()?;
    let mut discovery = discover(1);
    discovery.pop();
    discovery.extend_from_slice(&[61, 2, 1, 42, 255]);
    let mut selection = select(1);
    selection.pop();
    selection.extend_from_slice(&[61, 2, 1, 42, 255]);
    assert!(s.handle(&discovery, 0)?.is_some());
    assert!(s.handle(&selection, 1)?.is_some());
    assert!(s.handle(&bound(1, 2, 2), 2)?.is_none());
    let mut renewal = bound(9, 2, 2);
    renewal.pop();
    renewal.extend_from_slice(&[61, 2, 1, 42, 255]);
    assert_eq!(s.handle(&renewal, 0), Err(SessionError::ClockRegression));
    assert!(s.handle(&renewal, 2)?.is_some());
    assert!(s.handle(&renewal, 62)?.is_none());
    Ok(())
}
