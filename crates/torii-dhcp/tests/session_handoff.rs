//! Public in-process handoff exercises real wire sessions, not persistence.
use std::net::Ipv4Addr;
use torii_dhcp::dhcp::Pool;
use torii_dhcp::dhcp_session::{Sessions, Settings};

fn packet(mac: u8, xid: u8, selecting: bool) -> Vec<u8> {
    let mut p = vec![0; 240];
    p[..4].copy_from_slice(&[1, 1, 6, 0]);
    p[7] = xid;
    p[28..34].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, if selecting { 3 } else { 1 }]);
    if selecting {
        p.extend_from_slice(&[50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1]);
    }
    p.push(255);
    p
}

#[test]
fn actual_lease_survives_handoff_and_retransmission_does_not_extend_it()
-> Result<(), Box<dyn std::error::Error>> {
    let config =
        torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))?;
    let pool = Pool::from_gateway(
        &config,
        Ipv4Addr::new(192, 168, 10, 2),
        Ipv4Addr::new(192, 168, 10, 3),
    )?;
    let mut s = Sessions::new(
        pool,
        Settings {
            server: Ipv4Addr::new(192, 168, 10, 1),
            capacity: 4,
            offer_seconds: 10,
            lease_seconds: 60,
        },
    )?;
    let offer = s.handle(&packet(1, 1, false), 10)?.ok_or("offer")?;
    assert_eq!(&offer[16..20], &[192, 168, 10, 2]);
    assert!(s.handle(&packet(1, 1, true), 11)?.is_some());
    let mut s = s.into_handoff(12)?.resume(13)?;
    assert!(s.handle(&packet(1, 1, true), 14)?.is_some());
    let offer = s.handle(&packet(2, 2, false), 15)?.ok_or("other offer")?;
    assert_eq!(&offer[16..20], &[192, 168, 10, 3]);
    assert!(s.handle(&packet(1, 1, true), 71)?.is_none());
    Ok(())
}
