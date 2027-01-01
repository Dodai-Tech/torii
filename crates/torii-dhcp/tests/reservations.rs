//! Reservation coverage uses encoded DHCP messages; no LAN network access.
use std::net::Ipv4Addr;
use torii_dhcp::dhcp::{Pool, PoolError};
use torii_dhcp::dhcp_session::{
    MAX_SESSIONS, Reservation, ReservationIdentity, SessionError, Sessions, Settings,
};
use torii_dhcp::dhcp_wire::NetworkOptions;

fn ip(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 10, n)
}
fn config() -> torii_config::Config {
    torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))
        .expect("gateway")
}
fn pool(last: u8) -> Pool {
    Pool::from_gateway(&config(), ip(2), ip(last)).expect("pool")
}
fn settings() -> Settings {
    Settings {
        server: ip(1),
        capacity: 8,
        offer_seconds: 10,
        lease_seconds: 60,
    }
}
fn mac(n: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, n]
}
fn reservation(identity: ReservationIdentity, address: u8) -> Reservation {
    Reservation {
        identity,
        address: ip(address),
    }
}
fn packet(mac: u8, id: Option<&[u8]>, xid: u8, kind: u8, address: Option<u8>) -> Vec<u8> {
    let mut p = vec![0; 240];
    p[..4].copy_from_slice(&[1, 1, 6, 0]);
    p[7] = xid;
    p[28..34].copy_from_slice(&self::mac(mac));
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, kind]);
    if let Some(address) = address {
        if kind == 3 && xid == 1 {
            p.extend_from_slice(&[50, 4, 192, 168, 10, address, 54, 4, 192, 168, 10, 1]);
        } else {
            p[12..16].copy_from_slice(&[192, 168, 10, address]);
        }
    }
    if let Some(id) = id {
        p.extend_from_slice(&[61, u8::try_from(id.len()).expect("identifier fits")]);
        p.extend_from_slice(id);
    }
    p.push(255);
    p
}
fn address(reply: &[u8]) -> &[u8] {
    &reply[16..20]
}

#[test]
fn reservations_stay_exclusive_across_wire_selection_expiry_and_renewal()
-> Result<(), Box<dyn std::error::Error>> {
    let identity = mac(1);
    let reservations = vec![
        reservation(ReservationIdentity::Mac(identity), 2),
        reservation(ReservationIdentity::ClientIdentifier(identity.to_vec()), 3),
    ];
    let network = NetworkOptions::from_gateway(&config(), &[ip(1)])?;
    let mut s =
        Sessions::with_network(pool(4), settings(), network)?.with_reservations(reservations)?;
    // A non-reserved client sees neither reserved address, even while owners are offline.
    let offer = s
        .handle(&packet(9, None, 1, 1, None), 0)?
        .ok_or("dynamic offer")?;
    assert_eq!(address(&offer), &ip(4).octets());
    let offer = s
        .handle(&packet(1, None, 1, 1, None), 0)?
        .ok_or("MAC offer")?;
    assert_eq!(address(&offer), &ip(2).octets());
    let offer = s
        .handle(&packet(1, Some(&identity), 1, 1, None), 0)?
        .ok_or("client-ID offer")?;
    assert_eq!(address(&offer), &ip(3).octets());
    assert!(
        s.handle(&packet(1, Some(&identity), 1, 3, Some(2)), 1)?
            .is_none()
    );
    let ack = s
        .handle(&packet(1, Some(&identity), 1, 3, Some(3)), 1)?
        .ok_or("ACK")?;
    assert_eq!(address(&ack), &ip(3).octets());
    assert!(s.handle(&packet(9, None, 2, 3, Some(3)), 2)?.is_none());
    let ack = s
        .handle(&packet(9, Some(&identity), 2, 3, Some(3)), 2)?
        .ok_or("renewal ACK")?;
    assert_eq!(address(&ack), &ip(3).octets());
    // Entries expire at 62; dynamic clients still cannot take the reserved addresses.
    let offer = s
        .handle(&packet(8, None, 1, 1, None), 62)?
        .ok_or("dynamic after expiry")?;
    assert_eq!(address(&offer), &ip(4).octets());
    let offer = s
        .handle(&packet(1, Some(&identity), 3, 1, None), 62)?
        .ok_or("reserved after expiry")?;
    assert_eq!(address(&offer), &ip(3).octets());
    Ok(())
}

#[test]
fn empty_pool_for_others_and_maximum_client_id() -> Result<(), Box<dyn std::error::Error>> {
    let id = vec![0x42; 255];
    let mut s = Sessions::new(pool(2), settings())?.with_reservations(vec![reservation(
        ReservationIdentity::ClientIdentifier(id.clone()),
        2,
    )])?;
    assert!(s.handle(&packet(3, None, 1, 1, None), 0)?.is_none());
    let offer = s
        .handle(&packet(4, Some(&id), 1, 1, None), 0)?
        .ok_or("offer")?;
    assert_eq!(address(&offer), &ip(2).octets());
    assert!(s.handle(&packet(4, Some(&id), 1, 3, Some(2)), 1)?.is_some());
    assert!(s.handle(&packet(4, Some(&id), 2, 3, Some(2)), 2)?.is_some());
    Ok(())
}

#[test]
fn invalid_reservation_sets_fail_before_sessions_exist() -> Result<(), Box<dyn std::error::Error>> {
    let id = ReservationIdentity::Mac(mac(1));
    let cases = [
        (
            vec![reservation(id.clone(), 2), reservation(id.clone(), 3)],
            PoolError::DuplicateReservation,
        ),
        (
            vec![
                reservation(id.clone(), 2),
                reservation(ReservationIdentity::Mac(mac(2)), 2),
            ],
            PoolError::DuplicateReservation,
        ),
        (vec![reservation(id.clone(), 1)], PoolError::InvalidBinding),
        (vec![reservation(id.clone(), 5)], PoolError::InvalidBinding),
        (
            vec![reservation(
                ReservationIdentity::ClientIdentifier(vec![]),
                2,
            )],
            PoolError::InvalidClient,
        ),
        (
            vec![reservation(
                ReservationIdentity::ClientIdentifier(vec![7; 256]),
                2,
            )],
            PoolError::InvalidClient,
        ),
    ];
    for (reservations, expected) in cases {
        assert_eq!(
            Sessions::new(pool(4), settings())?
                .with_reservations(reservations)
                .expect_err("rejected"),
            SessionError::Reservation(expected)
        );
    }
    let too_many = vec![reservation(id, 2); MAX_SESSIONS + 1];
    assert_eq!(
        Sessions::new(pool(4), settings())?
            .with_reservations(too_many)
            .expect_err("bounded"),
        SessionError::InvalidSettings
    );
    Ok(())
}

#[test]
fn reservations_cannot_be_installed_after_packet_processing()
-> Result<(), Box<dyn std::error::Error>> {
    let mut s = Sessions::new(pool(4), settings())?;
    assert!(s.handle(&packet(1, None, 1, 1, None), 0)?.is_some());
    assert_eq!(
        s.with_reservations(vec![reservation(ReservationIdentity::Mac(mac(2)), 2)])
            .expect_err("already started"),
        SessionError::InvalidSettings
    );
    Ok(())
}
