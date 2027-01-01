//! Datagram and local UDP regression tests; never use the live LAN.
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;
use torii_dhcp::dhcp::Pool;
use torii_dhcp::dhcp_runtime::{CLIENT_PORT, DatagramBridge, LoopbackHarness, LoopbackOutcome};
use torii_dhcp::dhcp_session::{SessionError, Sessions, Settings};
use torii_dhcp::dhcp_wire::MAX_PACKET_BYTES;

fn sessions() -> Result<Sessions, Box<dyn std::error::Error>> {
    let config =
        torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))?;
    let pool = Pool::from_gateway(
        &config,
        Ipv4Addr::new(192, 168, 10, 2),
        Ipv4Addr::new(192, 168, 10, 4),
    )?;
    Ok(Sessions::new(
        pool,
        Settings {
            server: Ipv4Addr::new(192, 168, 10, 1),
            capacity: 3,
            offer_seconds: 10,
            lease_seconds: 60,
        },
    )?)
}

fn request(options: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[..4].copy_from_slice(&[1, 1, 6, 0]);
    packet[7] = 9;
    packet[10] = 128;
    packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(options);
    packet
}

#[test]
fn bridge_chooses_limited_broadcast_for_direct_discovery_and_selection()
-> Result<(), Box<dyn std::error::Error>> {
    let mut bridge = DatagramBridge::new(sessions()?);
    let offer = bridge
        .handle(&request(&[53, 1, 1, 255]), 0)?
        .ok_or("offer")?;
    assert_eq!(
        offer.destination,
        SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT)
    );
    assert_eq!(&offer.packet[16..20], &[192, 168, 10, 2]);
    assert_eq!(offer.packet[242], 2);
    let ack = bridge
        .handle(
            &request(&[
                53, 1, 3, 50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1, 255,
            ]),
            1,
        )?
        .ok_or("ack")?;
    assert_eq!(ack.destination, offer.destination);
    assert_eq!(ack.packet[242], 5);
    assert!(
        bridge
            .handle(
                &request(&[
                    53, 1, 3, 50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 2, 255
                ]),
                2
            )?
            .is_none()
    );
    Ok(())
}

#[test]
fn invalid_or_relayed_datagrams_never_allocate() -> Result<(), Box<dyn std::error::Error>> {
    let mut bridge = DatagramBridge::new(sessions()?);
    let original = request(&[53, 1, 1, 255]);
    let mut unicast = original.clone();
    unicast[10] = 0;
    let mut relay = original.clone();
    relay[24] = 10;
    let mut option82 = original.clone();
    option82.pop();
    option82.extend_from_slice(&[82, 2, 1, 2, 255]);
    for packet in [
        &unicast[..],
        &relay,
        &option82,
        &vec![0; MAX_PACKET_BYTES + 1],
    ] {
        assert_eq!(bridge.handle(packet, 10), Err(SessionError::Packet));
    }
    let offer = bridge.handle(&original, 0)?.ok_or("offer")?;
    assert_eq!(&offer.packet[16..20], &[192, 168, 10, 2]);
    Ok(())
}

#[test]
fn socket_harness_replies_only_on_unprivileged_loopback() -> Result<(), Box<dyn std::error::Error>>
{
    assert!(LoopbackHarness::bind(67, sessions()?).is_err());
    let mut server = LoopbackHarness::bind(0, sessions()?)?;
    assert_eq!(server.local_addr()?.ip(), Ipv4Addr::LOCALHOST);
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    client.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut response = [0; MAX_PACKET_BYTES];
    client.send_to(&request(&[53, 1, 1, 255]), server.local_addr()?)?;
    assert_eq!(server.receive_once(0)?, LoopbackOutcome::Replied);
    let (len, from) = client.recv_from(&mut response)?;
    assert!(len >= 300);
    assert_eq!(from, server.local_addr()?);
    assert_eq!(response[242], 2);
    client.send_to(
        &request(&[
            53, 1, 3, 50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1, 255,
        ]),
        server.local_addr()?,
    )?;
    assert_eq!(server.receive_once(1)?, LoopbackOutcome::Replied);
    let (len, _) = client.recv_from(&mut response)?;
    assert!(len >= 300);
    assert_eq!(response[242], 5);
    for len in [MAX_PACKET_BYTES + 1, MAX_PACKET_BYTES + 10] {
        client.send_to(&vec![0; len], server.local_addr()?)?;
        assert_eq!(server.receive_once(2)?, LoopbackOutcome::Dropped);
    }
    // Oversized input must not poison the socket or mutate the session clock.
    let mut next_client = request(&[53, 1, 1, 255]);
    next_client[33] = 2;
    client.send_to(&next_client, server.local_addr()?)?;
    assert_eq!(server.receive_once(1)?, LoopbackOutcome::Replied);
    client.recv_from(&mut response)?;
    client.send_to(&request(&[53, 1, 1, 255]), server.local_addr()?)?;
    assert_eq!(
        server.receive_once(0).expect_err("clock regression").kind(),
        std::io::ErrorKind::Other
    );
    Ok(())
}
