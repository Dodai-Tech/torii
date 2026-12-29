//! Network options are tested offline or on loopback; no LAN socket is used.
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;
use torii_dhcp::dhcp::Pool;
use torii_dhcp::dhcp_runtime::{DatagramBridge, LoopbackHarness, LoopbackOutcome};
use torii_dhcp::dhcp_session::{Sessions, Settings};
use torii_dhcp::dhcp_wire::{
    MAX_DNS_RESOLVERS, MAX_PACKET_BYTES, NetworkOptions, ReplySettings, parse, reply,
    reply_with_network,
};

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}
fn config() -> torii_config::Config {
    torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))
        .expect("gateway")
}
fn options() -> NetworkOptions {
    NetworkOptions::from_gateway(&config(), &[ip(192, 168, 10, 53), ip(10, 9, 0, 53)])
        .expect("options")
}
fn request(kind: u8, client: Option<&[u8]>) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[..4].copy_from_slice(&[1, 1, 6, 0]);
    packet[7] = 9;
    packet[10] = 128;
    packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(&[53, 1, kind]);
    if kind == 3 {
        packet.extend_from_slice(&[50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1]);
    }
    if let Some(client) = client {
        packet.extend_from_slice(&[61, u8::try_from(client.len()).expect("client length")]);
        packet.extend_from_slice(client);
    }
    packet.push(255);
    packet
}
fn settings() -> ReplySettings {
    ReplySettings {
        address: ip(192, 168, 10, 2),
        server: ip(192, 168, 10, 1),
        lease_seconds: 3600,
    }
}
fn session_settings() -> Settings {
    Settings {
        server: ip(192, 168, 10, 1),
        capacity: 3,
        offer_seconds: 10,
        lease_seconds: 3600,
    }
}
fn pool(config: &torii_config::Config) -> Pool {
    Pool::from_gateway(config, ip(192, 168, 10, 2), ip(192, 168, 10, 4)).expect("pool")
}

#[test]
fn offer_and_ack_have_exact_explicit_network_options() -> Result<(), Box<dyn std::error::Error>> {
    for (kind, reply_kind) in [(1, 2), (3, 5)] {
        let packet = request(kind, None);
        let parsed = parse(&packet)?;
        let encoded = reply_with_network(&parsed, settings(), &options())?;
        assert_eq!(
            &encoded[240..278],
            &[
                53, 1, reply_kind, 54, 4, 192, 168, 10, 1, 51, 4, 0, 0, 14, 16, 1, 4, 255, 255,
                255, 0, 3, 4, 192, 168, 10, 1, 6, 8, 192, 168, 10, 53, 10, 9, 0, 53, 255
            ]
        );
        assert_eq!(encoded.len(), 300);
        assert!(encoded[278..].iter().all(|b| *b == 0));
        // Existing API retains its old wire layout and does not invent a resolver.
        assert_eq!(reply(&parsed, settings())?[255], 255);
    }
    Ok(())
}

#[test]
fn resolver_list_and_reply_addresses_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = config();
    for dns in [
        &[][..],
        &[ip(0, 0, 0, 0)][..],
        &[ip(127, 0, 0, 1)][..],
        &[ip(224, 0, 0, 1)][..],
        &[ip(169, 254, 1, 1)][..],
        &[ip(192, 168, 10, 0)][..],
        &[ip(192, 168, 10, 255)][..],
        &[ip(10, 0, 0, 1), ip(10, 0, 0, 1)][..],
    ] {
        assert!(NetworkOptions::from_gateway(&cfg, dns).is_err(), "{dns:?}");
    }
    let too_many = (1..=64).map(|i| ip(10, 0, 1, i)).collect::<Vec<_>>();
    assert!(NetworkOptions::from_gateway(&cfg, &too_many).is_err());
    let packet = request(1, None);
    let parsed = parse(&packet)?;
    for address in [
        ip(192, 168, 10, 0),
        ip(192, 168, 10, 255),
        ip(192, 168, 10, 1),
        ip(192, 168, 11, 2),
    ] {
        assert!(
            reply_with_network(
                &parsed,
                ReplySettings {
                    address,
                    ..settings()
                },
                &options()
            )
            .is_err(),
            "{address}"
        );
    }
    for server in [
        ip(192, 168, 11, 1),
        ip(192, 168, 10, 0),
        ip(192, 168, 10, 255),
        ip(192, 168, 10, 2),
    ] {
        assert!(
            reply_with_network(
                &parsed,
                ReplySettings {
                    server,
                    ..settings()
                },
                &options()
            )
            .is_err(),
            "{server}"
        );
    }
    Ok(())
}

#[test]
fn maximum_client_id_and_resolvers_fit_bounded_packet() -> Result<(), Box<dyn std::error::Error>> {
    let dns = (1..=u8::try_from(MAX_DNS_RESOLVERS)?)
        .map(|i| ip(10, 0, 1, i))
        .collect::<Vec<_>>();
    let network = NetworkOptions::from_gateway(&config(), &dns)?;
    let client = [42; 255];
    let packet = request(1, Some(&client));
    let encoded = reply_with_network(&parse(&packet)?, settings(), &network)?;
    assert_eq!(encoded.len(), 779);
    assert!(encoded.len() <= MAX_PACKET_BYTES);
    assert_eq!(&encoded[267..269], &[6, 252]);
    assert_eq!(&encoded[521..523], &[61, 255]);
    assert_eq!(&encoded[523..778], &client);
    assert_eq!(encoded[778], 255);
    Ok(())
}

#[test]
fn explicit_network_options_are_delivered_by_loopback_harness()
-> Result<(), Box<dyn std::error::Error>> {
    let mut server = LoopbackHarness::bind(
        0,
        Sessions::with_network(pool(&config()), session_settings(), options())?,
    )?;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    client.set_read_timeout(Some(Duration::from_secs(3)))?;
    for (time, kind, expected) in [(0, 1, 2), (1, 3, 5)] {
        client.send_to(&request(kind, None), server.local_addr()?)?;
        assert_eq!(server.receive_once(time)?, LoopbackOutcome::Replied);
        let mut bytes = [0; MAX_PACKET_BYTES];
        let (len, _) = client.recv_from(&mut bytes)?;
        assert_eq!(len, 300);
        assert_eq!(bytes[242], expected);
        assert_eq!(
            &bytes[255..277],
            &[
                1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 10, 1, 6, 8, 192, 168, 10, 53, 10, 9, 0, 53
            ]
        );
    }
    Ok(())
}

#[test]
fn sessions_validate_pool_and_emit_options_through_datagram_bridge()
-> Result<(), Box<dyn std::error::Error>> {
    let cfg = config();
    let mut bridge = DatagramBridge::new(Sessions::with_network(
        pool(&cfg),
        session_settings(),
        options(),
    )?);
    let offer = bridge.handle(&request(1, None), 0)?.ok_or("offer")?;
    let ack = bridge.handle(&request(3, None), 1)?.ok_or("ack")?;
    for packet in [&offer.packet, &ack.packet] {
        assert_eq!(
            &packet[255..277],
            &[
                1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 10, 1, 6, 8, 192, 168, 10, 53, 10, 9, 0, 53
            ]
        );
    }
    assert!(
        Sessions::with_network(
            pool(&cfg),
            Settings {
                server: ip(192, 168, 10, 3),
                ..session_settings()
            },
            options()
        )
        .is_err()
    );
    let pool_dns = NetworkOptions::from_gateway(&cfg, &[ip(192, 168, 10, 3)])?;
    assert!(Sessions::with_network(pool(&cfg), session_settings(), pool_dns).is_err());
    let router_dns = NetworkOptions::from_gateway(&cfg, &[ip(192, 168, 10, 1)])?;
    assert!(Sessions::with_network(pool(&cfg), session_settings(), router_dns).is_ok());
    let other = torii_config::parse_config(
        &include_str!("../../torii-config/assets/gateway.toml")
            .replace("prefix = 24", "prefix = 25"),
    )?;
    assert!(Sessions::with_network(pool(&other), session_settings(), options()).is_err());
    Ok(())
}
