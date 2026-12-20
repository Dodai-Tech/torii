//! DHCP wire fixtures. No sockets or live network are used.

use std::net::Ipv4Addr;
use torii::dhcp_wire::{Kind, ReplySettings, parse, reply};

fn fixture(options: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[..4].copy_from_slice(&[1, 1, 6, 0]);
    packet[4..8].copy_from_slice(&[1, 2, 3, 4]);
    packet[10] = 128;
    packet[28..34].copy_from_slice(&[2, 3, 4, 5, 6, 7]);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(options);
    packet
}

fn settings() -> ReplySettings {
    ReplySettings {
        address: Ipv4Addr::new(192, 168, 10, 5),
        server: Ipv4Addr::new(192, 168, 10, 1),
        lease_seconds: 3600,
    }
}

#[test]
fn discover_offer_exact_wire_fixture() -> Result<(), Box<dyn std::error::Error>> {
    let packet = fixture(&[53, 1, 1, 61, 3, 1, 2, 3, 255, 0]);
    let request = parse(&packet)?;
    assert_eq!(request.kind, Kind::Discover);
    assert_eq!(request.client_identifier, Some(&[1, 2, 3][..]));
    let reply = reply(&request, settings())?;
    assert_eq!(&reply[..8], &[2, 1, 6, 0, 1, 2, 3, 4]);
    assert_eq!(&reply[16..20], &[192, 168, 10, 5]);
    assert_eq!(&reply[28..34], &[2, 3, 4, 5, 6, 7]);
    assert_eq!(
        &reply[236..261],
        &[
            99, 130, 83, 99, 53, 1, 2, 54, 4, 192, 168, 10, 1, 51, 4, 0, 0, 14, 16, 61, 3, 1, 2, 3,
            255
        ]
    );
    assert!(reply[261..].iter().all(|b| *b == 0));
    Ok(())
}

#[test]
fn selecting_request_ack_requires_exact_server_and_address()
-> Result<(), Box<dyn std::error::Error>> {
    let packet = fixture(&[
        53, 1, 3, 50, 4, 192, 168, 10, 5, 54, 4, 192, 168, 10, 1, 255,
    ]);
    let request = parse(&packet)?;
    assert_eq!(request.kind, Kind::SelectingRequest);
    assert_eq!(reply(&request, settings())?[242], 5);
    assert!(
        reply(
            &request,
            ReplySettings {
                address: Ipv4Addr::new(192, 168, 10, 6),
                ..settings()
            }
        )
        .is_err()
    );
    assert!(
        reply(
            &request,
            ReplySettings {
                server: Ipv4Addr::new(192, 168, 10, 2),
                ..settings()
            }
        )
        .is_err()
    );
    assert!(
        reply(
            &request,
            ReplySettings {
                lease_seconds: 0,
                ..settings()
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_ambiguous_malformed_and_unsupported_options() {
    for options in [
        &[][..],
        &[53, 1, 1][..],
        &[53, 1, 1, 53, 1, 1, 255][..],
        &[53, 1, 3, 255][..],
        &[53, 1, 1, 54, 4, 192, 168, 10, 1, 255][..],
        &[53, 1, 1, 52, 1, 1, 255][..],
        &[53, 1, 1, 82, 0, 255][..],
        &[53, 1, 1, 61, 1, 0, 255][..],
        &[53, 1, 1, 50, 4, 1, 2, 255][..],
        &[53, 1, 1, 255, 1][..],
        &[53, 1, 7, 255][..],
    ] {
        assert!(parse(&fixture(options)).is_err(), "{options:?}");
    }
}

#[test]
fn rejects_relays_renewals_overloaded_header_and_oversize() {
    let base = fixture(&[53, 1, 1, 255]);
    for index in [0, 1, 2, 3, 11, 12, 16, 20, 24, 44, 236] {
        let mut bad = base.clone();
        bad[index] ^= 1;
        assert!(parse(&bad).is_err(), "offset {index}");
    }
    let mut large = base.clone();
    large.resize(1501, 0);
    assert!(parse(&large).is_err());
    for len in 0..base.len() {
        assert!(parse(&base[..len]).is_err());
    }
}

#[test]
fn known_unknown_option_is_ignored_and_repeated_sensitive_options_rejected() {
    assert!(parse(&fixture(&[12, 3, b'f', b'o', b'o', 53, 1, 1, 255])).is_ok());
    assert!(
        parse(&fixture(&[
            53, 1, 1, 50, 4, 10, 0, 0, 1, 50, 4, 10, 0, 0, 1, 255
        ]))
        .is_err()
    );
}

#[test]
fn maximum_client_identifier_is_echoed_without_truncation() -> Result<(), Box<dyn std::error::Error>>
{
    let mut options = vec![53, 1, 1, 61, 255];
    options.extend_from_slice(&[42; 255]);
    options.push(255);
    let packet = fixture(&options);
    let request = parse(&packet)?;
    let encoded = reply(&request, settings())?;
    assert_eq!(encoded.len(), 513);
    assert_eq!(&encoded[255..257], &[61, 255]);
    assert_eq!(&encoded[257..512], &[42; 255]);
    assert_eq!(encoded[512], 255);
    Ok(())
}
