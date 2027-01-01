//! Operator configuration is validated offline; no socket is opened.
use torii_dhcp::configured;

const BASE: &str = include_str!("../../torii-config/assets/gateway.toml");
const DHCP: &str = r#"
[lan.dhcp]
pool_start = "192.168.10.2"
pool_end = "192.168.10.9"
dns = ["192.168.10.1", "192.168.10.53"]
capacity = 8
offer_seconds = 10
lease_seconds = 3600

[[lan.dhcp.reservations]]
address = "192.168.10.3"
mac = "02:00:00:00:00:01"

[[lan.dhcp.reservations]]
address = "192.168.10.4"
client_id = "01:02:03"
"#;
fn config_with(dhcp: &str) -> String {
    format!("{BASE}\n{dhcp}")
}
fn packet(mac: u8, id: Option<&[u8]>) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[..4].copy_from_slice(&[1, 1, 6, 0]);
    packet[10] = 128;
    packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(&[53, 1, 1]);
    if let Some(id) = id {
        packet.extend_from_slice(&[61, u8::try_from(id.len()).expect("small ID")]);
        packet.extend_from_slice(id);
    }
    packet.push(255);
    packet
}

#[test]
fn absent_section_does_not_start_or_construct_sessions() -> Result<(), Box<dyn std::error::Error>> {
    let config = torii_config::parse_config(BASE)?;
    assert!(config.lan_dhcp().is_none());
    assert!(configured::sessions(&config)?.is_none());
    Ok(())
}

#[test]
fn toml_values_reach_wire_and_reserved_owners() -> Result<(), Box<dyn std::error::Error>> {
    let config = torii_config::parse_config(&config_with(DHCP))?;
    let mut sessions = configured::sessions(&config)?.ok_or("missing sessions")?;
    let dynamic = sessions.handle(&packet(9, None), 0)?.ok_or("dynamic")?;
    assert_eq!(&dynamic[16..20], &[192, 168, 10, 2]);
    let mac = sessions.handle(&packet(1, None), 0)?.ok_or("MAC")?;
    assert_eq!(&mac[16..20], &[192, 168, 10, 3]);
    let id = sessions
        .handle(&packet(1, Some(&[1, 2, 3])), 0)?
        .ok_or("ID")?;
    assert_eq!(&id[16..20], &[192, 168, 10, 4]);
    assert!(
        mac.windows(10)
            .any(|s| s == [6, 8, 192, 168, 10, 1, 192, 168, 10, 53])
    );
    let mut request = packet(1, None);
    request[242] = 3;
    request.pop();
    request.extend_from_slice(&[50, 4, 192, 168, 10, 3, 54, 4, 192, 168, 10, 1, 255]);
    let ack = sessions.handle(&request, 1)?.ok_or("ACK")?;
    assert_eq!(&ack[16..20], &[192, 168, 10, 3]);
    assert!(
        ack.windows(10)
            .any(|s| s == [6, 8, 192, 168, 10, 1, 192, 168, 10, 53])
    );
    Ok(())
}

#[test]
fn invalid_operator_settings_are_rejected_at_config_load() {
    for (from, to) in [
        (
            "pool_start = \"192.168.10.2\"",
            "pool_start = \"192.168.11.2\"",
        ),
        (
            "pool_end = \"192.168.10.9\"",
            "pool_end = \"192.168.10.255\"",
        ),
        (
            "pool_start = \"192.168.10.2\"",
            "pool_start = \"192.168.10.10\"",
        ),
        ("dns = [\"192.168.10.1\", \"192.168.10.53\"]", "dns = []"),
        ("192.168.10.53", "192.168.10.2"),
        ("192.168.10.53", "192.168.10.1"),
        ("192.168.10.53", "192.168.10.255"),
        ("192.168.10.53", "127.0.0.1"),
        ("capacity = 8", "capacity = 4097"),
        ("offer_seconds = 10", "offer_seconds = 0"),
        ("lease_seconds = 3600", "lease_seconds = 0"),
        ("02:00:00:00:00:01", "02:00:00:00:00"),
        ("02:00:00:00:00:01", "zz:00:00:00:00:01"),
        ("client_id = \"01:02:03\"", "client_id = \"01\""),
        ("client_id = \"01:02:03\"", "mac = \"02:00:00:00:00:01\""),
        ("192.168.10.4", "192.168.10.3"),
        ("192.168.10.4", "192.168.10.1"),
        ("192.168.10.4", "192.168.10.20"),
    ] {
        let text = config_with(&DHCP.replace(from, to));
        assert!(
            torii_config::parse_config(&text).is_err(),
            "accepted mutation {from} -> {to}"
        );
    }
    let mixed = DHCP.replace(
        "client_id = \"01:02:03\"",
        "client_id = \"01:02:03\"\nmac = \"02:00:00:00:00:02\"",
    );
    assert!(torii_config::parse_config(&config_with(&mixed)).is_err());
}

#[test]
fn maximum_client_id_and_gateway_inside_pool_are_supported()
-> Result<(), Box<dyn std::error::Error>> {
    let id = vec![0x42; 255];
    let id_hex = id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    let text = DHCP
        .replace(
            "pool_start = \"192.168.10.2\"",
            "pool_start = \"192.168.10.1\"",
        )
        .replace(
            "client_id = \"01:02:03\"",
            &format!("client_id = \"{id_hex}\""),
        );
    let config = torii_config::parse_config(&config_with(&text))?;
    let mut session = configured::sessions(&config)?.ok_or("missing sessions")?;
    let offer = session.handle(&packet(9, Some(&id)), 0)?.ok_or("offer")?;
    assert_eq!(&offer[16..20], &[192, 168, 10, 4]);
    Ok(())
}

#[test]
fn hosted_foreground_fixture_config_constructs_the_expected_offer()
-> Result<(), Box<dyn std::error::Error>> {
    let config =
        torii_config::parse_config(include_str!("../../../scripts/ci/fixtures/dhcp-lab.toml"))?;
    let mut sessions = configured::sessions(&config)?.ok_or("missing sessions")?;
    let offer = sessions
        .handle(&packet(9, None), 0)?
        .ok_or("missing offer")?;
    assert_eq!(&offer[16..20], &[192, 168, 10, 20]);
    assert!(offer.windows(6).any(|s| s == [6, 4, 192, 168, 10, 53]));
    Ok(())
}
