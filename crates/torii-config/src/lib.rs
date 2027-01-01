//! Validated gateway configuration and offline planning.

use std::net::Ipv4Addr;

/// LAN DHCP operator configuration and reservation identities.
pub mod lan_dhcp;

use schemars::JsonSchema;
use serde::Deserialize;

/// Maximum accepted configuration size, in bytes.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Desired gateway settings. Construct via [`parse_config`] to enforce invariants.
#[derive(Debug)]
pub struct Config(RawConfig, Option<lan_dhcp::LanDhcp>);

impl Config {
    /// Optional validated LAN DHCP settings; parsing does not start a service.
    #[must_use]
    pub fn lan_dhcp(&self) -> Option<&lan_dhcp::LanDhcp> {
        self.1.as_ref()
    }

    /// Validated WAN interface name.
    #[must_use]
    pub fn wan_interface(&self) -> &str {
        &self.0.wan.interface
    }
    /// Validated LAN interface name.
    #[must_use]
    pub fn lan_interface(&self) -> &str {
        &self.0.lan.interface
    }
    /// Validated LAN IPv4 host address, as specified in the configuration.
    #[must_use]
    pub fn lan_address(&self) -> &str {
        &self.0.lan.address
    }
    /// Validated LAN prefix length.
    #[must_use]
    pub fn lan_prefix(&self) -> u8 {
        self.0.lan.prefix
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    wan: Wan,
    lan: Lan,
    firewall: Firewall,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Wan {
    interface: String,
    /// Currently only DHCP is supported as desired WAN addressing.
    address: WanAddress,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum WanAddress {
    Dhcp,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Lan {
    interface: String,
    /// IPv4 address assigned to the gateway on the LAN.
    address: String,
    /// LAN network prefix length (1 through 30).
    prefix: u8,
    /// Explicit optional LAN DHCP settings; no listener starts automatically.
    dhcp: Option<lan_dhcp::RawLanDhcp>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Firewall {
    /// Must explicitly be `deny`.
    wan_ingress: Ingress,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Ingress {
    Deny,
}

/// Parse and validate a complete configuration without accessing the system.
///
/// # Errors
/// Returns a description of a malformed document or invalid field.
pub fn parse_config(text: &str) -> Result<Config, String> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(format!("configuration exceeds {MAX_CONFIG_BYTES} bytes"));
    }
    let config: RawConfig = toml::from_str(text).map_err(|error| error.to_string())?;
    for (field, name) in [
        ("wan.interface", &config.wan.interface),
        ("lan.interface", &config.lan.interface),
    ] {
        if name.is_empty()
            || name.len() > 15
            || name == "."
            || name == ".."
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err(format!(
                "{field}: expected 1–15 ASCII letters, digits, '.', '_' or '-'; not '.' or '..'"
            ));
        }
    }
    if config.wan.interface == config.lan.interface {
        return Err("lan.interface: must differ from wan.interface".into());
    }
    let ip: Ipv4Addr = config
        .lan
        .address
        .parse()
        .map_err(|_| "lan.address: expected an IPv4 address")?;
    if !(1..=30).contains(&config.lan.prefix) {
        return Err("lan.prefix: expected a value from 1 to 30".into());
    }
    if ip.octets()[0] == 0
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || ip.octets()[0] >= 240
    {
        return Err("lan.address: expected a usable unicast IPv4 address".into());
    }
    let host_mask = u32::MAX >> config.lan.prefix;
    let host = u32::from(ip) & host_mask;
    if host == 0 || host == host_mask {
        return Err("lan.address: must not be the network or broadcast address".into());
    }
    let dhcp = config
        .lan
        .dhcp
        .as_ref()
        .map(|settings| settings.validate(ip, config.lan.prefix))
        .transpose()?;
    Ok(Config(config, dhcp))
}

/// Produce a deterministic description of intent. This never applies changes.
#[must_use]
pub fn plan(config: &Config) -> String {
    let config = &config.0;
    let WanAddress::Dhcp = config.wan.address;
    let Ingress::Deny = config.firewall.wan_ingress;
    format!(
        "Torii offline plan (no changes applied)\nWAN: {} — IPv4 DHCP\nLAN: {} — {}/{}\nFirewall: deny unsolicited WAN ingress by default\n",
        config.wan.interface, config.lan.interface, config.lan.address, config.lan.prefix
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../assets/gateway.toml");

    #[test]
    fn gateway_accessors_match_validated_example() -> Result<(), String> {
        let config = parse_config(EXAMPLE)?;
        assert_eq!(config.wan_interface(), "eth0");
        assert_eq!(config.lan_interface(), "eth1");
        assert_eq!(config.lan_address(), "192.168.10.1");
        assert_eq!(config.lan_prefix(), 24);
        Ok(())
    }

    #[test]
    fn example_is_valid_and_plan_is_stable() -> Result<(), String> {
        let config = parse_config(EXAMPLE)?;
        assert_eq!(
            plan(&config),
            "Torii offline plan (no changes applied)\nWAN: eth0 — IPv4 DHCP\nLAN: eth1 — 192.168.10.1/24\nFirewall: deny unsolicited WAN ingress by default\n"
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_and_ambiguous_configs() {
        for (from, to, field) in [
            ("eth1", "eth0", "lan.interface"),
            ("eth1", "bad name", "lan.interface"),
            ("192.168.10.1", "192.168.10.0", "lan.address"),
            ("192.168.10.1", "192.168.10.255", "lan.address"),
            ("192.168.10.1", "127.0.0.1", "lan.address"),
            ("192.168.10.1", "0.0.0.1", "lan.address"),
            ("192.168.10.1", "not-ip", "lan.address"),
            ("prefix = 24", "prefix = 31", "lan.prefix"),
            ("prefix = 24", "prefix = 0", "lan.prefix"),
            (
                "wan_ingress = \"deny\"",
                "wan_ingress = \"allow\"",
                "wan_ingress",
            ),
            (
                "wan_ingress = \"deny\"",
                "wan_ingress = \"deny\"\ntypo = 1",
                "typo",
            ),
            ("wan_ingress = \"deny\"", "", "wan_ingress"),
        ] {
            let error = parse_config(&EXAMPLE.replace(from, to)).expect_err(field);
            assert!(error.contains(field), "{field}: {error}");
        }
        assert!(parse_config(&"x".repeat(MAX_CONFIG_BYTES + 1)).is_err());
    }

    #[test]
    fn schema_is_current() -> Result<(), Box<dyn std::error::Error>> {
        let schema = schemars::schema_for!(RawConfig);
        let text = format!("{}\n", serde_json::to_string_pretty(&schema)?);
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/gateway.schema.json");
        if std::env::var_os("UPDATE_SCHEMA").is_some() {
            std::fs::write(path, &text)?;
        }
        assert_eq!(
            std::fs::read_to_string(path)?,
            text,
            "run UPDATE_SCHEMA=1 cargo test schema_is_current"
        );
        Ok(())
    }
}
