//! Opt-in offline preview of a narrowly scoped IPv4 router INPUT policy.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::Config;

/// One TCP management endpoint allowed from a canonical IPv4 LAN prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagementAccess<'a> {
    /// A canonical network CIDR wholly contained in the configured LAN.
    pub source: &'a str,
    /// TCP destination port on the configured LAN gateway address.
    pub port: u16,
}

/// Explicit INPUT allowances. An empty management list allows no management.
#[derive(Clone, Copy, Debug, Default)]
pub struct InputPolicy<'a> {
    /// LAN-only TCP management allowances; capped at 256 entries.
    pub management: &'a [ManagementAccess<'a>],
    /// Allow direct DHCP client broadcasts and renewals to a LAN DHCP server.
    pub lan_dhcp_server: bool,
    /// Allow DHCP server replies to a client on the WAN interface.
    pub wan_dhcp_client: bool,
}

/// Render a separate, default-drop IPv4 router-local INPUT table, offline only.
///
/// This does not apply or replace the normal forwarding preview. Loopback and
/// replies to locally initiated tracked flows are allowed. Management is only
/// accepted on the LAN interface to the configured gateway address, from an
/// explicitly allowed source prefix and TCP destination port. The policy does
/// not cover IPv6, authenticate clients, flush old conntrack entries, or protect
/// against other nftables chains. DHCP allowances must be enabled separately.
///
/// # Errors
/// Rejects invalid, noncanonical or non-LAN management prefixes, port zero,
/// duplicate management entries, an oversized list, or an invalid LAN address.
#[must_use = "a preview has no effect unless its result is inspected"]
pub fn render(config: &Config, policy: &InputPolicy<'_>) -> Result<String, String> {
    if policy.management.len() > 256 {
        return Err("at most 256 management entries are permitted".into());
    }
    let gateway: Ipv4Addr = config
        .lan_address()
        .parse()
        .map_err(|_| "invalid LAN address")?;
    let lan_prefix = config.lan_prefix();
    let lan_mask = u32::MAX << (32 - lan_prefix);
    let lan_network = u32::from(gateway) & lan_mask;
    let mut access = Vec::with_capacity(policy.management.len());
    for entry in policy.management {
        let (address, prefix) = entry.source.split_once('/').ok_or("invalid source CIDR")?;
        let address: Ipv4Addr = address.parse().map_err(|_| "invalid source address")?;
        let prefix: u8 = prefix.parse().map_err(|_| "invalid source prefix")?;
        if !(lan_prefix..=32).contains(&prefix) || entry.port == 0 {
            return Err("source must be inside LAN and port must be nonzero".into());
        }
        let mask = u32::MAX << (32 - prefix);
        let ip = u32::from(address);
        if ip & mask != ip
            || ip & lan_mask != lan_network
            || entry.source != format!("{address}/{prefix}")
        {
            return Err("source must be a canonical LAN CIDR".into());
        }
        access.push((ip, prefix, entry.port));
    }
    access.sort_unstable();
    if access.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("duplicate management entry".into());
    }
    let lan = config.lan_interface();
    let wan = config.wan_interface();
    let mut result = String::from(
        "# Preview only: no changes have been applied.\n\
         # IPv4 INPUT only; IPv6 and forwarding are unmanaged.\n\
         # Fresh isolated table only; existing firewall rules may interact.\n\
         table ip torii_input {\n\
         \x20   chain input {\n\
         \x20       type filter hook input priority filter; policy drop;\n\
         \x20       ct state invalid drop\n\
         \x20       iifname \"lo\" accept\n\
         \x20       ct direction reply ct state { established, related } accept\n",
    );
    if policy.lan_dhcp_server {
        writeln!(result, "        iifname \"{lan}\" ip daddr {{ 255.255.255.255, {gateway} }} udp sport 68 udp dport 67 accept").map_err(|_| "render failed")?;
    }
    if policy.wan_dhcp_client {
        writeln!(
            result,
            "        iifname \"{wan}\" udp sport 67 udp dport 68 accept"
        )
        .map_err(|_| "render failed")?;
    }
    for (ip, prefix, port) in access {
        writeln!(result, "        iifname \"{lan}\" ip saddr {}/{prefix} ip daddr {gateway} tcp dport {port} ct state {{ new, established }} accept", Ipv4Addr::from(ip)).map_err(|_| "render failed")?;
    }
    result.push_str("    }\n}\n");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{InputPolicy, ManagementAccess, render};
    use crate::{firewall, parse_config};
    const EXAMPLE: &str = include_str!("../assets/gateway.toml");

    #[test]
    fn default_is_drop_and_existing_forward_preview_is_unchanged()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(EXAMPLE)?;
        let before = firewall::render(&config)?;
        let output = render(&config, &InputPolicy::default())?;
        assert!(output.contains("type filter hook input priority filter; policy drop;"));
        assert!(output.contains("ct direction reply ct state { established, related } accept"));
        assert!(!output.contains("udp sport 68"));
        assert!(!output.contains("udp sport 67"));
        assert!(!output.contains("tcp dport"));
        assert_eq!(firewall::render(&config)?, before);
        assert!(!before.contains("hook input"));
        Ok(())
    }

    #[test]
    fn renders_explicit_scoped_rules_and_dhcp() -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(EXAMPLE)?;
        let management = [
            ManagementAccess {
                source: "192.168.10.8/32",
                port: 443,
            },
            ManagementAccess {
                source: "192.168.10.0/25",
                port: 22,
            },
        ];
        let output = render(
            &config,
            &InputPolicy {
                management: &management,
                lan_dhcp_server: true,
                wan_dhcp_client: true,
            },
        )?;
        assert!(output.contains("iifname \"eth1\" ip saddr 192.168.10.8/32 ip daddr 192.168.10.1 tcp dport 443 ct state { new, established } accept"));
        assert!(output.contains(
            "iifname \"eth1\" ip saddr 192.168.10.0/25 ip daddr 192.168.10.1 tcp dport 22"
        ));
        assert!(output.contains("iifname \"eth1\" ip daddr { 255.255.255.255, 192.168.10.1 } udp sport 68 udp dport 67 accept"));
        assert!(output.contains("iifname \"eth0\" udp sport 67 udp dport 68 accept"));
        let reverse = [management[1], management[0]];
        assert_eq!(
            output,
            render(
                &config,
                &InputPolicy {
                    management: &reverse,
                    lan_dhcp_server: true,
                    wan_dhcp_client: true
                }
            )?
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_and_out_of_scope_sources() -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(EXAMPLE)?;
        for source in [
            "0.0.0.0/0",
            "192.168.0.0/16",
            "192.168.11.0/24",
            "192.168.10.1/24",
            "192.168.10.0/024",
            "192.168.10.0/33",
            "::/32",
            "192.168.10.0/24/1",
            "192.168.10.0\n/24",
        ] {
            assert!(
                render(
                    &config,
                    &InputPolicy {
                        management: &[ManagementAccess { source, port: 22 }],
                        ..InputPolicy::default()
                    }
                )
                .is_err(),
                "{source}"
            );
        }
        assert!(
            render(
                &config,
                &InputPolicy {
                    management: &[ManagementAccess {
                        source: "192.168.10.2/32",
                        port: 0
                    }],
                    ..InputPolicy::default()
                }
            )
            .is_err()
        );
        let entry = ManagementAccess {
            source: "192.168.10.2/32",
            port: 22,
        };
        assert!(
            render(
                &config,
                &InputPolicy {
                    management: &[entry, entry],
                    ..InputPolicy::default()
                }
            )
            .is_err()
        );
        assert!(
            render(
                &config,
                &InputPolicy {
                    management: &[entry; 257],
                    ..InputPolicy::default()
                }
            )
            .is_err()
        );
        Ok(())
    }
}
