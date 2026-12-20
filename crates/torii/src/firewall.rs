//! Offline rendering of an IPv4 nftables gateway policy.

use std::net::{AddrParseError, Ipv4Addr};

use crate::Config;

/// Render a preview of a standalone, Torii-owned IPv4 nftables table.
///
/// This does not inspect or alter the host. The forward chain defaults to drop,
/// including traffic unrelated to the configured interfaces. LAN-to-WAN traffic
/// is allowed only from the LAN subnet; WAN-to-LAN traffic must be established
/// or related. Outbound traffic from that subnet is masqueraded. Local input,
/// IPv6, addressing and IP forwarding configuration are not managed.
///
/// The table is intended only for a fresh isolated ruleset. Existing base chains
/// and NAT rules can interact with it; this preview is not an update, rollback,
/// or coexistence strategy. Interface names come from a validated [`Config`],
/// whose parser restricts them to safe ASCII characters.
///
/// # Errors
/// Returns an error if a config's validated LAN address cannot be parsed. This
/// cannot occur through the current public config parser.
#[must_use = "a preview has no effect unless its result is inspected"]
pub fn render(config: &Config) -> Result<String, AddrParseError> {
    let raw = &config.0;
    let ip: Ipv4Addr = raw.lan.address.parse()?;
    let prefix = raw.lan.prefix;
    let network = Ipv4Addr::from(network_address(u32::from(ip), prefix));
    let lan = &raw.lan.interface;
    let wan = &raw.wan.interface;
    Ok(format!(
        "# Preview only: no changes have been applied.\n\
         # IPv4 forward and NAT only; local input and IPv6 are unmanaged.\n\
         # Fresh isolated table only; existing firewall rules may interact.\n\
         table ip torii_gateway {{\n\
         \x20   chain forward {{\n\
         \x20       type filter hook forward priority filter; policy drop;\n\
         \x20       iifname \"{lan}\" oifname \"{wan}\" ip saddr {network}/{prefix} ct state {{ new, established, related }} accept\n\
         \x20       iifname \"{wan}\" oifname \"{lan}\" ip daddr {network}/{prefix} ct state {{ established, related }} accept\n\
         \x20   }}\n\
         \x20   chain postrouting {{\n\
         \x20       type nat hook postrouting priority srcnat; policy accept;\n\
         \x20       oifname \"{wan}\" ip saddr {network}/{prefix} masquerade\n\
         \x20   }}\n\
         }}\n"
    ))
}

// The public parser validates prefix in 1..=30 before constructing Config.
fn network_address(ip: u32, prefix: u8) -> u32 {
    ip & (u32::MAX << (32 - prefix))
}

#[cfg(kani)]
mod proofs {
    use super::network_address;

    /// All 32-bit addresses with prefix lengths 1..=30: network bits are
    /// preserved, host bits cleared, and the address lies in its subnet.
    #[kani::proof]
    fn subnet_mask_invariants() {
        let ip: u32 = kani::any();
        let prefix: u8 = kani::any();
        kani::assume((1..=30).contains(&prefix));
        let network = network_address(ip, prefix);
        let host_mask = u32::MAX >> prefix;
        assert_eq!(network & host_mask, 0);
        assert_eq!(network | (ip & host_mask), ip);
        assert!(network <= ip);
        assert!(ip <= (network | host_mask));
    }

    /// Negative control: this deliberately false assertion must be detected.
    #[kani::proof]
    #[kani::should_panic]
    fn verifier_negative_control() {
        let input: u8 = kani::any();
        assert!(input < u8::MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::{network_address, render};
    use crate::parse_config;

    const EXAMPLE: &str = include_str!("../../../examples/gateway.toml");

    #[test]
    fn network_address_masks_all_supported_prefix_lengths() {
        for prefix in 1..=30 {
            for ip in [0_u32, 1, 0xc0a8_0a81, u32::MAX] {
                let expected = (ip >> (32 - prefix)) << (32 - prefix);
                assert_eq!(network_address(ip, prefix), expected);
            }
        }
    }

    #[test]
    fn renders_exact_example_policy() -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(EXAMPLE)?;
        let preview = render(&config)?;
        assert_eq!(
            preview,
            concat!(
                "# Preview only: no changes have been applied.\n",
                "# IPv4 forward and NAT only; local input and IPv6 are unmanaged.\n",
                "# Fresh isolated table only; existing firewall rules may interact.\n",
                "table ip torii_gateway {\n",
                "    chain forward {\n",
                "        type filter hook forward priority filter; policy drop;\n",
                "        iifname \"eth1\" oifname \"eth0\" ip saddr 192.168.10.0/24 ct state { new, established, related } accept\n",
                "        iifname \"eth0\" oifname \"eth1\" ip daddr 192.168.10.0/24 ct state { established, related } accept\n",
                "    }\n",
                "    chain postrouting {\n",
                "        type nat hook postrouting priority srcnat; policy accept;\n",
                "        oifname \"eth0\" ip saddr 192.168.10.0/24 masquerade\n",
                "    }\n",
                "}\n",
            )
        );
        assert_eq!(preview, render(&config)?);
        Ok(())
    }

    #[test]
    fn masks_non_octet_subnet_and_quotes_valid_interface_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let text = EXAMPLE
            .replace("eth0", "wan.2-0")
            .replace("eth1", "lan_1")
            .replace("192.168.10.1", "10.20.31.99")
            .replace("prefix = 24", "prefix = 20");
        let preview = render(&parse_config(&text)?)?;
        assert!(preview.contains("iifname \"lan_1\" oifname \"wan.2-0\" ip saddr 10.20.16.0/20"));
        assert!(preview.contains("iifname \"wan.2-0\" oifname \"lan_1\" ip daddr 10.20.16.0/20"));
        assert!(preview.contains("oifname \"wan.2-0\" ip saddr 10.20.16.0/20 masquerade"));
        Ok(())
    }

    #[test]
    fn rejects_injection_before_rendering() {
        let text = EXAMPLE.replace("eth1", "bad\\\"name");
        let error = parse_config(&text).expect_err("quotes are forbidden in interface names");
        assert!(error.contains("lan.interface"));
    }

    #[test]
    fn fails_closed_if_address_invariant_is_broken() -> Result<(), String> {
        let mut config = parse_config(EXAMPLE)?;
        config.0.lan.address = "invalid".to_owned();
        assert!(render(&config).is_err());
        Ok(())
    }

    #[test]
    fn masks_prefix_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        for (prefix, expected) in [(1, "128.0.0.0/1"), (30, "192.168.10.0/30")] {
            let text = EXAMPLE.replace("prefix = 24", &format!("prefix = {prefix}"));
            assert!(render(&parse_config(&text)?)?.contains(expected));
        }
        Ok(())
    }
}
