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
    render_rules(config, "")
}

fn render_rules(config: &Config, site_rules: &str) -> Result<String, AddrParseError> {
    let ip: Ipv4Addr = config.lan_address().parse()?;
    let prefix = config.lan_prefix();
    let network = Ipv4Addr::from(network_address(u32::from(ip), prefix));
    let lan = config.lan_interface();
    let wan = config.wan_interface();
    Ok(format!(
        "# Preview only: no changes have been applied.\n\
         # IPv4 forward and NAT only; local input and IPv6 are unmanaged.\n\
         # Fresh isolated table only; existing firewall rules may interact.\n\
         table ip torii_gateway {{\n\
         \x20   chain forward {{\n\
         \x20       type filter hook forward priority filter; policy drop;\n\
         {site_rules}\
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

/// Validate the complete proposed set of IPv4 site prefixes without changing the host.
///
/// Include every local and remote LAN prefix, not merely the selected peer.
/// An empty set is valid and does not authorize or enable any site links. Inputs
/// must be canonical network CIDRs with prefix lengths from 1 through 30. The
/// same inputs produce the same error regardless of their order. This check is
/// not a substitute for authenticating a peer or approving its route.
///
/// # Errors
/// Rejects malformed or noncanonical CIDRs and any identical or nested ranges.
pub fn validate_site_routes(routes: &[&str]) -> Result<(), String> {
    // Sort input first so malformed inputs have deterministic precedence.
    let mut inputs = routes.to_vec();
    inputs.sort_unstable();
    let mut prefixes = Vec::with_capacity(inputs.len());
    for input in inputs {
        let invalid = || format!("invalid site prefix: {input:?}");
        let (address, prefix) = input.split_once('/').ok_or_else(invalid)?;
        let address: Ipv4Addr = address.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        if !(1..=30).contains(&prefix)
            || network_address(u32::from(address), prefix) != u32::from(address)
            || input != format!("{address}/{prefix}")
        {
            return Err(invalid());
        }
        prefixes.push((u32::from(address), prefix));
    }
    prefixes.sort_unstable();
    for ((first, first_prefix), (second, second_prefix)) in
        prefixes.iter().zip(prefixes.iter().skip(1))
    {
        if network_address(*second, *first_prefix) == *first {
            return Err(format!(
                "overlapping site prefixes: {}/{first_prefix} and {}/{second_prefix}",
                Ipv4Addr::from(*first),
                Ipv4Addr::from(*second)
            ));
        }
    }
    Ok(())
}

/// Render an isolated IPv4 policy for an explicitly authorized site link.
///
/// This is an offline preview; the caller must independently verify Noren's
/// authenticated peer and route approval. `remote` is a canonical IPv4 CIDR.
/// The result admits only LAN-to-remote and remote-to-LAN traffic on `tunnel`,
/// and blocks forwarding that remote prefix over the WAN if the tunnel drops.
/// It neither installs routes nor protects the router's own traffic.
///
/// # Errors
/// Rejects invalid interfaces and CIDRs, noncanonical prefixes, overlaps with
/// the local LAN, or an invalid local address.
pub fn render_site_link(config: &Config, tunnel: &str, remote: &str) -> Result<String, String> {
    if tunnel.is_empty()
        || tunnel.len() > 15
        || tunnel == "."
        || tunnel == ".."
        || tunnel == config.lan_interface()
        || tunnel == config.wan_interface()
        || !tunnel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err("invalid site tunnel interface".into());
    }
    let local_address: Ipv4Addr = config
        .lan_address()
        .parse()
        .map_err(|_| "invalid LAN address")?;
    let local_prefix = config.lan_prefix();
    let local = Ipv4Addr::from(network_address(u32::from(local_address), local_prefix));
    let local_route = format!("{local}/{local_prefix}");
    validate_site_routes(&[&local_route, remote])?;
    // Validation ensures the CIDR is canonical and safe to embed in nft syntax.
    let (address, prefix) = remote.split_once('/').ok_or("invalid remote CIDR")?;
    let lan = config.lan_interface();
    let wan = config.wan_interface();
    let rules = format!(
        "        iifname \"{lan}\" oifname \"{wan}\" ip saddr {local}/{local_prefix} ip daddr {address}/{prefix} drop\n\
         \x20       iifname \"{lan}\" oifname \"{tunnel}\" ip saddr {local}/{local_prefix} ip daddr {address}/{prefix} ct state {{ new, established, related }} accept\n\
         \x20       iifname \"{tunnel}\" oifname \"{lan}\" ip saddr {address}/{prefix} ip daddr {local}/{local_prefix} ct state {{ new, established, related }} accept\n"
    );
    render_rules(config, &rules).map_err(|err| err.to_string())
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
    use super::{network_address, render, render_site_link, validate_site_routes};
    use crate::parse_config;

    const EXAMPLE: &str = include_str!("../assets/gateway.toml");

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
    fn approved_site_preview_is_scoped_and_prevents_wan_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(EXAMPLE)?;
        let base = render(&config)?;
        assert!(!base.contains("noren0"));
        let preview = render_site_link(&config, "noren0", "192.168.20.0/24")?;
        let drop = "iifname \"eth1\" oifname \"eth0\" ip saddr 192.168.10.0/24 ip daddr 192.168.20.0/24 drop";
        let wan = "iifname \"eth1\" oifname \"eth0\" ip saddr 192.168.10.0/24 ct state";
        assert!(
            preview.find(drop).expect("WAN fail-closed rule")
                < preview.find(wan).expect("WAN allow rule")
        );
        assert!(preview.contains(
            "iifname \"eth1\" oifname \"noren0\" ip saddr 192.168.10.0/24 ip daddr 192.168.20.0/24"
        ));
        assert!(preview.contains(
            "iifname \"noren0\" oifname \"eth1\" ip saddr 192.168.20.0/24 ip daddr 192.168.10.0/24"
        ));
        assert_eq!(
            preview,
            render_site_link(&config, "noren0", "192.168.20.0/24")?
        );
        Ok(())
    }

    #[test]
    fn rejects_overlapping_and_invalid_site_inputs() -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(EXAMPLE)?;
        for remote in [
            "192.168.10.0/24",
            "192.168.0.0/16",
            "192.168.10.0/25",
            "192.168.20.1/24",
            "0.0.0.0/0",
            "192.168.20.0/31",
            "192.168.20.0/24/4",
            "::/24",
        ] {
            assert!(
                render_site_link(&config, "noren0", remote).is_err(),
                "{remote}"
            );
        }
        for tunnel in [
            "",
            ".",
            "..",
            "eth0",
            "eth1",
            "bad\"name",
            "0123456789012345",
        ] {
            assert!(
                render_site_link(&config, tunnel, "192.168.20.0/24").is_err(),
                "{tunnel}"
            );
        }
        Ok(())
    }

    #[test]
    fn route_set_rejects_remote_overlap_and_is_order_independent() {
        let local = "10.1.0.0/16";
        let remote = "172.16.0.0/16";
        let nested = "172.16.128.0/17";
        let expected = validate_site_routes(&[local, remote, nested]).expect_err("remote overlap");
        assert_eq!(
            expected,
            validate_site_routes(&[nested, local, remote]).expect_err("overlap")
        );
        assert_eq!(
            expected,
            validate_site_routes(&[remote, nested, local]).expect_err("overlap")
        );
        assert!(validate_site_routes(&[local, remote, remote]).is_err());
        assert!(validate_site_routes(&[local, "172.16.0.0/17", "172.16.128.0/17"]).is_ok());
        assert!(validate_site_routes(&[local, "172.15.0.0/16", remote]).is_ok());
    }

    #[test]
    fn route_set_matches_interval_overlap_across_prefix_lengths() {
        use std::net::Ipv4Addr;

        for first_prefix in 1..=30 {
            for second_prefix in 1..=30 {
                for (first_ip, second_ip) in [
                    (0_u32, 0),
                    (0, u32::MAX),
                    (0xac10_0000, 0xac10_8000),
                    (0xffff_fffc, 0xffff_fff8),
                ] {
                    let first_start = network_address(first_ip, first_prefix);
                    let second_start = network_address(second_ip, second_prefix);
                    let first_end = first_start | (u32::MAX >> first_prefix);
                    let second_end = second_start | (u32::MAX >> second_prefix);
                    let overlaps = first_start <= second_end && second_start <= first_end;
                    let first = format!("{}/{first_prefix}", Ipv4Addr::from(first_start));
                    let second = format!("{}/{second_prefix}", Ipv4Addr::from(second_start));
                    assert_eq!(
                        validate_site_routes(&[&first, &second]).is_err(),
                        overlaps,
                        "{first} {second}"
                    );
                }
            }
        }
    }

    #[test]
    fn route_set_canonical_boundaries_and_errors_are_deterministic() {
        assert!(validate_site_routes(&[]).is_ok());
        assert!(validate_site_routes(&["0.0.0.0/1", "128.0.0.0/1"]).is_ok());
        assert!(validate_site_routes(&["255.255.255.252/30"]).is_ok());
        for invalid in [
            "0.0.0.0/0",
            "255.255.255.254/31",
            "1.2.3.4/32",
            "10.0.0.1/24",
            "10.0.0.0/024",
            "10.0.0.0/+24",
            "::/24",
            "",
            "10.0.0.0/24/1",
        ] {
            assert!(validate_site_routes(&[invalid]).is_err(), "{invalid}");
        }
        let first = validate_site_routes(&["z", "a"]).expect_err("invalid");
        assert_eq!(
            first,
            validate_site_routes(&["a", "z"]).expect_err("invalid")
        );
        assert!(first.contains('a'));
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
