//! Offline first-install composition of explicitly scoped firewall previews.

use std::fmt::Write as _;

use crate::{Config, firewall, input_policy, ipv6_policy};

// The only table families and names managed by first-install and replacement.
pub(crate) const OWNED_TABLES: [(&str, &str); 3] = [
    ("ip", "torii_gateway"),
    ("ip", "torii_input"),
    ("ip6", "torii_ipv6_block"),
];

/// Which IPv4 forwarding policy to include.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Forwarding {
    /// Existing standalone LAN-to-WAN/NAT policy.
    Standalone,
    /// Site Mesh is not yet composable with this planner.
    SiteMesh,
    /// VLAN forwarding is not yet composable with this planner.
    Vlan,
}

/// An explicit IPv6 choice. No IPv6 connectivity policy is supported here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv6 {
    /// Block IPv6 INPUT and FORWARD, disrupting IPv6 control traffic.
    Block,
    /// Leave IPv6 unmanaged; rejected because it is not fail-closed.
    Unmanaged,
}

/// Explicit first-install choices; none start services or change the host.
#[derive(Clone, Copy, Debug)]
pub struct Options<'a> {
    /// Select exactly one forwarding model.
    pub forwarding: Forwarding,
    /// Select the IPv6 policy explicitly.
    pub ipv6: Ipv6,
    /// Explicit, validated management and DHCP input allowances.
    pub input: input_policy::InputPolicy<'a>,
}

/// A single nftables batch preview, valid only for a fresh isolated ruleset.
#[derive(Debug, Eq, PartialEq)]
pub struct Bundle {
    batch: String,
}

impl Bundle {
    /// The complete text to submit in one batch; generating it changes nothing.
    #[must_use]
    pub fn batch(&self) -> &str {
        &self.batch
    }
}

/// Plan a first install of three Torii-owned tables in one nftables batch.
///
/// The batch contains exclusive `create table` commands before table contents,
/// so an existing owned table is intended to reject the whole transaction,
/// rather than append rules or delete someone else's state. nftables support
/// and atomic behavior for this specific batch are not yet tested on Linux.
/// The caller must establish a fresh isolated ruleset and send the entire text
/// as one transaction, not apply individual lines or run it on a production host.
/// Other base chains, tables, NAT and conntrack can affect behavior even though
/// this planner does not reference or delete them. No update, rollback, health
/// check, service management, routing, or operator authorization is provided.
/// IPv6 OUTPUT and layer-2 traffic remain unmanaged.
///
/// # Errors
/// Rejects unsupported mixed forwarding modes, unmanaged IPv6, invalid INPUT
/// settings, a disabled WAN DHCP allowance, or a LAN DHCP allowance that does
/// not match whether a LAN DHCP configuration was explicitly supplied.
#[must_use = "a preview has no effect unless its result is inspected"]
pub fn plan(config: &Config, options: &Options<'_>) -> Result<Bundle, String> {
    if options.forwarding != Forwarding::Standalone {
        return Err("only standalone forwarding can be bundled".into());
    }
    if options.ipv6 != Ipv6::Block {
        return Err("an explicit IPv6 block is required".into());
    }
    // The gateway's only supported WAN address mode is DHCP. Do not silently
    // render a self-inconsistent plan that prevents DHCP replies.
    if !options.input.wan_dhcp_client {
        return Err("WAN DHCP input allowance is required by gateway config".into());
    }
    if options.input.lan_dhcp_server != config.lan_dhcp().is_some() {
        return Err("LAN DHCP allowance must match explicit LAN DHCP config".into());
    }
    let input = input_policy::render(config, &options.input)?;
    let forward = firewall::render(config).map_err(|error| error.to_string())?;
    let ipv6 = ipv6_policy::render_block();
    let mut batch = String::from(
        "# First-install preview only; send as one transaction in a fresh isolated ruleset.\n\
         # Existing base chains and conntrack may still alter behavior.\n",
    );
    for (family, name) in OWNED_TABLES {
        writeln!(batch, "create table {family} {name}").map_err(|_| "render failed")?;
    }
    batch.push_str(&forward);
    batch.push_str(&input);
    batch.push_str(ipv6);

    Ok(Bundle { batch })
}

#[cfg(test)]
mod tests {
    use super::{Forwarding, Ipv6, Options, plan};
    use crate::{input_policy::InputPolicy, parse_config};

    const GATEWAY: &str = include_str!("../assets/gateway.toml");
    const DHCP: &str = include_str!("../../../scripts/ci/fixtures/dhcp-lab.toml");

    fn options() -> Options<'static> {
        Options {
            forwarding: Forwarding::Standalone,
            ipv6: Ipv6::Block,
            input: InputPolicy {
                wan_dhcp_client: true,
                ..InputPolicy::default()
            },
        }
    }

    #[test]
    fn batch_contains_only_owned_tables_in_one_deterministic_preview()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(GATEWAY)?;
        let output = plan(&config, &options())?;
        let batch = output.batch();
        for declaration in [
            "create table ip torii_gateway\n",
            "create table ip torii_input\n",
            "create table ip6 torii_ipv6_block\n",
            "table ip torii_gateway {\n",
            "table ip torii_input {\n",
            "table ip6 torii_ipv6_block {\n",
        ] {
            assert_eq!(batch.matches(declaration).count(), 1, "{declaration}");
        }
        assert!(!batch.contains("flush ruleset"));
        assert!(!batch.contains("delete table"));
        assert!(batch.contains("udp sport 67 udp dport 68 accept"));
        assert_eq!(output, plan(&config, &options())?);
        Ok(())
    }

    #[test]
    fn rejects_inconsistent_choices_before_returning_any_batch()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(GATEWAY)?;
        let mut opts = options();
        opts.forwarding = Forwarding::SiteMesh;
        assert!(plan(&config, &opts).is_err());
        opts.forwarding = Forwarding::Vlan;
        assert!(plan(&config, &opts).is_err());
        opts.forwarding = Forwarding::Standalone;
        opts.ipv6 = Ipv6::Unmanaged;
        assert!(plan(&config, &opts).is_err());
        opts.ipv6 = Ipv6::Block;
        opts.input.wan_dhcp_client = false;
        assert!(plan(&config, &opts).is_err());
        opts.input.wan_dhcp_client = true;
        opts.input.lan_dhcp_server = true;
        assert!(plan(&config, &opts).is_err());
        let configured = parse_config(DHCP)?;
        opts.input.lan_dhcp_server = false;
        assert!(plan(&configured, &opts).is_err());
        opts.input.lan_dhcp_server = true;
        assert!(
            plan(&configured, &opts)?
                .batch()
                .contains("udp sport 68 udp dport 67 accept")
        );
        Ok(())
    }

    #[test]
    fn invalid_management_is_rejected_by_existing_input_validator()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::input_policy::ManagementAccess;
        let config = parse_config(GATEWAY)?;
        let bad = [ManagementAccess {
            source: "0.0.0.0/0",
            port: 443,
        }];
        let mut opts = options();
        opts.input.management = &bad;
        assert!(plan(&config, &opts).is_err());
        Ok(())
    }
}
