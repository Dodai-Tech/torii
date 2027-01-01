//! Opt-in offline preview of a deliberately disruptive IPv6 deny policy.

/// Render a standalone nftables preview that drops IPv6 INPUT and FORWARD.
///
/// This does not inspect or change the host, or affect the IPv4 renderer. All
/// IPv6 packets reaching these hooks are dropped, including existing flows,
/// loopback INPUT and essential ICMPv6. OUTPUT and layer-2 bridging are not
/// filtered; IPv6 remains unmanaged unless this policy is actually installed.
/// This fixed preview is for fresh, isolated rulesets only. It is not a safe
/// production apply, a complete IPv6 firewall, or an IPv6 connectivity policy.
#[must_use = "a preview has no effect unless its result is inspected"]
pub const fn render_block() -> &'static str {
    "# Preview only: no changes have been applied.\n\
     # All IPv6 INPUT and FORWARD dropped, including essential ICMPv6.\n\
     # OUTPUT, layer-2 bridging and other firewall interactions are unmanaged.\n\
     table ip6 torii_ipv6_block {\n\
     \x20   chain input {\n\
     \x20       type filter hook input priority filter; policy drop;\n\
     \x20   }\n\
     \x20   chain forward {\n\
     \x20       type filter hook forward priority filter; policy drop;\n\
     \x20   }\n\
     }\n"
}

#[cfg(test)]
mod tests {
    use super::render_block;
    use crate::{firewall, parse_config};

    #[test]
    fn block_preview_has_only_two_default_drop_base_chains() {
        let rules = render_block();
        assert_eq!(
            rules,
            concat!(
                "# Preview only: no changes have been applied.\n",
                "# All IPv6 INPUT and FORWARD dropped, including essential ICMPv6.\n",
                "# OUTPUT, layer-2 bridging and other firewall interactions are unmanaged.\n",
                "table ip6 torii_ipv6_block {\n",
                "    chain input {\n",
                "        type filter hook input priority filter; policy drop;\n",
                "    }\n",
                "    chain forward {\n",
                "        type filter hook forward priority filter; policy drop;\n",
                "    }\n",
                "}\n",
            )
        );
    }

    #[test]
    fn selecting_ipv6_block_does_not_change_default_ipv4_preview()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = parse_config(include_str!("../assets/gateway.toml"))?;
        let before = firewall::render(&config)?;
        let preview = render_block();
        assert!(preview.contains("table ip6 "));
        assert_eq!(firewall::render(&config)?, before);
        assert!(before.contains("IPv6 are unmanaged"));
        Ok(())
    }
}
