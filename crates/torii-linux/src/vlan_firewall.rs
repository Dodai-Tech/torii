//! Opt-in offline IPv4 forwarding preview for a validated VLAN plan.

use std::fmt::Write as _;

use crate::vlan_plan::Plan;

/// Transport protocol for a directional inter-zone service permission.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Protocol {
    /// TCP service at the destination port.
    Tcp,
    /// UDP service at the destination port.
    Udp,
}

impl Protocol {
    const fn nft_name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// One directional grant to a destination service across two different zones.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Permission<'a> {
    /// Name of the source zone in the validated plan.
    pub source: &'a str,
    /// Name of the distinct destination zone in the validated plan.
    pub destination: &'a str,
    /// TCP or UDP transport protocol.
    pub protocol: Protocol,
    /// Nonzero destination service port.
    pub port: u16,
}

/// Render a standalone, default-drop IPv4 VLAN forwarding table, without applying it.
///
/// Only explicitly granted directional TCP/UDP services between known VLAN
/// zones are admitted; reverse packets are admitted only for tracked replies.
/// Ingress source and egress destination are checked against the corresponding
/// zone's subnet before any grant. Packets to other interfaces, including WAN,
/// are dropped. No NAT, IPv6, local INPUT, interface setup or IP forwarding is
/// configured. This is a separate base chain intended for a fresh isolated
/// ruleset: other base chains may still drop accepted packets, and other NAT
/// or conntrack state may alter behavior. It is not a coexistence or rollback
/// strategy, an identity check, or protection from layer-2 switching.
///
/// # Errors
/// Rejects more than 256 grants, zero ports, unknown or identical zone names,
/// and exact duplicate grants. Error precedence is deterministic.
#[must_use = "a preview has no effect unless its result is inspected"]
pub fn render(plan: &Plan, permissions: &[Permission<'_>]) -> Result<String, String> {
    if permissions.len() > 256 {
        return Err("at most 256 VLAN permissions are permitted".into());
    }
    let mut permissions = permissions.to_vec();
    permissions.sort_unstable();
    if permissions.windows(2).any(|p| p[0] == p[1]) {
        return Err("duplicate VLAN permission".into());
    }
    for permission in &permissions {
        if permission.port == 0 {
            return Err("VLAN permission port must be nonzero".into());
        }
        if permission.source == permission.destination {
            return Err("VLAN permission must cross distinct zones".into());
        }
        if !plan.zones().iter().any(|z| z.name == permission.source)
            || !plan
                .zones()
                .iter()
                .any(|z| z.name == permission.destination)
        {
            return Err("VLAN permission references an unknown zone".into());
        }
    }
    let mut output = String::from(
        "# Preview only: no changes have been applied.\n\
         # IPv4 forward only; no WAN forwarding, NAT, INPUT or IPv6.\n\
         # Fresh isolated table only; other chains and conntrack can interact.\n\
         table ip torii_vlan {\n\
         \x20   chain forward {\n\
         \x20       type filter hook forward priority filter; policy drop;\n\
         \x20       ct state invalid drop\n",
    );
    for zone in plan.zones() {
        writeln!(
            output,
            "        iifname \"{}\" ip saddr != {} drop",
            zone.interface, zone.subnet
        )
        .map_err(|_| "render failed")?;
        writeln!(
            output,
            "        oifname \"{}\" ip daddr != {} drop",
            zone.interface, zone.subnet
        )
        .map_err(|_| "render failed")?;
    }
    for permission in &permissions {
        // Both references were validated above; retain a fallible lookup rather
        // than relying on indexing or panicking if the implementation changes.
        let source = plan
            .zones()
            .iter()
            .find(|z| z.name == permission.source)
            .ok_or("unknown source zone")?;
        let destination = plan
            .zones()
            .iter()
            .find(|z| z.name == permission.destination)
            .ok_or("unknown destination zone")?;
        let proto = permission.protocol.nft_name();
        let port = permission.port;
        writeln!(output, "        iifname \"{}\" oifname \"{}\" ip saddr {} ip daddr {} {proto} dport {port} ct direction original ct state {{ new, established }} accept", source.interface, destination.interface, source.subnet, destination.subnet)
            .map_err(|_| "render failed")?;
        writeln!(output, "        iifname \"{}\" oifname \"{}\" ip saddr {} ip daddr {} {proto} sport {port} ct direction reply ct state established accept", destination.interface, source.interface, destination.subnet, source.subnet)
            .map_err(|_| "render failed")?;
    }
    output.push_str("    }\n}\n");
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{Permission, Protocol, render};
    use crate::vlan_plan::{Zone, ZoneKind, plan};

    fn zones() -> Vec<Zone> {
        [
            ("guest", "eth0.20", 20, "192.168.20.0/24", ZoneKind::Guest),
            (
                "trusted",
                "eth0.10",
                10,
                "192.168.10.0/24",
                ZoneKind::Trusted,
            ),
        ]
        .into_iter()
        .map(|(name, interface, vid, subnet, kind)| Zone {
            name: name.into(),
            parent: "eth0".into(),
            interface: interface.into(),
            vid,
            subnet: subnet.into(),
            kind,
        })
        .collect()
    }

    fn grant<'a>(
        source: &'a str,
        destination: &'a str,
        protocol: Protocol,
        port: u16,
    ) -> Permission<'a> {
        Permission {
            source,
            destination,
            protocol,
            port,
        }
    }

    #[test]
    fn default_is_drop_and_both_zone_anti_spoof_checks_precede_grants() -> Result<(), String> {
        let p = plan(&["eth0"], &zones(), &[])?;
        let preview = render(&p, &[])?;
        assert!(preview.contains("policy drop;"));
        for (interface, subnet) in [
            ("eth0.20", "192.168.20.0/24"),
            ("eth0.10", "192.168.10.0/24"),
        ] {
            assert!(preview.contains(&format!(
                "iifname \"{interface}\" ip saddr != {subnet} drop"
            )));
            assert!(preview.contains(&format!(
                "oifname \"{interface}\" ip daddr != {subnet} drop"
            )));
        }
        assert!(!preview.contains(" accept\n"));
        assert!(!preview.contains("masquerade"));
        Ok(())
    }

    #[test]
    fn grants_are_directional_service_scoped_and_allow_only_tracked_replies() -> Result<(), String>
    {
        let p = plan(&["eth0"], &zones(), &[])?;
        let preview = render(&p, &[grant("trusted", "guest", Protocol::Tcp, 443)])?;
        assert!(preview.contains("iifname \"eth0.10\" oifname \"eth0.20\" ip saddr 192.168.10.0/24 ip daddr 192.168.20.0/24 tcp dport 443 ct direction original ct state { new, established } accept"));
        assert!(preview.contains("iifname \"eth0.20\" oifname \"eth0.10\" ip saddr 192.168.20.0/24 ip daddr 192.168.10.0/24 tcp sport 443 ct direction reply ct state established accept"));
        assert_eq!(preview.matches(" accept\n").count(), 2);
        assert!(
            preview.find("ip saddr !=").ok_or("missing anti-spoof")?
                < preview.find("tcp dport").ok_or("missing grant")?
        );
        Ok(())
    }

    #[test]
    fn rejects_unknown_same_zone_duplicate_zero_port_and_unbounded_grants() -> Result<(), String> {
        let p = plan(&["eth0"], &zones(), &[])?;
        let good = grant("trusted", "guest", Protocol::Udp, 53);
        for invalid in [
            grant("wan", "guest", Protocol::Tcp, 80),
            grant("guest", "wan", Protocol::Tcp, 80),
            grant("guest", "guest", Protocol::Tcp, 80),
            grant("guest", "trusted", Protocol::Tcp, 0),
        ] {
            assert!(render(&p, &[invalid]).is_err());
        }
        assert!(render(&p, &[good, good]).is_err());
        assert!(render(&p, &vec![good; 257]).is_err());
        Ok(())
    }

    #[test]
    fn output_and_errors_are_deterministic_for_permutations() -> Result<(), String> {
        let p = plan(&["eth0"], &zones(), &[])?;
        let mut grants = vec![
            grant("trusted", "guest", Protocol::Tcp, 443),
            grant("guest", "trusted", Protocol::Udp, 53),
        ];
        let expected = render(&p, &grants)?;
        grants.reverse();
        assert_eq!(render(&p, &grants)?, expected);
        grants.push(grant("unknown", "guest", Protocol::Tcp, 80));
        grants.push(grant("guest", "trusted", Protocol::Tcp, 0));
        let error = render(&p, &grants).expect_err("invalid permissions");
        grants.reverse();
        assert_eq!(render(&p, &grants).expect_err("invalid permissions"), error);
        Ok(())
    }
}
