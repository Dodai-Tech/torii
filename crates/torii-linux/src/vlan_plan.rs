//! Offline IPv4 VLAN zone planning. No interfaces or policy are applied.

use std::collections::BTreeSet;

use crate::firewall::validate_site_routes;

/// Intended purpose of a VLAN zone. Neither variant grants forwarding access.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ZoneKind {
    /// A trusted LAN segment, still isolated from other zones by default.
    Trusted,
    /// A guest segment, still isolated from other zones by default.
    Guest,
}

/// An operator-supplied VLAN zone. Interface names and CIDR are validated by [`plan`].
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Zone {
    /// Unique logical zone name (ASCII letters, digits, underscore or hyphen).
    pub name: String,
    /// Reference to a supplied parent interface name.
    pub parent: String,
    /// Unique intended VLAN interface name, distinct from all parent interfaces.
    pub interface: String,
    /// Globally unique 802.1Q VLAN ID, in 1 through 4094.
    pub vid: u16,
    /// Canonical IPv4 network CIDR with prefix length 1 through 30.
    pub subnet: String,
    /// Zone purpose, not an authorization grant.
    pub kind: ZoneKind,
}

/// A validated, deterministic offline intent. It is not an applied firewall.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    zones: Vec<Zone>,
}

impl Plan {
    /// Zones sorted by name and then the remaining fields.
    #[must_use]
    pub fn zones(&self) -> &[Zone] {
        &self.zones
    }

    /// The plan never grants inter-zone forwarding, including to guest zones.
    #[must_use]
    pub const fn inter_zone_default(&self) -> InterZoneDefault {
        InterZoneDefault::Deny
    }
}

/// Intended default for traffic between any two zones.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterZoneDefault {
    /// No inter-zone forwarding is authorized by this plan.
    Deny,
}

fn interface_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn zone_name_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

/// Validate a complete set of VLAN zones and other already-planned IPv4 subnets.
///
/// `parents` is an explicit inventory of known parent names, not an operating
/// system query. Include every other locally used or planned IPv4 subnet in
/// `other_subnets`; omission can hide a collision. Zone names, VIDs and VLAN
/// interface names are globally unique. Canonical subnets must not duplicate
/// or nest one another, including the other subnets. Input order does not affect
/// successful output or errors. At most 256 of each input are accepted.
///
/// This is intent only: it does not create VLANs, configure addressing, enforce
/// isolation, cover IPv6 or guard layer-2 traffic bypassing the router.
///
/// # Errors
/// Rejects invalid names, unknown parents, conflicting identities or ranges,
/// invalid VLAN IDs, malformed/noncanonical/overlapping CIDRs or oversized input.
pub fn plan(parents: &[&str], zones: &[Zone], other_subnets: &[&str]) -> Result<Plan, String> {
    if parents.len() > 256 || zones.len() > 256 || other_subnets.len() > 256 {
        return Err("at most 256 parents, zones and other subnets are permitted".into());
    }
    let mut sorted_parents = parents.to_vec();
    sorted_parents.sort_unstable();
    let mut parent_set = BTreeSet::new();
    for parent in sorted_parents {
        if !interface_valid(parent) {
            return Err(format!("invalid parent interface: {parent:?}"));
        }
        if !parent_set.insert(parent) {
            return Err(format!("duplicate parent interface: {parent:?}"));
        }
    }
    let mut zones = zones.to_vec();
    zones.sort();
    let mut names = BTreeSet::new();
    let mut interfaces = BTreeSet::new();
    let mut vids = BTreeSet::new();
    for zone in &zones {
        if !zone_name_valid(&zone.name) {
            return Err(format!("invalid zone name: {:?}", zone.name));
        }
        if !names.insert(&zone.name) {
            return Err(format!("duplicate zone name: {:?}", zone.name));
        }
        if !parent_set.contains(zone.parent.as_str()) {
            return Err(format!("unknown parent interface: {:?}", zone.parent));
        }
        if !interface_valid(&zone.interface) || parent_set.contains(zone.interface.as_str()) {
            return Err(format!("invalid VLAN interface: {:?}", zone.interface));
        }
        if !interfaces.insert(&zone.interface) {
            return Err(format!("duplicate VLAN interface: {:?}", zone.interface));
        }
        if !(1..=4094).contains(&zone.vid) {
            return Err(format!("invalid VLAN ID: {}", zone.vid));
        }
        if !vids.insert(zone.vid) {
            return Err(format!("duplicate VLAN ID: {}", zone.vid));
        }
    }
    let mut prefixes = Vec::with_capacity(zones.len() + other_subnets.len());
    prefixes.extend(zones.iter().map(|zone| zone.subnet.as_str()));
    prefixes.extend_from_slice(other_subnets);
    validate_site_routes(&prefixes)?;
    Ok(Plan { zones })
}

#[cfg(test)]
mod tests {
    use super::{InterZoneDefault, Zone, ZoneKind, plan};

    fn zone(
        name: &str,
        parent: &str,
        interface: &str,
        vid: u16,
        subnet: &str,
        kind: ZoneKind,
    ) -> Zone {
        Zone {
            name: name.into(),
            parent: parent.into(),
            interface: interface.into(),
            vid,
            subnet: subnet.into(),
            kind,
        }
    }

    fn zones() -> Vec<Zone> {
        vec![
            zone(
                "trusted",
                "eth0",
                "eth0.10",
                10,
                "192.168.10.0/24",
                ZoneKind::Trusted,
            ),
            zone(
                "guest",
                "eth0",
                "eth0.20",
                20,
                "192.168.20.0/24",
                ZoneKind::Guest,
            ),
        ]
    }

    #[test]
    fn deterministic_and_default_deny() -> Result<(), String> {
        let first = zones();
        let mut reversed = first.clone();
        reversed.reverse();
        let a = plan(&["eth0", "eth1"], &first, &["192.168.1.0/24"])?;
        let b = plan(&["eth1", "eth0"], &reversed, &["192.168.1.0/24"])?;
        assert_eq!(a, b);
        assert_eq!(a.inter_zone_default(), InterZoneDefault::Deny);
        assert_eq!(a.zones()[0].name, "guest");
        assert_eq!(plan(&[], &[], &[])?.zones(), &[]);
        Ok(())
    }

    #[test]
    fn rejects_bad_interfaces_vids_and_names() {
        let base = zones();
        for (field, value) in [
            ("parent", "absent"),
            ("parent", "../bad"),
            ("interface", "eth0"),
            ("interface", "bad\"iface"),
            ("interface", "eth0.10"),
            ("name", "trusted"),
            ("name", "bad name"),
        ] {
            let mut input = base.clone();
            match field {
                "parent" => input[1].parent = value.into(),
                "interface" => input[1].interface = value.into(),
                _ => input[1].name = value.into(),
            }
            assert!(plan(&["eth0"], &input, &[]).is_err(), "{field} {value}");
        }
        for vid in [0, 10, 4095, u16::MAX] {
            let mut input = base.clone();
            input[1].vid = vid;
            assert!(plan(&["eth0"], &input, &[]).is_err(), "{vid}");
        }
        assert!(plan(&["eth0", "eth0"], &base, &[]).is_err());
        assert!(plan(&["bad/name"], &[], &[]).is_err());
    }

    #[test]
    fn rejects_all_overlaps_and_noncanonical_subnets() {
        for subnet in [
            "192.168.10.0/24",
            "192.168.10.128/25",
            "192.168.10.1/24",
            "192.168.10.0/024",
            "::/64",
            "0.0.0.0/0",
        ] {
            let mut input = zones();
            input[1].subnet = subnet.into();
            assert!(plan(&["eth0"], &input, &[]).is_err(), "{subnet}");
        }
        assert!(plan(&["eth0"], &zones(), &["192.168.0.0/16"]).is_err());
        assert!(
            plan(
                &["eth0"],
                &zones(),
                &["192.168.30.0/24", "192.168.30.128/25"]
            )
            .is_err()
        );
        assert!(plan(&["eth0"], &zones(), &["192.168.30.0/24"]).is_ok());
    }

    #[test]
    fn error_precedence_is_independent_of_input_order_and_input_is_bounded() {
        let mut input = zones();
        input[0].vid = 0;
        input[1].vid = 4095;
        let a = plan(&["eth0"], &input, &[]).expect_err("invalid");
        input.reverse();
        assert_eq!(a, plan(&["eth0"], &input, &[]).expect_err("invalid"));
        assert!(plan(&vec!["eth0"; 257], &[], &[]).is_err());
        assert!(plan(&[], &[], &vec!["192.168.1.0/24"; 257]).is_err());
        assert!(plan(&[], &vec![zones()[0].clone(); 257], &[]).is_err());
    }
}
