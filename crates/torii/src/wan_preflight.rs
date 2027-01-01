//! WAN deployment requirements that the current preflight cannot establish.

use std::fmt::Write as _;
use torii::inventory::Interface;

// A point-in-time interface observation, not an ownership or authorization claim.
#[derive(Debug)]
enum InterfaceObservation<'a> {
    InventoryUnavailable,
    Missing,
    Ambiguous,
    InvalidIndex,
    Present(&'a Interface, u32),
}

fn observe<'a>(inventory: Option<&'a [Interface]>, name: &str) -> InterfaceObservation<'a> {
    let Some(interfaces) = inventory else {
        return InterfaceObservation::InventoryUnavailable;
    };
    let mut matches = interfaces.iter().filter(|interface| interface.name == name);
    let Some(interface) = matches.next() else {
        return InterfaceObservation::Missing;
    };
    if matches.next().is_some() {
        return InterfaceObservation::Ambiguous;
    }
    match interface.index.filter(|index| *index > 0) {
        Some(index) => InterfaceObservation::Present(interface, index),
        None => InterfaceObservation::InvalidIndex,
    }
}

// These are requirements, not probes or flags a caller can set to obtain readiness.
// A positive interface observation never changes any of them.
#[derive(Debug)]
enum Unverified {
    Ownership,
    Routing,
    Dns,
    Supervision,
    Clock,
    Bootstrap,
}

impl Unverified {
    fn instruction(&self) -> &'static str {
        match self {
            Self::Ownership => {
                "WAN ownership: identify and exclude competing interface/address managers; establish exclusive, fenced writers and owned-resource withdrawal"
            }
            Self::Routing => {
                "WAN routing: select an exclusively owned route table and verify policy rules, priorities, connected/default routes and coexistence before any apply"
            }
            Self::Dns => {
                "WAN DNS: select an explicit resolver handoff and fallback or fail-closed policy; ensure withdrawal cannot overwrite another manager's settings"
            }
            Self::Supervision => {
                "WAN supervision: authenticate and supervise one producer, bound record delivery and detect loss, stalls and missed polls; withdraw owned state on uncertainty"
            }
            Self::Clock => {
                "WAN clock: establish suspend-aware shared deadlines, conservative lease expiry and reboot handling; process-local elapsed time alone is insufficient"
            }
            Self::Bootstrap => {
                "WAN bootstrap: verify pre-address broadcast transmission prerequisites without assuming a route or changing host networking"
            }
        }
    }
}

pub(super) fn append(out: &mut String, inventory: Option<&[Interface]>, name: &str) {
    match observe(inventory, name) {
        InterfaceObservation::InventoryUnavailable => {
            out.push_str("BLOCKER WAN interface inventory unavailable; presence unknown\n")
        }
        InterfaceObservation::Missing => out.push_str("BLOCKER WAN interface not observed\n"),
        InterfaceObservation::Ambiguous => {
            out.push_str("BLOCKER WAN interface inventory ambiguous; repeated name\n")
        }
        InterfaceObservation::InvalidIndex => {
            out.push_str("BLOCKER WAN interface observed without a valid index\n")
        }
        InterfaceObservation::Present(interface, index) => {
            let _ = writeln!(
                out,
                "OBSERVED WAN interface {} index={index} (non-atomic inventory; ownership unverified)",
                interface.display_name()
            );
        }
    }
    for requirement in [
        Unverified::Ownership,
        Unverified::Routing,
        Unverified::Dns,
        Unverified::Supervision,
        Unverified::Clock,
        Unverified::Bootstrap,
    ] {
        let _ = writeln!(out, "BLOCKER {} (unverified)", requirement.instruction());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn interface(index: Option<u32>) -> Interface {
        Interface {
            name: OsString::from("wan0"),
            index,
            mtu: None,
            state: None,
            address: None,
        }
    }

    #[test]
    fn typed_observations_do_not_imply_ownership() {
        assert!(matches!(
            observe(None, "wan0"),
            InterfaceObservation::InventoryUnavailable
        ));
        assert!(matches!(
            observe(Some(&[]), "wan0"),
            InterfaceObservation::Missing
        ));
        assert!(matches!(
            observe(Some(&[interface(None)]), "wan0"),
            InterfaceObservation::InvalidIndex
        ));
        assert!(matches!(
            observe(Some(&[interface(Some(0))]), "wan0"),
            InterfaceObservation::InvalidIndex
        ));
        assert!(matches!(
            observe(Some(&[interface(Some(2)), interface(Some(3))]), "wan0"),
            InterfaceObservation::Ambiguous
        ));
        assert!(matches!(
            observe(Some(&[interface(Some(2))]), "wan0"),
            InterfaceObservation::Present(_, 2)
        ));
    }

    #[test]
    fn all_wan_requirements_remain_blockers_even_when_interface_observed() {
        for inventory in [None, Some(&[][..]), Some(&[interface(Some(2))][..])] {
            let mut out = String::new();
            append(&mut out, inventory, "wan0");
            for label in [
                "ownership",
                "routing",
                "DNS",
                "supervision",
                "clock",
                "bootstrap",
            ] {
                assert!(
                    out.contains(&format!("BLOCKER WAN {label}:")),
                    "missing {label}: {out}"
                );
            }
            assert_eq!(out.matches("(unverified)").count(), 6);
        }
    }
}
