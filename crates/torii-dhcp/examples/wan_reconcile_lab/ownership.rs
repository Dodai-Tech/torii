//! Fixed-namespace ownership evidence exercise, not a host adapter.
use serde_json::Value;
use std::{io, net::Ipv4Addr};
use torii_dhcp::wan_ownership::{
    self, Address, Claim, DefaultRoute, Observation, Observed, Quiescence, Rejection, Scope, State,
};

const OWNER: u64 = 9;
const FOREIGN: u64 = 8;
const ADDRESS: Address = Address {
    ip: Ipv4Addr::new(198, 18, 0, 20),
    prefix: 24,
};
const ROUTE: DefaultRoute = DefaultRoute {
    gateway: Ipv4Addr::new(198, 18, 0, 1),
};
const LEASE: State = State {
    address: Some(ADDRESS),
    route: Some(ROUTE),
};

// Deliberately recognize only the fixed fixture state. These reads cannot establish
// owner, quiescence, atomicity or all kernel attributes. An unfamiliar result fails.
fn slots(addresses: &str, routes: &str) -> io::Result<(bool, bool)> {
    let bad = || io::Error::other("unexpected fixed fixture observation");
    let addresses: Value = serde_json::from_str(addresses).map_err(|_| bad())?;
    let links = addresses.as_array().ok_or_else(bad)?;
    let infos = match links.as_slice() {
        // iproute2 may omit the link entirely in an IPv4-only address dump.
        [] => &[][..],
        [link] if link["ifname"] == "eth0" => {
            link["addr_info"].as_array().ok_or_else(bad)?.as_slice()
        }
        _ => return Err(bad()),
    };
    let address = match infos {
        [] => false,
        [entry]
            if entry["family"] == "inet"
                && entry["local"] == "198.18.0.20"
                && entry["prefixlen"] == 24
                && entry["scope"] == "global"
                && (entry["noprefixroute"] == true
                    || entry["flags"]
                        .as_array()
                        .is_some_and(|flags| flags.len() == 1 && flags[0] == "noprefixroute")) =>
        {
            true
        }
        _ => return Err(bad()),
    };
    let routes: Value = serde_json::from_str(routes).map_err(|_| bad())?;
    let entries = routes.as_array().ok_or_else(bad)?;
    let ours: Vec<_> = entries
        .iter()
        .filter(|v| v["table"] == 100 || v["table"] == "100")
        .collect();
    let route = match ours.as_slice() {
        [] => false,
        [entry]
            if entry["dst"] == "default"
                && entry["gateway"] == "198.18.0.1"
                && entry["dev"] == "eth0"
                && entry["flags"]
                    .as_array()
                    .is_some_and(|flags| flags.len() == 1 && flags[0] == "onlink")
                && entry.get("metric").is_none()
                && entry.get("multipath").is_none() =>
        {
            true
        }
        _ => return Err(bad()),
    };
    Ok((address, route))
}

fn snapshot() -> io::Result<(String, String)> {
    Ok((
        crate::linux::ip(&["-j", "-4", "address", "show", "dev", "eth0"])?,
        crate::linux::ip(&["-j", "-4", "route", "show", "table", "all"])?,
    ))
}
fn observe(
    scope: Scope,
    token: u64,
    raw: &(String, String),
    address_owner: u64,
    route_owner: u64,
) -> io::Result<Observation> {
    if nix::net::if_::if_nametoindex("eth0").map_err(io::Error::other)? != scope.interface_index {
        return Err(io::Error::other("fixture interface index changed"));
    }
    let (address, route) = slots(&raw.0, &raw.1).inspect_err(|_| {
        // These are fixed synthetic addresses in a disposable namespace.
        eprintln!(
            "ownership fixture observation rejected: address={:.1024}; routes={:.2048}",
            raw.0, raw.1
        );
    })?;
    Ok(Observation {
        scope,
        token,
        quiescence: Quiescence::Established,
        address: if address {
            Observed::One {
                value: ADDRESS,
                owner: address_owner,
            }
        } else {
            Observed::Empty
        },
        route: if route {
            Observed::One {
                value: ROUTE,
                owner: route_owner,
            }
        } else {
            Observed::Empty
        },
    })
}
fn claim(scope: Scope, state: State) -> Claim {
    Claim {
        scope,
        owner: OWNER,
        state,
    }
}
fn same(before: &(String, String)) -> io::Result<()> {
    if &snapshot()? != before {
        return Err(io::Error::other("rejected plan changed fixture state"));
    }
    Ok(())
}

pub(super) fn exercise(index: u32) -> io::Result<()> {
    let scope = Scope {
        interface_index: index,
        route_table: 100,
        epoch: 1,
    };
    let empty = State::default();
    let start = snapshot()?;
    let obs = observe(scope, 1, &start, OWNER, OWNER)?;
    if wan_ownership::plan(scope, 1, claim(scope, empty), obs, LEASE).is_err() {
        return Err(io::Error::other("empty transition rejected"));
    }
    // Foreign resources are created by the fixture setup, never by the planner.
    crate::linux::ip(&[
        "-4",
        "address",
        "add",
        crate::linux::ADDRESS,
        "dev",
        "eth0",
        "noprefixroute",
    ])?;
    crate::linux::ip(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        crate::linux::ROUTER,
        "dev",
        "eth0",
        "table",
        "100",
        "onlink",
    ])?;
    let foreign = snapshot()?;
    for (a, r) in [(FOREIGN, OWNER), (OWNER, FOREIGN)] {
        let obs = observe(scope, 2, &foreign, a, r)?;
        if matches!(obs.address, Observed::Empty) || matches!(obs.route, Observed::Empty) {
            return Err(io::Error::other("foreign fixture resources not observed"));
        }
        if wan_ownership::plan(scope, 2, claim(scope, LEASE), obs, empty)
            != Err(Rejection::Conflict)
        {
            return Err(io::Error::other("unowned collision accepted"));
        }
        same(&foreign)?;
    }
    println!("wan_ownership_matching_unowned_rejected=passed");
    // This fixture, and only this fixture, created these resources and removes them.
    crate::linux::ip(&[
        "-4",
        "route",
        "del",
        "default",
        "via",
        crate::linux::ROUTER,
        "dev",
        "eth0",
        "table",
        "100",
    ])?;
    crate::linux::ip(&["-4", "address", "del", crate::linux::ADDRESS, "dev", "eth0"])?;
    let fresh = snapshot()?;
    let obs = observe(scope, 3, &fresh, OWNER, OWNER)?;
    if wan_ownership::plan(scope, 3, claim(scope, empty), obs, LEASE).is_err() {
        return Err(io::Error::other("fresh empty state rejected"));
    }
    // Explicit fixed commands demonstrate the transition, not a general executor.
    crate::linux::ip(&[
        "-4",
        "address",
        "add",
        crate::linux::ADDRESS,
        "dev",
        "eth0",
        "noprefixroute",
    ])?;
    crate::linux::ip(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        crate::linux::ROUTER,
        "dev",
        "eth0",
        "table",
        "100",
        "onlink",
    ])?;
    let owned = snapshot()?;
    let obs = observe(scope, 4, &owned, OWNER, OWNER)?;
    if wan_ownership::plan(scope, 4, claim(scope, LEASE), obs, empty).is_err() {
        return Err(io::Error::other("owned withdrawal rejected"));
    }
    if wan_ownership::plan(scope, 3, claim(scope, LEASE), obs, empty) != Err(Rejection::Stale) {
        return Err(io::Error::other("stale observation accepted"));
    }
    crate::linux::ip(&[
        "-4",
        "route",
        "del",
        "default",
        "via",
        crate::linux::ROUTER,
        "dev",
        "eth0",
        "table",
        "100",
    ])?;
    crate::linux::ip(&["-4", "address", "del", crate::linux::ADDRESS, "dev", "eth0"])?;
    let final_obs = observe(scope, 5, &snapshot()?, OWNER, OWNER)?;
    if wan_ownership::plan(scope, 5, claim(scope, empty), final_obs, empty).is_err() {
        return Err(io::Error::other("withdrawal state mismatch"));
    }
    crate::linux::state(false)?;
    println!("wan_ownership_scoped_transitions=passed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::slots;
    #[test]
    fn adapter_rejects_unexpected_or_multiple_slots() {
        let empty = r#"[{"ifname":"eth0","addr_info":[]}]"#;
        assert_eq!(slots(empty, "[]").ok(), Some((false, false)));
        assert_eq!(slots("[]", "[]").ok(), Some((false, false)));
        let address = r#"[{"ifname":"eth0","addr_info":[{"family":"inet","local":"198.18.0.20","prefixlen":24,"scope":"global","flags":["noprefixroute"]}]}]"#;
        let route = r#"[{"dst":"default","gateway":"198.18.0.1","dev":"eth0","table":100,"flags":["onlink"]}]"#;
        assert_eq!(slots(address, route).ok(), Some((true, true)));
        let address_bool =
            address.replace(r#""flags":["noprefixroute"]"#, r#""noprefixroute":true"#);
        assert_eq!(slots(&address_bool, route).ok(), Some((true, true)));
        let duplicate = format!(
            "[{},{}]",
            &route[1..route.len() - 1],
            &route[1..route.len() - 1]
        );
        assert!(slots(address, &duplicate).is_err());
        assert!(slots(address, &route.replace("\"onlink\"", "\"other\"")).is_err());
        assert!(slots(&address.replace("198.18.0.20", "198.18.0.21"), route).is_err());
        assert!(slots(empty, "not-json").is_err());
    }
}
