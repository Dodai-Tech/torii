//! Fixed offline config generator for the disposable foreground DHCP lab.
use std::net::Ipv4Addr;
use torii::dns_lease_preview::{Preview, preview};
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::dns_adoption::{self, Fallback, Request};
use torii_apps::dns_rollout::{Desired, Observation, Ownership, PriorIntent, ProxyReadiness};
use torii_dhcp::dhcp_wire::NetworkOptions;

const BASE: &str = include_str!("../../../scripts/ci/fixtures/dhcp-lab.toml");
const PRIOR: &str = "dns = [\"192.168.10.53\", \"192.168.10.54\"]";
const PROXY: &str = "dns = [\"192.168.10.1\"]";

fn fixture(adopt: bool) -> Result<String, Box<dyn std::error::Error>> {
    let last = if adopt { 31 } else { 32 };
    let pool = Ipv4Addr::new(192, 168, 10, last);
    let app = apps::plan_install(
        &apps::load_catalog(None, None)?,
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture: Architecture::Aarch64,
            network: "home-lan".into(),
        },
    )?;
    let plan = dns_adoption::plan(
        &app,
        Request {
            adopt: true,
            gateway: Ipv4Addr::new(192, 168, 10, 1),
            lan_prefix: 24,
            pool_start: pool,
            pool_end: pool,
            primary: Ipv4Addr::new(192, 168, 10, 2),
            fallback: Fallback::FailClosed,
        },
    )?;
    let prior = PriorIntent::new(
        &plan,
        vec![
            Ipv4Addr::new(192, 168, 10, 53),
            Ipv4Addr::new(192, 168, 10, 54),
        ],
    )?;
    let fixed = BASE
        .replace(
            "pool_start = \"192.168.10.20\"",
            &format!("pool_start = \"{pool}\""),
        )
        .replace(
            "pool_end = \"192.168.10.30\"",
            &format!("pool_end = \"{pool}\""),
        )
        .replace("capacity = 11", "capacity = 1")
        .replace(
            "dns = [\"192.168.10.53\"]",
            if adopt { PRIOR } else { PROXY },
        );
    let advertised = if adopt {
        prior.resolvers().to_vec()
    } else {
        plan.advertised_dns().to_vec()
    };
    let observed = Observation {
        plan: &plan,
        revision: 1,
        advertised: Some(&advertised),
        ownership: Ownership::Verified,
        proxy: if adopt {
            ProxyReadiness::Ready
        } else {
            ProxyReadiness::NotReady
        },
    };
    let Preview::Transition { desired, .. } = preview(
        Some(&fixed),
        Some(&fixed),
        &plan,
        &prior,
        if adopt {
            Desired::Adopt
        } else {
            Desired::Withdraw
        },
        1,
        &observed,
    ) else {
        return Err("fixture preview did not transition".into());
    };
    let output = fixed.replace(
        if adopt { PRIOR } else { PROXY },
        if adopt { PROXY } else { PRIOR },
    );
    let config = torii_config::parse_config(&output)?;
    let dhcp = config.lan_dhcp().ok_or("missing DHCP fixture")?;
    if NetworkOptions::from_gateway(&config, &dhcp.dns)? != desired {
        return Err("generated config differs from preview".into());
    }
    Ok(output)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [mode] if mode == "--adopt" => print!("{}", fixture(true)?),
        [mode] if mode == "--withdraw" => print!("{}", fixture(false)?),
        _ => return Err("choose --adopt or --withdraw".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn generated_configs_match_offline_preview() {
        let adopt = super::fixture(true).expect("adopt");
        let withdraw = super::fixture(false).expect("withdraw");
        assert!(adopt.contains("pool_start = \"192.168.10.31\""));
        assert!(adopt.contains(super::PROXY));
        assert!(withdraw.contains("pool_start = \"192.168.10.32\""));
        assert!(withdraw.contains(super::PRIOR));
    }
}
