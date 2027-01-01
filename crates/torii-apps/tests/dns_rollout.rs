//! Offline DNS rollout and explicitly saved rollback intent.
use std::net::Ipv4Addr;
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::dns_adoption::{self, Fallback, Plan, Request};
use torii_apps::dns_rollout::{
    Decision, Desired, Observation, Ownership, PriorIntent, ProxyReadiness, decide,
};

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}
fn plan(network: &str) -> Result<Plan, String> {
    let app = apps::plan_install(
        &apps::load_catalog(None, None)?,
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture: Architecture::Aarch64,
            network: network.into(),
        },
    )?;
    dns_adoption::plan(
        &app,
        Request {
            adopt: true,
            gateway: ip(192, 168, 10, 1),
            lan_prefix: 24,
            pool_start: ip(192, 168, 10, 100),
            pool_end: ip(192, 168, 10, 200),
            primary: ip(192, 168, 10, 2),
            fallback: Fallback::FailClosed,
        },
    )
}
fn prior(plan: &Plan) -> Result<PriorIntent, &'static str> {
    PriorIntent::new(plan, vec![ip(192, 168, 10, 3), ip(1, 1, 1, 1)])
}
fn observation<'a>(plan: &'a Plan, dns: Option<&'a [Ipv4Addr]>) -> Observation<'a> {
    Observation {
        plan,
        revision: 3,
        advertised: dns,
        ownership: Ownership::Verified,
        proxy: ProxyReadiness::Ready,
    }
}

#[test]
fn adopt_then_withdraw_even_if_proxy_has_failed() -> Result<(), Box<dyn std::error::Error>> {
    let plan = plan("home-lan")?;
    let prior = prior(&plan)?;
    let proxy = plan.advertised_dns();
    assert_eq!(
        decide(
            &plan,
            &prior,
            Desired::Adopt,
            3,
            &observation(&plan, Some(prior.resolvers()))
        ),
        Decision::Transition {
            expected: prior.resolvers().to_vec(),
            desired: proxy.to_vec(),
            revision: 3
        }
    );
    let mut observation = observation(&plan, Some(&proxy));
    assert_eq!(
        decide(&plan, &prior, Desired::Adopt, 3, &observation),
        Decision::Unchanged
    );
    observation.proxy = ProxyReadiness::NotReady;
    assert_eq!(
        decide(&plan, &prior, Desired::Withdraw, 3, &observation),
        Decision::Transition {
            expected: proxy.to_vec(),
            desired: prior.resolvers().to_vec(),
            revision: 3
        }
    );
    assert_eq!(
        decide(&plan, &prior, Desired::Adopt, 3, &observation),
        Decision::Hold
    );
    Ok(())
}

#[test]
fn missing_conflicting_stale_or_unowned_evidence_always_holds()
-> Result<(), Box<dyn std::error::Error>> {
    let plan = plan("home-lan")?;
    let other = self::plan("guest-lan")?;
    let prior = prior(&plan)?;
    let mut observed = observation(&plan, Some(prior.resolvers()));
    let conflict = [ip(9, 9, 9, 9)];
    for desired in [Desired::Adopt, Desired::Withdraw] {
        assert_eq!(decide(&plan, &prior, desired, 0, &observed), Decision::Hold);
        assert_eq!(decide(&plan, &prior, desired, 4, &observed), Decision::Hold);
        assert_eq!(
            decide(&other, &prior, desired, 3, &observed),
            Decision::Hold
        );
        observed.ownership = Ownership::Unknown;
        assert_eq!(decide(&plan, &prior, desired, 3, &observed), Decision::Hold);
        observed.ownership = Ownership::Verified;
        observed.proxy = ProxyReadiness::Unknown;
        assert_eq!(decide(&plan, &prior, desired, 3, &observed), Decision::Hold);
        observed.proxy = ProxyReadiness::Ready;
        observed.advertised = None;
        assert_eq!(decide(&plan, &prior, desired, 3, &observed), Decision::Hold);
        observed.advertised = Some(&conflict);
        assert_eq!(decide(&plan, &prior, desired, 3, &observed), Decision::Hold);
        observed.advertised = Some(prior.resolvers());
    }
    let other_observation = observation(&other, Some(prior.resolvers()));
    assert_eq!(
        decide(&plan, &prior, Desired::Adopt, 3, &other_observation),
        Decision::Hold
    );
    Ok(())
}

#[test]
fn prior_intent_is_bounded_unambiguous_and_geometrically_valid() -> Result<(), String> {
    let plan = plan("home-lan")?;
    for invalid in [
        vec![],
        vec![ip(1, 1, 1, 1); 64],
        vec![ip(1, 1, 1, 1); 2],
        vec![ip(127, 0, 0, 1)],
        vec![ip(169, 254, 1, 1)],
        vec![ip(192, 168, 10, 0)],
        vec![ip(192, 168, 10, 255)],
        vec![ip(192, 168, 10, 100)],
        vec![ip(192, 168, 10, 1)],
    ] {
        assert!(PriorIntent::new(&plan, invalid).is_err());
    }
    assert!(PriorIntent::new(&plan, vec![ip(192, 168, 10, 1), ip(1, 1, 1, 1)]).is_ok());
    Ok(())
}

#[test]
fn rollback_rejects_reordered_or_partial_current_advertisement()
-> Result<(), Box<dyn std::error::Error>> {
    let plan = plan("home-lan")?;
    let prior = prior(&plan)?;
    let partial = [ip(192, 168, 10, 3)];
    let reordered = [ip(1, 1, 1, 1), ip(192, 168, 10, 3)];
    for current in [&partial[..], &reordered[..]] {
        assert_eq!(
            decide(
                &plan,
                &prior,
                Desired::Adopt,
                3,
                &observation(&plan, Some(current))
            ),
            Decision::Hold
        );
        assert_eq!(
            decide(
                &plan,
                &prior,
                Desired::Withdraw,
                3,
                &observation(&plan, Some(current))
            ),
            Decision::Hold
        );
    }
    assert_eq!(
        decide(
            &plan,
            &prior,
            Desired::Withdraw,
            3,
            &observation(&plan, Some(prior.resolvers()))
        ),
        Decision::Unchanged
    );
    Ok(())
}
