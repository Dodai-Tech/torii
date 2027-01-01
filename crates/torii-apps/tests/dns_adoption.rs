//! Offline adoption intent and safety boundary tests.
use std::net::Ipv4Addr;
use torii_apps::apps::{self, Architecture, InstallPlan, InstallRequest};
use torii_apps::dns_adoption::{self, Fallback, Request};

fn app() -> Result<InstallPlan, String> {
    apps::plan_install(
        &apps::load_catalog(None, None)?,
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture: Architecture::Aarch64,
            network: "home-lan".into(),
        },
    )
}
fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}
fn request() -> Request {
    Request {
        adopt: true,
        gateway: ip(192, 168, 10, 1),
        lan_prefix: 24,
        pool_start: ip(192, 168, 10, 100),
        pool_end: ip(192, 168, 10, 200),
        primary: ip(192, 168, 10, 2),
        fallback: Fallback::Resolver(ip(1, 1, 1, 1)),
    }
}

#[test]
fn proxy_alone_is_advertised_and_choices_remain_explicit() -> Result<(), String> {
    let app = app()?;
    let plan = dns_adoption::plan(&app, request())?;
    assert_eq!(plan.advertised_dns(), [request().gateway]);
    assert_eq!(plan.request().fallback, request().fallback);
    assert_eq!(plan.app_id(), "adguard-home");
    assert_eq!(plan.network(), "home-lan");
    assert!(!plan.prerequisites().is_empty());
    let closed = dns_adoption::plan(
        &app,
        Request {
            fallback: Fallback::FailClosed,
            ..request()
        },
    )?;
    assert_eq!(closed.advertised_dns(), [request().gateway]);
    Ok(())
}

#[test]
fn adoption_cannot_be_inferred_from_installation() -> Result<(), String> {
    assert!(
        dns_adoption::plan(
            &app()?,
            Request {
                adopt: false,
                ..request()
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn rejects_unsafe_prefix_pool_and_primary_addresses() -> Result<(), String> {
    let app = app()?;
    for value in [
        Request {
            lan_prefix: 0,
            ..request()
        },
        Request {
            lan_prefix: 31,
            ..request()
        },
        Request {
            gateway: ip(192, 168, 10, 0),
            ..request()
        },
        Request {
            pool_start: ip(192, 168, 10, 201),
            ..request()
        },
        Request {
            pool_start: ip(192, 168, 10, 1),
            ..request()
        },
        Request {
            pool_end: ip(192, 168, 10, 255),
            ..request()
        },
        Request {
            primary: ip(192, 168, 10, 1),
            ..request()
        },
        Request {
            primary: ip(192, 168, 10, 100),
            ..request()
        },
        Request {
            primary: ip(192, 168, 10, 255),
            ..request()
        },
        Request {
            primary: ip(10, 0, 0, 2),
            ..request()
        },
    ] {
        assert!(dns_adoption::plan(&app, value).is_err(), "{value:?}");
    }
    Ok(())
}

#[test]
fn pool_must_not_span_special_use_addresses() -> Result<(), String> {
    let spanning = Request {
        gateway: ip(160, 1, 0, 1),
        lan_prefix: 4,
        pool_start: ip(169, 253, 255, 254),
        pool_end: ip(169, 255, 0, 1),
        primary: ip(160, 1, 0, 2),
        ..request()
    };
    assert!(dns_adoption::plan(&app()?, spanning).is_err());
    Ok(())
}

#[test]
fn fallback_cannot_loop_overlap_or_use_allocatable_lan_address() -> Result<(), String> {
    let app = app()?;
    for ip in [
        request().gateway,
        request().primary,
        ip(192, 168, 10, 150),
        ip(192, 168, 10, 255),
        ip(127, 0, 0, 1),
        ip(169, 254, 1, 2),
        ip(224, 0, 0, 1),
        Ipv4Addr::UNSPECIFIED,
    ] {
        assert!(
            dns_adoption::plan(
                &app,
                Request {
                    fallback: Fallback::Resolver(ip),
                    ..request()
                }
            )
            .is_err(),
            "{ip}"
        );
    }
    assert!(
        dns_adoption::plan(
            &app,
            Request {
                fallback: Fallback::Resolver(ip(192, 168, 10, 3)),
                ..request()
            }
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn catalog_dns_capability_alone_is_not_sufficient() -> Result<(), String> {
    let user = r#"[[apps]]
id = "partial-dns"
name = "Partial DNS"
architectures = ["aarch64"]
capabilities = ["dns"]
ports = [{ port = 53, protocol = "udp", purpose = "DNS" }]
"#;
    let cat = apps::load_catalog(Some(user), None)?;
    let partial = apps::plan_install(
        &cat,
        &InstallRequest {
            app_id: "partial-dns".into(),
            host: "host-1".into(),
            architecture: Architecture::Aarch64,
            network: "home-lan".into(),
        },
    )?;
    assert!(dns_adoption::plan(&partial, request()).is_err());
    Ok(())
}
