//! Cross-crate offline DNS rollout and DHCP option integration.
use std::net::Ipv4Addr;
use torii::dns_lease_preview::{Preview, preview};
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::dns_adoption::{self, Fallback, Plan, Request};
use torii_apps::dns_rollout::{Desired, Observation, Ownership, PriorIntent, ProxyReadiness};
use torii_dhcp::dhcp_wire::{NetworkOptions, ReplySettings, parse, reply_with_network};

const CONFIG: &str = r#"
[wan]
interface = "eth0"
address = "dhcp"
[lan]
interface = "eth1"
address = "192.168.10.1"
prefix = 24
[lan.dhcp]
pool_start = "192.168.10.100"
pool_end = "192.168.10.200"
dns = ["192.168.10.3", "1.1.1.1"]
capacity = 10
offer_seconds = 10
lease_seconds = 3600
[firewall]
wan_ingress = "deny"
"#;
fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}
fn plan() -> Plan {
    let app = apps::plan_install(
        &apps::load_catalog(None, None).expect("catalog"),
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture: Architecture::Aarch64,
            network: "home-lan".into(),
        },
    )
    .expect("install plan");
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
    .expect("adoption plan")
}
fn observed<'a>(plan: &'a Plan, dns: Option<&'a [Ipv4Addr]>) -> Observation<'a> {
    Observation {
        plan,
        revision: 3,
        advertised: dns,
        ownership: Ownership::Verified,
        proxy: ProxyReadiness::Ready,
    }
}
fn dns_option(options: &NetworkOptions) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[..4].copy_from_slice(&[1, 1, 6, 0]);
    packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(&[53, 1, 1, 255]);
    let reply = reply_with_network(
        &parse(&packet).expect("discover"),
        ReplySettings {
            address: ip(192, 168, 10, 100),
            server: ip(192, 168, 10, 1),
            lease_seconds: 3600,
        },
        options,
    )
    .expect("offer");
    let mut i = 240;
    while reply[i] != 255 {
        let code = reply[i];
        let len = usize::from(reply[i + 1]);
        if code == 6 {
            return reply[i + 2..i + 2 + len].to_vec();
        }
        i += len + 2;
    }
    panic!("missing DNS option")
}
#[test]
fn adopt_and_withdraw_preview_actual_wire_options() {
    let plan = plan();
    let prior = PriorIntent::new(&plan, vec![ip(192, 168, 10, 3), ip(1, 1, 1, 1)]).expect("prior");
    let input = observed(&plan, Some(prior.resolvers()));
    let Preview::Transition {
        expected,
        desired,
        revision,
    } = preview(
        Some(CONFIG),
        Some(CONFIG),
        &plan,
        &prior,
        Desired::Adopt,
        3,
        &input,
    )
    else {
        panic!("adoption held")
    };
    assert_eq!(revision, 3);
    assert_eq!(dns_option(&expected), [192, 168, 10, 3, 1, 1, 1, 1]);
    assert_eq!(dns_option(&desired), [192, 168, 10, 1]);
    let proxy_config = CONFIG.replace("\"192.168.10.3\", \"1.1.1.1\"", "\"192.168.10.1\"");
    let proxy = plan.advertised_dns();
    let mut input = observed(&plan, Some(&proxy));
    let Preview::Unchanged { options } = preview(
        Some(&proxy_config),
        Some(&proxy_config),
        &plan,
        &prior,
        Desired::Adopt,
        3,
        &input,
    ) else {
        panic!("expected unchanged")
    };
    assert_eq!(dns_option(&options), [192, 168, 10, 1]);
    input.proxy = ProxyReadiness::NotReady;
    let Preview::Transition {
        expected, desired, ..
    } = preview(
        Some(&proxy_config),
        Some(&proxy_config),
        &plan,
        &prior,
        Desired::Withdraw,
        3,
        &input,
    )
    else {
        panic!("withdrawal held")
    };
    assert_eq!(dns_option(&expected), [192, 168, 10, 1]);
    assert_eq!(dns_option(&desired), [192, 168, 10, 3, 1, 1, 1, 1]);
}
#[test]
fn stale_or_mismatched_config_scope_and_observations_hold() {
    let plan = plan();
    let prior = PriorIntent::new(&plan, vec![ip(192, 168, 10, 3), ip(1, 1, 1, 1)]).expect("prior");
    let mut input = observed(&plan, Some(prior.resolvers()));
    let changed = CONFIG.replace("eth0", "eth9");
    for (expected, current) in [
        (None, Some(CONFIG)),
        (Some(CONFIG), None),
        (Some(CONFIG), Some(changed.as_str())),
        (Some("invalid"), Some("invalid")),
    ] {
        assert_eq!(
            preview(expected, current, &plan, &prior, Desired::Adopt, 3, &input),
            Preview::Hold
        );
    }
    for changed in [
        CONFIG.replace("192.168.10.100", "192.168.10.101"),
        CONFIG.replace("192.168.10.1\"\nprefix", "192.168.10.2\"\nprefix"),
        CONFIG.replace("prefix = 24", "prefix = 25"),
    ] {
        assert_eq!(
            preview(
                Some(&changed),
                Some(&changed),
                &plan,
                &prior,
                Desired::Adopt,
                3,
                &input
            ),
            Preview::Hold
        );
    }
    assert_eq!(
        preview(
            Some(CONFIG),
            Some(CONFIG),
            &plan,
            &prior,
            Desired::Adopt,
            4,
            &input
        ),
        Preview::Hold
    );
    let oversized = "x".repeat(torii_config::MAX_CONFIG_BYTES + 1);
    assert_eq!(
        preview(
            Some(&oversized),
            Some(&oversized),
            &plan,
            &prior,
            Desired::Adopt,
            3,
            &input
        ),
        Preview::Hold
    );
    let absent = include_str!("../../../examples/gateway.toml");
    assert_eq!(
        preview(
            Some(absent),
            Some(absent),
            &plan,
            &prior,
            Desired::Adopt,
            3,
            &input
        ),
        Preview::Hold
    );
    input.proxy = ProxyReadiness::NotReady;
    assert_eq!(
        preview(
            Some(CONFIG),
            Some(CONFIG),
            &plan,
            &prior,
            Desired::Adopt,
            3,
            &input
        ),
        Preview::Hold
    );
    input.proxy = ProxyReadiness::Ready;
    input.ownership = Ownership::Unknown;
    assert_eq!(
        preview(
            Some(CONFIG),
            Some(CONFIG),
            &plan,
            &prior,
            Desired::Adopt,
            3,
            &input
        ),
        Preview::Hold
    );
    input.ownership = Ownership::Verified;
    let other = [ip(9, 9, 9, 9)];
    input.advertised = Some(&other);
    assert_eq!(
        preview(
            Some(CONFIG),
            Some(CONFIG),
            &plan,
            &prior,
            Desired::Adopt,
            3,
            &input
        ),
        Preview::Hold
    );
}
