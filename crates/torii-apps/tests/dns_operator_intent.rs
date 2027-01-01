//! Standalone TOML intent is distinct from app installation and live adoption.
use std::net::Ipv4Addr;
use torii_apps::apps::{self, Architecture, InstallPlan, InstallRequest};
use torii_apps::dns_adoption::Fallback;
use torii_apps::dns_operator_intent::{self, Approval};

const INTENT: &str = r#"
[adoption]
adopt = true
app_id = "adguard-home"
network = "home-lan"
gateway = "192.168.10.1"
lan_prefix = 24
pool_start = "192.168.10.100"
pool_end = "192.168.10.200"
primary = "192.168.10.2"
fallback = { mode = "resolver", address = "192.168.10.3" }
"#;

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

#[test]
fn absent_section_never_adopts_even_with_separate_approval() -> Result<(), String> {
    let doc = dns_operator_intent::parse("")?;
    assert!(doc.plan(&app()?, Approval::Granted)?.is_none());
    assert!(doc.plan(&app()?, Approval::NotGranted)?.is_none());
    Ok(())
}

#[test]
fn translation_requires_two_explicit_approvals_and_exact_identity() -> Result<(), String> {
    let app = app()?;
    let doc = dns_operator_intent::parse(INTENT)?;
    assert!(doc.plan(&app, Approval::NotGranted).is_err());
    let plan = doc.plan(&app, Approval::Granted)?.ok_or("missing plan")?;
    assert_eq!(plan.advertised_dns(), [Ipv4Addr::new(192, 168, 10, 1)]);
    assert_eq!(
        plan.request().fallback,
        Fallback::Resolver(Ipv4Addr::new(192, 168, 10, 3))
    );
    for input in [
        INTENT.replace("adopt = true", "adopt = false"),
        INTENT.replace("adguard-home", "wrong-app"),
        INTENT.replace("home-lan", "other-lan"),
    ] {
        assert!(
            dns_operator_intent::parse(&input)?
                .plan(&app, Approval::Granted)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn malformed_unknown_and_unbounded_documents_fail_closed() {
    for input in [
        INTENT.replace("adopt = true\n", ""),
        INTENT.replace("adopt = true", "adopt = true\nadpot = true"),
        INTENT.replace("mode = \"resolver\"", "mode = \"resolver\", other = true"),
        INTENT.replace("primary = \"192.168.10.2\"", "primary = \"bad-ip\""),
        " ".repeat(16 * 1024 + 1),
        "[unknown]".into(),
    ] {
        assert!(dns_operator_intent::parse(&input).is_err(), "{input:.100}");
    }
}

#[test]
fn validated_plan_checks_geometry_and_explicit_fail_closed() -> Result<(), String> {
    let app = app()?;
    let fail = INTENT.replace(
        "mode = \"resolver\", address = \"192.168.10.3\"",
        "mode = \"fail_closed\"",
    );
    let plan = dns_operator_intent::parse(&fail)?
        .plan(&app, Approval::Granted)?
        .ok_or("missing plan")?;
    assert_eq!(plan.request().fallback, Fallback::FailClosed);
    assert!(
        dns_operator_intent::parse(
            &INTENT.replace("primary = \"192.168.10.2\"", "primary = \"192.168.10.150\"")
        )?
        .plan(&app, Approval::Granted)
        .is_err()
    );
    Ok(())
}

#[test]
fn schema_describes_optional_section_and_rejects_unknown_fields() -> Result<(), String> {
    let schema = serde_json::to_value(dns_operator_intent::schema()).map_err(|e| e.to_string())?;
    assert!(schema["properties"]["adoption"].is_object());
    assert_eq!(schema["additionalProperties"], false);
    assert!(
        !schema["required"]
            .as_array()
            .is_some_and(|v| v.iter().any(|x| x == "adoption"))
    );
    Ok(())
}
