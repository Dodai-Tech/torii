//! Offline app lifecycle planning tests.
use torii::apps::{Architecture, InstallPlan, InstallRequest, load_catalog, plan_install};
use torii::incus::lifecycle::{Health, PlanError, Prerequisite, Selection, Step, plan};

fn app() -> Result<InstallPlan, String> {
    plan_install(
        &load_catalog(None, None)?,
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "pi-1".into(),
            architecture: Architecture::Aarch64,
            network: "home-lan".into(),
        },
    )
}

fn selection() -> Selection {
    Selection {
        instance: "adguard-home".into(),
        image_fingerprint: "a".repeat(64),
        storage_pool: "apps-pool".into(),
        network: "home-lan".into(),
        cpu_count: 2,
        memory_bytes: 512 * 1024 * 1024,
        disk_bytes: 4 * 1024 * 1024 * 1024,
    }
}

#[test]
fn proposes_but_never_claims_verified_or_healthy() -> Result<(), Box<dyn std::error::Error>> {
    let plan = plan(&app()?, selection())?;
    assert_eq!(plan.health(), Health::Unknown);
    assert_eq!(plan.prerequisites().len(), 5);
    assert!(
        plan.prerequisites()
            .contains(&Prerequisite::AppArtifactAndHealthProbe)
    );
    assert_eq!(
        plan.steps(),
        &[
            Step::Verify,
            Step::Create,
            Step::StartAndInstall,
            Step::CheckHealth
        ]
    );
    let json = serde_json::to_value(plan.draft())?;
    assert_eq!(json["profiles"], serde_json::json!([]));
    assert_eq!(json["devices"], serde_json::json!({}));
    assert_eq!(json["config"]["security.privileged"], "false");
    assert_eq!(json["config"]["security.nesting"], "false");
    assert_eq!(json["start"], false);
    Ok(())
}

#[test]
fn rejects_untrusted_names_fingerprint_and_mismatched_network() -> Result<(), String> {
    let app = app()?;
    for value in ["", "UPPER", "../root", "a\n", "-bad"] {
        let mut choice = selection();
        choice.storage_pool = value.into();
        assert!(matches!(
            plan(&app, choice),
            Err(PlanError::InvalidReference)
        ));
    }
    let mut choice = selection();
    choice.network = "other-lan".into();
    assert!(matches!(
        plan(&app, choice),
        Err(PlanError::NetworkMismatch)
    ));
    let mut choice = selection();
    choice.image_fingerprint = "a".repeat(63);
    assert!(matches!(plan(&app, choice), Err(PlanError::Request(_))));
    let mut choice = selection();
    choice.instance = "../oops".into();
    assert!(matches!(plan(&app, choice), Err(PlanError::Request(_))));
    Ok(())
}

#[test]
fn accepts_both_catalog_architectures() -> Result<(), Box<dyn std::error::Error>> {
    let catalog = load_catalog(None, None)?;
    for architecture in [Architecture::Aarch64, Architecture::X86_64] {
        let requested = InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture,
            network: "home-lan".into(),
        };
        let proposal = plan(&plan_install(&catalog, &requested)?, selection())?;
        assert_eq!(proposal.app().request().architecture, architecture);
        assert_eq!(proposal.health(), Health::Unknown);
    }
    Ok(())
}

#[test]
fn rejects_each_zero_limit() -> Result<(), String> {
    let app = app()?;
    for choice in [
        Selection {
            cpu_count: 0,
            ..selection()
        },
        Selection {
            memory_bytes: 0,
            ..selection()
        },
        Selection {
            disk_bytes: 0,
            ..selection()
        },
    ] {
        assert!(matches!(plan(&app, choice), Err(PlanError::InvalidLimit)));
    }
    Ok(())
}
