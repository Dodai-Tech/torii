//! Informational Incus report audit regressions.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use serde_json::{Value, json};
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::incus::audit::{Field, Issue, audit};
use torii_apps::incus::inspection::{EffectiveAssessment, Inspection};
use torii_apps::incus::lifecycle::{self, LifecyclePlan, Selection};

fn plan() -> Result<LifecyclePlan, Box<dyn std::error::Error>> {
    let catalog = apps::load_catalog(None, None)?;
    let app = apps::plan_install(
        &catalog,
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture: Architecture::X86_64,
            network: "home-lan".into(),
        },
    )?;
    Ok(lifecycle::plan(
        &app,
        Selection {
            instance: "app-1".into(),
            image_fingerprint: "a".repeat(64),
            storage_pool: "pool-1".into(),
            network: "home-lan".into(),
            cpu_count: 2,
            memory_bytes: 4096,
            disk_bytes: 8192,
        },
    )?)
}

fn inspection() -> Inspection {
    Inspection {
        assessment: EffectiveAssessment::Unsupported,
        name: "app-1".into(),
        status: "Running".into(),
        expanded_config: json!({"security.privileged": "false", "security.nesting": "false", "limits.cpu": "2", "limits.memory": "4096"}),
        expanded_devices: json!({"root": {"type": "disk", "path": "/", "pool": "pool-1", "size": "8192"}, "eth0": {"type": "nic", "network": "home-lan"}}),
    }
}

#[test]
fn exact_report_records_evidence_but_never_certifies_isolation()
-> Result<(), Box<dyn std::error::Error>> {
    let report = audit(&plan()?, &inspection());
    assert!(report.issues.is_empty());
    assert_eq!(report.matched.len(), 12);
    assert_eq!(report.effective_isolation, EffectiveAssessment::Unsupported);
    assert!(report.unresolved.len() >= 5);
    Ok(())
}

#[test]
fn missing_malformed_mismatched_and_unknown_values_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let mut observation = inspection();
    observation.name = "another".into();
    observation.status = "Freezing".into();
    observation.expanded_config["security.privileged"] = json!(true);
    observation
        .expanded_config
        .as_object_mut()
        .ok_or("not object")?
        .remove("security.nesting");
    observation.expanded_config["limits.cpu"] = json!("0-1");
    observation.expanded_config["security.syscalls.intercept.mount"] = json!("true");
    observation.expanded_devices["root"]["pool"] = json!("elsewhere");
    observation.expanded_devices["root"]["source"] = json!("/host");
    observation.expanded_devices["eth0"]["network"] = Value::Null;
    observation.expanded_devices["proxy"] = json!({"type":"proxy"});
    let report = audit(&plan()?, &observation);
    for issue in [
        Issue::MissingOrMismatch(Field::Instance),
        Issue::MissingOrMismatch(Field::State),
        Issue::MissingOrMismatch(Field::Privileged),
        Issue::MissingOrMismatch(Field::Nesting),
        Issue::MissingOrMismatch(Field::Cpu),
        Issue::MissingOrMismatch(Field::RootPool),
        Issue::MissingOrMismatch(Field::NetworkName),
        Issue::UnknownConfig,
        Issue::UnknownDevice,
        Issue::UnknownDeviceProperty,
    ] {
        assert!(report.issues.contains(&issue), "missing {issue:?}");
    }
    assert_eq!(report.effective_isolation, EffectiveAssessment::Unsupported);
    Ok(())
}

#[test]
fn absent_objects_and_aliases_do_not_get_assumed_safe() -> Result<(), Box<dyn std::error::Error>> {
    let mut observation = inspection();
    observation.expanded_config = json!(null);
    observation.expanded_devices = json!({"root": null, "other": {"type":"nic"}});
    let report = audit(&plan()?, &observation);
    assert!(report.issues.contains(&Issue::InvalidConfig));
    assert!(report.issues.contains(&Issue::UnknownDevice));
    assert!(
        report
            .issues
            .contains(&Issue::MissingOrMismatch(Field::RootType))
    );
    assert!(
        report
            .issues
            .contains(&Issue::MissingOrMismatch(Field::NetworkType))
    );
    assert_eq!(report.effective_isolation, EffectiveAssessment::Unsupported);
    Ok(())
}
