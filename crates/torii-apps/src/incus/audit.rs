//! Strict, informational comparison of reported Incus properties with a plan.
//!
//! This deliberately accepts only a narrow canonical profile, not all valid
//! Incus representations. It cannot authorize lifecycle actions.

use serde_json::{Map, Value};

use super::inspection::{EffectiveAssessment, Inspection};
use super::lifecycle::LifecyclePlan;

/// One fixed field compared against the plan or the audit profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// Instance name.
    Instance,
    /// Reported runtime state.
    State,
    /// Whether privileged containers are disabled.
    Privileged,
    /// Whether nesting is disabled.
    Nesting,
    /// CPU limit.
    Cpu,
    /// Memory limit in bytes.
    Memory,
    /// Root device type.
    RootType,
    /// Root device path.
    RootPath,
    /// Root storage pool.
    RootPool,
    /// Root disk quota in bytes.
    RootSize,
    /// Network device type.
    NetworkType,
    /// Managed network name.
    NetworkName,
}

/// Why a reported field could not be accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    /// A required field is missing, malformed, or does not equal its expected value.
    MissingOrMismatch(Field),
    /// The reported configuration object contains an unsupported key.
    UnknownConfig,
    /// Devices are missing, malformed, or include names other than `root` and `eth0`.
    UnknownDevice,
    /// A required device contains an unsupported property or is not an object.
    UnknownDeviceProperty,
    /// The reported configuration is not an object.
    InvalidConfig,
}

/// Audit results, never a proof of safety or approval to mutate the instance.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    /// Fixed fields whose string values matched exactly; reported values are not copied.
    pub matched: Vec<Field>,
    /// Bounded, deterministic mismatch categories; any issue must fail closed.
    pub issues: Vec<Issue>,
    /// Always unsupported, even when every compared field matches.
    pub effective_isolation: EffectiveAssessment,
    /// Properties not established by the reported expanded settings.
    pub unresolved: &'static [&'static str],
}

const UNRESOLVED: &[&str] = &[
    "profiles and project policy",
    "image provenance and architecture",
    "application identity and health",
    "host identity, kernel isolation and network reachability",
    "quiescence and atomic revision precondition",
];

fn compare(report: &mut Report, field: Field, observed: Option<&str>, expected: &str) {
    if observed == Some(expected) {
        report.matched.push(field);
    } else {
        report.issues.push(Issue::MissingOrMismatch(field));
    }
}

fn object<'a>(
    parent: Option<&'a Map<String, Value>>,
    name: &str,
) -> Option<&'a Map<String, Value>> {
    parent?.get(name)?.as_object()
}

fn device(report: &mut Report, value: Option<&Map<String, Value>>, allowed: &[&str]) {
    if value.is_none_or(|v| v.keys().any(|key| !allowed.contains(&key.as_str()))) {
        report.issues.push(Issue::UnknownDeviceProperty);
    }
}

fn property<'a>(value: Option<&'a Map<String, Value>>, key: &str) -> Option<&'a str> {
    value?.get(key)?.as_str()
}

/// Compare an informational inspection to a validated catalog lifecycle plan.
///
/// This is deliberately strict: it requires explicit string values, decimal
/// byte counts, devices named `root` and `eth0`, and no unrecognized config,
/// device names or device properties. Other valid Incus representations fail
/// closed rather than being normalized or guessed. Neither a matching report
/// nor an empty `issues` list proves isolation, image identity, host policy,
/// quiescence, or authorization. No network request or lifecycle action occurs.
#[must_use]
pub fn audit(plan: &LifecyclePlan, inspection: &Inspection) -> Report {
    let mut result = Report {
        matched: Vec::new(),
        issues: Vec::new(),
        effective_isolation: EffectiveAssessment::Unsupported,
        unresolved: UNRESOLVED,
    };
    let selection = plan.selection();
    compare(
        &mut result,
        Field::Instance,
        Some(&inspection.name),
        &selection.instance,
    );
    if matches!(inspection.status.as_str(), "Running" | "Stopped") {
        result.matched.push(Field::State);
    } else {
        result.issues.push(Issue::MissingOrMismatch(Field::State));
    }
    let config = inspection.expanded_config.as_object();
    if let Some(config) = config {
        if config.keys().any(|key| {
            ![
                "security.privileged",
                "security.nesting",
                "limits.cpu",
                "limits.memory",
            ]
            .contains(&key.as_str())
        }) {
            result.issues.push(Issue::UnknownConfig);
        }
    } else {
        result.issues.push(Issue::InvalidConfig);
    }
    compare(
        &mut result,
        Field::Privileged,
        property(config, "security.privileged"),
        "false",
    );
    compare(
        &mut result,
        Field::Nesting,
        property(config, "security.nesting"),
        "false",
    );
    compare(
        &mut result,
        Field::Cpu,
        property(config, "limits.cpu"),
        &selection.cpu_count.to_string(),
    );
    compare(
        &mut result,
        Field::Memory,
        property(config, "limits.memory"),
        &selection.memory_bytes.to_string(),
    );
    let devices = inspection.expanded_devices.as_object();
    if devices.is_none_or(|d| d.len() != 2 || d.keys().any(|key| key != "root" && key != "eth0")) {
        result.issues.push(Issue::UnknownDevice);
    }
    let root = object(devices, "root");
    device(&mut result, root, &["type", "path", "pool", "size"]);
    compare(&mut result, Field::RootType, property(root, "type"), "disk");
    compare(&mut result, Field::RootPath, property(root, "path"), "/");
    compare(
        &mut result,
        Field::RootPool,
        property(root, "pool"),
        &selection.storage_pool,
    );
    compare(
        &mut result,
        Field::RootSize,
        property(root, "size"),
        &selection.disk_bytes.to_string(),
    );
    let network = object(devices, "eth0");
    device(&mut result, network, &["type", "network"]);
    compare(
        &mut result,
        Field::NetworkType,
        property(network, "type"),
        "nic",
    );
    compare(
        &mut result,
        Field::NetworkName,
        property(network, "network"),
        &selection.network,
    );
    result
}
