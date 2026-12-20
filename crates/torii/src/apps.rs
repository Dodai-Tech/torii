//! Declarative app metadata and offline, non-executable install intentions.
//!
//! No image, package or installer is selected; a plan is not permission to
//! provision and cannot establish the safety or existence of a target network.

use std::collections::HashSet;

use schemars::JsonSchema;
use serde::Deserialize;

const BUILTIN: &str = include_str!("../../../catalog/apps.toml");
const MAX_CATALOG_BYTES: usize = 64 * 1024;

/// Linux host architecture selected by the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Architecture {
    /// 64-bit x86 Linux hosts.
    #[serde(rename = "x86_64")]
    X86_64,
    /// 64-bit ARM Linux hosts, including supported Raspberry Pi systems.
    Aarch64,
}

/// Transport used by an app's requested port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// Reliable TCP.
    Tcp,
    /// UDP datagrams.
    Udp,
}

/// A descriptive app port, not a host binding or firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Port {
    /// Numeric transport port.
    pub port: u16,
    /// Transport protocol.
    pub protocol: Protocol,
    /// Human-readable purpose.
    pub purpose: String,
}

/// Validated app metadata. It contains no executable install instructions.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct App {
    id: String,
    name: String,
    architectures: Vec<Architecture>,
    capabilities: Vec<String>,
    ports: Vec<Port>,
}

impl App {
    /// Stable catalog identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
    /// Human-readable name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Supported declared architectures, not verified binaries.
    #[must_use]
    pub fn architectures(&self) -> &[Architecture] {
        &self.architectures
    }
    /// Descriptive capability names, not runtime grants.
    #[must_use]
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }
    /// App listener metadata, not host port publications.
    #[must_use]
    pub fn ports(&self) -> &[Port] {
        &self.ports
    }
}

/// Validated catalog containing descriptive app metadata.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    apps: Vec<App>,
}

impl Catalog {
    /// Apps in their declared order.
    #[must_use]
    pub fn apps(&self) -> &[App] {
        &self.apps
    }
}

/// Explicit desired target for an offline plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallRequest {
    /// Catalog app identifier.
    pub app_id: String,
    /// Operator-selected Incus host identifier; no host is contacted.
    pub host: String,
    /// Operator-selected host architecture; not discovered or verified.
    pub architecture: Architecture,
    /// Operator-selected LAN network identifier; not resolved or verified.
    pub network: String,
}

/// Intended app runtime, not an available or contacted host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runtime {
    /// A future Incus-managed Linux system container.
    Incus,
}

/// Intended container isolation; not verified or enforced by the planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// Require an unprivileged shared-kernel container.
    Unprivileged,
}

/// Non-executable intent for a future unprivileged Incus container.
#[derive(Debug, Clone)]
pub struct InstallPlan {
    request: InstallRequest,
    app: App,
}

impl InstallPlan {
    /// The proposed runtime, which has not been contacted.
    #[must_use]
    pub fn runtime(&self) -> Runtime {
        Runtime::Incus
    }
    /// Required isolation intent, not an assertion about a live container.
    #[must_use]
    pub fn isolation(&self) -> Isolation {
        Isolation::Unprivileged
    }
    /// Unverified selections provided by the operator.
    #[must_use]
    pub fn request(&self) -> &InstallRequest {
        &self.request
    }
    /// App metadata included in this snapshot.
    #[must_use]
    pub fn app(&self) -> &App {
        &self.app
    }
    /// Explicit blockers; no install or DNS switch can be performed by this module.
    #[must_use]
    pub fn prerequisites(&self) -> &'static [&'static str] {
        &[
            "verified, architecture-compatible container image and immutable identity",
            "verified, pinned application version and trusted installation method",
            "validated LAN attachment, access policy, storage, resource limits and health check",
        ]
    }
}

/// Parse and validate a built-in catalog, optionally replacing it with a user
/// catalog and then a project catalog. Every supplied layer is validated.
/// The caller reads files and supplies their contents; this function does no I/O.
///
/// # Errors
/// Returns a layer and field description for malformed or invalid input.
pub fn load_catalog(
    user_override: Option<&str>,
    project_override: Option<&str>,
) -> Result<Catalog, String> {
    let mut catalog = parse_catalog("built-in catalog", BUILTIN)?;
    if let Some(text) = user_override {
        catalog = parse_catalog("user catalog", text)?;
    }
    if let Some(text) = project_override {
        catalog = parse_catalog("project catalog", text)?;
    }
    Ok(catalog)
}

fn parse_catalog(source: &str, text: &str) -> Result<Catalog, String> {
    if text.len() > MAX_CATALOG_BYTES {
        return Err(format!("{source}: exceeds {MAX_CATALOG_BYTES} bytes"));
    }
    let catalog: Catalog = toml::from_str(text).map_err(|error| format!("{source}: {error}"))?;
    let mut ids = HashSet::new();
    for app in &catalog.apps {
        if !valid_id(&app.id) || !ids.insert(&app.id) {
            return Err(format!(
                "{source}: apps.id must be a unique lowercase identifier"
            ));
        }
        if !valid_label(&app.name) {
            return Err(format!("{source}: {} name is empty or unsafe", app.id));
        }
        if app.architectures.is_empty() || app.capabilities.is_empty() || app.ports.is_empty() {
            return Err(format!(
                "{source}: {} architectures, capabilities and ports must be nonempty",
                app.id
            ));
        }
        if app.capabilities.iter().any(|value| !valid_id(value)) {
            return Err(format!(
                "{source}: {} capabilities must be lowercase identifiers",
                app.id
            ));
        }
        if app
            .ports
            .iter()
            .any(|port| port.port == 0 || !valid_label(&port.purpose))
        {
            return Err(format!(
                "{source}: {} ports require a nonzero port and safe purpose",
                app.id
            ));
        }
    }
    if catalog.apps.is_empty() {
        return Err(format!("{source}: apps must not be empty"));
    }
    Ok(catalog)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
}

fn valid_label(label: &str) -> bool {
    !label.trim().is_empty() && label.len() <= 100 && !label.chars().any(char::is_control)
}

/// Make a deterministic intent without inspecting or changing the host.
/// This does not resolve a network, create a container, publish a port, or alter DNS.
///
/// # Errors
/// Returns an error for an invalid target identifier, unknown app or unsupported architecture.
pub fn plan_install(catalog: &Catalog, request: &InstallRequest) -> Result<InstallPlan, String> {
    for (field, value) in [
        ("app_id", &request.app_id),
        ("host", &request.host),
        ("network", &request.network),
    ] {
        if !valid_id(value) {
            return Err(format!("{field}: expected a lowercase identifier"));
        }
    }
    let app = catalog
        .apps
        .iter()
        .find(|app| app.id == request.app_id)
        .ok_or_else(|| format!("app_id: unknown app {}", request.app_id))?;
    if !app.architectures.contains(&request.architecture) {
        return Err("architecture: app does not declare support".into());
    }
    Ok(InstallPlan {
        request: request.clone(),
        app: app.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Architecture, Catalog, InstallRequest, Isolation, Runtime, load_catalog, plan_install,
    };

    fn request(architecture: Architecture) -> InstallRequest {
        InstallRequest {
            app_id: "adguard-home".into(),
            host: "pi-1".into(),
            architecture,
            network: "home-lan".into(),
        }
    }

    #[test]
    fn built_in_plans_for_both_supported_architectures() -> Result<(), String> {
        let catalog = load_catalog(None, None)?;
        assert_eq!(catalog.apps().len(), 1);
        for architecture in [Architecture::Aarch64, Architecture::X86_64] {
            let request = request(architecture);
            let first = plan_install(&catalog, &request)?;
            let second = plan_install(&catalog, &request)?;
            assert_eq!(format!("{first:?}"), format!("{second:?}"));
            assert_eq!(first.request(), &request);
            assert_eq!(first.runtime(), Runtime::Incus);
            assert_eq!(first.isolation(), Isolation::Unprivileged);
            assert_eq!(first.app().name(), "AdGuard Home");
            assert_eq!(first.app().ports().len(), 3);
            assert!(first.app().capabilities().iter().any(|c| c == "dns"));
            assert_eq!(first.prerequisites().len(), 3);
        }
        Ok(())
    }

    #[test]
    fn rejects_unknown_app_invalid_identifiers_and_unsupported_architecture() -> Result<(), String>
    {
        let catalog = load_catalog(None, None)?;
        for (field, bad) in [
            ("app_id", "bad\nname"),
            ("host", "../host"),
            ("network", ""),
        ] {
            let mut r = request(Architecture::Aarch64);
            match field {
                "app_id" => r.app_id = bad.into(),
                "host" => r.host = bad.into(),
                _ => r.network = bad.into(),
            }
            assert!(
                plan_install(&catalog, &r)
                    .expect_err("invalid identifier")
                    .contains(field)
            );
        }
        let mut r = request(Architecture::Aarch64);
        r.app_id = "unknown".into();
        assert!(
            plan_install(&catalog, &r)
                .expect_err("unknown app")
                .contains("unknown app")
        );
        let limited = super::BUILTIN.replace("[\"x86_64\", \"aarch64\"]", "[\"x86_64\"]");
        let catalog = load_catalog(Some(&limited), None)?;
        assert!(
            plan_install(&catalog, &request(Architecture::Aarch64))
                .expect_err("unsupported")
                .contains("architecture")
        );
        Ok(())
    }

    #[test]
    fn replacement_layers_and_invalid_overrides() -> Result<(), String> {
        let user = super::BUILTIN.replace("AdGuard Home", "User DNS");
        let project = super::BUILTIN.replace("AdGuard Home", "Project DNS");
        assert_eq!(
            load_catalog(Some(&user), None)?.apps()[0].name(),
            "User DNS"
        );
        assert_eq!(
            load_catalog(Some(&user), Some(&project))?.apps()[0].name(),
            "Project DNS"
        );
        assert!(
            load_catalog(Some("oops = 3"), Some(&project))
                .expect_err("bad layer")
                .contains("user catalog")
        );
        assert!(
            load_catalog(None, Some("oops = 3"))
                .expect_err("bad layer")
                .contains("project catalog")
        );
        Ok(())
    }

    #[test]
    fn rejects_unsafe_and_malformed_catalogs() {
        let builtin = super::BUILTIN;
        for invalid in [
            builtin.replace("id = \"adguard-home\"", "id = \"../unsafe\""),
            builtin.replace("port = 53", "port = 0"),
            builtin.replace("port = 53", "port = 65536"),
            builtin.replace(
                "architectures = [\"x86_64\", \"aarch64\"]",
                "architectures = []",
            ),
            builtin.replace(
                "capabilities = [\"dns\", \"admin-ui\", \"persistent-storage\"]",
                "capabilities = []",
            ),
            format!(
                "{builtin}\n[[apps]]\nid = \"adguard-home\"\nname = \"duplicate\"\narchitectures = [\"aarch64\"]\ncapabilities = [\"dns\"]\nports = [{{ port = 53, protocol = \"udp\", purpose = \"DNS\" }}]\n"
            ),
            builtin.replace(
                "name = \"AdGuard Home\"",
                "name = \"AdGuard Home\"\ninstaller = \"shell\"",
            ),
            "x".repeat(super::MAX_CATALOG_BYTES + 1),
        ] {
            assert!(load_catalog(Some(&invalid), None).is_err());
        }
    }

    #[test]
    fn schema_is_current() -> Result<(), Box<dyn std::error::Error>> {
        let schema = schemars::schema_for!(Catalog);
        let text = format!("{}\n", serde_json::to_string_pretty(&schema)?);
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/apps-catalog.schema.json"
        );
        if std::env::var_os("UPDATE_SCHEMA").is_some() {
            std::fs::write(path, &text)?;
        }
        assert_eq!(
            std::fs::read_to_string(path)?,
            text,
            "run UPDATE_SCHEMA=1 cargo test schema_is_current"
        );
        Ok(())
    }
}
