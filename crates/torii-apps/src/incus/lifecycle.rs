//! Offline app lifecycle intent. No Incus connection or runtime operations.

use super::{ContainerRequest, RequestError, container_request};
use crate::apps::InstallPlan;

/// Operator-provided choices; references and limits are not host-verified.
#[derive(Debug, Clone)]
pub struct Selection {
    /// Incus container instance name.
    pub instance: String,
    /// Full immutable local Incus image fingerprint.
    pub image_fingerprint: String,
    /// Named Incus storage pool for the root disk.
    pub storage_pool: String,
    /// Selected Incus managed LAN network; must match the app intent.
    pub network: String,
    /// Maximum virtual CPUs.
    pub cpu_count: u16,
    /// Maximum memory in bytes.
    pub memory_bytes: u64,
    /// Root disk quota in bytes.
    pub disk_bytes: u64,
}

/// Required verification, not a claim that a host has been inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Prerequisite {
    /// Authenticate the host and verify its Incus version and policies.
    HostIdentityAndPolicy,
    /// Verify local image identity, provenance, presence and architecture.
    ImageTrustAndArchitecture,
    /// Resolve root storage, quotas and LAN-only network isolation.
    StorageAndNetwork,
    /// Verify host supports and can enforce the requested resource limits.
    ResourceLimits,
    /// Verify a pinned app version, trusted installer and health probe.
    AppArtifactAndHealthProbe,
}

/// Health cannot be inferred from a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// No running instance or health check has been observed.
    Unknown,
}

/// Planned ordering only; none of these steps is executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// Validate prerequisites on the selected host.
    Verify,
    /// Create an unprivileged container without starting it.
    Create,
    /// Start the instance and install a separately verified app artifact.
    StartAndInstall,
    /// Probe the instance and app before offering further actions.
    CheckHealth,
}

/// An immutable, non-executable lifecycle plan.
#[derive(Debug, Clone)]
pub struct LifecyclePlan {
    app: InstallPlan,
    selection: Selection,
    draft: ContainerRequest,
}

impl LifecyclePlan {
    /// The original catalog-backed app intent.
    #[must_use]
    pub fn app(&self) -> &InstallPlan {
        &self.app
    }
    /// The supplied, not yet resolved, instance references and limits.
    #[must_use]
    pub fn selection(&self) -> &Selection {
        &self.selection
    }
    /// Incomplete request draft. It omits network, storage and limits and must not be sent.
    #[must_use]
    pub fn draft(&self) -> &ContainerRequest {
        &self.draft
    }
    /// Unresolved prerequisites. No plan is installable with this offline adapter.
    #[must_use]
    pub fn prerequisites(&self) -> &'static [Prerequisite] {
        &[
            Prerequisite::HostIdentityAndPolicy,
            Prerequisite::ImageTrustAndArchitecture,
            Prerequisite::StorageAndNetwork,
            Prerequisite::ResourceLimits,
            Prerequisite::AppArtifactAndHealthProbe,
        ]
    }
    /// Actions that would require a separately implemented executor.
    #[must_use]
    pub fn steps(&self) -> &'static [Step] {
        &[
            Step::Verify,
            Step::Create,
            Step::StartAndInstall,
            Step::CheckHealth,
        ]
    }
    /// Health before a real probe.
    #[must_use]
    pub fn health(&self) -> Health {
        Health::Unknown
    }
}

/// Why the proposed plan was rejected.
#[derive(Debug)]
#[non_exhaustive]
pub enum PlanError {
    /// Invalid instance name or image fingerprint.
    Request(RequestError),
    /// A storage or network reference is not a conservative lowercase identifier.
    InvalidReference,
    /// The selected Incus network differs from the original app intent.
    NetworkMismatch,
    /// CPU, memory and disk limits must all be positive.
    InvalidLimit,
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(e) => write!(f, "request: {e}"),
            Self::InvalidReference => f.write_str("invalid storage or network reference"),
            Self::NetworkMismatch => f.write_str("network does not match app intent"),
            Self::InvalidLimit => f.write_str("cpu, memory and disk limits must be positive"),
        }
    }
}
impl std::error::Error for PlanError {}

fn valid_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
}

/// Build an offline proposal without resolving a host or modifying DNS.
///
/// This does not publish ports, verify isolation, or make the plan installable.
///
/// # Errors
/// Rejects invalid instance names, fingerprints, references, limits, and a
/// network reference that does not match the catalog-backed app intent.
pub fn plan(app: &InstallPlan, selection: Selection) -> Result<LifecyclePlan, PlanError> {
    let draft = container_request(&selection.instance, &selection.image_fingerprint)
        .map_err(PlanError::Request)?;
    if !valid_reference(&selection.storage_pool) || !valid_reference(&selection.network) {
        return Err(PlanError::InvalidReference);
    }
    if selection.network != app.request().network {
        return Err(PlanError::NetworkMismatch);
    }
    if selection.cpu_count == 0 || selection.memory_bytes == 0 || selection.disk_bytes == 0 {
        return Err(PlanError::InvalidLimit);
    }
    Ok(LifecyclePlan {
        app: app.clone(),
        selection,
        draft,
    })
}
