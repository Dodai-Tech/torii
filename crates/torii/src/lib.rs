//! Torii composition facade and offline gateway tools.

pub use torii_apps::{apps, incus};
pub use torii_config::{Config, MAX_CONFIG_BYTES, parse_config, plan};
pub use torii_dhcp::{dhcp, dhcp_session, dhcp_wire};
pub use torii_gateway::{coordinator, recovery, transaction};
pub use torii_linux::{firewall, inventory, lab_firewall};
/// Offline DNS rollout to DHCP option previews.
pub mod dns_lease_preview;
pub mod status;
/// Offline status snapshot handoff comparison.
pub mod status_handoff;
/// Experimental descriptor-backed group-readable snapshot publication.
#[cfg(target_os = "linux")]
pub mod status_handoff_publish;
#[cfg(unix)]
pub mod status_publish;
