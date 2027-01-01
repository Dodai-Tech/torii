//! Experimental DHCPv4 allocation, wire codec, sessions and loopback harness.
pub use torii_config::Config;
pub mod configured;

pub mod dhcp;
pub mod dhcp_runtime;
pub mod dhcp_session;
pub mod dhcp_wire;
#[cfg(unix)]
/// Conservative fresh-start fencing for in-memory LAN sessions.
pub mod fenced_sessions;
#[cfg(target_os = "linux")]
pub mod linux_transport;
#[cfg(target_os = "linux")]
/// Same-boot, fail-closed lease snapshots for explicit local ownership.
pub mod same_boot_store;

pub mod wan_dhcp;
#[cfg(target_os = "linux")]
/// Opt-in Linux UDP transport for WAN DHCP.
pub mod wan_linux;
/// WAN DHCP ingress admission and retry policy.
pub mod wan_transport;

/// Fail-closed contract for a DHCP restart with untrusted lease state.
pub mod restart_quarantine;
#[cfg(any(target_os = "linux", test))]
mod wan_frame;

/// Experimental scoped WAN configuration reconciliation.
pub mod wan_reconcile;

/// Offline evidence comparison for scoped WAN resource ownership.
pub mod wan_ownership;

/// Offline admission for externally attested WAN record provenance.
pub mod wan_record_admission;

/// Offline bounded envelope framing and sender-side sequencing for WAN records.
pub mod wan_record_envelope;
