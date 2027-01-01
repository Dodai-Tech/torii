//! Offline bridge from an explicit DNS rollout decision to DHCP network options.
//!
//! The caller must independently retain and authenticate both complete config
//! snapshots and their revision; byte equality here does not establish freshness.
use std::net::Ipv4Addr;

use torii_apps::dns_adoption::Plan;
use torii_apps::dns_rollout::{self, Decision, Desired, Observation, PriorIntent};
use torii_dhcp::dhcp_wire::NetworkOptions;

/// A conditional, non-executable preview of the DHCP network options.
#[derive(Debug, PartialEq, Eq)]
pub enum Preview {
    /// A snapshot, revision, rollout assertion, or LAN scope did not match.
    Hold,
    /// The desired DNS list is already the observed configured list.
    Unchanged {
        /// The currently configured network options, not a live lease.
        options: NetworkOptions,
    },
    /// Exact before/after options for a hypothetical new configuration.
    Transition {
        /// Current configured options; not an atomic precondition.
        expected: NetworkOptions,
        /// Proposed options, not installed or sent to clients.
        desired: NetworkOptions,
        /// Caller-supplied revision, not a compare-and-swap token.
        revision: u64,
    },
}

/// Compare independent complete TOML snapshots and preview DNS lease options.
///
/// Both snapshots must be present, bounded and byte-for-byte identical. The
/// parsed config's explicit DHCP section, gateway, prefix, pool and current DNS
/// must match the plan and rollout observation. Revision and all ownership,
/// readiness and snapshot provenance are caller assertions; this function does
/// not read a live daemon, verify a network name or authorize any mutation.
/// A changed but equivalent TOML document holds rather than guessing identity.
#[must_use]
pub fn preview(
    expected_toml: Option<&str>,
    observed_toml: Option<&str>,
    plan: &Plan,
    prior: &PriorIntent,
    desired: Desired,
    revision: u64,
    observed: &Observation<'_>,
) -> Preview {
    let (Some(expected), Some(current)) = (expected_toml, observed_toml) else {
        return Preview::Hold;
    };
    if expected.len() > torii_config::MAX_CONFIG_BYTES || expected != current {
        return Preview::Hold;
    }
    let Ok(config) = torii_config::parse_config(current) else {
        return Preview::Hold;
    };
    let Some(dhcp) = config.lan_dhcp() else {
        return Preview::Hold;
    };
    let selection = plan.request();
    if config.lan_address().parse::<Ipv4Addr>().ok() != Some(selection.gateway)
        || config.lan_prefix() != selection.lan_prefix
        || dhcp.pool_start != selection.pool_start
        || dhcp.pool_end != selection.pool_end
        || observed.advertised != Some(dhcp.dns.as_slice())
    {
        return Preview::Hold;
    }
    match dns_rollout::decide(plan, prior, desired, revision, observed) {
        Decision::Hold => Preview::Hold,
        Decision::Unchanged => NetworkOptions::from_gateway(&config, &dhcp.dns)
            .map_or(Preview::Hold, |options| Preview::Unchanged { options }),
        Decision::Transition {
            expected,
            desired,
            revision,
        } => {
            match (
                NetworkOptions::from_gateway(&config, &expected),
                NetworkOptions::from_gateway(&config, &desired),
            ) {
                (Ok(expected), Ok(desired)) => Preview::Transition {
                    expected,
                    desired,
                    revision,
                },
                _ => Preview::Hold,
            }
        }
    }
}
