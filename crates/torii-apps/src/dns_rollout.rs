//! Offline DHCP DNS rollout decisions; no proxy, DHCP writer or host probes.
//!
//! All observations, identities, freshness and ownership are caller assertions.
//! Decisions are conditional previews, not authorization or atomic writes.
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::dns_adoption::Plan;

/// Validated explicit prior DHCP resolver intent, bound to one adoption plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorIntent {
    plan: Plan,
    resolvers: Vec<Ipv4Addr>,
}

impl PriorIntent {
    /// Validate prior DNS intent against the adoption plan's LAN and pool.
    ///
    /// This validates syntax and geometry, not origin, reachability, ownership,
    /// or whether this was ever advertised. The caller must independently retain
    /// the trusted prior configuration; a live observation is not a backup.
    ///
    /// # Errors
    /// Rejects empty, excessive, duplicate, unusable, in-pool or subnet-edge
    /// addresses and a prior list equal to the proposed proxy advertisement.
    pub fn new(plan: &Plan, resolvers: Vec<Ipv4Addr>) -> Result<Self, &'static str> {
        let request = plan.request();
        let mask = u32::MAX << (32 - request.lan_prefix);
        let network = u32::from(request.gateway) & mask;
        let broadcast = network | !mask;
        let pool = u32::from(request.pool_start)..=u32::from(request.pool_end);
        let mut seen = BTreeSet::new();
        if !(1..=63).contains(&resolvers.len())
            || resolvers == plan.advertised_dns()
            || resolvers.iter().any(|ip| {
                let value = u32::from(*ip);
                let first = ip.octets()[0];
                let in_lan = value & mask == network;
                first == 0
                    || first == 127
                    || first >= 224
                    || ip.is_link_local()
                    || (in_lan && (value == network || value == broadcast))
                    || (pool.contains(&value) && *ip != request.gateway)
                    || !seen.insert(*ip)
            })
        {
            return Err("invalid or ambiguous prior resolver intent");
        }
        Ok(Self {
            plan: plan.clone(),
            resolvers,
        })
    }

    /// The exact ordered prior advertisement; ordering does not imply client failover.
    #[must_use]
    pub fn resolvers(&self) -> &[Ipv4Addr] {
        &self.resolvers
    }
}

/// Explicit desired transition; never inferred from app installation or health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Desired {
    /// Plan future advertisement of the gateway proxy only.
    Adopt,
    /// Plan restoration of the independently retained prior resolver intent.
    Withdraw,
}

/// Caller assertion about the selected DHCP advertisement's ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// Independently verified ownership of the exact selected DHCP configuration.
    Verified,
    /// Missing, conflicting or unverified ownership.
    Unknown,
}

/// Caller assertion about proxy readiness for this exact adoption plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyReadiness {
    /// The proxy and its required paths were independently verified ready.
    Ready,
    /// The proxy is known not ready; withdrawing is still possible.
    NotReady,
    /// Readiness is absent, stale or uncertain.
    Unknown,
}

/// Complete, independently collected assertions at one caller-selected revision.
#[derive(Debug)]
pub struct Observation<'a> {
    /// Adoption plan associated with proxy readiness and DHCP observations.
    pub plan: &'a Plan,
    /// Caller-provided revision; this function cannot establish its freshness.
    pub revision: u64,
    /// Exact current DHCP DNS list; `None` means unavailable or incomplete.
    pub advertised: Option<&'a [Ipv4Addr]>,
    /// Ownership of this exact DHCP configuration, independently established.
    pub ownership: Ownership,
    /// Readiness specifically for `plan`; not inferred from last DNS response.
    pub proxy: ProxyReadiness,
}

/// Result of comparing intent and observations, not an instruction to mutate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Missing, stale, conflicting or insufficient evidence; no transition proposed.
    Hold,
    /// The selected intent already matches the verified observation.
    Unchanged,
    /// A preview of one conditional transition from `expected` to `desired`.
    Transition {
        /// Exact required current advertisement, not an atomic precondition.
        expected: Vec<Ipv4Addr>,
        /// Proposed new advertisement; clients may retain older DNS values.
        desired: Vec<Ipv4Addr>,
        /// Caller-supplied revision, not a kernel or DHCP compare-and-swap.
        revision: u64,
    },
}

/// Compare an explicit goal against caller-supplied, fresh evidence.
///
/// Caller must authenticate and correlate the plan, prior intent, ownership,
/// revision and observations, enforce writer exclusion and quiescence, and
/// independently verify readiness over required transports and fallback paths.
/// This pure function cannot establish those facts or authorize a DHCP change.
/// A zero or mismatched revision, mismatched plan, unknown readiness/ownership,
/// missing observation, unexpected advertisement, or unready adoption holds.
/// Withdrawal does not require the proxy to be healthy, but readiness must be
/// known and the current advertisement must be owned. Client lease renewal and
/// existing DNS sessions are not controlled by this preview.
#[must_use]
pub fn decide(
    plan: &Plan,
    prior: &PriorIntent,
    desired: Desired,
    expected_revision: u64,
    observed: &Observation<'_>,
) -> Decision {
    if expected_revision == 0
        || observed.revision != expected_revision
        || prior.plan != *plan
        || observed.plan != plan
        || observed.ownership != Ownership::Verified
        || observed.proxy == ProxyReadiness::Unknown
    {
        return Decision::Hold;
    }
    let Some(current) = observed.advertised else {
        return Decision::Hold;
    };
    let proxy = plan.advertised_dns();
    let (from, to): (&[Ipv4Addr], &[Ipv4Addr]) = match desired {
        Desired::Adopt if observed.proxy == ProxyReadiness::Ready => (&prior.resolvers, &proxy),
        Desired::Adopt => return Decision::Hold,
        Desired::Withdraw => (&proxy, &prior.resolvers),
    };
    if current == to {
        Decision::Unchanged
    } else if current == from {
        Decision::Transition {
            expected: from.to_vec(),
            desired: to.to_vec(),
            revision: expected_revision,
        }
    } else {
        Decision::Hold
    }
}
