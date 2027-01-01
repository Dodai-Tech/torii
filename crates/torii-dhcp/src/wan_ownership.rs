//! Offline, conservative evidence matching for a single WAN address and default route.
//!
//! This module never observes or changes the host. Callers must establish
//! exclusive ownership, observation completeness and freshness independently.

use std::net::Ipv4Addr;

/// Stable caller-supplied scope identity. Epoch must change whenever an interface
/// or table can be reused; interface indices alone are not stable identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    /// Interface index.
    pub interface_index: u32,
    /// Exclusively reserved non-main routing table.
    pub route_table: u32,
    /// Nonzero externally maintained scope-incarnation token.
    pub epoch: u64,
}

/// One IPv4 address and prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address {
    /// Address assigned to the scoped interface.
    pub ip: Ipv4Addr,
    /// Prefix length, restricted to `/1` through `/30`.
    pub prefix: u8,
}

/// A default route via this gateway, in the scoped table and interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DefaultRoute {
    /// Next-hop address.
    pub gateway: Ipv4Addr,
}

/// Exact pair of resources, not including DNS or any other route attributes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct State {
    /// Address in the exclusively controlled address slot.
    pub address: Option<Address>,
    /// Default route in the exclusively controlled table slot.
    pub route: Option<DefaultRoute>,
}

/// Bounded complete observation of one slot, classified by a trusted caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observed<T> {
    /// The caller established that the slot has no matching resource.
    Empty,
    /// Exactly one resource with an independently established owner token.
    One {
        /// Exact value observed.
        value: T,
        /// Externally established owner token. Zero and unknown are not owners.
        owner: u64,
    },
    /// Incomplete, conflicting, multiple, or unattributed information.
    Ambiguous,
}

/// Independently established status of prior operations for this scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Quiescence {
    /// A trusted caller independently established all earlier work has stopped.
    Established,
    /// Work may still be in flight, or its status is not known.
    Unknown,
}

/// Trusted observation of both complete slots, tagged by its source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Scope observed, including its incarnation.
    pub scope: Scope,
    /// Caller-generated, nonzero observation token, not a clock.
    pub token: u64,
    /// Independently established quiescence, before the observation was taken.
    pub quiescence: Quiescence,
    /// Complete address-slot observation.
    pub address: Observed<Address>,
    /// Complete default-route-slot observation, including all route attributes
    /// relevant to resource identity and collision detection.
    pub route: Observed<DefaultRoute>,
}

/// Exact caller-owned claim and its scope. The token must originate in an
/// independently trustworthy ownership record, not from value equality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claim {
    /// Claimed scope and incarnation.
    pub scope: Scope,
    /// Nonzero owner token.
    pub owner: u64,
    /// Last exact, independently confirmed owned state.
    pub state: State,
}

/// An offline comparison only; this does not authorize or order mutations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    /// Exact precondition independently verified by the caller.
    pub before: State,
    /// Requested end state. Not a rollback instruction.
    pub after: State,
}

/// The conservative planner rejected the supplied evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    /// Invalid scope, owner, token, or resource value.
    Invalid,
    /// Scope incarnation or observation token does not match the caller's expectation.
    Stale,
    /// Missing, foreign, unknown, multiple, or inconsistent resource evidence.
    Conflict,
}

fn matches_claim<T: Copy + Eq>(actual: Observed<T>, expected: Option<T>, owner: u64) -> bool {
    match (actual, expected) {
        (Observed::Empty, None) => true,
        (
            Observed::One {
                value,
                owner: actual_owner,
            },
            Some(expected),
        ) => actual_owner == owner && value == expected,
        _ => false,
    }
}

fn valid(state: State) -> bool {
    let Some(address) = state.address else {
        return state.route.is_none();
    };
    if !(1..=30).contains(&address.prefix) {
        return false;
    }
    let ip = u32::from(address.ip);
    let mask = u32::MAX << (32 - address.prefix);
    let network = ip & mask;
    let broadcast = network | !mask;
    let usable = |value: Ipv4Addr| {
        let first = value.octets()[0];
        first != 0
            && first != 127
            && first < 224
            && !value.is_link_local()
            && u32::from(value) > network
            && u32::from(value) < broadcast
    };
    usable(address.ip)
        && state
            .route
            .is_none_or(|route| usable(route.gateway) && route.gateway != address.ip)
}

/// Compare an independently trusted claim against a fresh complete observation.
///
/// The caller must guarantee scope incarnation, token freshness, completeness,
/// ownership attribution, exclusivity and executor quiescence. `token` is a
/// binding, not proof of freshness. Reobserve and replan after *any* attempted
/// mutation or error; never assume rollback or infer ownership from value match.
/// The two slots are intentionally exclusive and reject unrelated resources.
/// This does not inspect DNS, routing policy, route metrics, address flags or
/// other kernel state; adapters must account for these in their own evidence.
///
/// # Errors
/// Rejects invalid values, stale scope/token and any disagreement or ambiguity.
pub fn plan(
    scope: Scope,
    expected_token: u64,
    claim: Claim,
    observed: Observation,
    desired: State,
) -> Result<Plan, Rejection> {
    if scope.interface_index == 0
        || !(1..253).contains(&scope.route_table)
        || scope.epoch == 0
        || claim.owner == 0
        || expected_token == 0
        || observed.token == 0
        || !valid(claim.state)
        || !valid(desired)
    {
        return Err(Rejection::Invalid);
    }
    if claim.scope != scope || observed.scope != scope || observed.token != expected_token {
        return Err(Rejection::Stale);
    }
    if observed.quiescence != Quiescence::Established
        || !matches_claim(observed.address, claim.state.address, claim.owner)
        || !matches_claim(observed.route, claim.state.route, claim.owner)
    {
        return Err(Rejection::Conflict);
    }
    Ok(Plan {
        before: claim.state,
        after: desired,
    })
}
