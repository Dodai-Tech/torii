//! Offline projection of reconciled IPv6 prefixes; no RA packets or host changes.

use crate::ipv6_delegation::{Assignment, Lifecycle};
use crate::ipv6_lifetime::{Clock, Intent, Reconciler};

/// Independent ownership assertion for the exact LAN and prefix in a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ownership {
    /// No authoritative ownership evidence is available.
    Unknown,
    /// The caller asserts exclusive authority over this exact scope.
    Established,
}

/// Caller-supplied scope, clock and delivery assumptions for one projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Context {
    /// Exact logical LAN and /64 for which ownership is asserted.
    pub scope: Assignment,
    /// Independently established scope ownership; never inferred from the prefix.
    pub ownership: Ownership,
    /// Same independently established continuous clock epoch as the reconciler.
    pub clock: Clock,
    /// Current clock seconds; must not precede the reconciled observation.
    pub now: u64,
    /// Conservatively bounded seconds from this sample until client receipt.
    /// This is a caller assertion, not a measured or enforced delivery bound.
    pub delivery_bound_seconds: u64,
}

/// Scoped prefix information intent, not an RA packet or proof of delivery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Advertisement {
    /// Exact LAN and canonical /64 to which the lifetimes apply.
    pub scope: Assignment,
    /// Finite preferred lifetime in seconds. Zero also means deprecated.
    pub preferred_seconds: u32,
    /// Finite valid lifetime in seconds. Zero expresses withdrawal intent.
    pub valid_seconds: u32,
}

/// Project one current reconciled lifecycle intent into finite RA-style lifetimes.
///
/// The caller must pass the same current reconciler instance that produced the
/// intent, establish scope ownership and clock continuity independently, and
/// prove the assumed delivery bound for every use. An extra second is deducted
/// for whole-second quantization. No advertisement is sent, scheduled, or
/// authorized by this function; the returned value must not be cached for later.
///
/// # Errors
/// Refuses unknown ownership or clock, mismatched scope, modified intent,
/// regressing time, and an intent from a previous reconciler revision.
pub fn project(
    reconciler: &Reconciler,
    intent: &Intent,
    context: &Context,
) -> Result<Advertisement, &'static str> {
    let bound = &intent.bound;
    if context.ownership != Ownership::Established || context.scope != bound.assignment {
        return Err("independent exact-scope ownership required");
    }
    if intent.assignment != bound.assignment || intent.lifecycle != bound.lifecycle {
        return Err("reconciled intent was modified");
    }
    if bound.revision != reconciler.revision() || !reconciler.contains_intent(bound) {
        return Err("stale reconciler revision");
    }
    if bound.epoch != reconciler.epoch()
        || context.clock != Clock::Established(bound.epoch)
        || context.now < bound.observed_at
    {
        return Err("clock provenance mismatch or regression");
    }
    let remaining = |deadline: u64| {
        let seconds = deadline
            .saturating_sub(context.now)
            .saturating_sub(context.delivery_bound_seconds)
            .saturating_sub(1);
        // 0xffffffff is the protocol's infinite-lifetime value; never emit it.
        u32::try_from(seconds.min(u64::from(u32::MAX - 1))).unwrap_or(u32::MAX - 1)
    };
    let valid_seconds = if bound.lifecycle == Lifecycle::Withdraw {
        0
    } else {
        remaining(bound.valid_until)
    };
    let preferred_seconds = if bound.lifecycle == Lifecycle::Preferred {
        remaining(bound.preferred_until).min(valid_seconds)
    } else {
        0
    };
    Ok(Advertisement {
        scope: bound.assignment.clone(),
        preferred_seconds,
        valid_seconds,
    })
}
