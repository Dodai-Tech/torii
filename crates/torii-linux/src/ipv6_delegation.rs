//! Offline delegated-prefix intent. It never enables IPv6 or modifies the host.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

/// One logical LAN and its explicit, stable index within the delegated prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lan {
    /// A unique ASCII logical name, not necessarily an interface name.
    pub name: String,
    /// Zero-based /64 subnet index; never inferred from list ordering.
    pub subnet_index: u64,
}

/// One derived canonical /64, with no implied router address or access grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Assignment {
    /// The logical LAN name.
    pub name: String,
    /// The canonical network address. The prefix length is always 64.
    pub network: Ipv6Addr,
}

/// Validated offline intent with caller-supplied clock deadlines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Delegation {
    assignments: Vec<Assignment>,
    received_at: u64,
    preferred_until: u64,
    valid_until: u64,
}

/// No traffic authorization is conferred by a delegation plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exposure {
    /// WAN and inter-LAN exposure remain unauthorized by this planner.
    Deny,
}

/// A proposed lifecycle action, not an instruction to apply changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lifecycle {
    /// Prefix is valid and preferred.
    Preferred,
    /// Prefix is valid but must no longer be preferred for new addresses.
    Deprecated,
    /// Prefix validity expired or the caller explicitly disabled/withdrew it.
    Withdraw,
}

impl Delegation {
    pub(crate) const fn received_at(&self) -> u64 {
        self.received_at
    }

    pub(crate) const fn deadlines(&self) -> (u64, u64) {
        (self.preferred_until, self.valid_until)
    }

    /// Sorted assignments; no implicit WAN exposure or inter-LAN access is granted.
    #[must_use]
    pub fn assignments(&self) -> &[Assignment] {
        &self.assignments
    }

    /// The plan does not authorize WAN or inter-LAN exposure.
    #[must_use]
    pub const fn exposure(&self) -> Exposure {
        Exposure::Deny
    }

    /// Compute an offline lifecycle intent from a caller-controlled continuous clock.
    /// Disabling immediately requests withdrawal even while the prefix remains valid.
    ///
    /// # Errors
    /// Rejects a time earlier than the observation used to construct this plan.
    pub fn lifecycle(&self, enabled: bool, now: u64) -> Result<Lifecycle, &'static str> {
        if now < self.received_at {
            return Err("clock regressed");
        }
        if !enabled || now >= self.valid_until {
            Ok(Lifecycle::Withdraw)
        } else if now >= self.preferred_until {
            Ok(Lifecycle::Deprecated)
        } else {
            Ok(Lifecycle::Preferred)
        }
    }
}

/// Validate an explicitly approved prefix and deterministically map requested LAN slots.
///
/// Only canonical global-unicast (`2000::/3`) or unique-local (`fc00::/7`)
/// prefixes of length at most /64 are accepted. Each LAN must carry an explicit
/// unique index: adding or reordering LANs cannot silently renumber other LANs.
/// Zero valid lifetime represents withdrawal and must not construct a new plan.
/// Times are relative seconds from a caller-supplied continuous clock; this API
/// cannot authenticate a delegation or validate clock provenance across reboot.
/// A caller must separately withdraw old assignments on replacement or disable.
///
/// # Errors
/// Rejects missing approval, invalid prefix or LAN slots, lifetime overflow or
/// inconsistent lifetimes. No networking, advertisements or policy are applied.
pub fn plan(
    approved: bool,
    prefix: Ipv6Addr,
    prefix_len: u8,
    lans: &[Lan],
    received_at: u64,
    preferred_seconds: u64,
    valid_seconds: u64,
) -> Result<Delegation, &'static str> {
    if !approved {
        return Err("explicit approval required");
    }
    if !(3..=64).contains(&prefix_len) || lans.is_empty() || lans.len() > 256 {
        return Err("invalid prefix length or LAN count");
    }
    let bits = u128::from(prefix);
    let mask = u128::MAX << (128 - prefix_len);
    if bits & !mask != 0 {
        return Err("prefix must be canonical");
    }
    // Reject prefixes encompassing outside the selected unicast address class.
    let global = prefix_len >= 3 && bits >> 125 == 0b001;
    let ula = prefix_len >= 7 && bits >> 121 == 0b111_1110;
    if !global && !ula {
        return Err("prefix must be global unicast or unique local");
    }
    if valid_seconds == 0 || preferred_seconds > valid_seconds {
        return Err("invalid lifetimes; withdraw expired delegation separately");
    }
    let preferred_until = received_at
        .checked_add(preferred_seconds)
        .ok_or("lifetime overflow")?;
    let valid_until = received_at
        .checked_add(valid_seconds)
        .ok_or("lifetime overflow")?;
    let slot_count = 1u64 << (64 - prefix_len);
    let mut names = BTreeSet::new();
    let mut indices = BTreeSet::new();
    let mut assignments = Vec::with_capacity(lans.len());
    for lan in lans {
        if lan.name.is_empty()
            || lan.name.len() > 32
            || !lan
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !names.insert(&lan.name)
            || lan.subnet_index >= slot_count
            || !indices.insert(lan.subnet_index)
        {
            return Err("invalid or duplicate LAN name or subnet index");
        }
        assignments.push(Assignment {
            name: lan.name.clone(),
            network: Ipv6Addr::from(bits | (u128::from(lan.subnet_index) << 64)),
        });
    }
    assignments.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(Delegation {
        assignments,
        received_at,
        preferred_until,
        valid_until,
    })
}
