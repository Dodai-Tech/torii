//! Offline IPv4 DHCP pool validation and allocation candidates.
//!
//! This module does not implement DHCP packets, persistence, synchronization,
//! duplicate-address detection, or a server. A caller must serialize allocation
//! and persist leases atomically before using an address.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::Config;

/// Validated inclusive address pool for one gateway LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Pool {
    start: Ipv4Addr,
    end: Ipv4Addr,
    router: Ipv4Addr,
    prefix: u8,
}

/// A client-specific fixed address; the client identifier is an opaque byte string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation<'a> {
    /// Opaque client identifier (1 through 255 bytes).
    pub client: &'a [u8],
    /// Reserved address in the pool, distinct from the router.
    pub address: Ipv4Addr,
}

/// A lease snapshot. Expiration and `now` use the same caller-defined time unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease<'a> {
    /// Opaque client identifier (1 through 255 bytes).
    pub client: &'a [u8],
    /// Leased address in the pool, distinct from the router.
    pub address: Ipv4Addr,
    /// Lease is active only while this value is strictly greater than `now`.
    pub expires_at: u64,
}

/// Why pool validation or allocation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PoolError {
    /// A gateway's validated LAN address or prefix invariant was violated.
    GatewayInvariant,
    /// Pool endpoints are reversed, outside the subnet, or not usable host addresses.
    InvalidRange,
    /// A client identifier is empty or longer than 255 bytes.
    InvalidClient,
    /// An active lease or reservation refers to an address outside the pool or to the router.
    InvalidBinding,
    /// Two reservations use the same client or address.
    DuplicateReservation,
    /// Two active leases use the same client or address.
    DuplicateLease,
    /// An active lease conflicts with a reservation's client or address.
    ConflictingBinding,
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for PoolError {}

impl Pool {
    /// Create a pool in the LAN subnet of an already validated gateway config.
    ///
    /// The router may lie inside the range; it is excluded from allocation.
    /// # Errors
    /// Returns [`PoolError::InvalidRange`] for unusable endpoints or
    /// [`PoolError::GatewayInvariant`] if the config's LAN invariant is broken.
    pub fn from_gateway(
        config: &Config,
        start: Ipv4Addr,
        end: Ipv4Addr,
    ) -> Result<Self, PoolError> {
        let router = config
            .lan_address()
            .parse::<Ipv4Addr>()
            .map_err(|_| PoolError::GatewayInvariant)?;
        let prefix = config.lan_prefix();
        if !(1..=30).contains(&prefix) {
            return Err(PoolError::GatewayInvariant);
        }
        let host_mask = u32::MAX >> prefix;
        let network = u32::from(router) & !host_mask;
        let broadcast = network | host_mask;
        let first = u32::from(start);
        let last = u32::from(end);
        // Match gateway unicast exclusions across the whole interval, not just
        // its endpoints: a wide prefix may span loopback or link-local space.
        let forbidden = [
            (0x0000_0000, 0x00ff_ffff), // 0/8
            (0x7f00_0000, 0x7fff_ffff), // loopback
            (0xa9fe_0000, 0xa9fe_ffff), // link-local
            (0xe000_0000, u32::MAX),    // multicast and reserved
        ];
        if first > last
            || first <= network
            || last >= broadcast
            || forbidden
                .iter()
                .any(|&(low, high)| first <= high && last >= low)
        {
            return Err(PoolError::InvalidRange);
        }
        Ok(Self {
            start,
            end,
            router,
            prefix,
        })
    }

    pub(crate) fn matches_network(&self, router: Ipv4Addr, prefix: u8) -> bool {
        self.router == router && self.prefix == prefix
    }

    pub(crate) fn allocates(&self, address: Ipv4Addr) -> bool {
        address >= self.start && address <= self.end && address != self.router
    }

    /// Choose an existing active lease, a reserved address, or the lowest free address.
    ///
    /// Reservations and active leases must form a consistent snapshot. Expired
    /// leases (including at exactly `now`) are ignored. Runtime is bounded by the
    /// number of snapshot entries, not the number of addresses in the subnet.
    /// Returns `Ok(None)` when no address is available.
    ///
    /// # Errors
    /// Returns a [`PoolError`] when client IDs or snapshot bindings are invalid,
    /// duplicated, or inconsistent. No state is mutated, even on success.
    pub fn candidate(
        &self,
        client: &[u8],
        reservations: &[Reservation<'_>],
        leases: &[Lease<'_>],
        now: u64,
    ) -> Result<Option<Ipv4Addr>, PoolError> {
        valid_client(client)?;
        let mut reserved_by_client = BTreeMap::new();
        let mut reserved_by_address = BTreeMap::new();
        for binding in reservations {
            valid_client(binding.client)?;
            self.validate_address(binding.address)?;
            if reserved_by_client
                .insert(binding.client, binding.address)
                .is_some()
                || reserved_by_address
                    .insert(binding.address, binding.client)
                    .is_some()
            {
                return Err(PoolError::DuplicateReservation);
            }
        }
        let mut active_by_client = BTreeMap::new();
        let mut active_by_address = BTreeMap::new();
        for lease in leases.iter().filter(|lease| lease.expires_at > now) {
            valid_client(lease.client)?;
            self.validate_address(lease.address)?;
            if active_by_client
                .insert(lease.client, lease.address)
                .is_some()
                || active_by_address
                    .insert(lease.address, lease.client)
                    .is_some()
            {
                return Err(PoolError::DuplicateLease);
            }
            if reserved_by_client
                .get(lease.client)
                .is_some_and(|address| *address != lease.address)
                || reserved_by_address
                    .get(&lease.address)
                    .is_some_and(|owner| *owner != lease.client)
            {
                return Err(PoolError::ConflictingBinding);
            }
        }
        if let Some(address) = active_by_client
            .get(client)
            .or_else(|| reserved_by_client.get(client))
        {
            return Ok(Some(*address));
        }
        let mut occupied = BTreeSet::new();
        occupied.extend(reserved_by_address.keys().copied());
        occupied.extend(active_by_address.keys().copied());
        if (self.start..=self.end).contains(&self.router) {
            occupied.insert(self.router);
        }
        let mut next = u32::from(self.start);
        let end = u32::from(self.end);
        for address in occupied {
            let address = u32::from(address);
            if address > next {
                break;
            }
            if address == next {
                // Valid LAN host addresses are strictly below the broadcast address.
                next += 1;
            }
        }
        Ok((next <= end).then(|| Ipv4Addr::from(next)))
    }

    fn validate_address(&self, address: Ipv4Addr) -> Result<(), PoolError> {
        if !(self.start..=self.end).contains(&address) || address == self.router {
            return Err(PoolError::InvalidBinding);
        }
        Ok(())
    }
}

fn valid_client(client: &[u8]) -> Result<(), PoolError> {
    if client.is_empty() || client.len() > 255 {
        Err(PoolError::InvalidClient)
    } else {
        Ok(())
    }
}
