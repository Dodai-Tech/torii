//! In-memory DHCPv4 discover and selection experiment; no packets are sent.
//!
//! This state is lost on restart and must never be used as a production lease
//! authority. A caller must serialize access and provide nondecreasing seconds.

use std::net::Ipv4Addr;

use crate::dhcp::{Lease, Pool, PoolError};
use crate::dhcp_wire::{self, Kind, NetworkOptions, PacketError, ReplySettings};

/// Hard upper bound on the number of retained offers and leases.
pub const MAX_SESSIONS: usize = 4096;

/// Errors in the offline session experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionError {
    /// A packet is malformed or an encoded reply is invalid.
    Packet,
    /// An allocator invariant was violated.
    Pool,
    /// Time went backwards; state is unchanged.
    ClockRegression,
    /// A nonzero lifetime or capacity is required, or a deadline overflowed.
    InvalidSettings,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for SessionError {}

impl From<PacketError> for SessionError {
    fn from(_: PacketError) -> Self {
        Self::Packet
    }
}

impl From<PoolError> for SessionError {
    fn from(_: PoolError) -> Self {
        Self::Pool
    }
}

/// Caller-supplied limits and identity of this offline DHCP server.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// Server identifier included in replies.
    pub server: Ipv4Addr,
    /// Maximum concurrent offers and committed leases combined.
    pub capacity: usize,
    /// Offer lifetime in seconds.
    pub offer_seconds: u32,
    /// Lease lifetime in seconds.
    pub lease_seconds: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Offered,
    Committed,
}

#[derive(Debug)]
struct Entry {
    identity: Vec<u8>,
    xid: [u8; 4],
    renewal_xid: Option<[u8; 4]>,
    address: Ipv4Addr,
    expires: u64,
    phase: Phase,
}

/// A bounded, process-local session state; not a running DHCP server.
#[derive(Debug)]
pub struct Sessions {
    pool: Pool,
    settings: Settings,
    network: Option<NetworkOptions>,
    entries: Vec<Entry>,
    last_now: Option<u64>,
}

impl Sessions {
    /// Create an empty session store. No external reservations are supported yet.
    ///
    /// # Errors
    /// Returns [`SessionError::InvalidSettings`] for zero capacity or lifetimes,
    /// or capacity greater than [`MAX_SESSIONS`].
    pub fn new(pool: Pool, settings: Settings) -> Result<Self, SessionError> {
        if !(1..=MAX_SESSIONS).contains(&settings.capacity)
            || settings.offer_seconds == 0
            || settings.lease_seconds == 0
        {
            return Err(SessionError::InvalidSettings);
        }
        Ok(Self {
            pool,
            settings,
            network: None,
            entries: Vec::new(),
            last_now: None,
        })
    }

    /// Create a session store that emits explicitly configured LAN options.
    ///
    /// This initial mode requires the DHCP server identifier to be the gateway:
    /// the current allocator only excludes the gateway from the pool. Resolvers
    /// must not be allocatable pool addresses; a gateway resolver is permitted.
    /// # Errors
    /// Rejects inconsistent gateway, pool, subnet or server settings, and the
    /// invalid limits described by [`Self::new`].
    pub fn with_network(
        pool: Pool,
        settings: Settings,
        network: NetworkOptions,
    ) -> Result<Self, SessionError> {
        if !network.matches_pool(&pool, settings.server) {
            return Err(SessionError::InvalidSettings);
        }
        let mut sessions = Self::new(pool, settings)?;
        sessions.network = Some(network);
        Ok(sessions)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_gateway(&self, gateway: Ipv4Addr, prefix: u8) -> bool {
        self.network.is_some()
            && self.settings.server == gateway
            && self.pool.matches_network(gateway, prefix)
    }

    /// Process one direct-client packet and return an OFFER/ACK or no response.
    ///
    /// The caller supplies monotonically nondecreasing seconds. Offers and
    /// leases expire at their deadline. Selecting retransmissions do not extend
    /// a lease; a matching bound request with a new transaction extends it.
    /// A retransmission of the most recent bound transaction does not extend it.
    /// Older transaction IDs are not retained, so this is not replay protection.
    /// Unknown identities, addresses and selections of another server are ignored.
    /// Capacity is shared between offers and leases; exhaustion is a no-op.
    ///
    /// # Errors
    /// Returns an error for invalid packets, allocator failures, clock regression,
    /// or deadline overflow. Failed requests do not create an offer or lease.
    pub fn handle(&mut self, packet: &[u8], now: u64) -> Result<Option<Vec<u8>>, SessionError> {
        let request = dhcp_wire::parse(packet)?;
        if self.last_now.is_some_and(|last| now < last) {
            return Err(SessionError::ClockRegression);
        }
        self.last_now = Some(now);
        // Client-identifier and MAC identity spaces must not overlap. Removing
        // option 61 later creates a different identity, never an alias.
        let identity = match request.client_identifier {
            Some(id) => [vec![1], id.to_vec()].concat(),
            None => [vec![0], request.mac.to_vec()].concat(),
        };
        let entry = self
            .entries
            .iter()
            .find(|e| e.identity == identity && e.expires > now);
        let (address, expires, phase, replacing, selection_xid, renewal_xid) = match request.kind {
            Kind::Discover => {
                if let Some(e) = entry {
                    if e.xid != request.xid || e.phase != Phase::Offered {
                        return Ok(None);
                    }
                    (e.address, e.expires, Phase::Offered, true, e.xid, None)
                } else {
                    if self.entries.iter().filter(|e| e.expires > now).count()
                        >= self.settings.capacity
                    {
                        return Ok(None);
                    }
                    // Internal allocator IDs are fixed-size and disjoint from
                    // the new client marker, even for 255-byte wire IDs.
                    let active: Vec<_> = self.entries.iter().filter(|e| e.expires > now).collect();
                    let ids: Vec<_> = (0..active.len()).map(usize::to_be_bytes).collect();
                    let leases: Vec<_> = active
                        .iter()
                        .zip(&ids)
                        .map(|(e, id)| Lease {
                            client: id,
                            address: e.address,
                            expires_at: e.expires,
                        })
                        .collect();
                    let Some(address) = self.pool.candidate(&[0], &[], &leases, now)? else {
                        return Ok(None);
                    };
                    let expires = now
                        .checked_add(u64::from(self.settings.offer_seconds))
                        .ok_or(SessionError::InvalidSettings)?;
                    (address, expires, Phase::Offered, false, request.xid, None)
                }
            }
            Kind::SelectingRequest => {
                if request.selected_server != Some(self.settings.server) {
                    return Ok(None);
                }
                let Some(e) = entry else {
                    return Ok(None);
                };
                if e.xid != request.xid || request.requested_address != Some(e.address) {
                    return Ok(None);
                }
                let expires = if e.phase == Phase::Committed {
                    e.expires
                } else {
                    now.checked_add(u64::from(self.settings.lease_seconds))
                        .ok_or(SessionError::InvalidSettings)?
                };
                (
                    e.address,
                    expires,
                    Phase::Committed,
                    true,
                    e.xid,
                    e.renewal_xid,
                )
            }
            Kind::BoundRequest => {
                let Some(e) = entry else {
                    return Ok(None);
                };
                if e.phase != Phase::Committed || request.client_address != Some(e.address) {
                    return Ok(None);
                }
                let expires = if e.renewal_xid == Some(request.xid) {
                    e.expires
                } else {
                    now.checked_add(u64::from(self.settings.lease_seconds))
                        .ok_or(SessionError::InvalidSettings)?
                };
                (
                    e.address,
                    expires,
                    Phase::Committed,
                    true,
                    e.xid,
                    Some(request.xid),
                )
            }
        };
        let lease_seconds = if phase == Phase::Committed {
            u32::try_from(expires - now).map_err(|_| SessionError::InvalidSettings)?
        } else {
            self.settings.lease_seconds
        };
        let reply_settings = ReplySettings {
            address,
            server: self.settings.server,
            lease_seconds,
        };
        let response = match &self.network {
            Some(network) => dhcp_wire::reply_with_network(&request, reply_settings, network)?,
            None => dhcp_wire::reply(&request, reply_settings)?,
        };
        self.entries
            .retain(|e| e.expires > now && (!replacing || e.identity != identity));
        self.entries.push(Entry {
            identity,
            xid: selection_xid,
            renewal_xid,
            address,
            expires,
            phase,
        });
        Ok(Some(response))
    }
}
