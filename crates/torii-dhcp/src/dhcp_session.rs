//! In-memory DHCPv4 discover and selection experiment; no packets are sent.
//!
//! This state is lost on restart and must never be used as a production lease
//! authority. A caller must serialize access and provide nondecreasing seconds.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Instant;

use crate::dhcp::{Lease, Pool, PoolError, Reservation as PoolReservation};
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
    /// An explicitly configured reservation was invalid or duplicated.
    Reservation(PoolError),
    /// Time went backwards; state is unchanged.
    ClockRegression,
    /// A checkpoint has an invalid or ambiguous binding or time.
    InvalidCheckpoint,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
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

/// A DHCP identity. A hardware address and option 61 occupy distinct spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReservationIdentity {
    /// Ethernet hardware address used only when option 61 is absent.
    Mac([u8; 6]),
    /// Exact opaque option 61 bytes, between 1 and 255 bytes inclusive.
    ClientIdentifier(Vec<u8>),
}

/// One fixed in-pool address for an explicit DHCP identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    /// The identity that may receive this address.
    pub identity: ReservationIdentity,
    /// Address in the pool, excluding the router.
    pub address: Ipv4Addr,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FixedReservation {
    identity: Vec<u8>,
    address: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Phase {
    Offered,
    Committed,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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
    reservations: Vec<FixedReservation>,
    entries: Vec<Entry>,
    last_now: Option<u64>,
}

/// Single-use, process-local handoff of sessions and their original configuration.
///
/// This opaque value is neither serializable nor cloneable. It is not a reboot
/// checkpoint or a substitute for a durable lease authority. Both sides must
/// use the same nondecreasing clock, including elapsed time while suspended;
/// the caller must quiesce all other writers and never use a forked copy.
#[derive(Debug)]
pub struct SessionHandoff {
    sessions: Sessions,
    captured: u64,
    instant: Instant,
}

impl SessionHandoff {
    /// Resume the consumed session state without extending any lease.
    ///
    /// The caller must pass seconds from the very same continuous clock used
    /// before the handoff; `now` must account for the whole interval including
    /// suspend. A monotonic elapsed-time check rejects obvious clock regression,
    /// but cannot attest the caller's clock or detect every suspend behavior.
    /// Offers are not restored. Expired leases are discarded.
    ///
    /// # Errors
    /// Returns an error if time regresses or cannot account for elapsed time
    /// rounded up to whole seconds. On error the single-use handoff is discarded.
    pub fn resume(mut self, now: u64) -> Result<Sessions, SessionError> {
        let elapsed = Instant::now()
            .checked_duration_since(self.instant)
            .ok_or(SessionError::ClockRegression)?;
        let minimum = elapsed
            .as_secs()
            .saturating_add(u64::from(elapsed.subsec_nanos() != 0));
        if now
            .checked_sub(self.captured)
            .is_none_or(|delta| delta < minimum)
        {
            return Err(SessionError::ClockRegression);
        }
        self.sessions.entries.retain(|entry| entry.expires > now);
        self.sessions.last_now = Some(now);
        Ok(self.sessions)
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(serde::Serialize)]
struct CheckpointConfig<'a> {
    pool: Pool,
    settings: Settings,
    network: &'a Option<NetworkOptions>,
    reservations: &'a [FixedReservation],
}

#[cfg(any(target_os = "linux", test))]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    version: u8,
    boot_id: String,
    captured: u64,
    config: Vec<u8>,
    entries: Vec<Entry>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckpointRestoreError {
    Malformed,
    DifferentBoot,
    ConfigurationMismatch,
    ClockRegression,
}

impl Sessions {
    #[cfg(any(target_os = "linux", test))]
    fn checkpoint_config(&self) -> Result<Vec<u8>, SessionError> {
        serde_json::to_vec(&CheckpointConfig {
            pool: self.pool,
            settings: self.settings,
            network: &self.network,
            reservations: &self.reservations,
        })
        .map_err(|_| SessionError::InvalidCheckpoint)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn checkpoint(&self, boot_id: &str, now: u64) -> Result<Vec<u8>, SessionError> {
        #[derive(serde::Serialize)]
        struct Borrowed<'a> {
            version: u8,
            boot_id: &'a str,
            captured: u64,
            config: Vec<u8>,
            entries: &'a [Entry],
        }
        if self.last_now.is_some_and(|last| now < last) {
            return Err(SessionError::ClockRegression);
        }
        serde_json::to_vec(&Borrowed {
            version: 1,
            boot_id,
            captured: now,
            config: self.checkpoint_config()?,
            entries: &self.entries,
        })
        .map_err(|_| SessionError::InvalidCheckpoint)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn restore_checkpoint(
        mut self,
        bytes: &[u8],
        boot_id: &str,
        now: u64,
    ) -> Result<Self, CheckpointRestoreError> {
        if !self.is_pristine() {
            return Err(CheckpointRestoreError::Malformed);
        }
        let saved: Checkpoint =
            serde_json::from_slice(bytes).map_err(|_| CheckpointRestoreError::Malformed)?;
        if saved.version != 1 {
            return Err(CheckpointRestoreError::Malformed);
        }
        if saved.boot_id != boot_id {
            return Err(CheckpointRestoreError::DifferentBoot);
        }
        if saved.config
            != self
                .checkpoint_config()
                .map_err(|_| CheckpointRestoreError::Malformed)?
        {
            return Err(CheckpointRestoreError::ConfigurationMismatch);
        }
        if saved.captured > now {
            return Err(CheckpointRestoreError::ClockRegression);
        }
        if saved.entries.len() > self.settings.capacity || saved.entries.len() > MAX_SESSIONS {
            return Err(CheckpointRestoreError::Malformed);
        }
        let mut identities = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for entry in &saved.entries {
            let identity_valid = match entry.identity.as_slice() {
                [0, _, _, _, _, _, _] => true,
                [1, id @ ..] => !id.is_empty() && id.len() <= 255,
                _ => false,
            };
            let limit = match entry.phase {
                Phase::Offered => self.settings.offer_seconds,
                Phase::Committed => self.settings.lease_seconds,
            };
            if !identity_valid
                || !identities.insert(&entry.identity)
                || !addresses.insert(entry.address)
                || !self.pool.allocates(entry.address)
                || entry.expires <= saved.captured
                || entry.expires - saved.captured > u64::from(limit)
                || (entry.phase == Phase::Offered && entry.renewal_xid.is_some())
                || self.reservations.iter().any(|r| {
                    (r.identity == entry.identity && r.address != entry.address)
                        || (r.address == entry.address && r.identity != entry.identity)
                })
            {
                return Err(CheckpointRestoreError::Malformed);
            }
        }
        self.entries = saved
            .entries
            .into_iter()
            .filter(|e| e.expires > now)
            .collect();
        self.last_now = Some(now);
        Ok(self)
    }

    #[cfg(any(unix, test))]
    pub(crate) fn is_pristine(&self) -> bool {
        self.last_now.is_none() && self.entries.is_empty()
    }

    /// Create an empty session store with no reservations.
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
            reservations: Vec::new(),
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

    /// Configure fixed reservations before handling any packets.
    ///
    /// Reservations are exclusive, including while their owners are offline;
    /// changing this set requires a new session store. A MAC reservation matches
    /// only packets without option 61. This does not authenticate clients.
    ///
    /// # Errors
    /// [`SessionError::Reservation`] identifies invalid identifiers, duplicate
    /// identities or addresses, and addresses outside the pool or the router.
    /// [`SessionError::InvalidSettings`] means processing has begun or the set
    /// exceeds [`MAX_SESSIONS`].
    pub fn with_reservations(
        mut self,
        reservations: Vec<Reservation>,
    ) -> Result<Self, SessionError> {
        if self.last_now.is_some()
            || !self.reservations.is_empty()
            || reservations.len() > MAX_SESSIONS
        {
            return Err(SessionError::InvalidSettings);
        }
        let mut identities = BTreeSet::new();
        let mut fixed = Vec::with_capacity(reservations.len());
        for reservation in reservations {
            let identity = match reservation.identity {
                ReservationIdentity::Mac(mac) => [vec![0], mac.to_vec()].concat(),
                ReservationIdentity::ClientIdentifier(id) => {
                    if id.is_empty() || id.len() > 255 {
                        return Err(SessionError::Reservation(PoolError::InvalidClient));
                    }
                    [vec![1], id].concat()
                }
            };
            if !identities.insert(identity.clone()) {
                return Err(SessionError::Reservation(PoolError::DuplicateReservation));
            }
            fixed.push(FixedReservation {
                identity,
                address: reservation.address,
            });
        }
        let ids: Vec<_> = (0..fixed.len()).map(usize::to_be_bytes).collect();
        let bindings: Vec<_> = fixed
            .iter()
            .zip(&ids)
            .map(|(r, id)| PoolReservation {
                client: id,
                address: r.address,
            })
            .collect();
        self.pool
            .candidate(&[0], &bindings, &[], 0)
            .map_err(SessionError::Reservation)?;
        self.reservations = fixed;
        Ok(self)
    }

    /// Consume this store for a bounded, single-use, in-process handoff.
    ///
    /// Only committed, currently active leases are handed off; offers are
    /// discarded. Existing configuration and reservations move with the store,
    /// preventing an accidental restore into a different pool. The caller must
    /// stop all packet processing and keep the same continuous time source.
    /// This does not persist leases, handle reboot, or establish that a previous
    /// server process stopped. On failure the consumed store is discarded.
    ///
    /// # Errors
    /// Rejects a regressed clock or inconsistent active identities, addresses,
    /// reservations or deadlines. No lease time is extended.
    pub fn into_handoff(mut self, now: u64) -> Result<SessionHandoff, SessionError> {
        let instant = Instant::now();
        if self.last_now.is_some_and(|last| now < last) {
            return Err(SessionError::ClockRegression);
        }
        self.entries
            .retain(|entry| entry.phase == Phase::Committed && entry.expires > now);
        if self.entries.len() > self.settings.capacity || self.entries.len() > MAX_SESSIONS {
            return Err(SessionError::InvalidCheckpoint);
        }
        let mut identities = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for entry in &self.entries {
            let identity_valid = match entry.identity.as_slice() {
                [0, _, _, _, _, _, _] => true,
                [1, id @ ..] => !id.is_empty() && id.len() <= 255,
                _ => false,
            };
            if !identity_valid
                || !identities.insert(&entry.identity)
                || !addresses.insert(entry.address)
                || !self.pool.allocates(entry.address)
                || entry.expires - now > u64::from(self.settings.lease_seconds)
                || self.reservations.iter().any(|reservation| {
                    (reservation.identity == entry.identity && reservation.address != entry.address)
                        || (reservation.address == entry.address
                            && reservation.identity != entry.identity)
                })
            {
                return Err(SessionError::InvalidCheckpoint);
            }
        }
        self.last_now = Some(now);
        Ok(SessionHandoff {
            sessions: self,
            captured: now,
            instant,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_gateway(&self, gateway: Ipv4Addr, prefix: u8) -> bool {
        self.network.is_some()
            && self.settings.server == gateway
            && self.pool.matches_network(gateway, prefix)
    }

    // Give each distinct identity a small allocator ID. A wire option 61 may
    // contain 255 bytes, so our tagged internal identity cannot itself be an
    // allocator ID (which is limited to 255 bytes). All views use the same map.
    fn candidate(&self, identity: &[u8], now: u64) -> Result<Option<Ipv4Addr>, SessionError> {
        let mut identity_ids = BTreeMap::<&[u8], usize>::new();
        for reservation in &self.reservations {
            let next = identity_ids.len();
            identity_ids.entry(&reservation.identity).or_insert(next);
        }
        let active: Vec<_> = self.entries.iter().filter(|e| e.expires > now).collect();
        for entry in &active {
            let next = identity_ids.len();
            identity_ids.entry(&entry.identity).or_insert(next);
        }
        let next = identity_ids.len();
        let request_id = *identity_ids.entry(identity).or_insert(next);
        let ids: Vec<_> = (0..identity_ids.len()).map(usize::to_be_bytes).collect();
        let reservations: Vec<_> = self
            .reservations
            .iter()
            .map(|r| PoolReservation {
                client: &ids[identity_ids[r.identity.as_slice()]],
                address: r.address,
            })
            .collect();
        let leases: Vec<_> = active
            .iter()
            .map(|e| Lease {
                client: &ids[identity_ids[e.identity.as_slice()]],
                address: e.address,
                expires_at: e.expires,
            })
            .collect();
        Ok(self
            .pool
            .candidate(&ids[request_id], &reservations, &leases, now)?)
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
                    let Some(address) = self.candidate(&identity, now)? else {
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

#[cfg(test)]
mod handoff_tests {
    use super::*;

    fn ip(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 10, n)
    }
    fn sessions() -> Sessions {
        let config =
            torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))
                .expect("config");
        let pool = Pool::from_gateway(&config, ip(2), ip(9)).expect("pool");
        Sessions::new(
            pool,
            Settings {
                server: ip(1),
                capacity: 4,
                offer_seconds: 10,
                lease_seconds: 60,
            },
        )
        .expect("settings")
        .with_reservations(vec![Reservation {
            identity: ReservationIdentity::Mac([2, 0, 0, 0, 0, 1]),
            address: ip(2),
        }])
        .expect("reservation")
    }
    #[test]
    fn checkpoint_preserves_expiry_reservations_and_rejects_mismatch() {
        let mut original = sessions();
        original
            .entries
            .push(entry(vec![0, 2, 0, 0, 0, 0, 1], 2, 60, Phase::Committed));
        let data = original.checkpoint("boot-a", 10).expect("checkpoint");
        assert_eq!(
            sessions()
                .restore_checkpoint(&data, "boot-b", 11)
                .unwrap_err(),
            CheckpointRestoreError::DifferentBoot
        );
        assert_eq!(
            sessions()
                .restore_checkpoint(&data, "boot-a", 9)
                .unwrap_err(),
            CheckpointRestoreError::ClockRegression
        );
        let mut changed = sessions();
        changed.settings.lease_seconds = 61;
        assert_eq!(
            changed.restore_checkpoint(&data, "boot-a", 11).unwrap_err(),
            CheckpointRestoreError::ConfigurationMismatch
        );
        assert_eq!(
            sessions()
                .restore_checkpoint(b"{", "boot-a", 11)
                .unwrap_err(),
            CheckpointRestoreError::Malformed
        );
        let recovered = sessions()
            .restore_checkpoint(&data, "boot-a", 11)
            .expect("recover");
        assert_eq!(recovered.entries.len(), 1);
        assert_eq!(recovered.entries[0].expires, 60);
        assert_eq!(
            recovered
                .candidate(&[0, 2, 0, 0, 0, 0, 9], 11)
                .expect("allocation"),
            Some(ip(3))
        );
        let expired = sessions()
            .restore_checkpoint(&data, "boot-a", 60)
            .expect("expired");
        assert!(expired.entries.is_empty());
        assert_eq!(
            expired
                .candidate(&[0, 2, 0, 0, 0, 0, 9], 60)
                .expect("allocation"),
            Some(ip(3))
        );
    }

    #[test]
    fn checkpoint_rejects_conflicting_and_duplicate_entries() {
        let mut s = sessions();
        s.entries
            .push(entry(vec![0, 2, 0, 0, 0, 0, 1], 2, 60, Phase::Committed));
        s.entries
            .push(entry(vec![0, 2, 0, 0, 0, 0, 9], 2, 60, Phase::Committed));
        let data = s.checkpoint("boot-a", 10).expect("encode");
        assert!(sessions().restore_checkpoint(&data, "boot-a", 11).is_err());
    }

    fn entry(id: Vec<u8>, address: u8, expires: u64, phase: Phase) -> Entry {
        Entry {
            identity: id,
            xid: [1; 4],
            renewal_xid: Some([2; 4]),
            address: ip(address),
            expires,
            phase,
        }
    }
    fn mac(n: u8) -> Vec<u8> {
        vec![0, 2, 0, 0, 0, 0, n]
    }

    #[test]
    fn committed_handoff_retains_deadline_and_reservations_but_drops_offers() {
        let mut s = sessions();
        s.last_now = Some(10);
        s.entries.push(entry(mac(1), 2, 60, Phase::Committed));
        s.entries.push(entry(mac(2), 3, 20, Phase::Offered));
        let s = s
            .into_handoff(10)
            .expect("export")
            .resume(11)
            .expect("resume");
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.entries[0].expires, 60);
        assert_eq!(s.entries[0].renewal_xid, Some([2; 4]));
        assert_eq!(s.candidate(&mac(3), 11).expect("candidate"), Some(ip(3)));
        assert_eq!(s.last_now, Some(11));
    }

    #[test]
    fn expired_lease_is_not_resurrected_and_clock_regression_fails() {
        let mut s = sessions();
        s.entries.push(entry(mac(1), 2, 11, Phase::Committed));
        assert!(
            s.into_handoff(10)
                .expect("export")
                .resume(11)
                .expect("resume")
                .entries
                .is_empty()
        );
        let mut s = sessions();
        s.last_now = Some(12);
        assert!(matches!(
            s.into_handoff(11),
            Err(SessionError::ClockRegression)
        ));
        assert!(matches!(
            sessions().into_handoff(10).expect("export").resume(9),
            Err(SessionError::ClockRegression)
        ));
    }

    #[test]
    fn malformed_duplicate_conflicting_out_of_pool_and_long_leases_fail_closed() {
        let invalid = vec![
            vec![entry(vec![1], 3, 20, Phase::Committed)],
            vec![entry(vec![0; 8], 3, 20, Phase::Committed)],
            vec![entry(mac(1), 3, 20, Phase::Committed)],
            vec![entry(mac(3), 2, 20, Phase::Committed)],
            vec![entry(mac(3), 10, 20, Phase::Committed)],
            vec![entry(mac(3), 3, 71, Phase::Committed)],
            vec![
                entry(mac(3), 3, 20, Phase::Committed),
                entry(mac(3), 4, 20, Phase::Committed),
            ],
            vec![
                entry(mac(3), 3, 20, Phase::Committed),
                entry(mac(4), 3, 20, Phase::Committed),
            ],
        ];
        for entries in invalid {
            let mut s = sessions();
            s.entries = entries;
            assert!(matches!(
                s.into_handoff(10),
                Err(SessionError::InvalidCheckpoint)
            ));
        }
    }

    #[test]
    fn option61_identity_does_not_alias_mac_and_full_length_is_valid() {
        let mut s = sessions();
        let mut id = vec![1];
        id.extend([7; 255]);
        s.entries.push(entry(id, 3, 20, Phase::Committed));
        s.entries.push(entry(mac(1), 2, 20, Phase::Committed));
        assert_eq!(
            s.into_handoff(10)
                .expect("export")
                .resume(11)
                .expect("resume")
                .entries
                .len(),
            2
        );
    }
}
