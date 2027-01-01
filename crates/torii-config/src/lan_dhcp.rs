//! Validated, explicit operator settings for the experimental LAN DHCP server.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawLanDhcp {
    /// Inclusive first allocatable LAN address.
    pool_start: Ipv4Addr,
    /// Inclusive last allocatable LAN address.
    pool_end: Ipv4Addr,
    /// Explicit resolver addresses, in advertised preference order.
    dns: Vec<Ipv4Addr>,
    /// Maximum concurrent offers and leases, 1–4096.
    capacity: usize,
    /// Offer lifetime in seconds, nonzero.
    offer_seconds: u32,
    /// Lease lifetime in seconds, nonzero.
    lease_seconds: u32,
    /// Fixed in-pool reservations.
    #[serde(default)]
    reservations: Vec<RawReservation>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawReservation {
    address: Ipv4Addr,
    /// Exactly six colon-separated hexadecimal octets, for clients without option 61.
    mac: Option<String>,
    /// Exact option 61 bytes as 2–255 colon-separated hexadecimal octets.
    client_id: Option<String>,
}

/// Validated fixed identity; MAC and DHCP option 61 are distinct namespaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReservationIdentity {
    /// Ethernet address, matched only when option 61 is absent.
    Mac([u8; 6]),
    /// Exact option 61 bytes.
    ClientIdentifier(Vec<u8>),
}

/// One validated, in-pool fixed address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    /// Client identity; not an authentication credential.
    pub identity: ReservationIdentity,
    /// Exclusively reserved IPv4 address.
    pub address: Ipv4Addr,
}

/// Operator-provided DHCP settings, validated along with the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanDhcp {
    /// Inclusive pool start.
    pub pool_start: Ipv4Addr,
    /// Inclusive pool end.
    pub pool_end: Ipv4Addr,
    /// Explicit DNS resolvers; no resolver is selected implicitly.
    pub dns: Vec<Ipv4Addr>,
    /// Maximum concurrent offers and leases.
    pub capacity: usize,
    /// Offer lifetime, in seconds.
    pub offer_seconds: u32,
    /// Lease lifetime, in seconds.
    pub lease_seconds: u32,
    /// Fixed in-pool reservations.
    pub reservations: Vec<Reservation>,
}

fn usable(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    first != 0 && first != 127 && first < 224 && !ip.is_link_local()
}

fn hex_bytes(input: &str) -> Result<Vec<u8>, String> {
    input
        .split(':')
        .map(|octet| {
            if octet.len() != 2 || !octet.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(
                    "lan.dhcp.reservations: expected colon-separated hexadecimal octets".into(),
                );
            }
            u8::from_str_radix(octet, 16).map_err(|_| "lan.dhcp.reservations: invalid hex".into())
        })
        .collect()
}

impl RawLanDhcp {
    pub(crate) fn validate(&self, router: Ipv4Addr, prefix: u8) -> Result<LanDhcp, String> {
        let mask = u32::MAX >> prefix;
        let network = u32::from(router) & !mask;
        let broadcast = network | mask;
        let first = u32::from(self.pool_start);
        let last = u32::from(self.pool_end);
        let forbidden = [
            (0x0000_0000, 0x00ff_ffff),
            (0x7f00_0000, 0x7fff_ffff),
            (0xa9fe_0000, 0xa9fe_ffff),
            (0xe000_0000, u32::MAX),
        ];
        if first > last
            || first <= network
            || last >= broadcast
            || forbidden
                .iter()
                .any(|&(low, high)| first <= high && last >= low)
        {
            return Err("lan.dhcp: pool must be an ordered usable LAN range".into());
        }
        if !(1..=4096).contains(&self.capacity)
            || self.offer_seconds == 0
            || self.lease_seconds == 0
        {
            return Err("lan.dhcp: invalid capacity or lifetimes".into());
        }
        if !(1..=63).contains(&self.dns.len()) {
            return Err("lan.dhcp.dns: expected 1–63 explicit resolvers".into());
        }
        let mut dns_seen = BTreeSet::new();
        for &dns in &self.dns {
            let value = u32::from(dns);
            let subnet = value & !mask == network;
            if !usable(dns)
                || (subnet && (value == network || value == broadcast))
                || (first <= value && value <= last && dns != router)
                || !dns_seen.insert(dns)
            {
                return Err("lan.dhcp.dns: duplicate, unusable, or allocatable resolver".into());
            }
        }
        if self.reservations.len() > 4096 {
            return Err("lan.dhcp.reservations: at most 4096 entries".into());
        }
        let mut ids = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        let mut reservations = Vec::with_capacity(self.reservations.len());
        for raw in &self.reservations {
            let identity = match (&raw.mac, &raw.client_id) {
                (Some(mac), None) => ReservationIdentity::Mac(
                    hex_bytes(mac)?
                        .try_into()
                        .map_err(|_| "lan.dhcp.reservations: MAC requires six octets")?,
                ),
                (None, Some(id)) => {
                    let id = hex_bytes(id)?;
                    if !(2..=255).contains(&id.len()) {
                        return Err("lan.dhcp.reservations: client_id requires 2–255 octets".into());
                    }
                    ReservationIdentity::ClientIdentifier(id)
                }
                _ => {
                    return Err(
                        "lan.dhcp.reservations: specify exactly one of mac or client_id".into(),
                    );
                }
            };
            let address = u32::from(raw.address);
            if address < first
                || address > last
                || raw.address == router
                || !ids.insert(identity.clone())
                || !addresses.insert(raw.address)
            {
                return Err(
                    "lan.dhcp.reservations: duplicate identity or address, or address outside pool"
                        .into(),
                );
            }
            reservations.push(Reservation {
                identity,
                address: raw.address,
            });
        }
        Ok(LanDhcp {
            pool_start: self.pool_start,
            pool_end: self.pool_end,
            dns: self.dns.clone(),
            capacity: self.capacity,
            offer_seconds: self.offer_seconds,
            lease_seconds: self.lease_seconds,
            reservations,
        })
    }
}
