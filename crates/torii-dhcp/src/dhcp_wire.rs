//! Bounded, offline DHCPv4 codec for direct Ethernet requests.
//!
//! This narrow codec does not allocate or persist leases, send packets, handle
//! relays, distinguish renewal from rebinding, or enforce policy.

use std::net::Ipv4Addr;

use crate::Config;

/// Maximum accepted DHCP payload size; no allocation depends on packet input.
pub const MAX_PACKET_BYTES: usize = 1500;
const HEADER: usize = 240;
const COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Supported direct-client DHCP message states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A client is discovering a server.
    Discover,
    /// A client is selecting a particular server and offered address.
    SelectingRequest,
    /// A direct REQUEST with nonzero ciaddr and no server or requested-IP option.
    /// Destination metadata is needed to distinguish renewal from rebinding.
    BoundRequest,
}

/// A validated, supported client packet. Data is borrowed from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// DHCP transaction identifier, in network byte order.
    pub xid: [u8; 4],
    /// Ethernet client hardware address.
    pub mac: [u8; 6],
    /// Whether the client requested a broadcast response.
    pub broadcast: bool,
    /// Supported DHCP state.
    pub kind: Kind,
    /// Nonzero client address for a bound REQUEST, otherwise absent.
    pub client_address: Option<Ipv4Addr>,
    /// Requested address, if the client provided one.
    pub requested_address: Option<Ipv4Addr>,
    /// Server selected by a REQUEST; absent for DISCOVER.
    pub selected_server: Option<Ipv4Addr>,
    /// Opaque DHCP option 61, including its type byte, if supplied.
    pub client_identifier: Option<&'a [u8]>,
}

/// A packet is malformed, ambiguous, or outside this codec's supported subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketError;

impl std::fmt::Display for PacketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed or unsupported DHCPv4 packet")
    }
}
impl std::error::Error for PacketError {}

fn usable(address: Ipv4Addr) -> bool {
    let first = address.octets()[0];
    first != 0 && first != 127 && first < 224 && !address.is_link_local()
}

fn addr(value: &[u8]) -> Result<Ipv4Addr, PacketError> {
    let octets: [u8; 4] = value.try_into().map_err(|_| PacketError)?;
    let value = Ipv4Addr::from(octets);
    if !usable(value) {
        return Err(PacketError);
    }
    Ok(value)
}

/// Parse an untrusted UDP payload into a supported direct-client request.
///
/// Relay agents, overloaded option fields, unsupported message types, repeated
/// meaningful options and nonzero data after END are rejected. A bound REQUEST
/// is distinguished by ciaddr and options, not by trusted destination metadata.
/// Unknown, well-formed options are ignored; they are not authorized.
///
/// # Errors
/// Returns [`PacketError`] for malformed, ambiguous, or unsupported packets.
pub fn parse(packet: &[u8]) -> Result<Request<'_>, PacketError> {
    if !(HEADER..=MAX_PACKET_BYTES).contains(&packet.len()) {
        return Err(PacketError);
    }
    let fixed = packet.get(..HEADER).ok_or(PacketError)?;
    if fixed.get(..4) != Some(&[1, 1, 6, 0])
        || fixed.get(236..240) != Some(&COOKIE)
        || fixed
            .get(16..28)
            .ok_or(PacketError)?
            .iter()
            .any(|byte| *byte != 0)
        || fixed
            .get(44..236)
            .ok_or(PacketError)?
            .iter()
            .any(|byte| *byte != 0)
        || fixed.get(11) != Some(&0)
        || !matches!(fixed.get(10), Some(0 | 128))
    {
        return Err(PacketError);
    }
    let xid = fixed
        .get(4..8)
        .ok_or(PacketError)?
        .try_into()
        .map_err(|_| PacketError)?;
    let mac = fixed
        .get(28..34)
        .ok_or(PacketError)?
        .try_into()
        .map_err(|_| PacketError)?;
    let broadcast = fixed.get(10) == Some(&128);
    let client_raw = fixed.get(12..16).ok_or(PacketError)?;
    let client_address = if client_raw == [0, 0, 0, 0] {
        None
    } else {
        Some(addr(client_raw)?)
    };
    let (mut message, mut requested, mut server, mut client) = (None, None, None, None);
    let mut options = packet.get(HEADER..).ok_or(PacketError)?;
    let mut ended = false;
    while let Some((&code, rest)) = options.split_first() {
        options = rest;
        if code == 0 {
            continue;
        }
        if code == 255 {
            ended = true;
            break;
        }
        let (&len, rest) = options.split_first().ok_or(PacketError)?;
        let len = usize::from(len);
        let value = rest.get(..len).ok_or(PacketError)?;
        options = rest.get(len..).ok_or(PacketError)?;
        match code {
            52 | 82 => return Err(PacketError),
            53 if message.is_none() && value.len() == 1 => message = value.first().copied(),
            50 if requested.is_none() => requested = Some(addr(value)?),
            54 if server.is_none() => server = Some(addr(value)?),
            61 if client.is_none() && value.len() >= 2 => client = Some(value),
            50 | 53 | 54 | 61 => return Err(PacketError),
            _ => {}
        }
    }
    if !ended || options.iter().any(|byte| *byte != 0) {
        return Err(PacketError);
    }
    let kind = match (message, requested, server, client_address) {
        (Some(1), _, None, None) => Kind::Discover,
        (Some(3), Some(_), Some(_), None) => Kind::SelectingRequest,
        (Some(3), None, None, Some(_)) => Kind::BoundRequest,
        _ => return Err(PacketError),
    };
    Ok(Request {
        xid,
        mac,
        broadcast,
        kind,
        client_address,
        requested_address: requested,
        selected_server: server,
        client_identifier: client,
    })
}

/// Explicit values supplied by the eventual server after its policy and lease checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplySettings {
    /// Address offered or acknowledged; it is not reserved by this codec.
    pub address: Ipv4Addr,
    /// Server identifier; must match the selected server for an ACK.
    pub server: Ipv4Addr,
    /// Offered lease duration, in seconds, greater than zero.
    pub lease_seconds: u32,
}

/// Maximum DNS addresses in one DHCP option (the option length is one byte).
pub const MAX_DNS_RESOLVERS: usize = 63;

/// Validated LAN parameters explicitly selected by the caller.
///
/// This does not choose DNS fallback or imply that a resolver is reachable.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NetworkOptions {
    router: Ipv4Addr,
    prefix: u8,
    resolvers: Vec<Ipv4Addr>,
}

impl NetworkOptions {
    /// Construct parameters for a validated gateway LAN and explicit DNS list.
    ///
    /// # Errors
    /// Rejects empty, duplicate, unusable, or excessive resolvers and subnet
    /// network/broadcast addresses, and any invalid gateway invariant.
    pub fn from_gateway(config: &Config, resolvers: &[Ipv4Addr]) -> Result<Self, PacketError> {
        let router = config.lan_address().parse().map_err(|_| PacketError)?;
        let prefix = config.lan_prefix();
        if !(1..=30).contains(&prefix)
            || !usable(router)
            || !(1..=MAX_DNS_RESOLVERS).contains(&resolvers.len())
        {
            return Err(PacketError);
        }
        let options = Self {
            router,
            prefix,
            resolvers: resolvers.to_vec(),
        };
        if !options.is_host(router) {
            return Err(PacketError);
        }
        for (index, resolver) in resolvers.iter().enumerate() {
            if !usable(*resolver)
                || (options.in_subnet(*resolver) && !options.is_host(*resolver))
                || resolvers[..index].contains(resolver)
            {
                return Err(PacketError);
            }
        }
        Ok(options)
    }

    fn mask(&self) -> u32 {
        u32::MAX << (32 - self.prefix)
    }

    fn in_subnet(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & self.mask() == u32::from(self.router) & self.mask()
    }

    fn is_host(&self, address: Ipv4Addr) -> bool {
        let host = u32::from(address) & !self.mask();
        self.in_subnet(address) && host != 0 && host != !self.mask() && usable(address)
    }

    pub(crate) fn matches_pool(&self, pool: &crate::dhcp::Pool, server: Ipv4Addr) -> bool {
        pool.matches_network(self.router, self.prefix)
            && server == self.router
            && !self
                .resolvers
                .iter()
                .any(|resolver| pool.allocates(*resolver))
    }
}

/// Encode an OFFER for DISCOVER or an ACK for a supported REQUEST.
///
/// The result is padded to at least 300 bytes, at most 513 bytes, and echoes
/// any client identifier. It is not sent or persisted;
/// callers must independently validate the subnet, authorization, lease, and
/// appropriate reply destination. No network configuration options are added.
///
/// # Errors
/// Returns [`PacketError`] if values are invalid or an ACK does not match the
/// requested address and selected server.
pub fn reply(request: &Request<'_>, settings: ReplySettings) -> Result<Vec<u8>, PacketError> {
    reply_inner(request, settings, None)
}

/// Encode a reply including explicit subnet mask, router and DNS options.
///
/// The result is at most 779 bytes, including a 255-byte client identifier and
/// the maximum resolver list. No fallback resolver is selected implicitly.
/// # Errors
/// Rejects invalid reply values or addresses outside the configured LAN.
pub fn reply_with_network(
    request: &Request<'_>,
    settings: ReplySettings,
    network: &NetworkOptions,
) -> Result<Vec<u8>, PacketError> {
    if !network.is_host(settings.address)
        || !network.is_host(settings.server)
        || settings.address == network.router
        || settings.address == settings.server
    {
        return Err(PacketError);
    }
    reply_inner(request, settings, Some(network))
}

fn reply_inner(
    request: &Request<'_>,
    settings: ReplySettings,
    network: Option<&NetworkOptions>,
) -> Result<Vec<u8>, PacketError> {
    if !usable(settings.address)
        || !usable(settings.server)
        || settings.lease_seconds == 0
        || request
            .client_identifier
            .is_some_and(|id| !(2..=255).contains(&id.len()))
        || (request.kind == Kind::SelectingRequest
            && (request.requested_address != Some(settings.address)
                || request.selected_server != Some(settings.server)))
        || (request.kind == Kind::BoundRequest
            && (request.client_address != Some(settings.address)
                || request.requested_address.is_some()
                || request.selected_server.is_some()))
    {
        return Err(PacketError);
    }
    let mut packet = vec![0u8; HEADER];
    packet[0..4].copy_from_slice(&[2, 1, 6, 0]);
    packet[4..8].copy_from_slice(&request.xid);
    if request.broadcast {
        packet[10] = 128;
    }
    if request.kind == Kind::BoundRequest {
        packet[12..16].copy_from_slice(&settings.address.octets());
    }
    packet[16..20].copy_from_slice(&settings.address.octets());
    packet[28..34].copy_from_slice(&request.mac);
    packet[236..240].copy_from_slice(&COOKIE);
    let kind = match request.kind {
        Kind::Discover => 2,
        Kind::SelectingRequest | Kind::BoundRequest => 5,
    };
    packet.extend_from_slice(&[53, 1, kind, 54, 4]);
    packet.extend_from_slice(&settings.server.octets());
    packet.extend_from_slice(&[51, 4]);
    packet.extend_from_slice(&settings.lease_seconds.to_be_bytes());
    if let Some(network) = network {
        packet.extend_from_slice(&[1, 4]);
        packet.extend_from_slice(&network.mask().to_be_bytes());
        packet.extend_from_slice(&[3, 4]);
        packet.extend_from_slice(&network.router.octets());
        let dns_bytes = u8::try_from(network.resolvers.len() * 4).map_err(|_| PacketError)?;
        packet.extend_from_slice(&[6, dns_bytes]);
        for resolver in &network.resolvers {
            packet.extend_from_slice(&resolver.octets());
        }
    }
    if let Some(client) = request.client_identifier {
        let len = u8::try_from(client.len()).map_err(|_| PacketError)?;
        packet.extend_from_slice(&[61, len]);
        packet.extend_from_slice(client);
    }
    packet.push(255);
    packet.resize(packet.len().max(300), 0);
    Ok(packet)
}
