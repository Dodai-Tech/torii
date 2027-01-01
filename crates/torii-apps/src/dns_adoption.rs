//! Offline LAN DNS adoption intent, separate from app installation.
//!
//! This module never starts a proxy, probes a resolver, changes DHCP or writes
//! firewall rules. A plan is not evidence that any selected endpoint exists.

use std::net::Ipv4Addr;

use crate::apps::{InstallPlan, Protocol};

/// Explicit action if the primary DNS app cannot serve requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// A separately selected resolver; it may bypass the app's filtering.
    Resolver(Ipv4Addr),
    /// Return failure rather than send queries to a different resolver.
    FailClosed,
}

/// Operator-selected LAN and proxy intent, none of which is host-verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// Explicit, separate adoption approval; installing an app is not approval.
    pub adopt: bool,
    /// LAN gateway address, where a future gateway-owned DNS proxy would listen.
    pub gateway: Ipv4Addr,
    /// Gateway LAN subnet prefix, restricted to /1 through /30.
    pub lan_prefix: u8,
    /// Inclusive first DHCP-allocatable address.
    pub pool_start: Ipv4Addr,
    /// Inclusive last DHCP-allocatable address.
    pub pool_end: Ipv4Addr,
    /// Operator-selected static LAN address of the proposed DNS app.
    pub primary: Ipv4Addr,
    /// Deliberate gateway-proxy action when the primary is unavailable.
    pub fallback: Fallback,
}

/// A non-executable plan. No availability, authorization or health is inferred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    app_id: String,
    network: String,
    request: Request,
}

impl Plan {
    /// Catalog identifier of the proposed app, not an installed instance.
    #[must_use]
    pub fn app_id(&self) -> &str {
        &self.app_id
    }
    /// Network name from the install intent; its attachment is not verified.
    #[must_use]
    pub fn network(&self) -> &str {
        &self.network
    }
    /// Validated operator selections; the proxy remains unimplemented.
    #[must_use]
    pub fn request(&self) -> &Request {
        &self.request
    }
    /// Only the future proxy address is to be advertised, never the upstreams.
    #[must_use]
    pub fn advertised_dns(&self) -> [Ipv4Addr; 1] {
        [self.request.gateway]
    }
    /// Required checks; an executor must not treat a plan as their completion.
    #[must_use]
    pub fn prerequisites(&self) -> &'static [&'static str] {
        &[
            "verified app identity, static address and LAN attachment",
            "gateway-owned DNS proxy with bounded health checks and explicit fallback",
            "verified TCP and UDP port 53 reachability and firewall policy",
            "separate DHCP adoption, rollback and client lease transition",
            "verified fallback privacy, reachability and failure behavior",
        ]
    }
}

fn usable(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    first != 0 && first != 127 && first < 224 && !ip.is_link_local()
}

/// Build explicit LAN DNS adoption intent from an existing catalog install plan.
///
/// This proposes a gateway-owned proxy, not a DHCP list of primary and fallback:
/// clients do not reliably use multiple resolver addresses in order. It does not
/// install the app, authorize a DNS switch or verify that the app is running.
///
/// # Errors
/// Rejects absent adoption approval, an app not declaring DNS over both TCP and
/// UDP port 53, invalid LAN/pool geometry, unusable or allocatable app addresses,
/// and a fallback equal to the primary, the proxy or an unusable LAN address.
pub fn plan(app: &InstallPlan, request: Request) -> Result<Plan, String> {
    if !request.adopt {
        return Err("explicit DNS adoption approval required".into());
    }
    if !app.app().capabilities().iter().any(|c| c == "dns")
        || ![Protocol::Tcp, Protocol::Udp].iter().all(|protocol| {
            app.app()
                .ports()
                .iter()
                .any(|p| p.port == 53 && p.protocol == *protocol)
        })
    {
        return Err("app must declare DNS on TCP and UDP port 53".into());
    }
    if !(1..=30).contains(&request.lan_prefix) || !usable(request.gateway) {
        return Err("invalid LAN gateway or prefix".into());
    }
    let mask = u32::MAX << (32 - request.lan_prefix);
    let network = u32::from(request.gateway) & mask;
    let broadcast = network | !mask;
    let in_lan = |ip: Ipv4Addr| (u32::from(ip) & mask) == network;
    let lan_host = |ip: Ipv4Addr| {
        usable(ip) && in_lan(ip) && u32::from(ip) > network && u32::from(ip) < broadcast
    };
    let start = u32::from(request.pool_start);
    let end = u32::from(request.pool_end);
    let forbidden = [
        (0x0000_0000, 0x00ff_ffff),
        (0x7f00_0000, 0x7fff_ffff),
        (0xa9fe_0000, 0xa9fe_ffff),
        (0xe000_0000, u32::MAX),
    ];
    if !lan_host(request.gateway)
        || !lan_host(request.pool_start)
        || !lan_host(request.pool_end)
        || start > end
        || forbidden
            .iter()
            .any(|&(first, last)| start <= last && end >= first)
        || (start..=end).contains(&u32::from(request.gateway))
    {
        return Err("invalid LAN DHCP allocation range".into());
    }
    let allocated = |ip: Ipv4Addr| (start..=end).contains(&u32::from(ip));
    if !lan_host(request.primary)
        || request.primary == request.gateway
        || allocated(request.primary)
    {
        return Err("primary must be a non-allocatable LAN host distinct from the gateway".into());
    }
    if let Fallback::Resolver(fallback) = request.fallback
        && (!usable(fallback)
            || fallback == request.primary
            || fallback == request.gateway
            || (in_lan(fallback) && (!lan_host(fallback) || allocated(fallback))))
    {
        return Err("fallback must be a distinct usable non-allocatable resolver".into());
    }
    Ok(Plan {
        app_id: app.app().id().into(),
        network: app.request().network.clone(),
        request,
    })
}
