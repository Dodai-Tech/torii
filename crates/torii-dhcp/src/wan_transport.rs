//! Bounded transport admission and retry policy for the offline WAN DHCP client.
//!
//! This layer neither opens sockets nor configures interfaces. Metadata must be
//! obtained from the kernel by a trusted adapter, not parsed from DHCP payloads.
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::wan_dhcp::{Client, Error, Event};

const MAX_DATAGRAM: usize = 1500;

/// Kernel-provided attributes of an incoming IPv4 datagram.
#[derive(Debug, Clone, Copy)]
pub struct Ingress {
    /// UDP source address and port.
    pub peer: SocketAddrV4,
    /// Ingress interface index.
    pub interface_index: u32,
    /// IP destination from packet information.
    pub destination: Ipv4Addr,
    /// Kernel-selected local address on the ingress interface.
    pub local: Ipv4Addr,
    /// Whether payload or control data was truncated.
    pub truncated: bool,
}

/// An in-memory client with explicit scoped ingress and bounded retry backoff.
#[derive(Debug)]
pub struct Adapter {
    client: Client,
    interface_index: u32,
    lease_address: Option<Ipv4Addr>,
    previous: Option<(Ipv4Addr, Vec<u8>)>,
    retry_at: u64,
    retry_delay: u64,
}
impl Adapter {
    /// Construct an adapter for a specific kernel interface index.
    ///
    /// # Errors
    /// Rejects a zero interface index and an invalid Ethernet address.
    pub fn new(mac: [u8; 6], interface_index: u32) -> Result<Self, Error> {
        if interface_index == 0 {
            return Err(Error);
        }
        Ok(Self {
            client: Client::new(mac)?,
            interface_index,
            lease_address: None,
            previous: None,
            retry_at: 0,
            retry_delay: 1,
        })
    }

    /// Start a transaction with an unpredictable nonzero caller-supplied XID.
    ///
    /// # Errors
    /// Returns an error for an invalid clock, ID or state.
    pub fn start(&mut self, now: u64, xid: [u8; 4]) -> Result<Event, Error> {
        let event = self.client.start(now, xid)?;
        self.process(now, event).ok_or(Error)
    }

    /// Drive lease deadlines and retry scheduling on a nondecreasing clock.
    ///
    /// Retries start at one second and double to a maximum of 64 seconds. The
    /// caller must poll regularly, including while no packets arrive. Jitter,
    /// acquisition timeout, and secure XID generation remain caller policy.
    ///
    /// # Errors
    /// Rejects clock regression or an invalid fresh renewal XID.
    pub fn tick(&mut self, now: u64, xid: [u8; 4]) -> Result<Option<Event>, Error> {
        Ok(self
            .client
            .tick(now, xid)?
            .and_then(|event| self.process(now, event)))
    }

    /// Admit a server datagram only when its trusted metadata matches this WAN.
    ///
    /// Broadcast replies are admitted before an address exists. Unicast replies
    /// require the previously accepted lease address as destination and local
    /// address; the caller must configure that address separately. Out-of-scope
    /// metadata is rejected before the client processes a packet.
    ///
    /// # Errors
    /// Rejects malformed or out-of-transaction DHCP packets and clock regression.
    pub fn receive(
        &mut self,
        now: u64,
        bytes: &[u8],
        meta: Ingress,
    ) -> Result<Option<Event>, Error> {
        let peer = *meta.peer.ip();
        let unicast = self
            .lease_address
            .is_some_and(|a| meta.destination == a && meta.local == a);
        let broadcast = meta.destination == Ipv4Addr::BROADCAST
            && (meta.local.is_unspecified() || self.lease_address == Some(meta.local));
        if meta.truncated
            || bytes.len() > MAX_DATAGRAM
            || meta.interface_index != self.interface_index
            || meta.peer.port() != 67
            || peer.is_unspecified()
            || peer.is_broadcast()
            || peer.is_multicast()
            || peer.is_loopback()
            || !(broadcast || unicast)
        {
            return Ok(None);
        }
        Ok(self
            .client
            .receive(now, bytes)?
            .and_then(|event| self.process(now, event)))
    }

    fn process(&mut self, now: u64, event: Event) -> Option<Event> {
        match &event {
            Event::Send {
                destination,
                packet,
            } => {
                let same = self
                    .previous
                    .as_ref()
                    .is_some_and(|(d, p)| d == destination && p == packet);
                if same && now < self.retry_at {
                    return None;
                }
                if !same {
                    self.retry_delay = 1;
                }
                self.retry_at = now.saturating_add(self.retry_delay);
                self.retry_delay = (self.retry_delay * 2).min(64);
                self.previous = Some((*destination, packet.clone()));
            }
            Event::Lease(lease) => {
                self.lease_address = Some(lease.address);
                self.previous = None;
            }
            Event::Nak | Event::Expired => {
                self.lease_address = None;
                self.previous = None;
            }
        }
        Some(event)
    }
}
