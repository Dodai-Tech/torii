//! Bounded experimental DHCP datagram bridge and loopback-only UDP harness.
//!
//! This module is not a LAN DHCP listener. The harness binds only IPv4 loopback
//! on a nonprivileged port and sends only to the loopback sender. An experimental
//! Linux adapter lives separately in `linux_transport`; lease persistence is absent.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};

use crate::dhcp_session::{SessionError, Sessions};
use crate::dhcp_wire::{self, MAX_PACKET_BYTES};

/// The direct-client DHCP port.
pub const CLIENT_PORT: u16 = 68;

/// An encoded response and the intended DHCP destination, not yet sent.
#[derive(Debug, PartialEq, Eq)]
pub struct BroadcastReply {
    /// A valid encoded DHCP OFFER or ACK.
    pub packet: Vec<u8>,
    /// The IPv4 limited-broadcast destination on the client port.
    pub destination: SocketAddrV4,
}

/// Bounded, serialized handling for broadcast-requested direct DHCP traffic.
#[derive(Debug)]
pub struct DatagramBridge {
    sessions: Sessions,
}

impl DatagramBridge {
    /// Wrap in-memory sessions; no socket or background process is created.
    #[must_use]
    pub const fn new(sessions: Sessions) -> Self {
        Self { sessions }
    }

    /// Process one payload and select its broadcast destination.
    ///
    /// The caller must enforce trusted LAN-interface ingress and direct-client
    /// UDP source port 68 before invoking this method. The method rejects
    /// relayed or unsupported packet forms via the codec, and requests without
    /// the broadcast flag, and bound requests regardless of that flag. No response is sent. Callers must also scope egress
    /// to the same LAN; routing a limited broadcast is not an interface check.
    ///
    /// # Errors
    /// Returns [`SessionError::Packet`] for malformed, oversized, relayed,
    /// unsupported, or non-broadcast requests. Other session errors are
    /// returned without sending a reply.
    pub fn handle(
        &mut self,
        packet: &[u8],
        now: u64,
    ) -> Result<Option<BroadcastReply>, SessionError> {
        let request = dhcp_wire::parse(packet)?;
        if !request.broadcast || request.kind == dhcp_wire::Kind::BoundRequest {
            return Err(SessionError::Packet);
        }
        Ok(self
            .sessions
            .handle(packet, now)?
            .map(|packet| BroadcastReply {
                packet,
                destination: SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT),
            }))
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn allowed_ingress(
    peer: SocketAddrV4,
    received_index: i32,
    index: u32,
    destination: Ipv4Addr,
    local: Ipv4Addr,
    gateway: Ipv4Addr,
) -> bool {
    peer == SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, CLIENT_PORT)
        && u32::try_from(received_index) == Ok(index)
        && index != 0
        && destination == Ipv4Addr::BROADCAST
        && local == gateway
}

/// Result of processing one datagram on the loopback test harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackOutcome {
    /// An OFFER or ACK was sent to the loopback sender.
    Replied,
    /// An unsupported packet, unexpected sender, or no-op selection was dropped.
    Dropped,
}

/// Explicitly started loopback-only UDP harness; **not** a LAN server.
///
/// This harness emulates the broadcast reply by sending it back to the local
/// sender. It never binds a wildcard, an interface, or a privileged DHCP port.
#[derive(Debug)]
pub struct LoopbackHarness {
    socket: UdpSocket,
    bridge: DatagramBridge,
}

impl LoopbackHarness {
    /// Bind exactly 127.0.0.1, using an ephemeral port when `port` is zero.
    ///
    /// # Errors
    /// Rejects privileged ports; propagates socket binding errors.
    pub fn bind(port: u16, sessions: Sessions) -> io::Result<Self> {
        if port != 0 && port < 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "privileged port",
            ));
        }
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
        Ok(Self {
            socket,
            bridge: DatagramBridge::new(sessions),
        })
    }

    /// Return the bound loopback address, including its assigned port.
    ///
    /// # Errors
    /// Propagates failure to query the socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Receive at most one datagram, then reply to its loopback sender.
    ///
    /// A buffer one byte larger than the codec limit detects oversized
    /// datagrams even when the OS truncates them. A send failure occurs after
    /// the in-memory offer or lease is updated; callers must not treat a
    /// successful state update as proof that the client received the reply.
    /// This blocks until a datagram arrives or the socket reports an error.
    ///
    /// # Errors
    /// Propagates socket errors and non-packet session errors.
    pub fn receive_once(&mut self, now: u64) -> io::Result<LoopbackOutcome> {
        let mut bytes = [0; MAX_PACKET_BYTES + 1];
        let (len, peer) = self.socket.recv_from(&mut bytes)?;
        let SocketAddr::V4(peer) = peer else {
            return Ok(LoopbackOutcome::Dropped);
        };
        if *peer.ip() != Ipv4Addr::LOCALHOST || peer.port() < 1024 || len > MAX_PACKET_BYTES {
            return Ok(LoopbackOutcome::Dropped);
        }
        let reply = match self.bridge.handle(&bytes[..len], now) {
            Ok(Some(reply)) => reply,
            Ok(None) | Err(SessionError::Packet) => return Ok(LoopbackOutcome::Dropped),
            Err(error) => return Err(io::Error::other(error)),
        };
        let sent = self.socket.send_to(&reply.packet, peer)?;
        if sent != reply.packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short UDP response",
            ));
        }
        Ok(LoopbackOutcome::Replied)
    }
}

#[cfg(test)]
mod ingress_tests {
    use super::*;

    #[test]
    fn ingress_requires_direct_port_interface_destination_and_local_address() {
        let gateway = Ipv4Addr::new(192, 168, 10, 1);
        let good = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
        assert!(allowed_ingress(
            good,
            3,
            3,
            Ipv4Addr::BROADCAST,
            gateway,
            gateway
        ));
        assert!(!allowed_ingress(
            good,
            4,
            3,
            Ipv4Addr::BROADCAST,
            gateway,
            gateway
        ));
        assert!(!allowed_ingress(good, 3, 3, gateway, gateway, gateway));
        assert!(!allowed_ingress(
            good,
            3,
            3,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::LOCALHOST,
            gateway
        ));
        assert!(!allowed_ingress(
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67),
            3,
            3,
            Ipv4Addr::BROADCAST,
            gateway,
            gateway
        ));
        assert!(!allowed_ingress(
            SocketAddrV4::new(gateway, 68),
            3,
            3,
            Ipv4Addr::BROADCAST,
            gateway,
            gateway
        ));
        assert!(!allowed_ingress(
            good,
            0,
            0,
            Ipv4Addr::BROADCAST,
            gateway,
            gateway
        ));
    }
}
