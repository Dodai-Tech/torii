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

    // Trusted metadata is supplied by the Linux socket, never by the packet.
    // Reject unsupported forms before allowing Sessions to advance its clock.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn handle_scoped(
        &mut self,
        packet: &[u8],
        now: u64,
        ingress: Ingress,
    ) -> Result<Option<ScopedReply>, SessionError> {
        let destination = scoped_destination(packet, ingress)?;
        Ok(self
            .sessions
            .handle(packet, now)?
            .map(|packet| ScopedReply {
                packet,
                destination,
            }))
    }
}

// Admit only supported direct-client forms before touching any session state.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn scoped_destination(
    packet: &[u8],
    ingress: Ingress,
) -> Result<SocketAddrV4, SessionError> {
    if u32::try_from(ingress.received_index) != Ok(ingress.index)
        || ingress.index == 0
        || ingress.local != ingress.gateway
        || ingress.peer.port() != CLIENT_PORT
    {
        return Err(SessionError::Packet);
    }
    let request = dhcp_wire::parse(packet)?;
    if allowed_ingress(
        ingress.peer,
        ingress.received_index,
        ingress.index,
        ingress.destination,
        ingress.local,
        ingress.gateway,
    ) {
        if !request.broadcast || request.kind == dhcp_wire::Kind::BoundRequest {
            return Err(SessionError::Packet);
        }
        return Ok(SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT));
    }
    if ![ingress.gateway, Ipv4Addr::BROADCAST].contains(&ingress.destination)
        || request.kind != dhcp_wire::Kind::BoundRequest
        || request.client_address != Some(*ingress.peer.ip())
    {
        return Err(SessionError::Packet);
    }
    Ok(ingress.peer)
}

// Apply identical ingress admission before the durable fence can mutate state.
#[cfg(all(unix, any(target_os = "linux", test)))]
pub(crate) fn fenced_scoped(
    fence: &mut crate::fenced_sessions::FencedSessions,
    packet: &[u8],
    now: u64,
    ingress: Ingress,
) -> io::Result<Option<ScopedReply>> {
    let destination = match scoped_destination(packet, ingress) {
        Ok(destination) => destination,
        Err(SessionError::Packet) => return Ok(None),
        Err(error) => return Err(io::Error::other(error)),
    };
    Ok(fence.handle(packet, now)?.map(|packet| ScopedReply {
        packet,
        destination,
    }))
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ScopedReply {
    pub(crate) packet: Vec<u8>,
    pub(crate) destination: SocketAddrV4,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ingress {
    pub(crate) peer: SocketAddrV4,
    pub(crate) received_index: i32,
    pub(crate) index: u32,
    pub(crate) destination: Ipv4Addr,
    pub(crate) local: Ipv4Addr,
    pub(crate) gateway: Ipv4Addr,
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
    /// datagrams even when the OS truncates them. Windows reports an oversized
    /// datagram as WSAEMSGSIZE instead; that datagram is also dropped. A send
    /// failure occurs after the in-memory offer or lease is updated; callers must not treat a
    /// successful state update as proof that the client received the reply.
    /// This blocks until a datagram arrives or the socket reports an error.
    ///
    /// # Errors
    /// Propagates socket errors and non-packet session errors.
    pub fn receive_once(&mut self, now: u64) -> io::Result<LoopbackOutcome> {
        let mut bytes = [0; MAX_PACKET_BYTES + 1];
        let (len, peer) = match self.socket.recv_from(&mut bytes) {
            Ok(received) => received,
            // Winsock discards the excess bytes and reports WSAEMSGSIZE instead
            // of returning the truncated length, unlike POSIX datagram sockets.
            #[cfg(windows)]
            Err(error) if error.raw_os_error() == Some(10040) => {
                return Ok(LoopbackOutcome::Dropped);
            }
            Err(error) => return Err(error),
        };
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

    fn packet(mac: u8, xid: u8, address: Option<u8>, options: &[u8]) -> Vec<u8> {
        let mut p = vec![0; 240];
        p[..4].copy_from_slice(&[1, 1, 6, 0]);
        p[7] = xid;
        p[28..34].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
        if let Some(address) = address {
            p[12..16].copy_from_slice(&[192, 168, 10, address]);
        } else {
            p[10] = 128;
        }
        p[236..240].copy_from_slice(&[99, 130, 83, 99]);
        p.extend_from_slice(options);
        p
    }

    #[test]
    fn loopback_propagates_unrelated_socket_errors() -> Result<(), Box<dyn std::error::Error>> {
        use crate::dhcp::Pool;
        use crate::dhcp_session::Settings;
        let config =
            torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))?;
        let address = Ipv4Addr::new(192, 168, 10, 2);
        let sessions = Sessions::new(
            Pool::from_gateway(&config, address, address)?,
            Settings {
                server: Ipv4Addr::new(192, 168, 10, 1),
                capacity: 1,
                offer_seconds: 10,
                lease_seconds: 60,
            },
        )?;
        let mut harness = LoopbackHarness::bind(0, sessions)?;
        harness.socket.set_nonblocking(true)?;
        assert_eq!(
            harness.receive_once(0).expect_err("empty socket").kind(),
            io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[test]
    fn scoped_renewal_requires_metadata_identity_and_active_committed_lease()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::dhcp::Pool;
        use crate::dhcp_session::Settings;
        let config =
            torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))?;
        let gateway = Ipv4Addr::new(192, 168, 10, 1);
        let client = Ipv4Addr::new(192, 168, 10, 2);
        let pool = Pool::from_gateway(&config, client, client)?;
        let sessions = Sessions::new(
            pool,
            Settings {
                server: gateway,
                capacity: 1,
                offer_seconds: 10,
                lease_seconds: 60,
            },
        )?;
        let mut bridge = DatagramBridge::new(sessions);
        let mut ingress = Ingress {
            peer: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
            received_index: 3,
            index: 3,
            destination: Ipv4Addr::BROADCAST,
            local: gateway,
            gateway,
        };
        let discover = packet(1, 1, None, &[53, 1, 1, 255]);
        let select = packet(
            1,
            1,
            None,
            &[
                53, 1, 3, 50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1, 255,
            ],
        );
        let renew = packet(1, 2, Some(2), &[53, 1, 3, 255]);
        assert!(bridge.handle_scoped(&discover, 0, ingress)?.is_some());
        ingress.peer = SocketAddrV4::new(client, 68);
        ingress.destination = gateway;
        assert!(bridge.handle_scoped(&renew, 1, ingress)?.is_none()); // offer alone is not a lease
        ingress.peer = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
        ingress.destination = Ipv4Addr::BROADCAST;
        assert!(bridge.handle_scoped(&select, 1, ingress)?.is_some());
        ingress.peer = SocketAddrV4::new(client, 68);
        ingress.destination = gateway;
        // Every invalid admission at time 100 must be rejected before clock mutation.
        for invalid in [
            Ingress {
                received_index: 4,
                ..ingress
            },
            Ingress {
                index: 0,
                received_index: 0,
                ..ingress
            },
            Ingress {
                local: Ipv4Addr::LOCALHOST,
                ..ingress
            },
            Ingress {
                destination: Ipv4Addr::new(192, 168, 10, 99),
                ..ingress
            },
            Ingress {
                peer: SocketAddrV4::new(client, 67),
                ..ingress
            },
            Ingress {
                peer: SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 3), 68),
                ..ingress
            },
        ] {
            assert_eq!(
                bridge.handle_scoped(&renew, 100, invalid),
                Err(SessionError::Packet)
            );
        }
        let mut relay = renew.clone();
        relay[24] = 1;
        assert_eq!(
            bridge.handle_scoped(&relay, 100, ingress),
            Err(SessionError::Packet)
        );
        assert_eq!(
            bridge.handle_scoped(&discover, 100, ingress),
            Err(SessionError::Packet)
        );
        assert!(
            bridge
                .handle_scoped(&packet(9, 2, Some(2), &[53, 1, 3, 255]), 2, ingress)?
                .is_none()
        );
        let ack = bridge
            .handle_scoped(&renew, 3, ingress)?
            .ok_or("missing ack")?;
        assert_eq!(ack.destination, SocketAddrV4::new(client, 68));
        assert_eq!(&ack.packet[12..20], &[192, 168, 10, 2, 192, 168, 10, 2]);
        assert_eq!(ack.packet[242], 5);
        assert!(bridge.handle_scoped(&renew, 63, ingress)?.is_none());
        Ok(())
    }

    #[test]
    fn broadcast_rebinding_requires_bound_client_and_unicasts_ack()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::dhcp::Pool;
        use crate::dhcp_session::Settings;
        let config =
            torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))?;
        let gateway = Ipv4Addr::new(192, 168, 10, 1);
        let client = Ipv4Addr::new(192, 168, 10, 2);
        let sessions = Sessions::new(
            Pool::from_gateway(&config, client, client)?,
            Settings {
                server: gateway,
                capacity: 1,
                offer_seconds: 10,
                lease_seconds: 60,
            },
        )?;
        let mut bridge = DatagramBridge::new(sessions);
        let mut ingress = Ingress {
            peer: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
            received_index: 3,
            index: 3,
            destination: Ipv4Addr::BROADCAST,
            local: gateway,
            gateway,
        };
        let discover = packet(1, 1, None, &[53, 1, 1, 255]);
        let select = packet(
            1,
            1,
            None,
            &[
                53, 1, 3, 50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1, 255,
            ],
        );
        let mut rebind = packet(1, 2, Some(2), &[53, 1, 3, 255]);
        rebind[10] = 128; // ciaddr still takes precedence over the broadcast flag.
        assert!(bridge.handle_scoped(&discover, 0, ingress)?.is_some());
        ingress.peer = SocketAddrV4::new(client, 68);
        assert!(bridge.handle_scoped(&rebind, 1, ingress)?.is_none()); // offered, not committed
        ingress.peer = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68);
        assert!(bridge.handle_scoped(&select, 1, ingress)?.is_some());
        ingress.peer = SocketAddrV4::new(client, 68);
        for invalid in [
            Ingress {
                received_index: 4,
                ..ingress
            },
            Ingress {
                local: Ipv4Addr::LOCALHOST,
                ..ingress
            },
            Ingress {
                peer: SocketAddrV4::new(client, 67),
                ..ingress
            },
            Ingress {
                peer: SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 3), 68),
                ..ingress
            },
            Ingress {
                destination: Ipv4Addr::new(192, 168, 10, 255),
                ..ingress
            },
            Ingress {
                peer: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
                ..ingress
            },
        ] {
            assert_eq!(
                bridge.handle_scoped(&rebind, 100, invalid),
                Err(SessionError::Packet)
            );
        }
        let mut relay = rebind.clone();
        relay[24] = 1;
        assert_eq!(
            bridge.handle_scoped(&relay, 100, ingress),
            Err(SessionError::Packet)
        );
        let mut malformed = rebind.clone();
        malformed.pop(); // missing end marker
        assert_eq!(
            bridge.handle_scoped(&malformed, 100, ingress),
            Err(SessionError::Packet)
        );
        assert_eq!(
            bridge.handle_scoped(&select, 100, ingress),
            Err(SessionError::Packet)
        );
        assert!(
            bridge
                .handle_scoped(&packet(9, 2, Some(2), &[53, 1, 3, 255]), 2, ingress)?
                .is_none()
        );
        let ack = bridge
            .handle_scoped(&rebind, 3, ingress)?
            .ok_or("missing ACK")?;
        assert_eq!(ack.destination, SocketAddrV4::new(client, 68));
        assert_eq!(&ack.packet[12..20], &[192, 168, 10, 2, 192, 168, 10, 2]);
        assert_eq!(ack.packet[242], 5);
        // A retransmission must not extend the lease.
        assert!(bridge.handle_scoped(&rebind, 30, ingress)?.is_some());
        assert!(bridge.handle_scoped(&rebind, 63, ingress)?.is_none());
        Ok(())
    }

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
