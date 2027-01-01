//! Opt-in Linux DHCP adapter. Experimental; not a lease authority.
//!
//! Binds UDP/67 to a specified interface, receives `IP_PKTINFO`, rejects all
//! input except scoped direct broadcasts and bound requests from UDP/68,
//! and scopes replies to the same interface. Callers must
//! provide valid in-memory sessions, monotonic time and an isolated environment.
//! No service is started automatically.

use std::ffi::OsString;
use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsRawFd;

use nix::net::if_::if_nametoindex;
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, SockaddrIn,
    bind, recvmsg, sendmsg, setsockopt, socket, sockopt,
};

use crate::dhcp_runtime::{
    DatagramBridge, Ingress, ScopedReply, fenced_scoped, scoped_destination,
};
use crate::dhcp_session::{SessionError, Sessions};
use crate::dhcp_wire::MAX_PACKET_BYTES;
use crate::fenced_sessions::FencedSessions;

/// Outcome of processing a single datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A response was emitted on the bound interface.
    Replied,
    /// Invalid, out-of-scope or unsupported input was ignored.
    Dropped,
}

/// One explicitly opened interface-bound socket and its in-memory sessions.
#[derive(Debug)]
pub struct LinuxTransport {
    socket: std::os::fd::OwnedFd,
    backend: Backend,
    interface: String,
    index: u32,
    gateway: Ipv4Addr,
}

#[derive(Debug)]
enum Backend {
    Ephemeral(DatagramBridge),
    Fenced(FencedSessions),
    SameBoot(crate::same_boot_store::SameBootStore),
}

impl LinuxTransport {
    /// Bind DHCP server port 67 to the configured LAN interface.
    ///
    /// This requires Linux privileges, a configured LAN address, and exclusive
    /// use of the socket. It does not configure the interface or run a daemon.
    /// Opening it on a live LAN can interfere with other DHCP servers; use a
    /// disposable namespace only until persistence and conflict checks exist.
    ///
    /// # Errors
    /// Returns an error when the LAN interface does not exist, the gateway
    /// address is invalid, or the scoped socket cannot be opened and bound.
    pub fn bind(config: &crate::Config, sessions: Sessions) -> io::Result<Self> {
        let gateway: Ipv4Addr = config.lan_address().parse().map_err(io::Error::other)?;
        if !sessions.matches_gateway(gateway, config.lan_prefix()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "session LAN and explicit DNS settings must match gateway",
            ));
        }
        Self::bind_backend(config, Backend::Ephemeral(DatagramBridge::new(sessions)))
    }

    /// Bind with a previously bootstrapped fresh-pool fence.
    ///
    /// The caller must establish the fence's documented pool and filesystem
    /// prerequisites. The fence is held for the lifetime of the socket.
    ///
    /// # Errors
    /// Rejects mismatched configuration and propagates socket failures.
    pub fn bind_fenced(config: &crate::Config, sessions: FencedSessions) -> io::Result<Self> {
        let gateway: Ipv4Addr = config.lan_address().parse().map_err(io::Error::other)?;
        if !sessions.matches_gateway(gateway, config.lan_prefix()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "session LAN and explicit DNS settings must match gateway",
            ));
        }
        Self::bind_backend(config, Backend::Fenced(sessions))
    }

    /// Bind with an already initialized or reopened same-boot store.
    ///
    /// # Errors
    /// Rejects mismatched configuration and propagates socket failures.
    pub fn bind_same_boot(
        config: &crate::Config,
        sessions: crate::same_boot_store::SameBootStore,
    ) -> io::Result<Self> {
        let gateway: Ipv4Addr = config.lan_address().parse().map_err(io::Error::other)?;
        if !sessions.matches_gateway(gateway, config.lan_prefix()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "session LAN and explicit DNS settings must match gateway",
            ));
        }
        Self::bind_backend(config, Backend::SameBoot(sessions))
    }

    fn bind_backend(config: &crate::Config, backend: Backend) -> io::Result<Self> {
        let interface = config.lan_interface().to_owned();
        let gateway: Ipv4Addr = config.lan_address().parse().map_err(io::Error::other)?;
        let index = if_nametoindex(interface.as_str()).map_err(io::Error::other)?;
        let socket = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(io::Error::other)?;
        setsockopt(&socket, sockopt::BindToDevice, &OsString::from(&interface))
            .map_err(io::Error::other)?;
        setsockopt(&socket, sockopt::Ipv4PacketInfo, &true).map_err(io::Error::other)?;
        setsockopt(&socket, sockopt::Broadcast, &true).map_err(io::Error::other)?;
        bind(
            socket.as_raw_fd(),
            &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67)),
        )
        .map_err(io::Error::other)?;
        Ok(Self {
            socket,
            backend,
            interface,
            index,
            gateway,
        })
    }

    /// Receive one datagram and possibly send one scoped response.
    ///
    /// Only limited-broadcast DISCOVER and selecting REQUEST from source
    /// `0.0.0.0:68`, and bound requests unicast to the gateway or sent to the
    /// limited broadcast from their `ciaddr:68`, are supported. Bound requests
    /// receive a unicast ACK. Relays are rejected. The
    /// configured gateway must be the incoming interface's selected local
    /// address. Session changes can precede a send error; the experimental backends
    /// must not be used as a production lease authority.
    ///
    /// # Errors
    /// Returns socket/metadata errors, an interface replacement error, and
    /// non-packet session errors. This call blocks waiting for one datagram.
    pub fn receive_once(&mut self, now: u64) -> io::Result<Outcome> {
        self.receive_with_flags(now, MsgFlags::empty())
    }

    /// Process at most one datagram without blocking on the socket.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::WouldBlock`] if no datagram is available;
    /// otherwise has the same error and state semantics as [`Self::receive_once`].
    pub fn try_receive_once(&mut self, now: u64) -> io::Result<Outcome> {
        self.receive_with_flags(now, MsgFlags::MSG_DONTWAIT)
    }

    fn receive_with_flags(&mut self, now: u64, flags: MsgFlags) -> io::Result<Outcome> {
        if if_nametoindex(self.interface.as_str()).map_err(io::Error::other)? != self.index {
            return Err(io::Error::other("LAN interface index changed"));
        }
        let mut bytes = [0; MAX_PACKET_BYTES + 1];
        let mut iov = [IoSliceMut::new(&mut bytes)];
        let mut ancillary = nix::cmsg_space!(nix::libc::in_pktinfo);
        let msg = recvmsg::<SockaddrIn>(
            self.socket.as_raw_fd(),
            &mut iov,
            Some(&mut ancillary),
            flags,
        )
        .map_err(io::Error::from)?;
        let mut info = None;
        for cmsg in msg.cmsgs().map_err(io::Error::other)? {
            if let ControlMessageOwned::Ipv4PacketInfo(packet) = cmsg
                && info.replace(packet).is_some()
            {
                return Ok(Outcome::Dropped);
            }
        }
        let Some(info) = info else {
            return Ok(Outcome::Dropped);
        };
        let Some(peer) = msg.address else {
            return Ok(Outcome::Dropped);
        };
        let len = msg.bytes;
        if msg
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
            || len > MAX_PACKET_BYTES
        {
            return Ok(Outcome::Dropped);
        }
        let ingress = Ingress {
            peer: peer.into(),
            received_index: info.ipi_ifindex,
            index: self.index,
            destination: Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()),
            local: Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes()),
            gateway: self.gateway,
        };
        let reply = match &mut self.backend {
            Backend::Ephemeral(bridge) => match bridge.handle_scoped(&bytes[..len], now, ingress) {
                Ok(Some(reply)) => reply,
                Ok(None) | Err(SessionError::Packet) => return Ok(Outcome::Dropped),
                Err(error) => return Err(io::Error::other(error)),
            },
            Backend::Fenced(fence) => match fenced_scoped(fence, &bytes[..len], now, ingress)? {
                Some(reply) => reply,
                None => return Ok(Outcome::Dropped),
            },
            Backend::SameBoot(store) => {
                let destination = match scoped_destination(&bytes[..len], ingress) {
                    Ok(destination) => destination,
                    Err(SessionError::Packet) => return Ok(Outcome::Dropped),
                    Err(error) => return Err(io::Error::other(error)),
                };
                match store.handle(&bytes[..len])? {
                    Some(packet) => ScopedReply {
                        packet,
                        destination,
                    },
                    None => return Ok(Outcome::Dropped),
                }
            }
        };
        let pktinfo = nix::libc::in_pktinfo {
            ipi_ifindex: i32::try_from(self.index).map_err(io::Error::other)?,
            ipi_spec_dst: nix::libc::in_addr {
                s_addr: u32::from_ne_bytes(self.gateway.octets()),
            },
            ipi_addr: nix::libc::in_addr { s_addr: 0 },
        };
        let sent = sendmsg(
            self.socket.as_raw_fd(),
            &[IoSlice::new(&reply.packet)],
            &[ControlMessage::Ipv4PacketInfo(&pktinfo)],
            flags,
            Some(&SockaddrIn::from(reply.destination)),
        )
        .map_err(io::Error::other)?;
        if sent != reply.packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short UDP response",
            ));
        }
        Ok(Outcome::Replied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_free_and_mismatched_sessions_are_rejected_before_socket_open()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::dhcp::Pool;
        use crate::dhcp_session::Settings;
        use crate::dhcp_wire::NetworkOptions;
        let source = include_str!("../../torii-config/assets/gateway.toml");
        let config = torii_config::parse_config(source).map_err(io::Error::other)?;
        let pool = Pool::from_gateway(
            &config,
            Ipv4Addr::new(192, 168, 10, 20),
            Ipv4Addr::new(192, 168, 10, 30),
        )?;
        let settings = Settings {
            server: Ipv4Addr::new(192, 168, 10, 1),
            capacity: 2,
            offer_seconds: 10,
            lease_seconds: 60,
        };
        let option_free = Sessions::new(pool, settings)?;
        assert_eq!(
            LinuxTransport::bind(&config, option_free)
                .expect_err("option-free session")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let network = NetworkOptions::from_gateway(&config, &[Ipv4Addr::new(192, 168, 10, 53)])?;
        let sessions = Sessions::with_network(pool, settings, network)?;
        let other = torii_config::parse_config(&source.replace("192.168.10.1", "192.168.11.1"))
            .map_err(io::Error::other)?;
        assert_eq!(
            LinuxTransport::bind(&other, sessions)
                .expect_err("mismatched LAN")
                .kind(),
            io::ErrorKind::InvalidInput
        );
        Ok(())
    }
}
