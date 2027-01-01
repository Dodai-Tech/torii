//! Explicit Linux UDP/68 WAN DHCP socket; no background tasks or network configuration.
use std::ffi::OsString;
use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, OwnedFd};

use nix::net::if_::if_nametoindex;
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, SockaddrIn,
    bind, recvmsg, sendmsg, setsockopt, socket, sockopt,
};

use crate::wan_dhcp::Event;
use crate::wan_transport::{Adapter, Ingress};

/// An opt-in socket bound to a single WAN interface and UDP port 68.
#[derive(Debug)]
pub struct WanSocket {
    socket: OwnedFd,
    interface: String,
    index: u32,
    adapter: Adapter,
    last: u64,
}
impl WanSocket {
    /// Open a nonblocking, interface-bound DHCP socket. Caller manages routing,
    /// address assignment, clocks, XIDs and event dispatch. Requires privileges.
    /// Never open on a production WAN while the client is experimental.
    ///
    /// # Errors
    /// Invalid interface/MAC or socket setup failure.
    pub fn bind(interface: &str, mac: [u8; 6]) -> io::Result<Self> {
        let index = if_nametoindex(interface).map_err(io::Error::other)?;
        let adapter = Adapter::new(mac, index).map_err(io::Error::other)?;
        let socket = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )
        .map_err(io::Error::other)?;
        setsockopt(&socket, sockopt::BindToDevice, &OsString::from(interface))
            .map_err(io::Error::other)?;
        setsockopt(&socket, sockopt::Ipv4PacketInfo, &true).map_err(io::Error::other)?;
        setsockopt(&socket, sockopt::Broadcast, &true).map_err(io::Error::other)?;
        bind(
            socket.as_raw_fd(),
            &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68)),
        )
        .map_err(io::Error::other)?;
        Ok(Self {
            socket,
            interface: interface.to_owned(),
            index,
            adapter,
            last: 0,
        })
    }

    fn check_interface(&self) -> io::Result<()> {
        if if_nametoindex(self.interface.as_str()).map_err(io::Error::other)? != self.index {
            return Err(io::Error::other("WAN interface index changed"));
        }
        Ok(())
    }

    fn check_time(&mut self, now: u64) -> io::Result<()> {
        if now < self.last {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "clock regressed",
            ));
        }
        self.last = now;
        Ok(())
    }

    /// Start acquisition and send the generated DISCOVER.
    ///
    /// # Errors
    /// Invalid state or clock, changed interface or socket error. A send failure
    /// does not roll back state; subsequent ticks may retry.
    pub fn start(&mut self, now: u64, xid: [u8; 4]) -> io::Result<()> {
        self.check_interface()?;
        self.check_time(now)?;
        let event = self.adapter.start(now, xid).map_err(io::Error::other)?;
        self.dispatch(event).map(|_| ())
    }

    /// Drive deadlines and retries; returns lease/NAK/expiry events to caller.
    ///
    /// # Errors
    /// Invalid state/clock, changed interface or socket error.
    pub fn tick(&mut self, now: u64, xid: [u8; 4]) -> io::Result<Option<Event>> {
        self.check_interface()?;
        self.check_time(now)?;
        let event = self.adapter.tick(now, xid).map_err(io::Error::other)?;
        event.map_or(Ok(None), |event| self.dispatch(event))
    }

    /// Read at most one datagram without blocking and dispatch any generated request.
    /// Malformed or unrelated packets are silently dropped. The caller must poll
    /// `tick` even when no data arrives.
    ///
    /// # Errors
    /// Changed interface, invalid clock or socket I/O error.
    pub fn receive_once(&mut self, now: u64) -> io::Result<Option<Event>> {
        self.check_interface()?;
        self.check_time(now)?;
        let mut bytes = [0; 1501];
        let mut iov = [IoSliceMut::new(&mut bytes)];
        let mut ancillary = nix::cmsg_space!(nix::libc::in_pktinfo);
        let msg = match recvmsg::<SockaddrIn>(
            self.socket.as_raw_fd(),
            &mut iov,
            Some(&mut ancillary),
            MsgFlags::empty(),
        ) {
            Err(nix::errno::Errno::EAGAIN) => return Ok(None),
            other => other.map_err(io::Error::other)?,
        };
        let mut info = None;
        for cmsg in msg.cmsgs().map_err(io::Error::other)? {
            if let ControlMessageOwned::Ipv4PacketInfo(packet) = cmsg
                && info.replace(packet).is_some()
            {
                return Ok(None);
            }
        }
        let (Some(info), Some(peer)) = (info, msg.address) else {
            return Ok(None);
        };
        let len = msg.bytes;
        let meta = Ingress {
            peer: peer.into(),
            interface_index: u32::try_from(info.ipi_ifindex).unwrap_or(0),
            destination: Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()),
            local: Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes()),
            truncated: msg
                .flags
                .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC),
        };
        let Some(event) = self
            .adapter
            .receive(now, &bytes[..len], meta)
            .ok()
            .flatten()
        else {
            return Ok(None);
        };
        self.dispatch(event)
    }

    fn dispatch(&self, event: Event) -> io::Result<Option<Event>> {
        let Event::Send {
            destination,
            packet,
        } = event
        else {
            return Ok(Some(event));
        };
        let pktinfo = nix::libc::in_pktinfo {
            ipi_ifindex: i32::try_from(self.index).map_err(io::Error::other)?,
            ipi_spec_dst: nix::libc::in_addr { s_addr: 0 },
            ipi_addr: nix::libc::in_addr { s_addr: 0 },
        };
        let sent = sendmsg(
            self.socket.as_raw_fd(),
            &[IoSlice::new(&packet)],
            &[ControlMessage::Ipv4PacketInfo(&pktinfo)],
            MsgFlags::empty(),
            Some(&SockaddrIn::from(SocketAddrV4::new(destination, 67))),
        )
        .map_err(io::Error::other)?;
        if sent != packet.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send"));
        }
        Ok(None)
    }
}
