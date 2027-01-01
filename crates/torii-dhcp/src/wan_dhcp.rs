//! Offline DHCPv4 WAN client state machine. No sockets or configuration effects.
use std::net::Ipv4Addr;

const HEADER: usize = 240;
const MAX_PACKET: usize = 1500;
const COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Invalid input, packet, clock, lease, or arithmetic overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid WAN DHCP input")
    }
}
impl std::error::Error for Error {}

/// A validated lease, with deadlines in caller-supplied monotonic seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// Address assigned by the server.
    pub address: Ipv4Addr,
    /// Network mask.
    pub netmask: Ipv4Addr,
    /// First router advertised by the server, if supplied.
    pub router: Option<Ipv4Addr>,
    /// DNS servers advertised by the server (possibly empty).
    pub dns: Vec<Ipv4Addr>,
    /// DHCP server identifier.
    pub server: Ipv4Addr,
    /// Renewal deadline.
    pub renew_at: u64,
    /// Rebinding deadline.
    pub rebind_at: u64,
    /// Expiration deadline, at which the lease must no longer be used.
    pub expires_at: u64,
}

/// Action for an outer transport or policy manager. None is applied here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Transmit this payload to UDP port 67 at the given destination.
    Send {
        /// UDP destination address.
        destination: Ipv4Addr,
        /// DHCP UDP payload.
        packet: Vec<u8>,
    },
    /// Acquired or renewed lease, replacing any earlier lease.
    Lease(Lease),
    /// A valid negative acknowledgement invalidated the transaction or lease.
    Nak,
    /// The active lease has expired and must be withdrawn.
    Expired,
}

#[derive(Debug, Clone)]
enum State {
    Idle,
    Selecting,
    Requesting { address: Ipv4Addr, server: Ipv4Addr },
    Bound(Lease),
    Renewing(Lease),
    Rebinding(Lease),
}
/// A single in-memory WAN DHCP client, with no background task or socket.
#[derive(Debug)]
pub struct Client {
    mac: [u8; 6],
    xid: [u8; 4],
    last: u64,
    state: State,
}

fn usable(a: Ipv4Addr) -> bool {
    let b = a.octets()[0];
    b != 0 && b != 127 && b < 224 && !a.is_link_local()
}
fn address(bytes: &[u8]) -> Result<Ipv4Addr, Error> {
    let b: [u8; 4] = bytes.try_into().map_err(|_| Error)?;
    let a = Ipv4Addr::from(b);
    if usable(a) { Ok(a) } else { Err(Error) }
}
fn number(bytes: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(bytes.try_into().map_err(|_| Error)?))
}

#[derive(Debug, Default)]
struct Options {
    kind: Option<u8>,
    server: Option<Ipv4Addr>,
    lease: Option<u32>,
    t1: Option<u32>,
    t2: Option<u32>,
    mask: Option<Ipv4Addr>,
    router: Option<Ipv4Addr>,
    dns: Option<Vec<Ipv4Addr>>,
}
fn once<T>(place: &mut Option<T>, value: T) -> Result<(), Error> {
    if place.replace(value).is_some() {
        Err(Error)
    } else {
        Ok(())
    }
}
fn parse_options(bytes: &[u8]) -> Result<Options, Error> {
    let mut opts = Options::default();
    let mut pos = 0;
    while pos < bytes.len() {
        let code = bytes[pos];
        pos += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            return if bytes[pos..].iter().all(|v| *v == 0) {
                Ok(opts)
            } else {
                Err(Error)
            };
        }
        let len = usize::from(*bytes.get(pos).ok_or(Error)?);
        pos += 1;
        let end = pos.checked_add(len).ok_or(Error)?;
        let data = bytes.get(pos..end).ok_or(Error)?;
        pos = end;
        match code {
            53 => {
                if data.len() != 1 {
                    return Err(Error);
                }
                once(&mut opts.kind, data[0])?;
            }
            54 => once(&mut opts.server, address(data)?)?,
            51 => once(&mut opts.lease, number(data)?)?,
            58 => once(&mut opts.t1, number(data)?)?,
            59 => once(&mut opts.t2, number(data)?)?,
            1 => {
                let n = number(data)?;
                if n == 0 || (!n & (!n).wrapping_add(1)) != 0 {
                    return Err(Error);
                }
                once(&mut opts.mask, Ipv4Addr::from(n))?;
            }
            3 | 6 => {
                if data.is_empty() || data.len() % 4 != 0 || data.len() > 252 {
                    return Err(Error);
                }
                let values = data
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|v| address(v))
                    .collect::<Result<Vec<_>, _>>()?;
                if code == 3 {
                    once(&mut opts.router, values[0])?;
                } else {
                    once(&mut opts.dns, values)?;
                }
            }
            52 => return Err(Error), // overloaded fields are deliberately unsupported
            _ => {}
        }
    }
    Err(Error)
}
fn packet(
    mac: [u8; 6],
    xid: [u8; 4],
    ciaddr: Ipv4Addr,
    broadcast: bool,
    selected: Option<(Ipv4Addr, Ipv4Addr)>,
    discover: bool,
) -> Vec<u8> {
    let mut p = vec![0; HEADER];
    p[0..4].copy_from_slice(&[1, 1, 6, 0]);
    p[4..8].copy_from_slice(&xid);
    if broadcast {
        p[10] = 128;
    }
    p[12..16].copy_from_slice(&ciaddr.octets());
    p[28..34].copy_from_slice(&mac);
    p[236..240].copy_from_slice(&COOKIE);
    p.extend_from_slice(&[53, 1, if discover { 1 } else { 3 }, 55, 5, 1, 3, 6, 58, 59]);
    if let Some((a, s)) = selected {
        p.extend_from_slice(&[50, 4]);
        p.extend_from_slice(&a.octets());
        p.extend_from_slice(&[54, 4]);
        p.extend_from_slice(&s.octets());
    }
    p.push(255);
    p
}
fn send(mac: [u8; 6], xid: [u8; 4], state: &State) -> Option<Event> {
    let broadcast = Ipv4Addr::BROADCAST;
    let (destination, ciaddr, flag, selected, discover) = match state {
        State::Selecting => (broadcast, Ipv4Addr::UNSPECIFIED, true, None, true),
        State::Requesting { address, server } => (
            broadcast,
            Ipv4Addr::UNSPECIFIED,
            true,
            Some((*address, *server)),
            false,
        ),
        State::Renewing(l) => (l.server, l.address, false, None, false),
        State::Rebinding(l) => (broadcast, l.address, true, None, false),
        _ => return None,
    };
    Some(Event::Send {
        destination,
        packet: packet(mac, xid, ciaddr, flag, selected, discover),
    })
}
impl Client {
    /// Construct a client for an Ethernet address. Caller supplies unpredictable XIDs.
    ///
    /// # Errors
    /// Rejects the zero, broadcast and multicast MAC addresses.
    pub fn new(mac: [u8; 6]) -> Result<Self, Error> {
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(Error);
        }
        Ok(Self {
            mac,
            xid: [0; 4],
            last: 0,
            state: State::Idle,
        })
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last {
            return Err(Error);
        }
        self.last = now;
        Ok(())
    }
    /// Begin acquisition with a fresh transaction ID.
    ///
    /// # Errors
    /// Rejects clock regression, an all-zero ID, or an active transaction/lease.
    pub fn start(&mut self, now: u64, xid: [u8; 4]) -> Result<Event, Error> {
        self.time(now)?;
        if xid == [0; 4] || !matches!(self.state, State::Idle) {
            return Err(Error);
        }
        self.xid = xid;
        self.state = State::Selecting;
        send(self.mac, self.xid, &self.state).ok_or(Error)
    }
    /// Poll deadlines and request retransmission. Caller controls backoff and transmission.
    /// `renew_xid` must be fresh and nonzero when T1 is crossed; rebinding keeps it.
    ///
    /// # Errors
    /// Rejects a regressed clock or invalid renewal transaction ID.
    pub fn tick(&mut self, now: u64, renew_xid: [u8; 4]) -> Result<Option<Event>, Error> {
        self.time(now)?;
        if let State::Bound(l) | State::Renewing(l) | State::Rebinding(l) = &self.state {
            if now >= l.expires_at {
                self.state = State::Idle;
                return Ok(Some(Event::Expired));
            }
            if matches!(self.state, State::Bound(_)) && now >= l.renew_at {
                if renew_xid == [0; 4] || renew_xid == self.xid {
                    return Err(Error);
                }
                self.xid = renew_xid;
                self.state = if now >= l.rebind_at {
                    State::Rebinding(l.clone())
                } else {
                    State::Renewing(l.clone())
                };
            } else if matches!(self.state, State::Renewing(_)) && now >= l.rebind_at {
                self.state = State::Rebinding(l.clone());
            }
        }
        Ok(send(self.mac, self.xid, &self.state))
    }
    /// Process one bounded DHCP server datagram and possibly emit a request or lease event.
    /// An outer transport must enforce interface and UDP source/destination restrictions.
    ///
    /// # Errors
    /// Rejects malformed or out-of-transaction replies and clock regression; no lease is applied.
    pub fn receive(&mut self, now: u64, bytes: &[u8]) -> Result<Option<Event>, Error> {
        self.time(now)?;
        // Never allow a late ACK to resurrect an expired lease.
        if let State::Bound(l) | State::Renewing(l) | State::Rebinding(l) = &self.state
            && now >= l.expires_at
        {
            self.state = State::Idle;
            return Ok(Some(Event::Expired));
        }
        if !(HEADER..=MAX_PACKET).contains(&bytes.len())
            || bytes[..4] != [2, 1, 6, 0]
            || bytes[4..8] != self.xid
            || bytes[28..34] != self.mac
            || bytes[24..28] != [0; 4]
            || bytes[236..240] != COOKIE
        {
            return Err(Error);
        }
        let opts = parse_options(&bytes[HEADER..])?;
        let server = opts.server.ok_or(Error)?;
        let yiaddr = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
        match (&self.state, opts.kind) {
            (State::Selecting, Some(2)) if usable(yiaddr) => {
                self.state = State::Requesting {
                    address: yiaddr,
                    server,
                };
                Ok(send(self.mac, self.xid, &self.state))
            }
            (
                State::Requesting { server: s, .. } | State::Renewing(Lease { server: s, .. }),
                Some(6),
            ) if *s == server => {
                self.state = State::Idle;
                Ok(Some(Event::Nak))
            }
            (State::Rebinding(_), Some(6)) => {
                self.state = State::Idle;
                Ok(Some(Event::Nak))
            }
            (State::Requesting { address, server: s }, Some(5))
                if *s == server && yiaddr == *address =>
            {
                let l = lease(now, *address, server, opts, None)?;
                self.state = State::Bound(l.clone());
                Ok(Some(Event::Lease(l)))
            }
            (State::Renewing(old), Some(5))
                if old.server == server && (yiaddr == old.address || yiaddr.is_unspecified()) =>
            {
                let l = lease(now, old.address, server, opts, Some(old))?;
                self.state = State::Bound(l.clone());
                Ok(Some(Event::Lease(l)))
            }
            (State::Rebinding(old), Some(5))
                if yiaddr == old.address || yiaddr.is_unspecified() =>
            {
                let l = lease(now, old.address, server, opts, Some(old))?;
                self.state = State::Bound(l.clone());
                Ok(Some(Event::Lease(l)))
            }
            _ => Err(Error),
        }
    }
}
fn lease(
    now: u64,
    a: Ipv4Addr,
    server: Ipv4Addr,
    o: Options,
    previous: Option<&Lease>,
) -> Result<Lease, Error> {
    let duration = o.lease.ok_or(Error)?;
    let t1 = o.t1.unwrap_or(duration / 2);
    let t2 = o.t2.unwrap_or(((u64::from(duration) * 7) / 8) as u32);
    if t1 == 0 || t1 >= t2 || t2 >= duration {
        return Err(Error);
    }
    Ok(Lease {
        address: a,
        server,
        netmask: o.mask.or(previous.map(|p| p.netmask)).ok_or(Error)?,
        router: o.router.or(previous.and_then(|p| p.router)),
        dns: o
            .dns
            .or_else(|| previous.map(|p| p.dns.clone()))
            .unwrap_or_default(),
        renew_at: now.checked_add(u64::from(t1)).ok_or(Error)?,
        rebind_at: now.checked_add(u64::from(t2)).ok_or(Error)?,
        expires_at: now.checked_add(u64::from(duration)).ok_or(Error)?,
    })
}
