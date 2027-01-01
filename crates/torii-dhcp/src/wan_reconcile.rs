//! Experimental typed WAN configuration reconciliation. No network effects are
//! implemented here; the executor is an injected, trusted ownership boundary.

use std::io;
use std::net::Ipv4Addr;

pub(crate) const MAX_RECORD: usize = 1024;
const MAX_DNS: usize = 16;

/// Canonical IPv4 prefix that must not overlap a WAN lease's connected subnet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtectedSubnet {
    network: u32,
    prefix: u8,
}

impl ProtectedSubnet {
    /// Validate a canonical protected prefix. `/0` blocks every WAN subnet.
    ///
    /// # Errors
    /// Rejects invalid prefix lengths and host bits.
    pub fn new(network: Ipv4Addr, prefix: u8) -> io::Result<Self> {
        if prefix > 32 || u32::from(network) & mask(prefix) != u32::from(network) {
            return Err(invalid("protected subnet must be canonical"));
        }
        Ok(Self {
            network: network.into(),
            prefix,
        })
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// Explicit scope owned exclusively by the caller's trusted executor.
///
/// `dns_slot` is an opaque identifier, not a path. A concrete executor must
/// map it to a private DNS source and never overwrite unrelated resolver state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scope {
    /// Kernel interface index, resolved and revalidated by a concrete executor.
    pub interface_index: u32,
    /// An operator-reserved, dedicated non-main routing table.
    pub route_table: u32,
    /// Opaque DNS source identifier; never interpreted as a filesystem path.
    pub dns_slot: String,
}

impl Scope {
    fn validate(&self) -> io::Result<()> {
        if self.interface_index == 0
            || !(1..253).contains(&self.route_table)
            || self.dns_slot.is_empty()
            || self.dns_slot.len() > 64
            || !self
                .dns_slot
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return Err(invalid("invalid or non-dedicated WAN scope"));
        }
        Ok(())
    }
}

/// Desired WAN settings. A route is present only if a router was advertised;
/// an empty DNS list means no WAN DNS, never an implicit public fallback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Configuration {
    /// IPv4 interface address.
    pub address: Ipv4Addr,
    /// Connected network prefix.
    pub prefix: u8,
    /// Next hop for a default route in the owned table, if present.
    pub router: Option<Ipv4Addr>,
    /// Explicit resolver addresses for the owned DNS slot.
    pub dns: Vec<Ipv4Addr>,
}

/// Executor for a single owned scope, supplied by a trusted caller.
///
/// Calls must be idempotent and serialized. `replace(None)` removes **only**
/// resources owned by this scope; it must not flush shared routes, interface
/// addresses, resolver files or firewall tables. A concrete implementation
/// must ensure durable ownership and avoid racing non-cooperating writers.
/// Errors can mean partial mutation; callers must retry `replace(None)` until
/// successful before processing another lease. No concrete executor is included.
pub trait Executor {
    /// Replace the owned resources with `desired`, or remove them if absent.
    ///
    /// # Errors
    /// Any failed or uncertain reconciliation, including partial application.
    fn replace(&mut self, scope: &Scope, desired: Option<&Configuration>) -> io::Result<()>;
}

#[derive(Debug)]
pub(crate) enum Record {
    Withdraw,
    Lease {
        config: Configuration,
        expires_in: u64,
    },
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn unicast(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    first != 0 && first != 127 && first < 224 && !ip.is_link_local()
}
fn parse_ip(s: &str) -> io::Result<Ipv4Addr> {
    let ip: Ipv4Addr = s.parse().map_err(|_| invalid("invalid IPv4"))?;
    if !unicast(ip) {
        return Err(invalid("unusable IPv4"));
    }
    Ok(ip)
}
pub(crate) fn parse_record(line: &str, protected: &[ProtectedSubnet]) -> io::Result<Record> {
    if line.len() > MAX_RECORD || !line.is_ascii() || line.contains(['\n', '\r', '\0']) {
        return Err(invalid("invalid record framing"));
    }
    let mut parts = line.split(' ');
    let kind = parts.next().ok_or_else(|| invalid("missing record"))?;
    if kind == "withdraw" {
        let reason = parts.next().ok_or_else(|| invalid("missing reason"))?;
        if !matches!(
            reason,
            "reason=startup" | "reason=shutdown" | "reason=nak" | "reason=expired" | "reason=error"
        ) || parts.next().is_some()
        {
            return Err(invalid("invalid withdrawal"));
        }
        return Ok(Record::Withdraw);
    }
    if kind != "lease" {
        return Err(invalid("unknown notice"));
    }
    let mut fields = [None; 8];
    let names = [
        "address",
        "netmask",
        "router",
        "dns",
        "server",
        "renew_in",
        "rebind_in",
        "expires_in",
    ];
    for token in parts {
        let (key, value) = token
            .split_once('=')
            .ok_or_else(|| invalid("invalid field"))?;
        let index = names
            .iter()
            .position(|name| *name == key)
            .ok_or_else(|| invalid("unknown field"))?;
        if fields[index].replace(value).is_some() {
            return Err(invalid("duplicate field"));
        }
    }
    let [
        Some(address),
        Some(netmask),
        Some(router),
        Some(dns),
        Some(server),
        Some(renew),
        Some(rebind),
        Some(expires),
    ] = fields
    else {
        return Err(invalid("missing lease field"));
    };
    let address = parse_ip(address)?;
    let netmask: Ipv4Addr = netmask.parse().map_err(|_| invalid("invalid mask"))?;
    let m = u32::from(netmask);
    let prefix = m.leading_ones() as u8;
    if !(1..=30).contains(&prefix) || m != mask(prefix) {
        return Err(invalid("invalid subnet mask"));
    }
    let network = u32::from(address) & m;
    let host = u32::from(address) & !m;
    if host == 0 || host == !m {
        return Err(invalid("invalid host address"));
    }
    if protected.iter().any(|p| {
        let common = prefix.min(p.prefix);
        network & mask(common) == p.network & mask(common)
    }) {
        return Err(invalid("WAN overlaps protected subnet"));
    }
    let router = if router == "none" {
        None
    } else {
        let r = parse_ip(router)?;
        let bits = u32::from(r);
        if bits & m != network || bits & !m == 0 || bits & !m == !m || r == address {
            return Err(invalid("router outside usable WAN subnet"));
        }
        Some(r)
    };
    let _server = parse_ip(server)?;
    let mut resolvers = Vec::new();
    if !dns.is_empty() {
        for entry in dns.split(',') {
            let ip = parse_ip(entry)?;
            if resolvers.len() >= MAX_DNS
                || resolvers.contains(&ip)
                || (u32::from(ip) & m == network && u32::from(ip) & !m == !m)
            {
                return Err(invalid("invalid DNS list"));
            }
            resolvers.push(ip);
        }
    }
    let renew: u64 = renew.parse().map_err(|_| invalid("invalid T1"))?;
    let rebind: u64 = rebind.parse().map_err(|_| invalid("invalid T2"))?;
    let expires: u64 = expires.parse().map_err(|_| invalid("invalid expiry"))?;
    // Retransmission may report zero remaining until T1/T2; ordering still holds.
    if renew > rebind || rebind > expires || expires == 0 || expires > u64::from(u32::MAX) {
        return Err(invalid("invalid lease lifetimes"));
    }
    Ok(Record::Lease {
        config: Configuration {
            address,
            prefix,
            router,
            dns: resolvers,
        },
        expires_in: expires,
    })
}

/// Fail-closed state machine for the foreground supervisor's line records.
///
/// The trusted caller supplies a continuous, suspend-aware monotonic clock,
/// bounds output delivery latency, polls this instance, detects process/pipe
/// death, and enforces a single supervisor and executor per scope. The current
/// producer sends no heartbeat: a configured silence cap withdraws leases, and
/// even a recent record is not proof of health. This type
/// does not spawn a producer or schedule polling and cannot enforce these duties.
#[derive(Debug)]
pub struct Reconciler<E> {
    executor: E,
    scope: Scope,
    protected: Vec<ProtectedSubnet>,
    max_delivery_delay: u64,
    max_poll_gap: u64,
    max_notice_silence: u64,
    last_notice: u64,
    last: u64,
    deadline: Option<u64>,
    synced: bool,
    dirty: bool,
}

impl<E: Executor> Reconciler<E> {
    /// Create a reconciler after removing any resources left by an earlier owner.
    /// The caller must exclusively own the scope before calling this method.
    ///
    /// # Errors
    /// Rejects invalid scope/bounds or failed/uncertain cleanup. On failure the
    /// caller must retry cleanup before accepting any producer events.
    pub fn new(
        mut executor: E,
        scope: Scope,
        protected: Vec<ProtectedSubnet>,
        now: u64,
        max_delivery_delay: u64,
        max_poll_gap: u64,
        max_notice_silence: u64,
    ) -> io::Result<Self> {
        scope.validate()?;
        if protected.len() > 256
            || max_poll_gap == 0
            || max_delivery_delay == 0
            || max_notice_silence == 0
        {
            return Err(invalid("invalid reconciliation bounds"));
        }
        executor.replace(&scope, None)?;
        Ok(Self {
            executor,
            scope,
            protected,
            max_delivery_delay,
            max_poll_gap,
            max_notice_silence,
            last_notice: now,
            last: now,
            deadline: None,
            synced: false,
            dirty: false,
        })
    }

    fn clear(&mut self) -> io::Result<()> {
        self.deadline = None;
        self.dirty = true;
        self.executor.replace(&self.scope, None)?;
        self.dirty = false;
        Ok(())
    }

    fn fail(&mut self, message: &'static str) -> io::Result<()> {
        self.synced = false;
        self.clear()?;
        Err(invalid(message))
    }

    fn clock(&mut self, now: u64, producer_alive: bool) -> io::Result<()> {
        if now < self.last || now.saturating_sub(self.last) > self.max_poll_gap || !producer_alive {
            self.last = self.last.max(now);
            return self.fail("producer lost, polling stale, or clock regressed");
        }
        self.last = now;
        if self.dirty {
            return self.fail("prior executor state uncertain");
        }
        if self
            .deadline
            .is_some_and(|_| now.saturating_sub(self.last_notice) >= self.max_notice_silence)
        {
            return self.fail("producer notice stale");
        }
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            self.synced = false;
            self.clear()?;
            return Err(invalid("lease expired"));
        }
        Ok(())
    }

    /// Process one exact supervisor record without its line terminator.
    /// Delivery must be bounded by `max_delivery_delay`; its full bound is
    /// subtracted from the announced lifetime, even if delivery was faster.
    /// A startup withdrawal must precede any lease after fencing or expiry.
    ///
    /// # Errors
    /// Rejects stale clocks, untrusted producer state, malformed or unsafe
    /// records, too-short lifetimes, or failed executor changes. Such errors
    /// withdraw owned state where possible and require a fresh startup record.
    pub fn record(&mut self, now: u64, producer_alive: bool, line: &str) -> io::Result<()> {
        self.clock(now, producer_alive)?;
        let Ok(record) = parse_record(line, &self.protected) else {
            return self.fail("invalid supervisor record");
        };
        match record {
            Record::Withdraw => {
                self.clear()?;
                self.last_notice = now;
                self.synced = matches!(
                    line,
                    "withdraw reason=startup" | "withdraw reason=nak" | "withdraw reason=expired"
                );
                Ok(())
            }
            Record::Lease { config, expires_in } => {
                if !self.synced {
                    return self.fail("missing fresh producer startup");
                }
                let Some(remaining) = expires_in
                    .checked_sub(self.max_delivery_delay)
                    .filter(|v| *v > 0)
                else {
                    return self.fail("lease too short for delivery bound");
                };
                let Some(deadline) = now.checked_add(remaining) else {
                    return self.fail("deadline overflow");
                };
                self.dirty = true;
                if let Err(error) = self.executor.replace(&self.scope, Some(&config)) {
                    self.synced = false;
                    if let Err(cleanup) = self.clear() {
                        return Err(io::Error::other(format!(
                            "apply failed: {error}; cleanup failed: {cleanup}"
                        )));
                    }
                    return Err(error);
                }
                self.dirty = false;
                self.deadline = Some(deadline);
                self.last_notice = now;
                Ok(())
            }
        }
    }

    /// Withdraw this scope on orderly shutdown, retaining the object for retry.
    /// Dropping the reconciler does not invoke the executor.
    ///
    /// # Errors
    /// The owned resource cleanup failed or was uncertain; retry shutdown.
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.synced = false;
        self.clear()
    }

    /// Poll expiry and independently detected producer liveness. `true` must be
    /// a trusted current process/pipe liveness observation, not inferred from a
    /// past record. Call no less often than the configured maximum poll gap.
    ///
    /// # Errors
    /// A lost producer, expired lease, overdue poll or failed cleanup.
    pub fn tick(&mut self, now: u64, producer_alive: bool) -> io::Result<()> {
        self.clock(now, producer_alive)
    }
}
