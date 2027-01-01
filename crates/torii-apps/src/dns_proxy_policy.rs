//! Offline, single-flight DNS proxy decision model. No packets or sockets.
use std::net::Ipv4Addr;

use crate::dns_adoption::{Fallback, Plan};

/// Last observed transport outcome; not an active probe or availability guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// No outcome has been observed.
    Unknown,
    /// A valid DNS response was observed, including a negative response.
    Responding,
    /// A transport failure or deadline was observed.
    Unavailable,
}

/// DNS result categories. Both are responses and neither triggers fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// An answer or other valid DNS response.
    Response,
    /// A negative DNS response (for example NXDOMAIN or NODATA).
    Negative,
}

/// Opaque identity for one upstream attempt, unique within this policy instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt(u64);

/// Decision for the host adapter to carry out or return to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Forward the current question to the selected upstream.
    Send {
        /// Upstream address from the validated adoption intent.
        address: Ipv4Addr,
        /// Identity which must be returned with the corresponding outcome.
        attempt: Attempt,
        /// Exclusive deadline in caller-supplied monotonic milliseconds.
        deadline: u64,
    },
    /// Return the matched response to the client, without retrying elsewhere.
    Complete(Answer),
    /// No configured or timely upstream can answer; fail closed.
    Fail,
    /// No action; an unknown/stale attempt was ignored or time has not elapsed.
    None,
}

/// Invalid call or unsafe timing; clock errors permanently seal the instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An upstream timeout must be between 1 and 30,000 milliseconds.
    InvalidTimeout,
    /// Another question is already pending.
    Busy,
    /// Clock regression or exhausted arithmetic/attempt identifiers.
    Sealed,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    attempt: Attempt,
    deadline: u64,
    overall: u64,
    primary: bool,
}

/// Bounded routing policy: at most one question and two sequential attempts.
///
/// The caller must use a monotonic, suspend-aware clock and must validate the
/// response's upstream, transport/session, transaction ID and full question
/// before supplying its attempt token. Tokens are local correlation handles,
/// not authentication, and do not survive a policy instance restart.
#[derive(Debug)]
pub struct Policy {
    primary: Ipv4Addr,
    fallback: Fallback,
    timeout_ms: u64,
    next_id: u64,
    last_time: Option<u64>,
    pending: Option<Pending>,
    primary_health: Health,
    fallback_health: Health,
    sealed: bool,
}

impl Policy {
    /// Construct policy from an explicitly approved adoption plan.
    ///
    /// # Errors
    /// Returns [`Error::InvalidTimeout`] for a timeout outside 1..=30,000 ms.
    pub fn new(plan: &Plan, timeout_ms: u64) -> Result<Self, Error> {
        if !(1..=30_000).contains(&timeout_ms) {
            return Err(Error::InvalidTimeout);
        }
        Ok(Self {
            primary: plan.request().primary,
            fallback: plan.request().fallback,
            timeout_ms,
            next_id: 0,
            last_time: None,
            pending: None,
            primary_health: Health::Unknown,
            fallback_health: Health::Unknown,
            sealed: false,
        })
    }

    /// Last observed primary outcome; every new question still tries primary.
    #[must_use]
    pub fn primary_health(&self) -> Health {
        self.primary_health
    }
    /// Last observed fallback outcome; unknown if never contacted.
    #[must_use]
    pub fn fallback_health(&self) -> Health {
        self.fallback_health
    }

    fn clock(&mut self, now: u64) -> Result<(), Error> {
        if self.sealed || self.last_time.is_some_and(|last| now < last) {
            self.sealed = true;
            self.pending = None;
            return Err(Error::Sealed);
        }
        self.last_time = Some(now);
        Ok(())
    }

    fn seal<T>(&mut self) -> Result<T, Error> {
        self.sealed = true;
        self.pending = None;
        Err(Error::Sealed)
    }

    fn send(&mut self, now: u64, overall: u64, primary: bool) -> Result<Decision, Error> {
        let Some(id) = self.next_id.checked_add(1) else {
            return self.seal();
        };
        let Some(deadline) = now.checked_add(self.timeout_ms) else {
            return self.seal();
        };
        let address = if primary {
            self.primary
        } else if let Fallback::Resolver(ip) = self.fallback {
            ip
        } else {
            return Ok(Decision::Fail);
        };
        self.next_id = id;
        let attempt = Attempt(id);
        let deadline = deadline.min(overall);
        self.pending = Some(Pending {
            attempt,
            deadline,
            overall,
            primary,
        });
        Ok(Decision::Send {
            address,
            attempt,
            deadline,
        })
    }

    /// Begin a question, always trying the primary first.
    ///
    /// # Errors
    /// Returns [`Error::Busy`] if pending, or [`Error::Sealed`] on unsafe time.
    pub fn start(&mut self, now: u64) -> Result<Decision, Error> {
        self.clock(now)?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let Some(overall) = now.checked_add(self.timeout_ms * 2) else {
            return self.seal();
        };
        self.send(now, overall, true)
    }

    fn failed(&mut self, now: u64, pending: Pending) -> Result<Decision, Error> {
        self.pending = None;
        if pending.primary {
            self.primary_health = Health::Unavailable;
            if now < pending.overall && matches!(self.fallback, Fallback::Resolver(_)) {
                return self.send(now, pending.overall, false);
            }
        } else {
            self.fallback_health = Health::Unavailable;
        }
        Ok(Decision::Fail)
    }

    /// Cancel the current question without changing upstream health.
    ///
    /// This changes only local policy state; it does not stop any transport.
    ///
    /// # Errors
    /// Returns [`Error::Sealed`] on clock regression.
    pub fn cancel(&mut self, now: u64) -> Result<(), Error> {
        self.clock(now)?;
        self.pending = None;
        Ok(())
    }

    /// Process a deadline; at or after deadline a response is too late.
    ///
    /// # Errors
    /// Returns [`Error::Sealed`] on clock regression or arithmetic exhaustion.
    pub fn tick(&mut self, now: u64) -> Result<Decision, Error> {
        self.clock(now)?;
        match self.pending {
            Some(p) if now >= p.deadline => self.failed(now, p),
            _ => Ok(Decision::None),
        }
    }

    /// Report a correlated valid DNS response or transport failure.
    ///
    /// `None` is transport failure, never NXDOMAIN, NODATA or a valid DNS error.
    /// A late outcome triggers the deadline transition, not response completion.
    /// Mismatched attempt tokens are ignored and cannot affect current health.
    ///
    /// # Errors
    /// Returns [`Error::Sealed`] on clock regression or arithmetic exhaustion.
    pub fn outcome(
        &mut self,
        now: u64,
        attempt: Attempt,
        answer: Option<Answer>,
    ) -> Result<Decision, Error> {
        self.clock(now)?;
        let Some(p) = self.pending else {
            return Ok(Decision::None);
        };
        if now >= p.deadline {
            return self.failed(now, p);
        }
        if p.attempt != attempt {
            return Ok(Decision::None);
        }
        if let Some(answer) = answer {
            if p.primary {
                self.primary_health = Health::Responding
            } else {
                self.fallback_health = Health::Responding
            }
            self.pending = None;
            Ok(Decision::Complete(answer))
        } else {
            self.failed(now, p)
        }
    }
}
