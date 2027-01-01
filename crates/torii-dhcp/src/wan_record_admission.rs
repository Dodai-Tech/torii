//! Offline WAN record admission. All provenance and time evidence is asserted
//! by the caller; this module does not obtain, authenticate, or transport it.

use crate::wan_reconcile::{Configuration, ProtectedSubnet, Record, parse_record};

const MAX_PROTECTED: usize = 64;

/// One record's independently established provenance. Labels are not proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evidence {
    /// Producer epoch, uniquely allocated and bound to this exact record stream.
    pub epoch: u64,
    /// Contiguous stream position starting at one, bound to this exact record.
    pub sequence: u64,
    /// Time of producer lease sampling in the same continuous clock as `now`.
    pub sampled_at: u64,
    /// Current continuous-clock time, in seconds.
    pub now: u64,
    /// Caller has independently verified the same producer and stream are alive.
    pub producer_alive: bool,
}

/// Pure intent; caller must independently verify ownership and execute it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Intent {
    /// Withdraw this scope's owned state; never withdraw unrelated resources.
    Withdraw,
    /// Desired configuration, valid only before this conservative deadline.
    Lease {
        /// Existing parser's validated configuration.
        configuration: Configuration,
        /// Exclusive deadline on the caller's continuous clock.
        deadline: u64,
    },
    /// No state change is required by this successful poll.
    Hold,
}

/// A failed observation permanently fences this gate. Withdraw owned state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// The caller did not establish the necessary scope, clock or bound.
    InvalidSetup,
    /// A replay, gap, epoch mismatch, bad record or lost producer was observed.
    UntrustedRecord,
    /// Clock regression, overdue poll, expired lease or excessive delivery delay.
    TimeUnsafe,
    /// This gate was already fenced and cannot accept further records.
    Fenced,
}

/// Bounded single-epoch state machine. A new instance requires a separately
/// established *new* epoch and a fresh stream, not just another startup line.
#[derive(Debug)]
pub struct Gate {
    epoch: u64,
    sequence: u64,
    last_poll: u64,
    last_sample: Option<u64>,
    deadline: Option<u64>,
    delivery_budget: u64,
    poll_gap: u64,
    protected: Vec<ProtectedSubnet>,
    fenced: bool,
}

impl Gate {
    /// Start fenced-off from leases until the first startup withdrawal arrives.
    /// The nonzero epoch must be unique for every producer instance and stream,
    /// and `now` must use an independently established continuous clock.
    /// The delivery budget must include clock granularity and all sampling,
    /// scheduling, buffering, and transport delays.
    ///
    /// # Errors
    /// Rejects zero epochs or bounds and an oversized protected-prefix set.
    pub fn new(
        epoch: u64,
        now: u64,
        delivery_budget: u64,
        poll_gap: u64,
        protected: &[ProtectedSubnet],
    ) -> Result<Self, Failure> {
        if epoch == 0 || delivery_budget == 0 || poll_gap == 0 || protected.len() > MAX_PROTECTED {
            return Err(Failure::InvalidSetup);
        }
        Ok(Self {
            epoch,
            sequence: 0,
            last_poll: now,
            last_sample: None,
            deadline: None,
            delivery_budget,
            poll_gap,
            protected: protected.to_vec(),
            fenced: false,
        })
    }

    fn fail<T>(&mut self, reason: Failure) -> Result<T, Failure> {
        self.fenced = true;
        self.deadline = None;
        Err(reason)
    }

    /// Poll independently of record arrival. Callers must enact withdrawal on
    /// *any* error; the gate cannot perform cleanup or guarantee scheduling.
    ///
    /// # Errors
    /// Fences on producer loss, clock regression, excessive poll gap or expiry.
    pub fn poll(&mut self, now: u64, producer_alive: bool) -> Result<Intent, Failure> {
        if self.fenced {
            return Err(Failure::Fenced);
        }
        if !producer_alive {
            return self.fail(Failure::UntrustedRecord);
        }
        if now
            .checked_sub(self.last_poll)
            .is_none_or(|gap| gap > self.poll_gap)
            || self.deadline.is_some_and(|deadline| now >= deadline)
        {
            return self.fail(Failure::TimeUnsafe);
        }
        self.last_poll = now;
        Ok(Intent::Hold)
    }

    /// Admit a complete record paired with independent stream evidence. Returned
    /// intents are not authorization and do not establish freshness in reality.
    /// Startup must be sequence 1. Later records must be contiguous; duplicate
    /// startup, producer restart, bad data and uncertain timing seal this gate.
    ///
    /// # Errors
    /// Every error fences the gate and requires the caller to withdraw owned
    /// state. A subsequent producer needs a separately established new epoch.
    pub fn record(&mut self, evidence: Evidence, line: &str) -> Result<Intent, Failure> {
        self.poll(evidence.now, evidence.producer_alive)?;
        if evidence.epoch != self.epoch || self.sequence.checked_add(1) != Some(evidence.sequence) {
            return self.fail(Failure::UntrustedRecord);
        }
        if self
            .last_sample
            .is_some_and(|last| evidence.sampled_at < last)
        {
            return self.fail(Failure::TimeUnsafe);
        }
        if evidence
            .now
            .checked_sub(evidence.sampled_at)
            .is_none_or(|delay| delay > self.delivery_budget)
        {
            return self.fail(Failure::TimeUnsafe);
        }
        let Ok(record) = parse_record(line, &self.protected) else {
            return self.fail(Failure::UntrustedRecord);
        };
        let startup = line == "withdraw reason=startup";
        if (self.sequence == 0) != startup {
            return self.fail(Failure::UntrustedRecord);
        }
        let intent = match record {
            Record::Withdraw => {
                self.deadline = None;
                if matches!(line, "withdraw reason=shutdown" | "withdraw reason=error") {
                    self.fenced = true;
                }
                Intent::Withdraw
            }
            Record::Lease { config, expires_in } => {
                let Some(remaining) = expires_in
                    .checked_sub(self.delivery_budget)
                    .filter(|v| *v > 0)
                else {
                    return self.fail(Failure::TimeUnsafe);
                };
                let Some(deadline) = evidence.now.checked_add(remaining) else {
                    return self.fail(Failure::TimeUnsafe);
                };
                self.deadline = Some(deadline);
                Intent::Lease {
                    configuration: config,
                    deadline,
                }
            }
        };
        self.last_sample = Some(evidence.sampled_at);
        self.sequence = evidence.sequence;
        Ok(intent)
    }
}
