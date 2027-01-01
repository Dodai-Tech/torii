//! Injected, single-question DNS policy orchestration. No DNS parsing or sockets.
use std::net::Ipv4Addr;

use crate::dns_adoption::Plan;
use crate::dns_proxy_policy::{Answer, Attempt, Decision, Error as PolicyError, Policy};

/// The host's per-question transport, including its own bounded question storage.
///
/// `cancel` must establish quiescence of the attempt before returning success,
/// including queued sends. It must not merely request cancellation. An adapter
/// unable to make that guarantee must return an error. Neither method may block
/// indefinitely; this interface cannot enforce a time bound itself.
pub trait Transport {
    /// Failure may be ambiguous: the attempt might nevertheless have been sent.
    type Error;

    /// Initiate an attempt; the adapter owns correlation and question bytes.
    ///
    /// # Errors
    /// Returns an error if initiation is not conclusively successful.
    fn send(
        &mut self,
        address: Ipv4Addr,
        attempt: Attempt,
        deadline: u64,
    ) -> Result<(), Self::Error>;

    /// Stop an attempt and prove it is quiescent to the adapter's contract.
    ///
    /// # Errors
    /// Returns an error if cancellation or quiescence is uncertain.
    fn cancel(&mut self, attempt: Attempt) -> Result<(), Self::Error>;
}

/// Trusted adapter outcome. An answer must already have been validated against
/// the expected peer, transport, transaction ID and complete question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// A valid answer, including a negative DNS answer.
    Answer(Answer),
    /// A transport failure, never an NXDOMAIN or other valid DNS response.
    TransportFailure,
}

/// Result of a host-driven step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// No terminal action: an attempt may be active, or an event was ignored.
    Pending,
    /// Return only the payload previously validated for this exact attempt.
    Complete {
        /// Correlation token selecting the validated payload, not authentication.
        attempt: Attempt,
        /// Valid answer category.
        answer: Answer,
    },
    /// No configured, timely attempt could complete.
    Failed,
    /// Cancellation completed without a response.
    Cancelled,
}

/// Failures requiring the caller to withhold any response or further attempts.
#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// A second question was requested while one is pending.
    Busy,
    /// Unsafe time or a prior ambiguous error permanently sealed this instance.
    Sealed,
    /// A transport operation failed; the instance is permanently sealed.
    Transport(E),
}

/// Owns one policy and one host-supplied transport, never two active attempts.
#[derive(Debug)]
pub struct Orchestrator<T> {
    policy: Policy,
    transport: T,
    active: Option<Attempt>,
    sealed: bool,
}

impl<T: Transport> Orchestrator<T> {
    /// Create a fresh policy from an approved plan for one question at a time.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidTimeout`] for an out-of-range timeout.
    pub fn new(plan: &Plan, timeout_ms: u64, transport: T) -> Result<Self, PolicyError> {
        Ok(Self {
            policy: Policy::new(plan, timeout_ms)?,
            transport,
            active: None,
            sealed: false,
        })
    }

    /// Read-only access for transport telemetry; this grants no health authority.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    fn checked(
        &mut self,
        result: Result<Decision, PolicyError>,
    ) -> Result<Decision, Error<T::Error>> {
        match result {
            Ok(value) => Ok(value),
            Err(PolicyError::Busy) => Err(Error::Busy),
            Err(_) => {
                self.sealed = true;
                if let Some(attempt) = self.active.take() {
                    let _ = self.transport.cancel(attempt);
                }
                Err(Error::Sealed)
            }
        }
    }

    fn ensure_open(&self) -> Result<(), Error<T::Error>> {
        if self.sealed {
            Err(Error::Sealed)
        } else {
            Ok(())
        }
    }

    fn cancel_active(&mut self) -> Result<Option<Attempt>, Error<T::Error>> {
        let Some(attempt) = self.active.take() else {
            return Ok(None);
        };
        if let Err(error) = self.transport.cancel(attempt) {
            self.sealed = true;
            return Err(Error::Transport(error));
        }
        Ok(Some(attempt))
    }

    fn apply(&mut self, decision: Decision) -> Result<Step, Error<T::Error>> {
        match decision {
            Decision::None => Ok(Step::Pending),
            Decision::Send {
                address,
                attempt,
                deadline,
            } => {
                self.cancel_active()?;
                // Even on error the submission might have happened: never retry.
                if let Err(error) = self.transport.send(address, attempt, deadline) {
                    self.sealed = true;
                    let _ = self.transport.cancel(attempt);
                    return Err(Error::Transport(error));
                }
                self.active = Some(attempt);
                Ok(Step::Pending)
            }
            Decision::Complete(answer) => {
                let Some(attempt) = self.cancel_active()? else {
                    self.sealed = true;
                    return Err(Error::Sealed);
                };
                Ok(Step::Complete { attempt, answer })
            }
            Decision::Fail => {
                self.cancel_active()?;
                Ok(Step::Failed)
            }
        }
    }

    /// Start a question. Always attempts the approved primary first.
    ///
    /// # Errors
    /// Returns busy, sealed or transport failure; never retries an ambiguous send.
    pub fn start(&mut self, now: u64) -> Result<Step, Error<T::Error>> {
        self.ensure_open()?;
        let result = self.policy.start(now);
        let decision = self.checked(result)?;
        self.apply(decision)
    }

    /// Process a deadline; the caller must schedule ticks using a suspend-aware clock.
    ///
    /// # Errors
    /// Returns sealed or transport failure on unsafe timing or failed cancellation.
    pub fn tick(&mut self, now: u64) -> Result<Step, Error<T::Error>> {
        self.ensure_open()?;
        let result = self.policy.tick(now);
        let decision = self.checked(result)?;
        self.apply(decision)
    }

    /// Process an independently correlated and validated upstream outcome.
    ///
    /// # Errors
    /// Returns sealed or transport failure on unsafe timing or failed cancellation.
    pub fn reply(
        &mut self,
        now: u64,
        attempt: Attempt,
        reply: Reply,
    ) -> Result<Step, Error<T::Error>> {
        self.ensure_open()?;
        let answer = match reply {
            Reply::Answer(a) => Some(a),
            Reply::TransportFailure => None,
        };
        let result = self.policy.outcome(now, attempt, answer);
        let decision = self.checked(result)?;
        self.apply(decision)
    }

    /// Cancel the question without starting fallback or changing health.
    ///
    /// # Errors
    /// Returns sealed or transport failure on unsafe timing or uncertain cancellation.
    pub fn cancel(&mut self, now: u64) -> Result<Step, Error<T::Error>> {
        self.ensure_open()?;
        if self.policy.cancel(now).is_err() {
            self.sealed = true;
            if let Some(attempt) = self.active.take() {
                let _ = self.transport.cancel(attempt);
            }
            return Err(Error::Sealed);
        }
        self.cancel_active()?;
        Ok(Step::Cancelled)
    }
}
