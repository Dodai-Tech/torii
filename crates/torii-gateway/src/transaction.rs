//! Pure apply/confirm/rollback protocol; it never touches the host.
//!
//! Revision numbers are opaque references to snapshots owned by the caller.
//! This model does not persist snapshots, schedule timers or execute operations.
//! A real executor must serialize and stop an in-flight apply before restoring,
//! persist recovery state before any host mutation, and handle crash recovery.

/// A unique, monotonically increasing configuration revision.
pub type Revision = u64;

/// The externally visible transaction phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    /// No transaction is active.
    Idle,
    /// Apply was requested but has not reported completion.
    Applying,
    /// Candidate was applied and awaits explicit confirmation.
    AwaitingConfirmation,
    /// The last confirmed revision must be restored.
    Restoring,
    /// Restoration failed; current host state is unknown.
    Degraded,
}

/// An instruction for a future executor. This model never executes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Apply this candidate revision.
    Apply(Revision),
    /// Restore the last confirmed revision, after stopping any in-flight apply.
    Restore {
        /// The last confirmed revision to restore.
        target: Revision,
        /// Candidate whose mutation is being undone.
        candidate: Revision,
        /// Attempt number, unique for this candidate.
        attempt: u64,
    },
    /// No host operation is required.
    None,
}

/// A rejected event; rejection leaves the transaction unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Another transaction or unresolved recovery is active.
    Busy,
    /// The supplied base revision is no longer the last confirmed revision.
    Conflict,
    /// Candidate revision was already used or is older than a previous candidate.
    StaleRevision,
    /// Confirmation deadline is not strictly in the future.
    InvalidDeadline,
    /// The event is not valid in the current phase.
    InvalidPhase,
    /// The event refers to a different candidate revision.
    WrongRevision,
    /// A callback belongs to an earlier restore attempt.
    WrongAttempt,
    /// Restore attempt identifiers are exhausted; remain degraded.
    AttemptsExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Applying { revision: Revision, deadline: u64 },
    Awaiting { revision: Revision, deadline: u64 },
    Restoring { revision: Revision, attempt: u64 },
    Degraded { revision: Revision, attempt: u64 },
}

/// In-memory model of one gateway's changes, without I/O or persistence.
#[derive(Debug)]
pub struct Transaction {
    last_good: Revision,
    highest_attempted: Revision,
    state: State,
}

impl Transaction {
    /// Start with the revision the caller has independently established as good.
    #[must_use]
    pub const fn new(last_good: Revision) -> Self {
        Self {
            last_good,
            highest_attempted: last_good,
            state: State::Idle,
        }
    }

    /// The most recently explicitly confirmed revision.
    #[must_use]
    pub const fn last_good(&self) -> Revision {
        self.last_good
    }

    /// Current phase; degraded means the actual host state is unknown.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        match self.state {
            State::Idle => Phase::Idle,
            State::Applying { .. } => Phase::Applying,
            State::Awaiting { .. } => Phase::AwaitingConfirmation,
            State::Restoring { .. } => Phase::Restoring,
            State::Degraded { .. } => Phase::Degraded,
        }
    }

    /// Start a candidate against `base`; `now` and `deadline` use caller-provided
    /// monotonic ticks in the same time domain. A deadline must exceed `now`.
    ///
    /// # Errors
    /// Rejects active transactions, stale bases or candidate revisions, and
    /// expired deadlines without changing state.
    pub fn begin(
        &mut self,
        base: Revision,
        revision: Revision,
        now: u64,
        deadline: u64,
    ) -> Result<Action, Error> {
        if self.state != State::Idle {
            return Err(Error::Busy);
        }
        if base != self.last_good {
            return Err(Error::Conflict);
        }
        if revision <= self.highest_attempted {
            return Err(Error::StaleRevision);
        }
        if deadline <= now {
            return Err(Error::InvalidDeadline);
        }
        self.highest_attempted = revision;
        self.state = State::Applying { revision, deadline };
        Ok(Action::Apply(revision))
    }

    /// Report apply completion. Any failure may have partially changed the host,
    /// so failure or expiry requests restoration rather than assuming a no-op.
    ///
    /// # Errors
    /// Rejects a result for the wrong phase or candidate.
    pub fn applied(
        &mut self,
        revision: Revision,
        success: bool,
        now: u64,
    ) -> Result<Action, Error> {
        let State::Applying {
            revision: expected,
            deadline,
        } = self.state
        else {
            return Err(Error::InvalidPhase);
        };
        if revision != expected {
            return Err(Error::WrongRevision);
        }
        if !success || now >= deadline {
            return Ok(self.restore(revision));
        }
        self.state = State::Awaiting { revision, deadline };
        Ok(Action::None)
    }

    /// Confirm only a fully applied candidate, strictly before its deadline.
    /// An expired confirmation requests rollback and never promotes it.
    ///
    /// # Errors
    /// Rejects a confirmation for the wrong phase or candidate.
    pub fn confirm(&mut self, revision: Revision, now: u64) -> Result<Action, Error> {
        let State::Awaiting {
            revision: expected,
            deadline,
        } = self.state
        else {
            return Err(Error::InvalidPhase);
        };
        if revision != expected {
            return Err(Error::WrongRevision);
        }
        if now >= deadline {
            return Ok(self.restore(revision));
        }
        self.last_good = revision;
        self.state = State::Idle;
        Ok(Action::None)
    }

    /// Poll the explicit clock for expiry. Restoring an expired in-flight apply
    /// requires the caller to quiesce that apply first.
    #[must_use]
    pub fn tick(&mut self, now: u64) -> Action {
        match self.state {
            State::Applying { revision, deadline } | State::Awaiting { revision, deadline }
                if now >= deadline =>
            {
                self.restore(revision)
            }
            _ => Action::None,
        }
    }

    /// Report restoration for the candidate being rolled back, not the target.
    /// Failure blocks further changes until a retry successfully restores it.
    ///
    /// # Errors
    /// Rejects a result for the wrong phase or candidate.
    pub fn restored(
        &mut self,
        revision: Revision,
        attempt: u64,
        success: bool,
    ) -> Result<(), Error> {
        let State::Restoring {
            revision: expected,
            attempt: expected_attempt,
        } = self.state
        else {
            return Err(Error::InvalidPhase);
        };
        if revision != expected {
            return Err(Error::WrongRevision);
        }
        if attempt != expected_attempt {
            return Err(Error::WrongAttempt);
        }
        self.state = if success {
            State::Idle
        } else {
            State::Degraded { revision, attempt }
        };
        Ok(())
    }

    /// Retry restoration after a reported failure.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPhase`] unless the transaction is degraded.
    pub fn retry_restore(&mut self) -> Result<Action, Error> {
        let State::Degraded { revision, attempt } = self.state else {
            return Err(Error::InvalidPhase);
        };
        let next = attempt.checked_add(1).ok_or(Error::AttemptsExhausted)?;
        Ok(self.restore_attempt(revision, next))
    }

    fn restore(&mut self, revision: Revision) -> Action {
        self.restore_attempt(revision, 1)
    }

    fn restore_attempt(&mut self, revision: Revision, attempt: u64) -> Action {
        self.state = State::Restoring { revision, attempt };
        Action::Restore {
            target: self.last_good,
            candidate: revision,
            attempt,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, Error, Phase, Transaction};

    #[test]
    fn confirmed_revision_becomes_last_known_good() -> Result<(), Error> {
        let mut tx = Transaction::new(1);
        assert_eq!(tx.begin(1, 2, 10, 20), Ok(Action::Apply(2)));
        assert_eq!(tx.last_good(), 1);
        assert_eq!(tx.applied(2, true, 11), Ok(Action::None));
        assert_eq!(tx.phase(), Phase::AwaitingConfirmation);
        assert_eq!(tx.confirm(2, 19), Ok(Action::None));
        assert_eq!(tx.last_good(), 2);
        assert_eq!(tx.phase(), Phase::Idle);
        Ok(())
    }

    #[test]
    fn failed_partial_apply_restores_and_never_promotes() -> Result<(), Error> {
        let mut tx = Transaction::new(3);
        tx.begin(3, 4, 0, 5)?;
        assert_eq!(
            tx.applied(4, false, 1),
            Ok(Action::Restore {
                target: 3,
                candidate: 4,
                attempt: 1
            })
        );
        assert_eq!(tx.last_good(), 3);
        assert_eq!(tx.begin(3, 5, 1, 5), Err(Error::Busy));
        tx.restored(4, 1, true)?;
        assert_eq!(tx.begin(3, 4, 2, 5), Err(Error::StaleRevision));
        Ok(())
    }

    #[test]
    fn deadline_is_strict_and_late_results_are_rejected() -> Result<(), Error> {
        for during_apply in [true, false] {
            let mut tx = Transaction::new(10);
            tx.begin(10, 11, 0, 5)?;
            if !during_apply {
                tx.applied(11, true, 1)?;
            }
            assert_eq!(tx.tick(4), Action::None);
            assert_eq!(
                tx.tick(5),
                Action::Restore {
                    target: 10,
                    candidate: 11,
                    attempt: 1
                }
            );
            assert_eq!(tx.tick(6), Action::None);
            assert_eq!(tx.applied(11, true, 6), Err(Error::InvalidPhase));
            assert_eq!(tx.confirm(11, 6), Err(Error::InvalidPhase));
            tx.restored(11, 1, true)?;
            assert_eq!(tx.last_good(), 10);
        }
        Ok(())
    }

    #[test]
    fn expired_confirmation_and_late_apply_trigger_rollback() -> Result<(), Error> {
        let mut tx = Transaction::new(1);
        tx.begin(1, 2, 0, 5)?;
        assert_eq!(
            tx.applied(2, true, 5),
            Ok(Action::Restore {
                target: 1,
                candidate: 2,
                attempt: 1
            })
        );
        tx.restored(2, 1, true)?;
        tx.begin(1, 3, 5, 10)?;
        tx.applied(3, true, 6)?;
        assert_eq!(
            tx.confirm(3, 10),
            Ok(Action::Restore {
                target: 1,
                candidate: 3,
                attempt: 1
            })
        );
        Ok(())
    }

    #[test]
    fn failed_restore_blocks_changes_until_successful_retry() -> Result<(), Error> {
        let mut tx = Transaction::new(1);
        tx.begin(1, 2, 0, 5)?;
        tx.applied(2, false, 1)?;
        tx.restored(2, 1, false)?;
        assert_eq!(tx.phase(), Phase::Degraded);
        assert_eq!(tx.begin(1, 3, 1, 5), Err(Error::Busy));
        assert_eq!(
            tx.retry_restore(),
            Ok(Action::Restore {
                target: 1,
                candidate: 2,
                attempt: 2
            })
        );
        assert_eq!(tx.restored(2, 1, true), Err(Error::WrongAttempt));
        assert_eq!(tx.phase(), Phase::Restoring);
        tx.restored(2, 2, true)?;
        assert_eq!(tx.phase(), Phase::Idle);
        assert_eq!(tx.last_good(), 1);
        Ok(())
    }

    #[test]
    fn stale_restore_callback_cannot_complete_later_attempt() -> Result<(), Error> {
        let mut tx = Transaction::new(1);
        tx.begin(1, 2, 0, 5)?;
        tx.applied(2, false, 1)?;
        tx.restored(2, 1, false)?;
        tx.retry_restore()?;
        assert_eq!(tx.restored(2, 1, true), Err(Error::WrongAttempt));
        assert_eq!(tx.phase(), Phase::Restoring);
        tx.restored(2, 2, true)?;
        assert_eq!(tx.phase(), Phase::Idle);
        Ok(())
    }

    #[test]
    fn conflicts_and_wrong_revision_leave_state_unchanged() -> Result<(), Error> {
        let mut tx = Transaction::new(8);
        assert_eq!(tx.begin(7, 9, 0, 1), Err(Error::Conflict));
        assert_eq!(tx.begin(8, 8, 0, 1), Err(Error::StaleRevision));
        assert_eq!(tx.begin(8, 9, 1, 1), Err(Error::InvalidDeadline));
        tx.begin(8, 9, 0, 10)?;
        assert_eq!(tx.applied(10, true, 1), Err(Error::WrongRevision));
        assert_eq!(tx.confirm(9, 1), Err(Error::InvalidPhase));
        tx.applied(9, true, 2)?;
        assert_eq!(tx.confirm(10, 3), Err(Error::WrongRevision));
        assert_eq!(tx.last_good(), 8);
        assert_eq!(tx.phase(), Phase::AwaitingConfirmation);
        Ok(())
    }
}
