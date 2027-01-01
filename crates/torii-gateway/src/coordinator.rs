//! Serialized, synchronous apply coordination for isolated experiments.
//!
//! This has no scheduler, watchdog, authenticated confirmation or production
//! executor. The caller must own a trusted journal directory, provide a verified
//! baseline and serialize all writers and executor operations.

use std::io;
use std::path::{Path, PathBuf};

use crate::recovery::{self, Journal};
use crate::transaction::{Action, Phase, Revision, Transaction};
use crate::{Config, parse_config};

/// A synchronous, serialized executor. An error may mean a partial mutation.
///
/// When this returns, no mutation started by the call may remain in flight.
/// An implementation must not return success until the intended state is applied
/// and verified. An error during restore leaves the coordinator degraded.
pub trait Executor {
    /// Apply and verify a validated configuration, or report an uncertain result.
    ///
    /// # Errors
    /// Returns an error if applying or verifying the configuration fails.
    fn apply(&mut self, config: &Config) -> io::Result<()>;
}

/// Explicit monotonic clock in a caller-chosen tick unit.
pub trait Clock {
    /// Return the current tick. The time domain must not change in one session.
    fn now(&mut self) -> u64;
}

/// Serialized experimental coordinator. `Debug` does not expose config contents.
pub struct Coordinator<E, C> {
    path: PathBuf,
    known_good: String,
    pending_candidate: Option<String>,
    tx: Transaction,
    executor: E,
    clock: C,
    last_tick: Option<u64>,
    sealed: bool,
}

/// Recovered coordinator retaining a caller-provided exclusivity guard.
///
/// A guard is only as strong as its acquisition function. In particular, a
/// process-local guard cannot exclude another process or quiesce in-flight I/O.
/// The coordinator is dropped before the guard when this wrapper is dropped.
pub struct GuardedCoordinator<E, C, G> {
    coordinator: Coordinator<E, C>,
    _guard: G,
}

impl<E, C, G> std::fmt::Debug for GuardedCoordinator<E, C, G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedCoordinator")
            .field("coordinator", &self.coordinator)
            .finish_non_exhaustive()
    }
}

impl<E, C, G> std::ops::Deref for GuardedCoordinator<E, C, G> {
    type Target = Coordinator<E, C>;

    fn deref(&self) -> &Self::Target {
        &self.coordinator
    }
}

impl<E: Executor, C: Clock, G> GuardedCoordinator<E, C, G> {
    /// Begin a candidate apply while retaining the recovery guard.
    ///
    /// # Errors
    /// See [`Coordinator::begin`].
    pub fn begin(
        &mut self,
        base: Revision,
        revision: Revision,
        candidate: &str,
        deadline: u64,
    ) -> io::Result<()> {
        self.coordinator.begin(base, revision, candidate, deadline)
    }

    /// Confirm the current candidate while retaining the recovery guard.
    ///
    /// # Errors
    /// See [`Coordinator::confirm`].
    pub fn confirm(&mut self, revision: Revision) -> io::Result<()> {
        self.coordinator.confirm(revision)
    }

    /// Durably confirm a candidate while retaining the recovery guard.
    ///
    /// # Errors
    /// See [`Coordinator::confirm_durable`].
    pub fn confirm_durable(&mut self, revision: Revision) -> io::Result<()> {
        self.coordinator.confirm_durable(revision)
    }

    /// Poll the coordinator deadline while retaining the recovery guard.
    ///
    /// # Errors
    /// See [`Coordinator::tick`].
    pub fn tick(&mut self) -> io::Result<()> {
        self.coordinator.tick()
    }

    /// Retry a failed restore while retaining the recovery guard.
    ///
    /// # Errors
    /// See [`Coordinator::retry_restore`].
    pub fn retry_restore(&mut self) -> io::Result<()> {
        self.coordinator.retry_restore()
    }
}

impl<E, C> std::fmt::Debug for Coordinator<E, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Coordinator")
            .field("phase", &self.tx.phase())
            .field("sealed", &self.sealed)
            .finish_non_exhaustive()
    }
}

impl<E: Executor, C: Clock> Coordinator<E, C> {
    /// Initialize only with an independently verified baseline and an absent journal.
    ///
    /// The caller must guarantee exclusive ownership of the path and executor,
    /// a trusted directory, and that `known_good` is actually applied and verified.
    /// A missing journal is not evidence that a pre-existing host is healthy.
    ///
    /// # Errors
    /// Returns an error for an invalid baseline, existing journal or metadata error.
    pub fn initialize(
        path: impl Into<PathBuf>,
        revision: Revision,
        known_good: String,
        executor: E,
        clock: C,
    ) -> io::Result<Self> {
        let path = path.into();
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "journal already exists; recover instead",
                ));
            }
        }
        parse(&known_good)?;
        Ok(Self {
            path,
            known_good,
            pending_candidate: None,
            tx: Transaction::new(revision),
            executor,
            clock,
            last_tick: None,
            sealed: false,
        })
    }

    /// Acquire a guard before initialization and retain it through teardown.
    ///
    /// All participating initializers and recoverers must use the same guard
    /// domain; the caller must also verify the baseline and quiesce operations.
    ///
    /// # Errors
    /// Returns an error if acquiring the guard or initializing fails.
    pub fn initialize_guarded<G>(
        path: impl Into<PathBuf>,
        revision: Revision,
        known_good: String,
        executor: E,
        clock: C,
        acquire: impl FnOnce() -> io::Result<G>,
    ) -> io::Result<GuardedCoordinator<E, C, G>> {
        let guard = acquire()?;
        let coordinator = Self::initialize(path, revision, known_good, executor, clock)?;
        Ok(GuardedCoordinator {
            coordinator,
            _guard: guard,
        })
    }

    /// Reopen a journal, restore and verify its recorded baseline before returning.
    ///
    /// Previous-process operations must be quiesced and callbacks discarded first.
    /// Missing and corrupt records are errors, never evidence of a safe baseline.
    ///
    /// # Errors
    /// Returns an error for an unreadable or invalid journal or failed restoration.
    pub fn recover(path: impl Into<PathBuf>, executor: E, clock: C) -> io::Result<Self> {
        let path = path.into();
        let record = recovery::load(&path)?;
        Self::recover_pending(path, record, executor, clock)
    }

    /// Recover either a legacy pending record or an opt-in confirmed snapshot.
    ///
    /// Prior operations must be quiesced and the restored host state verified by
    /// the executor. A failed or ambiguous confirmation may leave either record;
    /// reopening reconciles by restoring the complete record that survived.
    /// Legacy [`Self::recover`] rejects the confirmed format rather than guessing.
    ///
    /// # Errors
    /// Returns an error for an unreadable or invalid record or failed restoration.
    pub fn recover_durable(
        path: impl Into<PathBuf>,
        mut executor: E,
        clock: C,
    ) -> io::Result<Self> {
        let path = path.into();
        match recovery::load_either(&path)? {
            recovery::Loaded::Pending(record) => {
                Self::recover_pending(path, record, executor, clock)
            }
            recovery::Loaded::Confirmed(record) => {
                executor.apply(&parse(record.config())?)?;
                Ok(Self {
                    path,
                    known_good: record.config().to_owned(),
                    pending_candidate: None,
                    tx: Transaction::new(record.revision()),
                    executor,
                    clock,
                    last_tick: None,
                    sealed: false,
                })
            }
        }
    }

    /// Acquire and retain the caller's guard across durable recovery and use.
    ///
    /// # Errors
    /// Returns an error if acquiring the guard or restoring the journal fails.
    pub fn recover_durable_guarded<G>(
        path: impl Into<PathBuf>,
        executor: E,
        clock: C,
        acquire: impl FnOnce() -> io::Result<G>,
    ) -> io::Result<GuardedCoordinator<E, C, G>> {
        let guard = acquire()?;
        let coordinator = Self::recover_durable(path, executor, clock)?;
        Ok(GuardedCoordinator {
            coordinator,
            _guard: guard,
        })
    }

    fn recover_pending(
        path: PathBuf,
        record: Journal,
        mut executor: E,
        clock: C,
    ) -> io::Result<Self> {
        executor.apply(&parse(record.last_good_config())?)?;
        let mut tx = Transaction::new(record.last_good_revision());
        tx.begin(
            record.last_good_revision(),
            record.candidate_revision(),
            0,
            1,
        )
        .map_err(tx_error)?;
        let action = tx
            .applied(record.candidate_revision(), false, 0)
            .map_err(tx_error)?;
        if let Action::Restore {
            candidate, attempt, ..
        } = action
        {
            tx.restored(candidate, attempt, true).map_err(tx_error)?;
        } else {
            return Err(io::Error::other(
                "recovery transaction did not request restore",
            ));
        }
        Ok(Self {
            path,
            known_good: record.last_good_config().to_owned(),
            pending_candidate: None,
            tx,
            executor,
            clock,
            last_tick: None,
            sealed: false,
        })
    }

    /// Acquire a guard, then reopen and restore a journal, retaining that guard.
    ///
    /// The caller must implement an acquisition that excludes all other writers
    /// and ensures previous operations are quiescent. This API does not enforce
    /// which guard is supplied, and no watchdog is provided. [`Self::recover`]
    /// remains available to callers holding equivalent external coordination.
    ///
    /// # Errors
    /// Returns an error if acquiring the guard or restoring the journal fails.
    /// The guard is dropped if recovery fails and no coordinator is returned.
    pub fn recover_guarded<G>(
        path: impl Into<PathBuf>,
        executor: E,
        clock: C,
        acquire: impl FnOnce() -> io::Result<G>,
    ) -> io::Result<GuardedCoordinator<E, C, G>> {
        let guard = acquire()?;
        let coordinator = Self::recover(path, executor, clock)?;
        Ok(GuardedCoordinator {
            coordinator,
            _guard: guard,
        })
    }

    /// Current transaction phase. After confirmation the coordinator is sealed.
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.tx.phase()
    }

    /// Whether this instance refuses new candidates due to an ambiguous journal
    /// write, clock regression, or confirmation without a durable checkpoint.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Persist the known-good intent, then apply one candidate synchronously.
    ///
    /// `deadline` is in the same monotonic tick domain as [`Clock::now`]. A
    /// failure may have partially applied; the known-good configuration is then
    /// restored. A timed-out successful apply is also restored before return.
    ///
    /// # Errors
    /// Returns an error for invalid input, transaction rejection, journal write,
    /// clock regression, failed apply, or failed restore. Journal-write failure
    /// seals this instance because rename or directory-sync outcome is ambiguous.
    pub fn begin(
        &mut self,
        base: Revision,
        revision: Revision,
        candidate: &str,
        deadline: u64,
    ) -> io::Result<()> {
        if self.sealed {
            return Err(io::Error::other(
                "coordinator sealed; reconcile before another apply",
            ));
        }
        let config = parse(candidate)?;
        let now = self.time()?;
        self.tx
            .begin(base, revision, now, deadline)
            .map_err(tx_error)?;
        let journal = Journal::prepare(base, revision, self.known_good.clone())?;
        if let Err(error) = recovery::store(&self.path, &journal) {
            self.sealed = true;
            return Err(error);
        }
        let before_apply = self.time();
        if !matches!(before_apply.as_ref(), Ok(tick) if *tick < deadline) {
            let action = self.tx.applied(revision, false, now).map_err(tx_error)?;
            self.run_action(action)?;
            before_apply?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "candidate expired before apply",
            ));
        }
        let result = self.executor.apply(&config);
        let after = self.time();
        let success = result.is_ok() && after.is_ok();
        let action = self
            .tx
            .applied(revision, success, after.as_ref().copied().unwrap_or(now))
            .map_err(tx_error)?;
        self.run_action(action)?;
        after?;
        result?;
        if self.tx.phase() != Phase::AwaitingConfirmation {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "candidate expired and was restored",
            ));
        }
        self.pending_candidate = Some(candidate.to_owned());
        Ok(())
    }

    /// Confirm an applied candidate before its deadline, or restore on expiry.
    ///
    /// A timely confirmation seals this coordinator: the existing journal has
    /// no committed checkpoint. A later restart deliberately restores its prior
    /// baseline, so confirmation is not durable and cannot enable new changes.
    ///
    /// # Errors
    /// Returns an error for a wrong revision/phase, clock regression or failed restore.
    pub fn confirm(&mut self, revision: Revision) -> io::Result<()> {
        let now = match self.time() {
            Ok(now) => now,
            Err(error) => {
                let action = self.tx.tick(u64::MAX);
                self.run_action(action)?;
                return Err(error);
            }
        };
        let action = self.tx.confirm(revision, now).map_err(tx_error)?;
        if action == Action::None {
            self.sealed = true;
            return Ok(());
        }
        self.run_action(action)?;
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "candidate expired and was restored",
        ))
    }

    /// Confirm a candidate and atomically persist its revision and configuration.
    ///
    /// This opt-in path retains the current configuration as the next baseline.
    /// The confirmation deadline is checked when confirmation is accepted, not
    /// when its filesystem sync finishes. An I/O error is ambiguous: this
    /// coordinator stays sealed and recovery must restore the surviving record.
    /// Recovery restores the prior baseline if the pending record survives, or
    /// the candidate if the confirmed record survives. A lost response does not
    /// imply failure. Legacy recovery rejects the confirmed format.
    ///
    /// # Errors
    /// Returns an error on a wrong revision/phase, expiry, regression, failed
    /// restore, or invalid/failed checkpoint write. On a write error no further
    /// mutation is permitted until recovery.
    pub fn confirm_durable(&mut self, revision: Revision) -> io::Result<()> {
        if self.sealed {
            return Err(io::Error::other(
                "coordinator sealed; reconcile before confirmation",
            ));
        }
        let candidate = self
            .pending_candidate
            .clone()
            .ok_or_else(|| io::Error::other("no candidate snapshot to confirm"))?;
        self.confirm(revision)?;
        // confirm seals before this fallible write; never reopen on an error.
        let record = recovery::Confirmed::new(revision, candidate.clone())?;
        recovery::store_confirmed(&self.path, &record)?;
        self.known_good = candidate;
        self.pending_candidate = None;
        self.sealed = false;
        Ok(())
    }

    /// Poll the clock and restore an expired candidate. The caller must poll;
    /// this type cannot enforce a deadline while stopped or blocked.
    ///
    /// # Errors
    /// Returns an error for clock regression or a failed restore.
    pub fn tick(&mut self) -> io::Result<()> {
        let now = match self.time() {
            Ok(now) => now,
            Err(error) => {
                let action = self.tx.tick(u64::MAX);
                self.run_action(action)?;
                return Err(error);
            }
        };
        let action = self.tx.tick(now);
        self.run_action(action)
    }

    /// Retry a failed restore, keeping the journal and last-known-good target.
    ///
    /// # Errors
    /// Returns an error unless degraded, or if the retry fails.
    pub fn retry_restore(&mut self) -> io::Result<()> {
        let action = self.tx.retry_restore().map_err(tx_error)?;
        self.run_action(action)
    }

    fn time(&mut self) -> io::Result<u64> {
        let now = self.clock.now();
        if self.last_tick.is_some_and(|last| now < last) {
            self.sealed = true;
            return Err(io::Error::other("monotonic clock regressed"));
        }
        self.last_tick = Some(now);
        Ok(now)
    }

    fn run_action(&mut self, action: Action) -> io::Result<()> {
        match action {
            Action::None => Ok(()),
            Action::Restore {
                candidate, attempt, ..
            } => {
                let result = self.executor.apply(&parse(&self.known_good)?);
                self.tx
                    .restored(candidate, attempt, result.is_ok())
                    .map_err(tx_error)?;
                result
            }
            Action::Apply(_) => Err(io::Error::other("unexpected apply action")),
        }
    }
}

fn parse(text: &str) -> io::Result<Config> {
    parse_config(text).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn tx_error(error: crate::transaction::Error) -> io::Error {
    io::Error::other(format!("transaction: {error:?}"))
}

/// Load the recovery record without applying it. Missing or corrupt is an error.
///
/// # Errors
/// Returns the journal read or validation error.
pub fn inspect(path: &Path) -> io::Result<Journal> {
    recovery::load(path)
}
