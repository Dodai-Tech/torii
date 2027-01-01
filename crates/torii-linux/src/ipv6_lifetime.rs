//! Pure, caller-clocked delegated-prefix transition intent. No host changes.

use crate::ipv6_delegation::{Assignment, Delegation, Lifecycle};

const MAX_GENERATIONS: usize = 4;

/// Independent caller assertion about a continuous clock's provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Clock {
    /// Clock is missing, untrusted, or cannot be bound to the retained state.
    Unknown,
    /// Caller asserts continuity with a stable, nonzero boot/clock epoch label.
    Established(u64),
}

/// A newly observed update. A missing update is not an implicit withdrawal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Update {
    /// A freshly received, already validated delegation.
    Delegation(Delegation),
    /// No new delegation; advance retained lifetimes only.
    Tick,
    /// Explicitly withdraw all retained assignments.
    Withdraw,
}

/// Caller-supplied sequencing and clock observation. It is not authenticated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Expected current in-memory revision, used to reject stale input.
    pub expected_revision: u64,
    /// Strictly increasing, nonzero observation token within this state.
    pub token: u64,
    /// Independently asserted clock provenance, not inferred from a prefix.
    pub clock: Clock,
    /// Continuous-clock seconds at which the observation was made.
    pub now: u64,
}

/// One scoped desired lifecycle action; this is neither an applied state nor permission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Intent {
    /// Existing logical LAN and exact /64 network.
    pub assignment: Assignment,
    /// Desired lifecycle state for this assignment.
    pub lifecycle: Lifecycle,
    // The binding detects mutation of the public display fields.
    pub(crate) bound: BoundIntent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BoundIntent {
    pub(crate) assignment: Assignment,
    pub(crate) lifecycle: Lifecycle,
    pub(crate) epoch: u64,
    pub(crate) revision: u64,
    pub(crate) observed_at: u64,
    pub(crate) preferred_until: u64,
    pub(crate) valid_until: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Generation {
    delegation: Delegation,
    superseded: bool,
}

/// In-memory retained history. Dropping it loses pending withdrawal obligations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reconciler {
    epoch: u64,
    revision: u64,
    token: u64,
    last_time: u64,
    generations: Vec<Generation>,
    // Bound intents from the latest transaction, including forgotten withdrawals.
    emitted: Vec<BoundIntent>,
}

impl Reconciler {
    /// Start an empty in-memory history from an independently trusted clock assertion.
    ///
    /// # Errors
    /// Rejects missing or zero clock epochs. The caller must establish that an
    /// empty history is appropriate; this constructor cannot inspect host state.
    pub fn new(clock: Clock, now: u64) -> Result<Self, &'static str> {
        let Clock::Established(epoch @ 1..) = clock else {
            return Err("clock provenance required");
        };
        Ok(Self {
            epoch,
            revision: 0,
            token: 0,
            last_time: now,
            generations: Vec::new(),
            emitted: Vec::new(),
        })
    }

    /// The current local revision; it does not prove exclusivity or ownership.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn contains_intent(&self, intent: &BoundIntent) -> bool {
        self.emitted.contains(intent)
    }

    /// Reconcile one fresh observation transactionally and return bounded intents.
    ///
    /// An exact current assignment refresh replaces its lifetimes. A distinct
    /// replacement deprecates old assignments until their own validity expires.
    /// Partial/overlapping /64s, including reuse of a superseded generation,
    /// are rejected. Withdrawals cover only retained assignments. Every retained
    /// assignment emits intent on every call; the caller must deliver it and
    /// separately establish ownership and ensure scheduling.
    ///
    /// # Errors
    /// Rejects untrusted or changed clock provenance, regressing time, stale
    /// revision/token, expired or non-fresh delegation, overlapping allocations,
    /// revision overflow, or too many simultaneous generations. Failure leaves
    /// this value unchanged and must not be interpreted as permission to proceed.
    pub fn reconcile(
        &mut self,
        observation: Observation,
        update: Update,
    ) -> Result<Vec<Intent>, &'static str> {
        if observation.clock != Clock::Established(self.epoch) {
            return Err("clock provenance mismatch");
        }
        if observation.now < self.last_time {
            return Err("clock regressed");
        }
        if observation.expected_revision != self.revision || observation.token <= self.token {
            return Err("stale revision or observation");
        }
        let revision = self.revision.checked_add(1).ok_or("revision overflow")?;
        let mut next = self.generations.clone();
        let mut actions = Vec::new();
        // Generate expiry and retain live generations before testing a replacement.
        for generation in &next {
            if generation.delegation.lifecycle(true, observation.now)? == Lifecycle::Withdraw {
                append(
                    &mut actions,
                    &generation.delegation,
                    Lifecycle::Withdraw,
                    self.epoch,
                    revision,
                    observation.now,
                );
            }
        }
        if let Update::Delegation(ref delegation) = update
            && actions.iter().any(|expired| {
                delegation
                    .assignments()
                    .iter()
                    .any(|new| expired.assignment.network == new.network)
            })
        {
            return Err("expired assignment must be withdrawn before reuse");
        }
        next.retain(|generation| {
            generation.delegation.lifecycle(true, observation.now) != Ok(Lifecycle::Withdraw)
        });
        match update {
            Update::Withdraw => {
                for generation in &next {
                    append(
                        &mut actions,
                        &generation.delegation,
                        Lifecycle::Withdraw,
                        self.epoch,
                        revision,
                        observation.now,
                    );
                }
                next.clear();
            }
            Update::Tick => {}
            Update::Delegation(delegation) => {
                if delegation.received_at() != observation.now
                    || delegation.lifecycle(true, observation.now)? == Lifecycle::Withdraw
                {
                    return Err("delegation is not fresh and valid");
                }
                add_generation(&mut next, delegation)?;
            }
        }
        for generation in &next {
            let lifecycle = generation.delegation.lifecycle(true, observation.now)?;
            let lifecycle = if generation.superseded {
                Lifecycle::Deprecated
            } else {
                lifecycle
            };
            append(
                &mut actions,
                &generation.delegation,
                lifecycle,
                self.epoch,
                revision,
                observation.now,
            );
        }
        self.generations = next;
        self.emitted = actions.iter().map(|action| action.bound.clone()).collect();
        self.revision = revision;
        self.token = observation.token;
        self.last_time = observation.now;
        Ok(actions)
    }
}

fn append(
    out: &mut Vec<Intent>,
    delegation: &Delegation,
    lifecycle: Lifecycle,
    epoch: u64,
    revision: u64,
    observed_at: u64,
) {
    let (preferred_until, valid_until) = delegation.deadlines();
    out.extend(
        delegation
            .assignments()
            .iter()
            .cloned()
            .map(|assignment| Intent {
                bound: BoundIntent {
                    assignment: assignment.clone(),
                    lifecycle,
                    epoch,
                    revision,
                    observed_at,
                    preferred_until,
                    valid_until,
                },
                assignment,
                lifecycle,
            }),
    );
}

fn add_generation(
    generations: &mut Vec<Generation>,
    delegation: Delegation,
) -> Result<(), &'static str> {
    // Exact current refresh is safe only when the complete LAN-to-/64 mapping agrees.
    if let Some(current) = generations
        .iter_mut()
        .find(|g| !g.superseded && g.delegation.assignments() == delegation.assignments())
    {
        current.delegation = delegation;
        return Ok(());
    }
    if generations.iter().any(|g| {
        g.delegation.assignments().iter().any(|old| {
            delegation
                .assignments()
                .iter()
                .any(|new| old.network == new.network)
        })
    }) {
        return Err("overlapping retained assignment");
    }
    if generations.len() >= MAX_GENERATIONS {
        return Err("too many retained generations");
    }
    for generation in generations.iter_mut() {
        generation.superseded = true;
    }
    generations.push(Generation {
        delegation,
        superseded: false,
    });
    Ok(())
}
