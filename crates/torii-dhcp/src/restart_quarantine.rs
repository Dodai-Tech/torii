//! Fail-closed admission boundary for unverified DHCP reboot state.
//!
//! This is not a checkpoint decoder. The current DHCP server does not durably
//! commit a lease before acknowledging it, so even a well-formed old snapshot
//! can omit an active lease. No checkpoint bytes or wall clock can establish
//! completeness under that write ordering.

use crate::dhcp_session::Sessions;

/// Maximum size that a future checkpoint format may initially inspect.
///
/// This is only an input classification bound, not a supported file format.
pub const MAX_CHECKPOINT_BYTES: usize = 2 * 1024 * 1024;

/// Why restart cannot safely resume allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    /// No checkpoint was supplied. Absence does not prove an empty pool.
    Missing,
    /// The supplied bytes exceed the inspection bound.
    Oversized,
    /// Input is within the bound, but its completeness cannot be established.
    Unverifiable,
}

/// A session store held in whole-pool quarantine, with no release operation.
///
/// Ownership prevents this store from serving requests while the guard exists.
/// It does not prevent a caller from discarding the guard and constructing a new
/// store, or another process from serving the pool. Actual safety requires
/// exclusive service ownership and mandatory startup integration, neither of
/// which is provided by this experimental API.
#[derive(Debug)]
pub struct RestartQuarantine {
    _sessions: Sessions,
    reason: QuarantineReason,
}

impl RestartQuarantine {
    /// Quarantine the complete pool regardless of checkpoint contents.
    ///
    /// `checkpoint` is borrowed, never copied or interpreted, and its maximum
    /// length is checked before classification. A present, apparently valid or
    /// empty checkpoint is no more trusted than a malformed one. This cannot
    /// establish whether previous writes, clients, or another server are active.
    #[must_use]
    pub fn new(sessions: Sessions, checkpoint: Option<&[u8]>) -> Self {
        let reason = match checkpoint {
            None => QuarantineReason::Missing,
            Some(bytes) if bytes.len() > MAX_CHECKPOINT_BYTES => QuarantineReason::Oversized,
            Some(_) => QuarantineReason::Unverifiable,
        };
        Self {
            _sessions: sessions,
            reason,
        }
    }

    /// Why the pool remains blocked. No time value can release this guard.
    #[must_use]
    pub fn reason(&self) -> QuarantineReason {
        self.reason
    }

    /// Refuse all packets while quarantined, without parsing or changing state.
    ///
    /// This includes renewals, discoveries and malformed packets. No lease time
    /// or elapsed wall-clock interval can release the quarantine.
    #[must_use]
    pub fn handle(&self, _packet: &[u8]) -> Option<Vec<u8>> {
        None
    }
}
