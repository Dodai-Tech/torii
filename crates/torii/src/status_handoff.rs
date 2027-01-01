//! Offline comparison of candidate status snapshot handoffs. No access is probed.
//!
//! This model cannot establish readiness, authorize publication, or validate
//! operating-system identities and permissions.

/// Proposed way for the status reader to obtain the published snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Handoff {
    /// Direct path access using ordinary Unix mode bits, without ACLs or privilege.
    PrivatePath,
    /// A named group would gain read/traverse permission.
    SharedGroup,
    /// A future, separately reviewed ACL design.
    Acl,
    /// A future authenticated broker or privileged helper.
    Broker,
}

/// Caller assertions about a proposed deployment, not observations made by Torii.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// Claimed effective publisher UID.
    pub publisher_uid: u32,
    /// Claimed effective status reader UID.
    pub reader_uid: u32,
    /// Claimed publisher-owned snapshot directory permission and special bits.
    pub directory_mode: u32,
    /// Claimed publisher-owned replacement file permission and special bits, after umask.
    pub replacement_mode: u32,
    /// Proposed access mechanism.
    pub handoff: Handoff,
    /// Caller asserts identities, groups and path ancestry are trusted.
    pub trust_asserted: bool,
    /// Caller asserts only the intended status reader can read and cannot write.
    pub least_privilege_asserted: bool,
    /// Caller asserts access survives every atomic replacement, not just an old inode.
    pub replacement_access_asserted: bool,
}

/// A reason a candidate cannot be approved by this model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Blocker {
    /// Root or a shared identity violates the separate unprivileged design.
    Identity,
    /// The mode contains special, group-write, or any other-user permissions.
    UnsafeMode,
    /// The claimed modes are incompatible with the current publisher's private modes.
    PublisherMode,
    /// Claimed owner bits cannot support publisher traversal/writing or file reading.
    OwnerAccessMissing,
    /// Private mode-only access cannot cross independent unprivileged UIDs.
    PrivatePathInaccessible,
    /// ACL, broker and group handoffs are not implemented by the current publisher.
    HandoffNotImplemented,
    /// The caller did not assert trusted identities and path ancestors.
    TrustUnasserted,
    /// The caller did not assert limited read and no write access.
    LeastPrivilegeUnasserted,
    /// The caller did not assert access survives replacement.
    ReplacementAccessUnasserted,
    /// Assertions still require independent OS, identity, atomicity and security evidence.
    IndependentEvidence,
    /// Service supervision, freshness, credentials and failure behavior remain unverified.
    DeploymentEvidence,
}

/// Compare assertions with the current publisher; this never returns readiness.
///
/// The publisher rejects group/other directory bits and creates a new file at
/// most `0600` on each publication. Mode bits alone do not describe ACLs,
/// capabilities, namespaces, ancestor access, ownership, or symlink races.
#[must_use]
pub fn assess(candidate: Candidate) -> Vec<Blocker> {
    let mut blockers = Vec::new();
    if candidate.publisher_uid == 0
        || candidate.reader_uid == 0
        || candidate.publisher_uid == candidate.reader_uid
    {
        blockers.push(Blocker::Identity);
    }
    let directory = candidate.directory_mode;
    let file = candidate.replacement_mode;
    // Reject special bits and all other-user access, plus any group write.
    if directory & !0o777 != 0 || file & !0o777 != 0 || directory & 0o027 != 0 || file & 0o027 != 0
    {
        blockers.push(Blocker::UnsafeMode);
    }
    if directory & 0o077 != 0 || file & 0o177 != 0 {
        blockers.push(Blocker::PublisherMode);
    }
    if directory & 0o700 != 0o700 || file & 0o400 == 0 {
        blockers.push(Blocker::OwnerAccessMissing);
    }
    match candidate.handoff {
        Handoff::PrivatePath => {
            if candidate.publisher_uid != candidate.reader_uid
                && candidate.reader_uid != 0
                && (directory & 0o077 == 0 || file & 0o077 == 0)
            {
                blockers.push(Blocker::PrivatePathInaccessible);
            }
        }
        Handoff::SharedGroup | Handoff::Acl | Handoff::Broker => {
            blockers.push(Blocker::HandoffNotImplemented);
        }
    }
    if !candidate.trust_asserted {
        blockers.push(Blocker::TrustUnasserted);
    }
    if !candidate.least_privilege_asserted {
        blockers.push(Blocker::LeastPrivilegeUnasserted);
    }
    if !candidate.replacement_access_asserted {
        blockers.push(Blocker::ReplacementAccessUnasserted);
    }
    blockers.push(Blocker::IndependentEvidence);
    blockers.push(Blocker::DeploymentEvidence);
    blockers
}

#[cfg(test)]
mod tests {
    use super::{Blocker, Candidate, Handoff, assess};

    fn candidate() -> Candidate {
        Candidate {
            publisher_uid: 1001,
            reader_uid: 1002,
            directory_mode: 0o700,
            replacement_mode: 0o600,
            handoff: Handoff::PrivatePath,
            trust_asserted: true,
            least_privilege_asserted: true,
            replacement_access_asserted: true,
        }
    }

    #[test]
    fn current_private_replacement_never_grants_separate_uid_access() {
        let result = assess(candidate());
        assert!(result.contains(&Blocker::PrivatePathInaccessible));
        assert!(result.contains(&Blocker::IndependentEvidence));
        assert!(result.contains(&Blocker::DeploymentEvidence));
        assert!(!result.contains(&Blocker::PublisherMode));
    }

    #[test]
    fn shared_or_privileged_identity_does_not_solve_isolation() {
        for (publisher_uid, reader_uid) in [(0, 1002), (1001, 0), (1001, 1001)] {
            let result = assess(Candidate {
                publisher_uid,
                reader_uid,
                ..candidate()
            });
            assert!(result.contains(&Blocker::Identity));
        }
    }

    #[test]
    fn broadening_modes_is_not_the_current_publisher_and_write_or_other_access_is_unsafe() {
        let group = assess(Candidate {
            handoff: Handoff::SharedGroup,
            directory_mode: 0o750,
            replacement_mode: 0o640,
            ..candidate()
        });
        assert!(group.contains(&Blocker::PublisherMode));
        assert!(group.contains(&Blocker::HandoffNotImplemented));
        let broadened_path = assess(Candidate {
            directory_mode: 0o750,
            replacement_mode: 0o640,
            ..candidate()
        });
        assert!(!broadened_path.contains(&Blocker::PrivatePathInaccessible));
        assert!(broadened_path.contains(&Blocker::PublisherMode));
        assert!(broadened_path.contains(&Blocker::IndependentEvidence));
        for (directory_mode, replacement_mode) in [
            (0o702, 0o600),
            (0o720, 0o600),
            (0o700, 0o602),
            (0o700, 0o620),
            (0o1700, 0o600),
        ] {
            assert!(
                assess(Candidate {
                    directory_mode,
                    replacement_mode,
                    ..candidate()
                })
                .contains(&Blocker::UnsafeMode)
            );
        }
    }

    #[test]
    fn restrictive_umask_or_directory_mode_can_remove_necessary_owner_access() {
        for (directory_mode, replacement_mode) in [
            (0o600, 0o600),
            (0o500, 0o600),
            (0o700, 0o200),
            (0o000, 0o000),
        ] {
            assert!(
                assess(Candidate {
                    directory_mode,
                    replacement_mode,
                    ..candidate()
                })
                .contains(&Blocker::OwnerAccessMissing)
            );
        }
    }

    #[test]
    fn asserted_future_handoff_does_not_become_ready() {
        for handoff in [Handoff::SharedGroup, Handoff::Acl, Handoff::Broker] {
            let result = assess(Candidate {
                handoff,
                ..candidate()
            });
            assert!(result.contains(&Blocker::HandoffNotImplemented));
            assert!(result.contains(&Blocker::IndependentEvidence));
            assert!(result.contains(&Blocker::DeploymentEvidence));
        }
    }

    #[test]
    fn absent_assertions_remain_distinct_and_no_assertion_is_proof() {
        let result = assess(Candidate {
            trust_asserted: false,
            least_privilege_asserted: false,
            replacement_access_asserted: false,
            ..candidate()
        });
        assert!(result.contains(&Blocker::TrustUnasserted));
        assert!(result.contains(&Blocker::LeastPrivilegeUnasserted));
        assert!(result.contains(&Blocker::ReplacementAccessUnasserted));
        assert!(result.contains(&Blocker::IndependentEvidence));
    }
}
