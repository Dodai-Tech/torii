//! Offline framing and correlation of caller-verified fixed-table snapshots.
//!
//! This module does not query nftables, establish provenance or freshness, fence
//! writers, establish executor quiescence, or authorize an apply or rollback.

use crate::policy_bundle::OWNED_TABLES;

// Must also fit torii_gateway::uncertain::OwnedPolicy's evidence limit.
const MAX_BYTES: usize = 256 * 1024;

/// Separate revisions and attempt identifiers supplied by the gateway owner.
/// These numbers are correlation data, not fencing or authorization tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Revision of the known-good policy.
    pub baseline_revision: u64,
    /// Revision of the candidate policy.
    pub candidate_revision: u64,
    /// Caller-established operation epoch.
    pub epoch: u64,
    /// Caller-established attempt within the epoch.
    pub sequence: u64,
}

/// One exact table listing, with its fixed nft family and table name.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    /// Nft address family.
    pub family: &'a str,
    /// Nft table name.
    pub name: &'a str,
    /// Complete deterministic listing supplied by the caller.
    pub listing: &'a str,
}

/// A snapshot associated with a gateway operation and revision.
/// Its authority and freshness remain the responsibility of the caller.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    /// Operation to which this observation belongs.
    pub binding: Binding,
    /// Revision the caller says was independently verified.
    pub revision: u64,
    /// Unordered complete set of fixed owned tables.
    pub tables: &'a [Table<'a>],
}

/// Exact bounded policy bytes associated with one caller-supplied operation.
/// These bytes can be passed to `torii_gateway::uncertain::OwnedPolicy`.
#[derive(Debug)]
pub struct AttemptEvidence {
    binding: Binding,
    baseline: Vec<u8>,
    candidate: Vec<u8>,
}

impl AttemptEvidence {
    /// Return baseline bytes for the same operation only.
    #[must_use]
    pub fn baseline(&self, binding: Binding) -> Option<&[u8]> {
        (binding == self.binding).then_some(self.baseline.as_slice())
    }

    /// Return candidate bytes for the same operation only.
    #[must_use]
    pub fn candidate(&self, binding: Binding) -> Option<&[u8]> {
        (binding == self.binding).then_some(self.candidate.as_slice())
    }
}

/// Encode a complete table set in fixed table order and length-prefixed framing.
/// Input ordering does not affect output; unknown, duplicate or absent entries
/// fail closed. Listing structure is only minimally checked, not parsed as nft.
///
/// # Errors
/// Rejects invalid table sets or an encoding above the gateway evidence limit.
pub fn encode(tables: &[Table<'_>]) -> Result<Vec<u8>, &'static str> {
    if tables.len() != OWNED_TABLES.len() {
        return Err("expected exactly three owned tables");
    }
    let mut output = Vec::new();
    for (family, name) in OWNED_TABLES {
        let mut matches = tables
            .iter()
            .filter(|t| t.family == family && t.name == name);
        let table = matches.next().ok_or("missing owned table")?;
        if matches.next().is_some() {
            return Err("duplicate owned table");
        }
        let text = table.listing;
        let header = format!("table {family} {name} {{");
        if text.contains('\0') || !text.trim().starts_with(&header) || !text.trim().ends_with('}') {
            return Err("invalid table listing");
        }
        let length = u32::try_from(text.len()).map_err(|_| "oversized table listing")?;
        if output
            .len()
            .checked_add(4)
            .and_then(|n| n.checked_add(text.len()))
            .is_none_or(|n| n > MAX_BYTES)
        {
            return Err("oversized policy evidence");
        }
        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(text.as_bytes());
    }
    Ok(output)
}

/// Bind independently verified baseline and candidate listings to an attempt.
/// The snapshot labels are caller assertions, not evidence that a specific
/// configuration generated the listings. Retain the independent gateway journal
/// and verify its revisions/attempt separately when constructing or classifying
/// `UncertainSubmission`; this builder does not create that journal.
///
/// # Errors
/// Rejects stale or cross-operation labels, zero attempt IDs, ambiguous revisions,
/// invalid table sets, oversized evidence, and identical policies.
pub fn bind(
    binding: Binding,
    baseline: Snapshot<'_>,
    candidate: Snapshot<'_>,
) -> Result<AttemptEvidence, &'static str> {
    if binding.epoch == 0
        || binding.sequence == 0
        || binding.baseline_revision >= binding.candidate_revision
    {
        return Err("invalid attempt binding");
    }
    if baseline.binding != binding
        || candidate.binding != binding
        || baseline.revision != binding.baseline_revision
        || candidate.revision != binding.candidate_revision
    {
        return Err("stale or cross-operation snapshot");
    }
    let baseline = encode(baseline.tables)?;
    let candidate = encode(candidate.tables)?;
    if baseline == candidate {
        return Err("baseline and candidate must differ");
    }
    Ok(AttemptEvidence {
        binding,
        baseline,
        candidate,
    })
}

#[cfg(test)]
mod tests {
    use super::{Binding, Snapshot, Table, bind, encode};

    const BINDING: Binding = Binding {
        baseline_revision: 10,
        candidate_revision: 11,
        epoch: 5,
        sequence: 7,
    };
    const BASE: [Table<'static>; 3] = [
        Table {
            family: "ip",
            name: "torii_gateway",
            listing: "table ip torii_gateway { baseline }",
        },
        Table {
            family: "ip",
            name: "torii_input",
            listing: "table ip torii_input { baseline }",
        },
        Table {
            family: "ip6",
            name: "torii_ipv6_block",
            listing: "table ip6 torii_ipv6_block { baseline }",
        },
    ];
    const CANDIDATE: [Table<'static>; 3] = [
        Table {
            family: "ip",
            name: "torii_gateway",
            listing: "table ip torii_gateway { candidate }",
        },
        BASE[1],
        BASE[2],
    ];
    fn snapshot(revision: u64, tables: &'static [Table<'static>]) -> Snapshot<'static> {
        Snapshot {
            binding: BINDING,
            revision,
            tables,
        }
    }

    #[test]
    fn exact_framing_is_order_independent_and_bound_to_operation() -> Result<(), &'static str> {
        let result = bind(BINDING, snapshot(10, &BASE), snapshot(11, &CANDIDATE))?;
        let reordered = [BASE[2], BASE[0], BASE[1]];
        assert_eq!(
            result.baseline(BINDING),
            Some(encode(&reordered)?.as_slice())
        );
        assert_eq!(
            result.candidate(BINDING),
            Some(encode(&CANDIDATE)?.as_slice())
        );
        assert!(
            result
                .baseline(Binding {
                    sequence: 8,
                    ..BINDING
                })
                .is_none()
        );
        assert!(
            result
                .candidate(Binding {
                    epoch: 6,
                    ..BINDING
                })
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn incomplete_duplicate_unexpected_and_oversized_reject() {
        assert!(encode(&BASE[..2]).is_err());
        assert!(encode(&[BASE[0], BASE[0], BASE[2]]).is_err());
        assert!(
            encode(&[
                BASE[0],
                BASE[1],
                Table {
                    family: "ip",
                    name: "unexpected",
                    listing: "table ip unexpected {}"
                }
            ])
            .is_err()
        );
        assert!(
            encode(&[
                BASE[0],
                BASE[1],
                Table {
                    listing: "table ip6 torii_ipv6_block {\0}",
                    ..BASE[2]
                }
            ])
            .is_err()
        );
        let huge = format!(
            "table ip torii_gateway {{{}}}",
            "x".repeat(super::MAX_BYTES)
        );
        assert!(
            encode(&[
                Table {
                    listing: &huge,
                    ..BASE[0]
                },
                BASE[1],
                BASE[2]
            ])
            .is_err()
        );
    }

    #[test]
    fn stale_cross_operation_and_ambiguous_evidence_reject() {
        assert!(bind(BINDING, snapshot(11, &BASE), snapshot(11, &CANDIDATE)).is_err());
        assert!(
            bind(
                BINDING,
                snapshot(10, &BASE),
                Snapshot {
                    binding: Binding {
                        epoch: 6,
                        ..BINDING
                    },
                    ..snapshot(11, &CANDIDATE)
                }
            )
            .is_err()
        );
        assert!(bind(BINDING, snapshot(10, &BASE), snapshot(11, &BASE)).is_err());
        assert!(
            bind(
                Binding {
                    sequence: 0,
                    ..BINDING
                },
                snapshot(10, &BASE),
                snapshot(11, &CANDIDATE)
            )
            .is_err()
        );
        assert!(
            bind(
                Binding {
                    candidate_revision: 10,
                    ..BINDING
                },
                snapshot(10, &BASE),
                snapshot(11, &CANDIDATE)
            )
            .is_err()
        );
    }
}
