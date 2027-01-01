//! Offline, scoped replacement previews for a previously installed bundle.
//!
//! This module neither queries nor changes nftables. Snapshot comparisons are
//! caller-supplied admission checks, not kernel-enforced ownership or fencing.

use std::fmt::Write as _;

use crate::policy_bundle::{Bundle, OWNED_TABLES};

// Limits apply independently to each table's exact textual observation.
const MAX_TABLE_BYTES: usize = 1024 * 1024;

/// Exact per-table listings from a trusted source, using the fixed Torii table set.
///
/// `None` represents an absent table or a failed/ambiguous observation and is
/// always rejected. These strings are only compared, never inserted into nft
/// commands. They must use the same deterministic listing format on both sides.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    /// Listing of `table ip torii_gateway`.
    pub gateway: Option<&'a str>,
    /// Listing of `table ip torii_input`.
    pub input: Option<&'a str>,
    /// Listing of `table ip6 torii_ipv6_block`.
    pub ipv6_block: Option<&'a str>,
}

/// A single replacement batch; the caller must never split it into commands.
#[derive(Debug, Eq, PartialEq)]
pub struct Replacement {
    batch: String,
}

impl Replacement {
    /// Preview only; generating or reading this text changes nothing.
    #[must_use]
    pub fn batch(&self) -> &str {
        &self.batch
    }
}

/// Plan replacement of all three fixed tables with an existing validated bundle.
///
/// Compare a trusted saved listing of the current installed policy with a fresh
/// listing under the same exclusive writer guard. All three must exist, be
/// bounded and match exactly. For candidate apply, `expected` must describe the
/// verified baseline. For rollback, it must describe the verified *current*
/// candidate, and `target` must be the saved known-good bundle. Never blindly
/// reuse an apply-time observation to authorize rollback.
///
/// The result deletes exactly the fixed tables then uses the bundle's exclusive
/// create commands and definitions in **one** nft batch. The textual comparison
/// is not atomic with the kernel transaction: the caller must hold a suitable
/// guard, quiesce in-flight operations, verify ownership/provenance independently,
/// and rule out non-cooperating writers until completion. Table names, listings,
/// and matching snapshots alone cannot establish ownership. Failed or ambiguous
/// submission must be reconciled before another attempt. The caller must verify
/// the resulting policy and forwarding before reporting executor success.
///
/// This is only an offline preview; it is not wired into the coordinator or a
/// production executor, and kernel atomicity of this batch is unverified.
///
/// # Errors
/// Rejects absent, empty, oversized, malformed-looking or unequal listings.
#[must_use = "a preview has no effect unless its result is inspected"]
pub fn plan(
    target: &Bundle,
    expected: &Snapshot<'_>,
    observed: &Snapshot<'_>,
) -> Result<Replacement, &'static str> {
    let saved = [expected.gateway, expected.input, expected.ipv6_block];
    let current = [observed.gateway, observed.input, observed.ipv6_block];
    for ((saved, current), (family, name)) in saved.into_iter().zip(current).zip(OWNED_TABLES) {
        let (Some(saved), Some(current)) = (saved, current) else {
            return Err("all three owned tables must be present and observed");
        };
        let header = format!("table {family} {name} {{");
        if [saved, current].iter().any(|text| {
            text.len() > MAX_TABLE_BYTES
                || text.contains('\0')
                || !text.trim().starts_with(&header)
                || !text.trim().ends_with('}')
        }) {
            return Err("invalid or oversized table listing");
        }
        if saved != current {
            return Err("observed table differs from trusted saved snapshot");
        }
    }
    let mut batch =
        String::from("# Offline replacement preview; submit as one transaction only.\n");
    for (family, name) in OWNED_TABLES {
        writeln!(batch, "delete table {family} {name}").map_err(|_| "render failed")?;
    }
    batch.push_str(target.batch());
    Ok(Replacement { batch })
}

#[cfg(test)]
mod tests {
    use super::{MAX_TABLE_BYTES, Snapshot, plan};
    use crate::{input_policy::InputPolicy, parse_config, policy_bundle};

    const GATEWAY: &str = "table ip torii_gateway {\n chain forward { }\n}\n";
    const INPUT: &str = "table ip torii_input {\n chain input { }\n}\n";
    const V6: &str = "table ip6 torii_ipv6_block {\n chain input { }\n}\n";
    const CONFIG: &str = include_str!("../assets/gateway.toml");

    fn snapshot() -> Snapshot<'static> {
        Snapshot {
            gateway: Some(GATEWAY),
            input: Some(INPUT),
            ipv6_block: Some(V6),
        }
    }

    fn bundle(config: &str) -> Result<policy_bundle::Bundle, Box<dyn std::error::Error>> {
        Ok(policy_bundle::plan(
            &parse_config(config)?,
            &policy_bundle::Options {
                forwarding: policy_bundle::Forwarding::Standalone,
                ipv6: policy_bundle::Ipv6::Block,
                input: InputPolicy {
                    wan_dhcp_client: true,
                    ..InputPolicy::default()
                },
            },
        )?)
    }

    #[test]
    fn replacement_and_rollback_only_emit_the_fixed_owned_set()
    -> Result<(), Box<dyn std::error::Error>> {
        let baseline = bundle(CONFIG)?;
        let candidate = bundle(&CONFIG.replace("192.168.10.1", "192.168.11.1"))?;
        let expected = snapshot();
        let apply = plan(&candidate, &expected, &expected)?;
        let rollback = plan(&baseline, &expected, &expected)?;
        for result in [&apply, &rollback] {
            let text = result.batch();
            for name in [
                "delete table ip torii_gateway\n",
                "delete table ip torii_input\n",
                "delete table ip6 torii_ipv6_block\n",
            ] {
                assert_eq!(text.matches(name).count(), 1);
            }
            assert!(text.contains("create table ip torii_gateway\n"));
            assert!(!text.contains("flush ruleset"));
            assert!(text.ends_with("}\n"));
        }
        assert_ne!(apply, rollback);
        assert!(apply.batch().contains("192.168.11.0/24"));
        assert!(rollback.batch().contains("192.168.10.0/24"));
        Ok(())
    }

    #[test]
    fn missing_changed_swapped_or_injected_observation_never_produces_a_batch()
    -> Result<(), Box<dyn std::error::Error>> {
        let target = bundle(CONFIG)?;
        let saved = snapshot();
        for actual in [
            Snapshot {
                gateway: None,
                ..snapshot()
            },
            Snapshot {
                input: None,
                ..snapshot()
            },
            Snapshot {
                ipv6_block: None,
                ..snapshot()
            },
            Snapshot {
                gateway: Some("table ip torii_gateway { changed }"),
                ..snapshot()
            },
            Snapshot {
                gateway: Some(INPUT),
                input: Some(GATEWAY),
                ..snapshot()
            },
            Snapshot {
                input: Some(""),
                ..snapshot()
            },
            Snapshot {
                ipv6_block: Some("table ip6 torii_ipv6_block {\0}"),
                ..snapshot()
            },
        ] {
            assert!(plan(&target, &saved, &actual).is_err());
        }
        let too_large = format!("table ip torii_gateway {{{}}}", "x".repeat(MAX_TABLE_BYTES));
        assert!(
            plan(
                &target,
                &saved,
                &Snapshot {
                    gateway: Some(&too_large),
                    ..snapshot()
                }
            )
            .is_err()
        );
        assert!(
            plan(
                &target,
                &Snapshot {
                    gateway: None,
                    ..snapshot()
                },
                &saved
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn restoration_must_compare_a_fresh_current_candidate_listing()
    -> Result<(), Box<dyn std::error::Error>> {
        let baseline = bundle(CONFIG)?;
        let saved_candidate = Snapshot {
            gateway: Some("table ip torii_gateway { candidate }"),
            ..snapshot()
        };
        let external_change = Snapshot {
            gateway: Some("table ip torii_gateway { unexpected }"),
            ..snapshot()
        };
        assert!(plan(&baseline, &saved_candidate, &external_change).is_err());
        assert!(plan(&baseline, &saved_candidate, &saved_candidate).is_ok());
        Ok(())
    }
}
