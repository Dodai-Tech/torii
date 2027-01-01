//! Standalone operator TOML for offline LAN DNS adoption planning.
//!
//! Parsing does not grant authorization or change the gateway. The caller must
//! supply a matching catalog install plan and a separate explicit approval.

use std::net::Ipv4Addr;

use schemars::JsonSchema;
use serde::Deserialize;

use crate::apps::InstallPlan;
use crate::dns_adoption::{self, Fallback, Plan, Request};

const MAX_INTENT_BYTES: usize = 16 * 1024;

/// Standalone document. An absent section means no DNS adoption intent.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Document {
    adoption: Option<Adoption>,
}

/// Explicit, separately selected proxy fallback.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum FallbackIntent {
    Resolver { address: Ipv4Addr },
    FailClosed,
}

/// Operator-provided plan inputs; none are host observations.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Adoption {
    adopt: bool,
    app_id: String,
    network: String,
    gateway: Ipv4Addr,
    lan_prefix: u8,
    pool_start: Ipv4Addr,
    pool_end: Ipv4Addr,
    primary: Ipv4Addr,
    fallback: FallbackIntent,
}

/// The caller's separate approval for creating an offline adoption plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    /// No approval: an adoption section must not be translated to a plan.
    NotGranted,
    /// Explicit approval of the supplied offline intent, not runtime changes.
    Granted,
}

/// Parse a bounded standalone TOML document, rejecting unknown fields.
///
/// # Errors
/// Rejects oversized or malformed TOML, unknown fields and incomplete sections.
pub fn parse(text: &str) -> Result<Document, String> {
    if text.len() > MAX_INTENT_BYTES {
        return Err("DNS adoption intent exceeds 16384 bytes".into());
    }
    toml::from_str(text).map_err(|error| format!("invalid DNS adoption intent: {error}"))
}

/// JSON Schema for the standalone TOML document's data model.
#[must_use]
pub fn schema() -> schemars::Schema {
    schemars::schema_for!(Document)
}

impl Document {
    /// Translate an explicitly approved intent to an offline, validated plan.
    ///
    /// No section always returns `None`. A section requires both its `adopt`
    /// flag and separate caller approval. The selected catalog plan must match
    /// both identifiers; neither identity nor host network is verified here.
    ///
    /// # Errors
    /// Rejects unapproved, mismatched, or invalid adoption selections.
    pub fn plan(&self, app: &InstallPlan, approval: Approval) -> Result<Option<Plan>, String> {
        let Some(intent) = &self.adoption else {
            return Ok(None);
        };
        if !intent.adopt || approval != Approval::Granted {
            return Err("separate DNS adoption approval required".into());
        }
        if intent.app_id != app.app().id() || intent.network != app.request().network {
            return Err("DNS adoption app or network does not match install intent".into());
        }
        let fallback = match intent.fallback {
            FallbackIntent::Resolver { address } => Fallback::Resolver(address),
            FallbackIntent::FailClosed => Fallback::FailClosed,
        };
        dns_adoption::plan(
            app,
            Request {
                adopt: true,
                gateway: intent.gateway,
                lan_prefix: intent.lan_prefix,
                pool_start: intent.pool_start,
                pool_end: intent.pool_end,
                primary: intent.primary,
                fallback,
            },
        )
        .map(Some)
    }
}
