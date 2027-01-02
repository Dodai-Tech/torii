//! Pure construction of an Incus container request; no daemon is contacted.
//!
//! This is an incomplete preview, not an installer or a provisionable request:
//! it intentionally includes no storage or network devices.

/// Injected, opt-in lifecycle boundary for existing instances.
pub mod backend;

/// Conservative, informational comparison of inspected properties to an app plan.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod audit;

/// Bounded, read-only local Incus inspection; no lifecycle transport.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod inspection;

/// Offline lifecycle plans for catalog-backed app proposals.
pub mod lifecycle;

/// Read-only presentation of independent audit and operation findings.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod report;

use std::fmt;

use serde::Serialize;

/// A restricted draft of the Incus `POST /1.0/instances` JSON body.
///
/// Created only by [`container_request`]. An empty profile list avoids silently
/// inheriting arbitrary devices or privileged configuration. Because this draft
/// specifies no root disk, it is not ready to send to Incus.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerRequest {
    name: String,
    #[serde(rename = "type")]
    instance_type: &'static str,
    source: ImageSource,
    profiles: [String; 0],
    devices: EmptyDevices,
    config: SecurityConfig,
    start: bool,
    ephemeral: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ImageSource {
    #[serde(rename = "type")]
    source_type: &'static str,
    fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
struct EmptyDevices {}

#[derive(Debug, Clone, Serialize)]
struct SecurityConfig {
    #[serde(rename = "security.privileged")]
    privileged: &'static str,
    #[serde(rename = "security.nesting")]
    nesting: &'static str,
}

/// Why a container request draft cannot be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// A name is not a lowercase DNS label of 1–63 ASCII characters.
    InvalidName,
    /// An image fingerprint is not a full lowercase 64-digit SHA-256 value.
    InvalidFingerprint,
}

impl fmt::Display for RequestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => formatter.write_str("invalid container name"),
            Self::InvalidFingerprint => formatter.write_str("invalid image fingerprint"),
        }
    }
}

impl std::error::Error for RequestError {}

/// Construct an incomplete, unprivileged local-image container request draft.
///
/// The fingerprint identifies an image that must already exist on the Incus
/// server; accepting its format does not establish its provenance, availability,
/// architecture or trust. No storage, network, app, DNS or resource limits are
/// configured; no image is downloaded and no daemon is contacted.
///
/// # Errors
/// Returns [`RequestError::InvalidName`] unless `name` is a lowercase ASCII DNS
/// label of at most 63 bytes, or [`RequestError::InvalidFingerprint`] unless the
/// fingerprint is exactly 64 lowercase hexadecimal digits.
pub fn container_request(name: &str, fingerprint: &str) -> Result<ContainerRequest, RequestError> {
    let valid_name = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && name
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    if !valid_name {
        return Err(RequestError::InvalidName);
    }
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(RequestError::InvalidFingerprint);
    }
    Ok(ContainerRequest {
        name: name.to_owned(),
        instance_type: "container",
        source: ImageSource {
            source_type: "image",
            fingerprint: fingerprint.to_owned(),
        },
        profiles: [],
        devices: EmptyDevices {},
        config: SecurityConfig {
            privileged: "false",
            nesting: "false",
        },
        start: false,
        ephemeral: false,
    })
}

#[cfg(test)]
mod tests {
    use super::{RequestError, container_request};
    use serde_json::json;

    const FINGERPRINT: &str = "8ae945c52bb2f2df51c923b04022312f99bbb72c356251f54fa89ea7cf1df1d0";

    #[test]
    fn serializes_restricted_offline_draft() -> Result<(), Box<dyn std::error::Error>> {
        let request = container_request("adguard-home", FINGERPRINT)?;
        assert_eq!(
            serde_json::to_value(request)?,
            json!({
                "name": "adguard-home",
                "type": "container",
                "source": {"type": "image", "fingerprint": FINGERPRINT},
                "profiles": [],
                "devices": {},
                "config": {"security.privileged": "false", "security.nesting": "false"},
                "start": false,
                "ephemeral": false
            })
        );
        Ok(())
    }

    #[test]
    fn accepts_name_boundaries() {
        assert!(container_request("a", FINGERPRINT).is_ok());
        assert!(container_request(&"a".repeat(63), FINGERPRINT).is_ok());
        assert!(container_request("1-2", FINGERPRINT).is_ok());
    }

    #[test]
    fn rejects_invalid_names() {
        for name in [
            "",
            "-app",
            "app-",
            "APP",
            "two.names",
            "a/b",
            "a b",
            "a\n",
            "é",
            &"a".repeat(64),
        ] {
            assert_eq!(
                container_request(name, FINGERPRINT).unwrap_err(),
                RequestError::InvalidName
            );
        }
    }

    #[test]
    fn rejects_incomplete_and_malformed_fingerprints() {
        for fingerprint in [
            "",
            "1234",
            &"a".repeat(63),
            &"a".repeat(65),
            &"A".repeat(64),
            &"g".repeat(64),
        ] {
            assert_eq!(
                container_request("app", fingerprint).unwrap_err(),
                RequestError::InvalidFingerprint
            );
        }
    }
}
