//! Fixture-only gateway observation presentation. No transport or host reads.

use fusuma::Ui;
use torii::status::v1::{GatewayStatus, InterfaceState, InventoryAvailability, NetworkInterface};

use crate::presentation::Message;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Example {
    #[default]
    Missing,
    Available,
    Stale,
    Error,
}

impl Example {
    fn snapshot(self) -> Option<GatewayStatus> {
        match self {
            Self::Available => Some(GatewayStatus {
                gateway_id: "example-gateway".into(),
                observed_at_unix_ms: Some(1_700_000_000_000),
                inventory_availability: InventoryAvailability::Available.into(),
                interfaces: vec![NetworkInterface {
                    name: b"example-lan".to_vec(),
                    index: Some(2),
                    mtu: Some(1500),
                    state: InterfaceState::Up.into(),
                }],
            }),
            Self::Missing | Self::Stale | Self::Error => None,
        }
    }
}

/// Escape opaque bytes and controls rather than treating interface names as UI text.
fn escaped(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| std::ascii::escape_default(*byte))
        .map(char::from)
        .collect()
}

// A short escaped label fits Fusuma 0.3.1's fixed-size text nodes.
fn short(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        let escape: String = std::ascii::escape_default(*byte).map(char::from).collect();
        if out.len() + escape.len() > 28 {
            out.push_str("...");
            break;
        }
        out.push_str(&escape);
    }
    out
}

fn interface_state(value: i32) -> &'static str {
    match InterfaceState::try_from(value) {
        Ok(InterfaceState::Up) => "up",
        Ok(InterfaceState::Down) => "down",
        Ok(InterfaceState::Dormant) => "dormant",
        Ok(InterfaceState::LowerLayerDown) => "lower layer down",
        Ok(InterfaceState::Testing) => "testing",
        Ok(InterfaceState::NotPresent) => "not present",
        Ok(InterfaceState::Unknown | InterfaceState::Unspecified) | Err(_) => "unknown",
    }
}

pub(crate) fn view(example: Example) -> Ui<Message> {
    let mut content = vec![
        Ui::text("Gateway status"),
        Ui::caption("SIMULATED EXAMPLES ONLY — no gateway or snapshot connection"),
        Ui::caption("Observation is not policy, reachability or health."),
    ];
    match example {
        Example::Missing => content.push(Ui::text("Example: missing — no observation available.")),
        Example::Stale => content.push(Ui::text(
            "Example: stale — observation withheld; do not rely on it.",
        )),
        Example::Error => content.push(Ui::text("Example: error — observation unavailable.")),
        Example::Available => {
            if let Some(snapshot) = example.snapshot() {
                content.push(Ui::text(format!(
                    "Example observation: {}",
                    snapshot.gateway_id
                )));
                content.push(Ui::caption(format!(
                    "Example observation time (Unix ms): {}",
                    snapshot.observed_at_unix_ms.unwrap_or_default()
                )));
                if snapshot.inventory_availability == InventoryAvailability::Available as i32 {
                    content.push(Ui::text("Example inventory: available"));
                    for interface in snapshot.interfaces {
                        content.push(Ui::text(format!(
                            "{} — kernel state: {}",
                            escaped(&interface.name),
                            interface_state(interface.state)
                        )));
                        content.push(Ui::caption(format!(
                            "Index: {} · MTU: {}",
                            interface
                                .index
                                .map_or_else(|| "unknown".into(), |v| v.to_string()),
                            interface
                                .mtu
                                .map_or_else(|| "unknown".into(), |v| v.to_string())
                        )));
                    }
                } else {
                    content.push(Ui::text("Example inventory: unavailable or unknown"));
                }
            }
        }
    }
    Ui::column(content).gap(8)
}

/// Render only a point-in-time local file, not live controller state.
pub(crate) fn local_view(
    result: &Result<GatewayStatus, crate::presentation::SnapshotFailure>,
) -> Ui<Message> {
    use crate::presentation::SnapshotFailure as Failure;
    let mut content = vec![
        Ui::text("Gateway status — local snapshot"),
        Ui::caption("LOCAL FILE · historical observation, not live."),
        Ui::caption("May now be stale. Restart Console to reread."),
        Ui::caption("Observation is not policy, reachability or health."),
    ];
    match result {
        Err(Failure::Missing) => {
            content.push(Ui::text("Local snapshot missing; no observation shown."))
        }
        Err(Failure::Stale) => content.push(Ui::text(
            "Local snapshot was stale at startup; observation withheld.",
        )),
        Err(Failure::Invalid) => {
            content.push(Ui::text("Invalid snapshot or clock; observation withheld."))
        }
        Err(Failure::Unavailable) => content.push(Ui::text(
            "Local snapshot unavailable; observation withheld.",
        )),
        Ok(status) => {
            let id = status.gateway_id.as_bytes();
            content.push(Ui::text(format!("Historical gateway ID: {}", short(id))));
            content.push(Ui::caption(format!(
                "Observation time (Unix ms): {}",
                status
                    .observed_at_unix_ms
                    .map_or_else(|| "unknown".into(), |v| v.to_string())
            )));
            if status.inventory_availability == InventoryAvailability::Available as i32 {
                content.push(Ui::text("Inventory at observation: available"));
                for interface in status.interfaces.iter().take(16) {
                    let name = &interface.name;
                    content.push(Ui::text(format!(
                        "{} — kernel: {}",
                        short(name),
                        interface_state(interface.state)
                    )));
                    content.push(Ui::caption(format!(
                        "Index: {} · MTU: {}",
                        interface
                            .index
                            .map_or_else(|| "unknown".into(), |v| v.to_string()),
                        interface
                            .mtu
                            .map_or_else(|| "unknown".into(), |v| v.to_string())
                    )));
                }
                if status.interfaces.len() > 16 {
                    content.push(Ui::caption("Additional interfaces omitted."));
                }
            } else {
                content.push(Ui::text("Inventory at observation: unavailable or unknown"));
            }
        }
    }
    Ui::column(content).gap(8)
}

#[cfg(test)]
mod tests {
    use super::{Example, escaped, interface_state, view};
    use crate::presentation::Message;

    #[test]
    fn examples_are_explicit_and_never_serve_a_stale_snapshot() {
        for (example, expected) in [
            (Example::Missing, "missing"),
            (Example::Available, "Example observation:"),
            (Example::Stale, "stale"),
            (Example::Error, "error"),
        ] {
            let view = view(example);
            let built = fusuma::doc::built::<Message, _>(&view);
            let texts = built.texts();
            assert!(
                texts
                    .iter()
                    .any(|text| text.contains("SIMULATED EXAMPLES ONLY"))
            );
            assert!(texts.iter().any(|text| text.contains(expected)));
            if example != Example::Available {
                assert!(!texts.iter().any(|text| text.contains("example-gateway")));
            }
        }
    }

    #[test]
    fn local_file_view_never_labels_results_live_or_simulated() {
        use crate::presentation::SnapshotFailure as Failure;
        let observed = torii::status::v1::GatewayStatus {
            gateway_id: "device\nname".into(),
            observed_at_unix_ms: Some(5),
            ..Default::default()
        };
        let view = super::local_view(&Ok(observed));
        let built = fusuma::doc::built::<Message, _>(&view);
        let texts = built.texts();
        assert!(
            texts
                .iter()
                .any(|text| text.contains("historical observation"))
        );
        assert!(
            texts.iter().any(|text| text.contains("May now be stale")),
            "{texts:?}"
        );
        assert!(texts.iter().any(|text| text.contains("device\\nname")));
        assert!(!texts.iter().any(|text| text.contains("SIMULATED")));
        for failure in [
            Failure::Missing,
            Failure::Stale,
            Failure::Invalid,
            Failure::Unavailable,
        ] {
            let view = super::local_view(&Err(failure));
            let built = fusuma::doc::built::<Message, _>(&view);
            let texts = built.texts();
            assert!(
                !texts
                    .iter()
                    .any(|text| text.contains("Historical gateway ID:"))
            );
        }
    }

    #[test]
    fn opaque_names_are_escaped_and_unknown_enums_are_unknown() {
        assert_eq!(escaped(b"e\n\xff"), "e\\n\\xff");
        assert_eq!(interface_state(100), "unknown");
    }
}
