//! Fixture-only gateway observation presentation. No transport or host reads.

use fusuma::Ui;
use torii::status::v1::{GatewayStatus, InterfaceState, InventoryAvailability, NetworkInterface};

use crate::Message;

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
        Ui::caption("An observation is not applied policy, reachability, or router health."),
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

#[cfg(test)]
mod tests {
    use super::{Example, escaped, interface_state, view};
    use crate::Message;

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
    fn opaque_names_are_escaped_and_unknown_enums_are_unknown() {
        assert_eq!(escaped(b"e\n\xff"), "e\\n\\xff");
        assert_eq!(interface_state(100), "unknown");
    }
}
