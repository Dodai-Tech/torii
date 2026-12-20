//! Transport-neutral gateway status messages and read-only inventory mapping.
//!
//! This contract does not collect host information, connect to a controller,
//! or determine whether a gateway is online.

use crate::inventory::Interface;

/// The `torii.gateway.v1` Protocol Buffer package.
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/torii.gateway.v1.rs"));
}

/// Construct an available snapshot from a caller-supplied inventory.
///
/// `observed_at_unix_ms` and `gateway_id` are caller-provided, not verified.
/// The snapshot does not report internet or controller reachability.
#[must_use]
pub fn observed(
    gateway_id: String,
    observed_at_unix_ms: Option<u64>,
    interfaces: &[Interface],
) -> v1::GatewayStatus {
    v1::GatewayStatus {
        gateway_id,
        observed_at_unix_ms,
        inventory_availability: v1::InventoryAvailability::Available.into(),
        interfaces: interfaces
            .iter()
            .map(|interface| v1::NetworkInterface {
                name: interface.name.as_encoded_bytes().to_vec(),
                index: interface.index,
                mtu: interface.mtu,
                state: state(interface.state.as_deref()).into(),
            })
            .collect(),
    }
}

fn state(value: Option<&str>) -> v1::InterfaceState {
    match value {
        Some("up") => v1::InterfaceState::Up,
        Some("down") => v1::InterfaceState::Down,
        Some("dormant") => v1::InterfaceState::Dormant,
        Some("lowerlayerdown") => v1::InterfaceState::LowerLayerDown,
        Some("testing") => v1::InterfaceState::Testing,
        Some("notpresent") => v1::InterfaceState::NotPresent,
        Some("unknown") => v1::InterfaceState::Unknown,
        _ => v1::InterfaceState::Unspecified,
    }
}

#[cfg(test)]
mod tests {
    use super::{observed, v1};
    use crate::inventory::Interface;
    use prost::Message;

    #[test]
    fn known_wire_bytes_round_trip() -> Result<(), prost::DecodeError> {
        // Independent protobuf wire fixture: id="a", timestamp=0 (present),
        // available, one interface name="e", index=2, state=up.
        let wire = [10, 1, 97, 16, 0, 24, 1, 34, 7, 10, 1, 101, 16, 2, 32, 1];
        let decoded = v1::GatewayStatus::decode(wire.as_slice())?;
        assert_eq!(decoded.gateway_id, "a");
        assert_eq!(decoded.observed_at_unix_ms, Some(0));
        assert_eq!(decoded.inventory_availability, 1);
        assert_eq!(decoded.interfaces[0].name, b"e");
        assert_eq!(decoded.interfaces[0].index, Some(2));
        assert_eq!(decoded.interfaces[0].mtu, None);
        assert_eq!(decoded.interfaces[0].state, 1);
        assert_eq!(decoded.encode_to_vec(), wire);
        Ok(())
    }

    #[test]
    fn inventory_missing_and_unknown_values_are_not_online() {
        let interface = Interface {
            name: "eth0".into(),
            index: None,
            mtu: None,
            state: Some("future".into()),
            address: Some("aa:bb".into()),
        };
        let status = observed(String::new(), None, &[interface]);
        assert_eq!(
            status.inventory_availability,
            v1::InventoryAvailability::Available as i32
        );
        assert_eq!(
            status.interfaces[0].state,
            v1::InterfaceState::Unspecified as i32
        );
        assert_eq!(status.interfaces[0].mtu, None);
        assert_eq!(status.observed_at_unix_ms, None);
        let empty = v1::GatewayStatus::default();
        assert_eq!(
            empty.inventory_availability,
            v1::InventoryAvailability::Unspecified as i32
        );
    }

    #[test]
    fn unknown_enum_numeric_values_are_preserved() -> Result<(), prost::DecodeError> {
        let value = v1::GatewayStatus::decode([24_u8, 77].as_slice())?;
        assert_eq!(value.inventory_availability, 77);
        assert_eq!(value.encode_to_vec(), [24_u8, 77]);
        Ok(())
    }

    #[test]
    fn malformed_payload_is_rejected() {
        assert!(v1::GatewayStatus::decode([10_u8, 3, 65].as_slice()).is_err());
    }
}
