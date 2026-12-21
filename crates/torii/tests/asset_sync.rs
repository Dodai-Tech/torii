//! Embedded crate assets must match the workspace's operator-facing references.

#[test]
fn embedded_assets_match_workspace_references() {
    assert_eq!(
        include_str!("../../torii-config/assets/gateway.toml"),
        include_str!("../../../examples/gateway.toml")
    );
    assert_eq!(
        include_str!("../../torii-linux/assets/gateway.toml"),
        include_str!("../../../examples/gateway.toml")
    );
    assert_eq!(
        include_str!("../../torii-config/assets/gateway.schema.json"),
        include_str!("../../../docs/gateway.schema.json")
    );
    assert_eq!(
        include_str!("../../torii-apps/assets/apps.toml"),
        include_str!("../../../catalog/apps.toml")
    );
    assert_eq!(
        include_str!("../../torii-apps/assets/apps-catalog.schema.json"),
        include_str!("../../../docs/apps-catalog.schema.json")
    );
}
