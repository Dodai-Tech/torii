//! End-to-end tests for the real command.

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_torii"))
}

#[test]
fn validates_and_plans_example() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/gateway.toml");
    let output = bin()
        .args(["validate", path])
        .output()
        .expect("run validate");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "Configuration valid (no changes applied)\n"
    );
    let output = bin().args(["plan", path]).output().expect("run plan");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "Torii offline plan (no changes applied)\nWAN: eth0 — IPv4 DHCP\nLAN: eth1 — 192.168.10.1/24\nFirewall: deny unsolicited WAN ingress by default\n"
    );
}

#[test]
fn missing_file_and_invalid_usage_fail() {
    let output = bin()
        .args(["plan", "missing-file.toml"])
        .output()
        .expect("run");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing-file.toml"));
    let output = bin().arg("--nope").output().expect("run");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn invalid_document_fails_without_a_plan() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/gateway.schema.json"
    );
    let output = bin().args(["plan", path]).output().expect("run plan");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("gateway.schema.json"));
}

#[test]
fn previews_firewall_without_applying_it() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/gateway.toml");
    let output = bin()
        .args(["firewall-preview", path])
        .output()
        .expect("run preview");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.starts_with("# Preview only: no changes have been applied.\n"));
    assert!(text.contains("table ip torii_gateway"));
    assert!(text.contains("policy drop;"));
    let failure = bin()
        .args(["firewall-preview", "missing-file.toml"])
        .output()
        .expect("run invalid preview");
    assert!(!failure.status.success());
    assert!(failure.stdout.is_empty());
}

#[test]
fn interfaces_rejects_extra_arguments() {
    let output = bin()
        .args(["interfaces", "extra"])
        .output()
        .expect("run interfaces");
    assert_eq!(output.status.code(), Some(2));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn interfaces_reports_unsupported_operating_system() {
    let output = bin().arg("interfaces").output().expect("run interfaces");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires Linux sysfs"));
}

#[cfg(target_os = "linux")]
#[test]
fn interfaces_reads_local_sysfs_when_available() {
    if std::fs::read_dir("/sys/class/net").is_err() {
        return;
    }
    let output = bin().arg("interfaces").output().expect("run interfaces");
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .all(|line| line.starts_with('"') && line.contains(" index="))
    );
}

#[test]
fn version_matches() {
    let output = bin().arg("--version").output().expect("run");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("torii {}", env!("CARGO_PKG_VERSION"))
    );
}

#[cfg(unix)]
#[test]
fn status_publish_rejects_bad_config_and_does_not_overwrite_config() {
    let input = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/gateway.toml");
    let before = std::fs::read(input).expect("fixture");
    let output = bin()
        .args(["status-publish", input, "router-1", input])
        .output()
        .expect("command");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("must differ"));
    assert_eq!(std::fs::read(input).expect("fixture"), before);
    let output = bin()
        .args([
            "status-publish",
            "missing-file.toml",
            "router-1",
            "/tmp/snapshot.pb",
        ])
        .output()
        .expect("command");
    assert!(!output.status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn status_publish_real_inventory_to_private_directory() {
    use prost::Message;
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("torii-status-cli-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("private test dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
    let output = dir.join("snapshot.pb");
    let config = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/gateway.toml");
    let result = bin()
        .args(["status-publish", config, "gateway-1"])
        .arg(&output)
        .output()
        .expect("command");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let bytes = std::fs::read(&output).expect("snapshot");
    let snapshot = torii::status::v1::GatewayStatus::decode(bytes.as_slice()).expect("protobuf");
    assert_eq!(snapshot.gateway_id, "gateway-1");
    assert!(snapshot.observed_at_unix_ms.is_some());
    assert_eq!(snapshot.inventory_availability, 1);
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn preflight_never_greenlights_and_invalid_config_produces_no_report() {
    let input = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/gateway.toml");
    let output = bin()
        .args(["preflight", input, "relative-stage", "relative-state"])
        .output()
        .expect("preflight");
    assert_eq!(output.status.code(), Some(1));
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(report.contains("NOT READY"));
    assert!(report.contains("interface ownership"));
    assert!(report.contains("service supervision"));
    assert!(report.contains("staging path"));
    for requirement in [
        "ownership",
        "routing",
        "DNS",
        "supervision",
        "clock",
        "bootstrap",
    ] {
        assert!(report.contains(&format!("BLOCKER WAN {requirement}:")));
    }
    let output = bin()
        .args([
            "preflight",
            "missing-file.toml",
            "relative-stage",
            "relative-state",
        ])
        .output()
        .expect("preflight");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
