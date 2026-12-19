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
fn version_matches() {
    let output = bin().arg("--version").output().expect("run");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("torii {}", env!("CARGO_PKG_VERSION"))
    );
}
