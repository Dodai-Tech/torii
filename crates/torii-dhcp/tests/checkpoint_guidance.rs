//! Offline guidance must not require access to a checkpoint or configuration.
use std::process::Command;

#[test]
fn checkpoint_guidance_is_offline_and_stable() {
    let output = Command::new(env!("CARGO_BIN_EXE_torii-lan-dhcp"))
        .arg("--checkpoint-guidance")
        .output()
        .expect("guidance command");
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let text = std::str::from_utf8(&output.stdout).expect("UTF-8");
    for code in [
        "LAN_CHECKPOINT_WRITER_BUSY",
        "LAN_CHECKPOINT_AMBIGUOUS",
        "LAN_CHECKPOINT_MALFORMED",
        "LAN_CHECKPOINT_DIFFERENT_BOOT",
        "LAN_CHECKPOINT_CONFIG_MISMATCH",
        "LAN_CHECKPOINT_CLOCK_REGRESSION",
        "LAN_CHECKPOINT_UNCLASSIFIED",
    ] {
        assert_eq!(text.matches(code).count(), 1, "{code}");
    }
    assert!(text.contains("not authorization"));
    assert!(text.contains("Cross-boot restoration is not supported"));
}

#[test]
fn guidance_does_not_accept_extra_path_arguments() {
    let output = Command::new(env!("CARGO_BIN_EXE_torii-lan-dhcp"))
        .args(["--checkpoint-guidance", "/nonexistent/secret"])
        .output()
        .expect("guidance command");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("/nonexistent/secret"));
}
