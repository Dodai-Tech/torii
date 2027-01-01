//! Offline plan is a checklist, not a service manager.
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_torii"))
        .arg("status-supervision-plan")
        .args(args)
        .output()
        .expect("run plan")
}

const GOOD: [&str; 7] = [
    "/stage/torii-status",
    "/stage/torii",
    "/etc/torii/status.toml",
    "/etc/torii/gateway.toml",
    "/state/snapshot.pb",
    "router-1",
    "--i-trust-paths",
];

#[test]
fn separate_fixed_processes_and_failure_prerequisites_are_reported() {
    let output = run(&GOOD);
    assert!(
        !output.status.success(),
        "a checklist must not claim readiness"
    );
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    for expected in [
        "Status foreground executable: /stage/torii-status",
        "Publisher one-shot executable: /stage/torii",
        "arguments: status-publish | /etc/torii/gateway.toml | router-1 | /state/snapshot.pb",
        "snapshot_max_age_secs",
        "retained open stdin",
        "503",
        "must not stop forwarding or DHCP",
        "No process is launched",
    ] {
        assert!(text.contains(expected), "missing {expected}");
    }
}

#[test]
fn rejects_untrusted_or_unsafe_paths_and_wrong_executables() {
    for (index, value) in [
        (0, "/stage/torii"),
        (1, "/stage/torii-status"),
        (2, "relative.toml"),
        (2, "/etc/../status.toml"),
        (2, "/etc//status.toml"),
        (2, "/etc/space name"),
        (2, "/etc/status\nforged"),
        (4, "/etc/torii/gateway.toml"),
        (5, "bad id"),
        (6, "--yes"),
    ] {
        let mut args = GOOD;
        args[index] = value;
        let output = run(&args);
        assert!(!output.status.success());
        assert!(
            output.stdout.is_empty(),
            "invalid input must not yield a plan: {value}"
        );
    }
}
