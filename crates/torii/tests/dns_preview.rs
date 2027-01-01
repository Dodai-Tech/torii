//! End-to-end tests for the explicit offline DNS preview.
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
const INTENT: &str = r#"
[adoption]
adopt = true
app_id = "adguard-home"
network = "home-lan"
gateway = "192.168.10.1"
lan_prefix = 24
pool_start = "192.168.10.100"
pool_end = "192.168.10.200"
primary = "192.168.10.2"
fallback = { mode = "resolver", address = "192.168.10.3" }
"#;
struct Fixture(PathBuf);
impl Fixture {
    fn new(contents: &[u8]) -> Self {
        let path = std::env::temp_dir().join(format!(
            "torii-dns-preview-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).expect("fixture");
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn run(file: &Fixture, app: &str, host: &str, arch: &str, network: &str, approve: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_torii"));
    command
        .arg("dns-adoption-preview")
        .arg(&file.0)
        .args([app, host, arch, network]);
    if approve {
        command.arg("--approve-dns-adoption");
    }
    command.output().expect("preview")
}
fn preview(file: &Fixture) -> Output {
    run(file, "adguard-home", "host-1", "aarch64", "home-lan", true)
}

#[test]
fn schema_and_approved_preview_are_non_executable() {
    let schema = Command::new(env!("CARGO_BIN_EXE_torii"))
        .arg("dns-adoption-schema")
        .output()
        .expect("schema");
    assert!(schema.status.success());
    let json: serde_json::Value = serde_json::from_slice(&schema.stdout).expect("JSON schema");
    assert!(json["properties"]["adoption"].is_object());
    let file = Fixture::new(INTENT.as_bytes());
    let output = preview(&file);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(text.contains("no changes applied; not deployment authorization"));
    assert!(text.contains("Future proxy / intended DHCP DNS: 192.168.10.1"));
    assert!(text.contains("Fallback: 192.168.10.3 (may bypass filtering and disclose queries)"));
    assert!(text.contains("BLOCKED: proxy is not implemented"));
    assert_eq!(std::fs::read(&file.0).expect("input"), INTENT.as_bytes());
}

#[test]
fn absence_is_not_adoption_and_fail_closed_is_explicit() {
    let none = preview(&Fixture::new(b""));
    assert!(none.status.success());
    assert_eq!(
        none.stdout,
        b"DNS adoption: no intent (no changes applied)\n"
    );
    let input = INTENT.replace(
        "mode = \"resolver\", address = \"192.168.10.3\"",
        "mode = \"fail_closed\"",
    );
    let result = preview(&Fixture::new(input.as_bytes()));
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("Fallback: fail closed"));
}

#[test]
fn preview_fails_closed_on_missing_approval_bad_input_or_mismatch() {
    let file = Fixture::new(INTENT.as_bytes());
    for result in [
        run(
            &file,
            "adguard-home",
            "host-1",
            "aarch64",
            "home-lan",
            false,
        ),
        run(&file, "adguard-home", "host-1", "bogus", "home-lan", true),
        run(
            &file,
            "adguard-home",
            "host-1",
            "aarch64",
            "other-lan",
            true,
        ),
        run(&file, "unknown-app", "host-1", "aarch64", "home-lan", true),
        preview(&Fixture::new(
            INTENT.replace("adopt = true", "adopt = false").as_bytes(),
        )),
        preview(&Fixture::new(
            INTENT
                .replace("192.168.10.2\"", "192.168.10.150\"")
                .as_bytes(),
        )),
        preview(&Fixture::new(b"[adoption]\nadpot = true")),
        preview(&Fixture::new(&vec![b' '; 16 * 1024 + 1])),
        preview(&Fixture::new(&[0xff])),
    ] {
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}
