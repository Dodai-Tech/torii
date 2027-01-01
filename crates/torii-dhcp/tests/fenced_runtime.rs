//! Unprivileged contract checks; no DHCP socket is opened.
#![cfg(unix)]

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use torii_dhcp::{configured, fenced_sessions::FencedSessions};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn scratch() -> io::Result<std::path::PathBuf> {
    let path = std::env::temp_dir().join(format!(
        "torii-fenced-runtime-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&path)?;
    Ok(path)
}

#[test]
fn configured_fence_records_each_reply_and_never_reopens() -> Result<(), Box<dyn std::error::Error>>
{
    let root = scratch()?;
    let directory = root.join("fresh");
    let config =
        torii_config::parse_config(include_str!("../../../scripts/ci/fixtures/dhcp-lab.toml"))?;
    let sessions = configured::sessions(&config)?.ok_or("missing DHCP")?;
    let mut fence = FencedSessions::bootstrap(sessions, &directory)?;
    let header = std::fs::metadata(directory.join("dirty.log"))?.len();
    let mut packet = vec![0; 240];
    packet[..4].copy_from_slice(&[1, 1, 6, 0]);
    packet[10] = 128;
    packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(&[53, 1, 1, 255]);
    assert!(fence.handle(&packet, 0)?.is_some());
    assert_eq!(
        std::fs::metadata(directory.join("dirty.log"))?.len(),
        header + 8
    );
    packet[242] = 3;
    packet.pop();
    packet.extend_from_slice(&[50, 4, 192, 168, 10, 20, 54, 4, 192, 168, 10, 1, 255]);
    assert!(fence.handle(&packet, 1)?.is_some());
    assert_eq!(
        std::fs::metadata(directory.join("dirty.log"))?.len(),
        header + 16
    );
    drop(fence);
    assert_eq!(
        FencedSessions::restart(&directory)
            .expect_err("restart")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(
        FencedSessions::bootstrap(
            configured::sessions(&config)?.ok_or("missing DHCP")?,
            &directory
        )
        .is_err()
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn foreground_existing_directory_fails_before_network_bind()
-> Result<(), Box<dyn std::error::Error>> {
    let root = scratch()?;
    let config = root.join("gateway.toml");
    std::fs::write(
        &config,
        include_str!("../../../scripts/ci/fixtures/dhcp-lab.toml"),
    )?;
    let directory = root.join("existing");
    std::fs::create_dir(&directory)?;
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_torii-lan-dhcp"))
        .arg("--fresh-fenced")
        .arg(&directory)
        .arg("--i-verified-unused-pool")
        .arg(config)
        .output()?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("exists"));
    assert!(!directory.join("dirty.log").exists());
    std::fs::remove_dir_all(root)?;
    Ok(())
}
