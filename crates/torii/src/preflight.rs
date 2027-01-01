//! Read-only, deliberately non-authoritative headless deployment checks.

use std::fmt::Write as _;
use std::path::Path;

use torii::inventory::Interface;

const BINARIES: &[&str] = &["torii", "torii-lan-dhcp", "torii-wan-dhcp", "torii-status"];

/// Produce an operator checklist, never an authorization to deploy.
pub(crate) fn report(
    config: &torii::Config,
    inventory: Option<&[Interface]>,
    stage: &Path,
    state: &Path,
) -> String {
    let mut out = String::from(
        "Headless preflight — NOT READY for production\nRead-only checks; nothing was started or applied.\n",
    );
    crate::wan_preflight::append(&mut out, inventory, config.wan_interface());
    if let Some(interfaces) = inventory {
        {
            let (role, name) = ("LAN", config.lan_interface());
            match interfaces.iter().find(|interface| interface.name == name) {
                Some(interface) if interface.index.is_some_and(|index| index > 0) => {
                    let _ = writeln!(
                        out,
                        "OBSERVED {role} interface {} index={} (non-atomic inventory)",
                        interface.display_name(),
                        interface.index.unwrap_or_default()
                    );
                }
                Some(_) => {
                    let _ = writeln!(
                        out,
                        "BLOCKER {role} interface observed without a valid index"
                    );
                }
                None => {
                    let _ = writeln!(out, "BLOCKER {role} interface not observed");
                }
            }
        }
    } else {
        out.push_str("BLOCKER interface inventory unavailable; LAN presence unknown\n");
    }
    if config.lan_dhcp().is_none() {
        out.push_str(
            "BLOCKER LAN DHCP configuration absent; no DNS or reservation settings selected\n",
        );
    } else {
        out.push_str("OBSERVED validated LAN DHCP configuration (service not started)\n");
    }
    if !stage.is_absolute() || !is_directory(stage) {
        out.push_str("BLOCKER staging path must be an existing absolute, non-symlink directory\n");
    } else {
        for binary in BINARIES {
            if is_executable_file(&stage.join(binary)) {
                let _ = writeln!(
                    out,
                    "OBSERVED staged {binary} regular executable (identity unverified)"
                );
            } else {
                let _ = writeln!(
                    out,
                    "BLOCKER staged {binary} missing, non-regular, symlink, or not executable"
                );
            }
        }
    }
    if !state.is_absolute() || !is_directory(state) {
        out.push_str("BLOCKER state path must be an existing absolute, non-symlink directory\n");
    } else {
        out.push_str("OBSERVED state directory exists (ownership, permissions and storage durability unverified)\n");
    }
    out.push_str(concat!(
        "BLOCKER interface ownership, topology and exclusive control are not verified\n",
        "BLOCKER active firewall, forwarding, IPv6 and rollback policy are not verified or applied\n",
        "BLOCKER DHCP pool exclusivity, durable lease recovery and DNS availability/fallback are not verified\n",
        "BLOCKER service identity, capabilities, credentials, paths and readiness are not verified\n",
        "BLOCKER service supervision, stdin lifecycle, producer-loss withdrawal and clock/suspend assumptions are not verified\n",
        "BLOCKER WAN address/route/DNS application, watchdog and recovery are not verified\n",
        "BLOCKER hardware, reboot, controller-loss and production safety are not verified\n",
    ));
    out
}

fn is_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        if !metadata.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn config() -> torii::Config {
        torii::parse_config(include_str!("../../../examples/gateway.toml")).expect("fixture")
    }
    fn interface(name: &str, index: Option<u32>) -> Interface {
        Interface {
            name: OsString::from(name),
            index,
            mtu: None,
            state: None,
            address: None,
        }
    }
    #[test]
    fn available_interfaces_never_imply_readiness_or_ownership() {
        let inventory = [interface("eth0", Some(2)), interface("eth1", Some(3))];
        let text = report(
            &config(),
            Some(&inventory),
            Path::new("relative"),
            Path::new("relative"),
        );
        assert!(text.contains("OBSERVED WAN interface"));
        assert!(text.contains("OBSERVED LAN interface"));
        assert!(text.contains("interface ownership"));
        assert!(text.contains("NOT READY"));
        assert!(text.contains("BLOCKER staging path"));
    }
    #[cfg(unix)]
    #[test]
    fn staged_binaries_are_checked_without_following_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "torii-preflight-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).expect("new directory");
        for binary in BINARIES {
            let path = root.join(binary);
            std::fs::write(&path, b"fixture").expect("fixture file");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .expect("permissions");
        }
        std::fs::remove_file(root.join("torii-status")).expect("remove fixture");
        symlink(root.join("torii"), root.join("torii-status")).expect("symlink");
        let text = report(&config(), Some(&[]), &root, &root);
        assert!(text.contains("OBSERVED staged torii regular executable"));
        assert!(text.contains("BLOCKER staged torii-status"));
        assert!(text.contains("state directory exists"));
        assert!(text.contains("NOT READY"));
        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn missing_inventory_and_partial_attributes_fail_closed() {
        let text = report(
            &config(),
            None,
            Path::new("relative"),
            Path::new("relative"),
        );
        assert!(text.contains("inventory unavailable"));
        let text = report(
            &config(),
            Some(&[interface("eth0", None)]),
            Path::new("relative"),
            Path::new("relative"),
        );
        assert!(text.contains("WAN interface observed without a valid index"));
        assert!(text.contains("LAN interface not observed"));
    }
}
