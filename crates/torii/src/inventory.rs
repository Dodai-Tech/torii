//! Read-only host network interface inventory.
//!
//! Linux sysfs is a changing view, not an atomic snapshot. An interface may
//! disappear while being read and attributes may be unavailable independently.

use std::ffi::OsString;
use std::io;

/// One interface observed in the host's network namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// Original operating-system interface name; use [`Self::display_name`] for output.
    pub name: OsString,
    /// Kernel interface index, if available.
    pub index: Option<u32>,
    /// Maximum transmission unit in bytes, if available.
    pub mtu: Option<u32>,
    /// Kernel operational state, if available and recognized.
    pub state: Option<String>,
    /// Kernel hardware address, if available and parseable as hex octets.
    pub address: Option<String>,
}

impl Interface {
    /// Returns the name in quotes with unsafe and non-ASCII bytes escaped.
    ///
    /// On Linux the escapes represent the original bytes, even for non-UTF-8
    /// names. Use this representation in terminal output to avoid injecting
    /// control sequences or confusing separate names.
    #[must_use]
    pub fn display_name(&self) -> String {
        let escaped: String = self
            .name
            .as_encoded_bytes()
            .iter()
            .flat_map(|byte| std::ascii::escape_default(*byte))
            .map(char::from)
            .collect();
        format!("\"{escaped}\"")
    }
}

/// Reads the local Linux network namespace's interfaces without modifying it.
///
/// Entries are sorted by their original operating-system names. Missing or
/// invalid individual attributes are represented by `None`; a disappearing
/// interface can be omitted. Results are not an atomic snapshot.
///
/// # Errors
/// Returns an I/O error when the sysfs directory cannot be read, or
/// [`io::ErrorKind::Unsupported`] on non-Linux platforms.
pub fn inventory() -> io::Result<Vec<Interface>> {
    #[cfg(target_os = "linux")]
    {
        inventory_at(std::path::Path::new("/sys/class/net"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface inventory requires Linux sysfs",
        ))
    }
}

#[cfg(any(target_os = "linux", test))]
fn inventory_at(root: &std::path::Path) -> io::Result<Vec<Interface>> {
    let mut interfaces = Vec::new();
    for result in std::fs::read_dir(root)? {
        let entry = match result {
            Ok(entry) => entry,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let path = entry.path();
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
        interfaces.push(Interface {
            name: entry.file_name(),
            index: attribute(&path, "ifindex").and_then(|value| value.parse::<u32>().ok()),
            mtu: attribute(&path, "mtu").and_then(|value| value.parse::<u32>().ok()),
            state: attribute(&path, "operstate").filter(|value| {
                matches!(
                    value.as_str(),
                    "unknown"
                        | "notpresent"
                        | "down"
                        | "lowerlayerdown"
                        | "testing"
                        | "dormant"
                        | "up"
                )
            }),
            address: attribute(&path, "address").filter(|value| is_hardware_address(value)),
        });
    }
    interfaces.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(interfaces)
}

#[cfg(any(target_os = "linux", test))]
fn attribute(path: &std::path::Path, name: &str) -> Option<String> {
    use std::io::Read;
    // Sysfs attributes are short; cap reads so a non-sysfs fixture or mount
    // cannot cause unbounded allocation. Never print an untrusted raw value.
    let mut bytes = Vec::new();
    std::fs::File::open(path.join(name))
        .ok()?
        .take(257)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 256 {
        return None;
    }
    let value = String::from_utf8(bytes).ok()?;
    Some(value.trim().to_owned())
}

#[cfg(any(target_os = "linux", test))]
fn is_hardware_address(value: &str) -> bool {
    !value.is_empty()
        && value
            .split(':')
            .all(|octet| octet.len() == 2 && octet.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{Interface, inventory_at};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            let root = std::env::temp_dir().join(format!(
                "torii-inventory-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root)?;
            Ok(Self(root))
        }

        fn add(&self, name: &str, values: &[(&str, &str)]) -> io::Result<()> {
            let path = self.0.join(name);
            fs::create_dir(&path)?;
            for (file, value) in values {
                fs::write(path.join(file), value)?;
            }
            Ok(())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reads_sorted_interfaces_and_optional_attributes() -> io::Result<()> {
        let fixture = Fixture::new()?;
        fixture.add("wlan0", &[])?;
        fixture.add(
            "eth0",
            &[
                ("ifindex", "2\n"),
                ("mtu", "1500\n"),
                ("operstate", "up\n"),
                ("address", "ab:cd:ef:12:34:56\n"),
            ],
        )?;
        assert_eq!(
            inventory_at(&fixture.0)?,
            vec![
                Interface {
                    name: "eth0".into(),
                    index: Some(2),
                    mtu: Some(1500),
                    state: Some("up".into()),
                    address: Some("ab:cd:ef:12:34:56".into()),
                },
                Interface {
                    name: "wlan0".into(),
                    index: None,
                    mtu: None,
                    state: None,
                    address: None,
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_and_oversized_attributes_without_losing_interface() -> io::Result<()> {
        let fixture = Fixture::new()?;
        fixture.add(
            "eth0",
            &[
                ("ifindex", "-1"),
                ("operstate", "up\nspoof"),
                ("address", "bad\u{1b}[0m"),
            ],
        )?;
        fs::write(fixture.0.join("eth0/mtu"), "1".repeat(257))?;
        let result = inventory_at(&fixture.0)?;
        assert_eq!(result.len(), 1);
        assert_eq!((result[0].index, result[0].mtu), (None, None));
        assert_eq!((&result[0].state, &result[0].address), (&None, &None));
        Ok(())
    }

    #[test]
    fn missing_root_is_an_error_and_empty_root_is_empty() -> io::Result<()> {
        let fixture = Fixture::new()?;
        assert!(inventory_at(&fixture.0)?.is_empty());
        assert_eq!(
            inventory_at(&fixture.0.join("missing")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn skips_disappeared_symlinks_and_escapes_unsafe_names() -> io::Result<()> {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new()?;
        symlink(fixture.0.join("gone"), fixture.0.join("disappeared"))?;
        let unusual = "en\n\"\\";
        fs::create_dir(fixture.0.join(unusual))?;
        let result = inventory_at(&fixture.0)?;
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].name, unusual);
        assert_eq!(result[0].display_name(), r#""en\n\"\\""#);
        let invalid = Interface {
            name: OsString::from_vec(b"en\xff".to_vec()),
            ..result[0].clone()
        };
        assert_eq!(invalid.display_name(), r#""en\xff""#);
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn other_platforms_report_unsupported() {
        assert_eq!(
            super::inventory().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
