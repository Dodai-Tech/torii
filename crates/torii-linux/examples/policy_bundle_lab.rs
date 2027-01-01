//! Fixed offline plans for the disposable hosted namespace fixture.
use std::io;
use std::path::Path;
use torii_linux::input_policy::{InputPolicy, ManagementAccess};
use torii_linux::policy_bundle::{Bundle, Forwarding, Ipv6, Options, plan};
use torii_linux::policy_update::{Snapshot, plan as replace};

fn bundle(candidate: bool) -> Result<Bundle, Box<dyn std::error::Error>> {
    let config = torii_linux::parse_config(include_str!("../assets/gateway.toml"))?;
    let management = [ManagementAccess {
        source: if candidate {
            "192.168.10.3/32"
        } else {
            "192.168.10.2/32"
        },
        port: 8443,
    }];
    Ok(plan(
        &config,
        &Options {
            forwarding: Forwarding::Standalone,
            ipv6: Ipv6::Block,
            input: InputPolicy {
                management: &management,
                lan_dhcp_server: false,
                wan_dhcp_client: true,
            },
        },
    )?)
}

fn read_optional(dir: &Path, name: &str) -> io::Result<Option<String>> {
    match std::fs::read_to_string(dir.join(name)) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn snapshot(values: &[Option<String>; 3]) -> Snapshot<'_> {
    Snapshot {
        gateway: values[0].as_deref(),
        input: values[1].as_deref(),
        ipv6_block: values[2].as_deref(),
    }
}

fn replacement(dir: &Path, candidate: bool) -> Result<String, Box<dyn std::error::Error>> {
    let saved = [
        read_optional(dir, "saved-gateway")?,
        read_optional(dir, "saved-input")?,
        read_optional(dir, "saved-ipv6")?,
    ];
    let observed = [
        read_optional(dir, "observed-gateway")?,
        read_optional(dir, "observed-input")?,
        read_optional(dir, "observed-ipv6")?,
    ];
    Ok(
        replace(&bundle(candidate)?, &snapshot(&saved), &snapshot(&observed))?
            .batch()
            .to_owned(),
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        None => print!("{}", bundle(false)?.batch()),
        Some(mode) if mode == "candidate" || mode == "baseline" => {
            let dir = args.next().ok_or("snapshot directory required")?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            print!("{}", replacement(Path::new(&dir), mode == "candidate")?);
        }
        _ => return Err("expected fixed mode candidate or baseline".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_stale_observation_fail_without_a_batch() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = std::env::temp_dir().join(format!(
            "torii-policy-update-example-{}",
            std::process::id()
        ));
        std::fs::create_dir(&dir)?;
        let cases = [
            ("gateway", "table ip torii_gateway {\n}\n"),
            ("input", "table ip torii_input {\n}\n"),
            ("ipv6", "table ip6 torii_ipv6_block {\n}\n"),
        ];
        for (name, body) in cases {
            std::fs::write(dir.join(format!("saved-{name}")), body)?;
            std::fs::write(dir.join(format!("observed-{name}")), body)?;
        }
        assert!(replacement(&dir, true)?.contains("delete table ip torii_gateway"));
        std::fs::remove_file(dir.join("observed-ipv6"))?;
        assert!(replacement(&dir, true).is_err());
        std::fs::write(
            dir.join("observed-ipv6"),
            "table ip6 torii_ipv6_block {\n}\n",
        )?;
        std::fs::write(
            dir.join("observed-input"),
            "table ip torii_input {\n chain changed {}\n}\n",
        )?;
        assert!(replacement(&dir, false).is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn fixed_candidate_changes_only_management_source() -> Result<(), Box<dyn std::error::Error>> {
        let baseline = bundle(false)?;
        let candidate = bundle(true)?;
        assert!(baseline.batch().contains("ip saddr 192.168.10.2/32"));
        assert!(candidate.batch().contains("ip saddr 192.168.10.3/32"));
        assert_eq!(
            baseline
                .batch()
                .replace("192.168.10.2/32", "192.168.10.3/32"),
            candidate.batch()
        );
        Ok(())
    }
}
