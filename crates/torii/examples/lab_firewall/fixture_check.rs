use std::io;
// Inspect the fixed lab rules after nft reports success, not just its exit code.
pub(super) fn verify_fixture_table(snapshot: &str, subnet: &str) -> io::Result<()> {
    let rules: Vec<_> = snapshot
        .lines()
        .filter(|line| line.contains("iifname") || line.contains("masquerade"))
        .collect();
    let checks = [
        (
            "iifname \"eth1\" oifname \"eth0\"",
            format!("ip saddr {subnet}"),
            "accept",
        ),
        (
            "iifname \"eth0\" oifname \"eth1\"",
            format!("ip daddr {subnet}"),
            "accept",
        ),
        (
            "oifname \"eth0\"",
            format!("ip saddr {subnet}"),
            "masquerade",
        ),
    ];
    if !snapshot.contains("policy drop;")
        || rules.len() != checks.len()
        || !checks.iter().all(|(a, b, c)| {
            rules
                .iter()
                .any(|line| line.contains(a) && line.contains(b) && line.contains(c))
        })
    {
        return Err(io::Error::other("unexpected nft table for fixture policy"));
    }
    Ok(())
}

// Reject commands outside the parent's predetermined step sequence. The worker
// never supplies a policy, command line, or namespace to the privileged parent.
pub(super) fn verify_worker_message(actual: &str, expected: &str) -> io::Result<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "unexpected worker message {actual:?}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::{verify_fixture_table, verify_worker_message};

    #[test]
    fn crash_worker_rejects_out_of_order_or_unrecognized_messages() {
        for (expected, actual) in [
            ("apply-candidate", "apply-baseline"),
            ("ready", "apply-candidate"),
            ("apply-baseline", "apply-candidate"),
            ("recovered", "ready"),
            ("apply-candidate", "nft flush ruleset"),
        ] {
            assert!(verify_worker_message(actual, expected).is_err());
        }
        assert!(verify_worker_message("apply-candidate", "apply-candidate").is_ok());
    }
    const TABLE: &str = "chain forward { policy drop;\n iifname \"eth1\" oifname \"eth0\" ip saddr 192.168.10.0/24 ct state new accept\n iifname \"eth0\" oifname \"eth1\" ip daddr 192.168.10.0/24 ct state established accept\n}\nchain postrouting {\n oifname \"eth0\" ip saddr 192.168.10.0/24 masquerade\n}";
    #[test]
    fn fixture_table_verification_rejects_wrong_subnet_or_extra_rules() {
        assert!(verify_fixture_table(TABLE, "192.168.10.0/24").is_ok());
        assert!(verify_fixture_table(TABLE, "192.168.11.0/24").is_err());
        assert!(
            verify_fixture_table(
                &TABLE.replace("policy drop", "policy accept"),
                "192.168.10.0/24"
            )
            .is_err()
        );
        assert!(
            verify_fixture_table(
                &format!("{TABLE}\niifname \"eth9\" accept"),
                "192.168.10.0/24"
            )
            .is_err()
        );
    }
}
