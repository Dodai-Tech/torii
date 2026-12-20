//! Explicitly guarded Linux nftables atomicity experiment, not a router.

use std::io;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--disposable-ci-vm"] {
        return Err(io::Error::other("requires --disposable-ci-vm").into());
    }
    let source = include_str!("../../../examples/gateway.toml");
    let initial = torii::parse_config(source).map_err(io::Error::other)?;
    let candidate = torii::parse_config(&source.replace("192.168.10.1", "192.168.20.1"))
        .map_err(io::Error::other)?;
    let mut lab = torii::lab_firewall::LabFirewall::create(true)?;
    lab.apply(&initial)?;
    lab.apply(&candidate)?;
    let proof = lab.verify_atomic_rejection()?;
    if !proof.check_rejected || !proof.apply_rejected || !proof.table_unchanged {
        return Err(io::Error::other(format!("atomic rejection test failed: {proof:?}")).into());
    }
    lab.verify_valid_restoration()?;
    lab.close()?;
    println!("lab_firewall=passed");
    println!("lab_valid_candidate_restoration=passed");
    Ok(())
}
