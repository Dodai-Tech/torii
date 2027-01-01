//! Fixed read-only inspection for the disposable GitHub-hosted Incus lab.
//!
//! This helper does not create, start, stop, or modify any instance.

#[cfg(any(target_os = "linux", test))]
use std::io;

#[cfg(any(target_os = "linux", test))]
fn fixture_name(run: &str, attempt: &str) -> io::Result<String> {
    if !(1..=15).contains(&run.len())
        || !(1..=4).contains(&attempt.len())
        || !run.bytes().all(|b| b.is_ascii_digit())
        || !attempt.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid run identity",
        ));
    }
    Ok(format!("torii-lab-{run}-{attempt}"))
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use torii_apps::incus::{
        backend::LocalEndpoint,
        inspection::{
            EffectiveAssessment, LifecycleBlocker, OperationState, inspect, inspect_operation,
        },
    };

    let args: Vec<_> = std::env::args().skip(1).collect();
    let (run, attempt, operation) = match args.as_slice() {
        [run, attempt] => (run, attempt, None),
        [run, attempt, operation] => (run, attempt, Some(operation)),
        _ => return Err("expected run ID, attempt and optional operation UUID".into()),
    };
    let name = fixture_name(run, attempt)?;
    // The smoke fixture installs Ubuntu's Incus package on a fresh VM.
    // Both the socket owner and daemon peer must be root (UID 0).
    let endpoint = LocalEndpoint::new("/var/lib/incus/unix.socket")?;
    if let Some(operation) = operation {
        let observed = inspect_operation(&endpoint, 0, &name, operation)?;
        if !matches!(
            observed.state,
            OperationState::InProgress | OperationState::Succeeded
        ) || observed.blockers
            != [
                LifecycleBlocker::QuiescenceNotEstablished,
                LifecycleBlocker::AtomicStatePreconditionNotEstablished,
                LifecycleBlocker::EffectiveIsolationNotEstablished,
            ]
        {
            return Err("unexpected Incus operation observation".into());
        }
        println!("incus_readonly_operation_observation=passed");
        return Ok(());
    }
    let observed = inspect(&endpoint, 0, &name)?;
    if observed.name != name
        || observed.status != "Running"
        || observed.assessment != EffectiveAssessment::Unsupported
        || observed
            .expanded_config
            .get("security.privileged")
            .and_then(|v| v.as_str())
            != Some("false")
        || observed
            .expanded_config
            .get("security.nesting")
            .and_then(|v| v.as_str())
            != Some("false")
        || !observed
            .expanded_devices
            .get("eth0")
            .is_some_and(|v| v.is_object())
    {
        return Err("unexpected Incus lab observation".into());
    }
    println!("incus_readonly_inspection_unsupported_isolation=passed");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    Err("the Incus inspection lab is Linux-only".into())
}

#[cfg(test)]
mod tests {
    use super::fixture_name;

    #[test]
    fn name_is_derived_only_from_bounded_numeric_run_identity() {
        assert_eq!(
            fixture_name("123", "2").ok().as_deref(),
            Some("torii-lab-123-2")
        );
        for (run, attempt) in [
            ("", "1"),
            ("123/../x", "1"),
            ("1234567890123456", "1"),
            ("1", "12345"),
            ("1", "2;id"),
        ] {
            assert!(fixture_name(run, attempt).is_err());
        }
    }
}
