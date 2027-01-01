//! Offline plan for the status reader and separate one-shot snapshot publisher.

use std::ffi::OsStr;
use std::io;

fn path<'a>(input: &'a OsStr, executable: Option<&str>) -> io::Result<&'a str> {
    let value = input.to_str().ok_or_else(invalid)?;
    if value.len() > 4096
        || !value.starts_with('/')
        || value.ends_with('/')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
        || value[1..]
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || executable.is_some_and(|name| value.rsplit('/').next() != Some(name))
    {
        return Err(invalid());
    }
    Ok(value)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected normalized absolute trusted path with simple ASCII components and correct executable basename",
    )
}

pub(crate) fn handle(args: &[std::ffi::OsString]) -> Option<std::process::ExitCode> {
    let [
        command,
        status,
        publisher,
        status_config,
        gateway_config,
        snapshot,
        id,
        approval,
    ] = args
    else {
        return None;
    };
    if command != "status-supervision-plan" || approval != "--i-trust-paths" {
        return None;
    }
    Some(print_plan(&[
        status,
        publisher,
        status_config,
        gateway_config,
        snapshot,
        id,
    ]))
}

fn print_plan(args: &[&OsStr; 6]) -> std::process::ExitCode {
    match report(args) {
        Ok(report) => print!("{report}"),
        Err(error) => eprintln!("status-supervision-plan: {error}"),
    }
    // A plan cannot establish readiness.
    std::process::ExitCode::FAILURE
}

fn report(args: &[&OsStr; 6]) -> io::Result<String> {
    let status = path(args[0], Some("torii-status"))?;
    let publisher = path(args[1], Some("torii"))?;
    let status_config = path(args[2], None)?;
    let gateway_config = path(args[3], None)?;
    let snapshot = path(args[4], None)?;
    let id = args[5].to_str().ok_or_else(invalid)?;
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid gateway ID",
        ));
    }
    let paths = [status, publisher, status_config, gateway_config, snapshot];
    if paths
        .iter()
        .enumerate()
        .any(|(i, a)| paths[i + 1..].contains(a))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "paths must be distinct",
        ));
    }
    Ok(format!(
        "\
Offline Linux status supervision plan (not a unit, installer, or authorization)\n\
Status foreground executable: {status}\n\
  argument 1 (status TOML): {status_config}\n\
Publisher one-shot executable: {publisher}\n\
  arguments: status-publish | {gateway_config} | {id} | {snapshot}\n\
No process is launched and no file is inspected. Paths and trust are operator assertions.\n\
BLOCKED: verify actual executable identity, architecture, ownership, permissions, symlink-free trusted ancestors and local filesystem; lexical distinctions do not exclude aliases.\n\
BLOCKED: validate both TOML files, loopback-only mTLS, certificates, trusted client CAs, private key access, and that status snapshot_protobuf matches the publisher destination.\n\
BLOCKED: select bounded snapshot_max_age_secs refresh mode; static snapshot mode cannot provide refresh. Establish a safe publication interval and clock/freshness assumptions.\n\
BLOCKED: use separate least-privilege service identities; publisher alone writes the private snapshot, status only reads it and credentials. Do not grant network administration capabilities.\n\
BLOCKED: status requires a retained open stdin pipe; close it and wait for exit to stop. EOF at startup stops it. A blocked filesystem or output may delay shutdown.\n\
BLOCKED: one-shot publisher exit or missed schedule is failure; report it and let stale/malformed snapshot yield 503. Do not mistake a running process or startup line for readiness.\n\
BLOCKED: verify supervision, shutdown, readiness and failure notifications in a disposable Linux VM. Status and publisher failure must not stop forwarding or DHCP.\n\
No router policy, DHCP, WAN, DNS, auto-restart or service-manager configuration is generated.\n"
    ))
}
