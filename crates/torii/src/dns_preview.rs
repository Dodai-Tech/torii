//! Offline DNS intent preview using only the embedded catalog.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::dns_adoption::Fallback;
use torii_apps::dns_operator_intent::{self, Approval};

const MAX_BYTES: usize = 16 * 1024;

fn argument(value: &OsStr) -> io::Result<&str> {
    value
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "arguments must be UTF-8"))
}

pub(crate) fn preview(
    path: &Path,
    app: &OsStr,
    host: &OsStr,
    arch: &OsStr,
    network: &OsStr,
) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS adoption intent exceeds 16384 bytes",
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let document = dns_operator_intent::parse(&text).map_err(io::Error::other)?;
    let architecture = match argument(arch)? {
        "x86_64" => Architecture::X86_64,
        "aarch64" => Architecture::Aarch64,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "architecture must be x86_64 or aarch64",
            ));
        }
    };
    let request = InstallRequest {
        app_id: argument(app)?.into(),
        host: argument(host)?.into(),
        architecture,
        network: argument(network)?.into(),
    };
    let catalog = apps::load_catalog(None, None).map_err(io::Error::other)?;
    let install = apps::plan_install(&catalog, &request).map_err(io::Error::other)?;
    let Some(plan) = document
        .plan(&install, Approval::Granted)
        .map_err(io::Error::other)?
    else {
        return Ok("DNS adoption: no intent (no changes applied)\n".into());
    };
    let mut out = String::from(
        "DNS adoption offline preview (no changes applied; not deployment authorization)\n",
    );
    writeln!(
        out,
        "App: {} on {} ({})",
        plan.app_id(),
        request.host,
        request.network
    )
    .expect("write string");
    writeln!(out, "Primary: {}", plan.request().primary).expect("write string");
    writeln!(
        out,
        "Future proxy / intended DHCP DNS: {}",
        plan.advertised_dns()[0]
    )
    .expect("write string");
    match plan.request().fallback {
        Fallback::Resolver(address) => writeln!(
            out,
            "Fallback: {address} (may bypass filtering and disclose queries)"
        ),
        Fallback::FailClosed => writeln!(out, "Fallback: fail closed (DNS may be unavailable)"),
    }
    .expect("write string");
    for prerequisite in install.prerequisites().iter().chain(plan.prerequisites()) {
        writeln!(out, "BLOCKED: {prerequisite}").expect("write string");
    }
    out.push_str("BLOCKED: proxy is not implemented; app and resolver health are unverified\n");
    Ok(out)
}
