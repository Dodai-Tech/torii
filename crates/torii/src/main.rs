//! Command-line I/O for gateway planning and interface inventory.

use std::fs::File;
use std::io::{self, Read};
use std::process::ExitCode;

mod dns_preview;
mod preflight;
mod status_supervision;
mod wan_preflight;

const HELP: &str = "torii — gateway configuration tools\n\nUsage: torii <validate|plan|firewall-preview> <config.toml>\n       torii interfaces\n       torii dns-adoption-schema\n       torii dns-adoption-preview <intent.toml> <app-id> <host> <x86_64|aarch64> <network> --approve-dns-adoption\n       torii preflight <config.toml> </absolute/stage-dir> </absolute/state-dir>\n       torii status-publish <config.toml> <gateway-id> </absolute/snapshot.pb>\n       torii status-supervision-plan </absolute/torii-status> </absolute/torii> </absolute/status.toml> </absolute/gateway.toml> </absolute/snapshot.pb> <gateway-id> --i-trust-paths\n       torii --help | --version\n\nOnly status-publish writes a local snapshot; no command changes networking.";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!("torii {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.len() == 1 && args[0] == "dns-adoption-schema" {
        println!("{}", torii_apps::dns_operator_intent::schema().as_value());
        return ExitCode::SUCCESS;
    }
    if let [command, path, app, host, arch, network, approval] = args.as_slice()
        && command == "dns-adoption-preview"
        && approval == "--approve-dns-adoption"
    {
        return match dns_preview::preview(std::path::Path::new(path), app, host, arch, network) {
            Ok(output) => {
                print!("{output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("dns-adoption-preview: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.len() == 1 && args[0] == "interfaces" {
        return match print_interfaces() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("interfaces: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, config, stage, state] = args.as_slice()
        && command == "preflight"
    {
        return match read_config(std::path::Path::new(config))
            .and_then(|text| torii::parse_config(&text).map_err(io::Error::other))
        {
            Ok(config) => {
                let inventory = torii::inventory::inventory().ok();
                print!(
                    "{}",
                    preflight::report(
                        &config,
                        inventory.as_deref(),
                        std::path::Path::new(stage),
                        std::path::Path::new(state)
                    )
                );
                // A checklist cannot establish production readiness.
                ExitCode::FAILURE
            }
            Err(error) => {
                eprintln!("preflight: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(result) = status_supervision::handle(&args) {
        return result;
    }
    if let [command, config, id, output] = args.as_slice()
        && command == "status-publish"
    {
        return match publish_status(
            std::path::Path::new(config),
            id,
            std::path::Path::new(output),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("status-publish: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let [command, path] = args.as_slice() else {
        eprintln!("{HELP}");
        return ExitCode::from(2);
    };
    let preview: fn(&torii::Config) -> io::Result<String> = match command.to_str() {
        Some("validate") => |_| Ok("Configuration valid (no changes applied)\n".to_owned()),
        Some("plan") => |config| Ok(torii::plan(config)),
        Some("firewall-preview") => {
            |config| torii::firewall::render(config).map_err(io::Error::other)
        }
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    };
    let path = std::path::Path::new(path);
    match read_config(path)
        .and_then(|text| torii::parse_config(&text).map_err(io::Error::other))
        .and_then(|config| preview(&config))
    {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}

fn print_interfaces() -> io::Result<()> {
    use std::io::Write;
    let interfaces = torii::inventory::inventory()?;
    let mut out = io::stdout().lock();
    for interface in interfaces {
        writeln!(
            out,
            "{} index={} mtu={} state={} address={}",
            interface.display_name(),
            interface
                .index
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            interface
                .mtu
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            interface.state.as_deref().unwrap_or("-"),
            interface.address.as_deref().unwrap_or("-"),
        )?;
    }
    Ok(())
}

fn read_config(path: &std::path::Path) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((torii::MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > torii::MAX_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration exceeds 65536 bytes",
        ));
    }
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(unix)]
fn publish_status(
    config_path: &std::path::Path,
    id: &std::ffi::OsStr,
    output: &std::path::Path,
) -> io::Result<()> {
    let id = id
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "gateway ID must be UTF-8"))?;
    let config = torii::parse_config(&read_config(config_path)?).map_err(io::Error::other)?;
    // Avoid overwriting the validated input, including a symlink alias.
    if let (Ok(input), Ok(destination)) = (
        std::fs::canonicalize(config_path),
        std::fs::canonicalize(output),
    ) && input == destination
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snapshot must differ from config file",
        ));
    }
    let interfaces = torii::inventory::inventory()?;
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis();
    let millis = u64::try_from(millis).map_err(io::Error::other)?;
    let bytes = torii::status_publish::encode(&config, id, millis, &interfaces)?;
    torii::status_publish::publish(output, &bytes)
}

#[cfg(not(unix))]
fn publish_status(_: &std::path::Path, _: &std::ffi::OsStr, _: &std::path::Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "snapshot publication requires Unix",
    ))
}
