//! Command-line I/O for gateway planning and interface inventory.

use std::fs::File;
use std::io::{self, Read};
use std::process::ExitCode;

const HELP: &str = "torii — gateway configuration tools\n\nUsage: torii <validate|plan|firewall-preview> <config.toml>\n       torii interfaces\n       torii --help | --version\n\nNo command applies changes to the host.";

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
    if args.len() == 1 && args[0] == "interfaces" {
        return match print_interfaces() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("interfaces: {error}");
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
