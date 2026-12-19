//! Command-line I/O for the offline gateway planner.

use std::fs::File;
use std::io::{self, Read};
use std::process::ExitCode;

const HELP: &str = "torii — offline gateway configuration tools\n\nUsage: torii <validate|plan> <config.toml>\n       torii --help | --version\n\nNo command applies changes to the host.";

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
    if args.len() != 2 || (args[0] != "validate" && args[0] != "plan") {
        eprintln!("{HELP}");
        return ExitCode::from(2);
    }
    let path = std::path::Path::new(&args[1]);
    match read_config(path).and_then(|text| torii::parse_config(&text).map_err(io::Error::other)) {
        Ok(config) => {
            if args[0] == "plan" {
                print!("{}", torii::plan(&config));
            } else {
                println!("Configuration valid (no changes applied)");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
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
