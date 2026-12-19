//! The `torii` command: parses arguments and wires stdin/stdout to the library.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

const HELP: &str = "\
torii — A Rust-native network gateway and controller for your own hardware.

Usage: torii [OPTIONS]
  Reads `key = value` lines on stdin and prints `key<TAB>value`.

Options:
  -h, --help     Print help
  -V, --version  Print version";

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("-V" | "--version") => {
            println!("torii {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("-h" | "--help") => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown argument: {other}\n\n{HELP}");
            ExitCode::from(2)
        }
        None => match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

fn run() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        if let Some((k, v)) = torii::parse_kv(&line?) {
            writeln!(out, "{k}\t{v}")?;
        }
    }
    Ok(())
}
