//! Fixed policy previews for the disposable IPv6 block namespace fixture.
use std::io;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("ipv4") => {
            let config = torii_linux::parse_config(include_str!("../assets/gateway.toml"))?;
            print!("{}", torii_linux::firewall::render(&config)?);
        }
        Some("ipv6-block") => print!("{}", torii_linux::ipv6_policy::render_block()),
        _ => return Err(io::Error::other("expected fixed mode ipv4 or ipv6-block").into()),
    }
    Ok(())
}
