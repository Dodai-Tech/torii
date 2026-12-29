//! Fixed, offline policies for the disposable site-mesh CI fixture.
use std::io;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let source = include_str!("../../../examples/gateway.toml");
    let site_b = mode.starts_with('b');
    let text = if site_b {
        source.replace("192.168.10.1", "192.168.20.1")
    } else {
        source.to_owned()
    };
    let config = torii::parse_config(&text).map_err(io::Error::other)?;
    // Validate the entire fixed proposed set before the fixture can activate it.
    let routes = ["192.168.10.0/24", "192.168.20.0/24"];
    torii::firewall::validate_site_routes(&routes).map_err(io::Error::other)?;
    let rules = match mode.as_str() {
        "a-base" | "b-base" => torii::firewall::render(&config).map_err(io::Error::other)?,
        "a-site" => torii::firewall::render_site_link(&config, "noren0", routes[1])
            .map_err(io::Error::other)?,
        "b-site" => torii::firewall::render_site_link(&config, "noren0", routes[0])
            .map_err(io::Error::other)?,
        "overlap-check" => {
            let remote_overlap = [routes[0], routes[1], "192.168.20.0/25"];
            if torii::firewall::validate_site_routes(&remote_overlap).is_ok() {
                return Err(io::Error::other("remote overlap accepted").into());
            }
            for remote in ["192.168.10.0/24", "192.168.0.0/16", "192.168.10.0/25"] {
                if torii::firewall::render_site_link(&config, "noren0", remote).is_ok() {
                    return Err(io::Error::other("overlap accepted").into());
                }
            }
            return Ok(());
        }
        _ => {
            return Err(io::Error::other(
                "expected a-base, b-base, a-site, b-site or overlap-check",
            )
            .into());
        }
    };
    print!("{rules}");
    Ok(())
}
