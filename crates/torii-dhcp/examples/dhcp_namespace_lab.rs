//! Fixed hosted-only DHCP namespace fixture; not a production server.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{self, Write};
    use std::net::Ipv4Addr;
    use std::time::Instant;
    use torii_dhcp::dhcp::Pool;
    use torii_dhcp::dhcp_session::{Sessions, Settings};
    use torii_dhcp::dhcp_wire::NetworkOptions;
    use torii_dhcp::linux_transport::{LinuxTransport, Outcome};

    if std::env::args().skip(1).collect::<Vec<_>>() != ["--disposable-ci-vm"]
        || std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
        || std::env::var("GITHUB_EVENT_NAME").as_deref() != Ok("workflow_dispatch")
        || std::fs::read_link("/proc/self/ns/net")? == std::fs::read_link("/proc/1/ns/net")?
    {
        return Err(io::Error::other(
            "requires disposable hosted VM and separate network namespace",
        )
        .into());
    }
    let source = include_str!("../../torii-config/assets/gateway.toml");
    let config = torii_config::parse_config(source).map_err(io::Error::other)?;
    let pool = Pool::from_gateway(
        &config,
        Ipv4Addr::new(192, 168, 10, 20),
        Ipv4Addr::new(192, 168, 10, 30),
    )?;
    let settings = Settings {
        server: Ipv4Addr::new(192, 168, 10, 1),
        capacity: 11,
        offer_seconds: 30,
        lease_seconds: 600,
    };
    let options = NetworkOptions::from_gateway(&config, &[Ipv4Addr::new(192, 168, 10, 53)])?;
    let sessions = Sessions::with_network(pool, settings, options)?;
    let mut server = LinuxTransport::bind(&config, sessions)?;
    println!("dhcp_lab_ready");
    io::stdout().flush()?;
    let start = Instant::now();
    loop {
        if server.receive_once(start.elapsed().as_secs())? == Outcome::Replied {
            println!("dhcp_lab_reply");
            io::stdout().flush()?;
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
}
