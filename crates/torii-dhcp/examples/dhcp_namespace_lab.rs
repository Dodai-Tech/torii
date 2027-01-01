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

    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if !(args == ["--disposable-ci-vm"] || args == ["--disposable-ci-client"])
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
    if args == ["--disposable-ci-client"] {
        return broadcast_rebind();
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

// A fixed synthetic client reuses the MAC-only lease obtained by udhcpc -C.
// This executes only in the same disposable hosted network fixture as the server.
#[cfg(target_os = "linux")]
fn broadcast_rebind() -> Result<(), Box<dyn std::error::Error>> {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::time::Duration;

    let address = Ipv4Addr::new(192, 168, 10, 20);
    let text = std::fs::read_to_string("/sys/class/net/eth0/address")?;
    let mac: Vec<u8> = text
        .trim()
        .split(':')
        .map(|part| u8::from_str_radix(part, 16))
        .collect::<Result<_, _>>()?;
    if mac.len() != 6 {
        return Err(io::Error::other("unexpected MAC").into());
    }
    let socket = UdpSocket::bind(SocketAddrV4::new(address, 68))?;
    socket.set_broadcast(true)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut packet = vec![0; 240];
    packet[..4].copy_from_slice(&[1, 1, 6, 0]);
    packet[4..8].copy_from_slice(&[0x54, 0x4f, 0x52, 0x49]);
    packet[12..16].copy_from_slice(&address.octets());
    packet[28..34].copy_from_slice(&mac);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(&[53, 1, 3, 255]);
    socket.send_to(&packet, SocketAddrV4::new(Ipv4Addr::BROADCAST, 67))?;
    let mut reply = [0; 1501];
    let (len, peer) = socket.recv_from(&mut reply)?;
    if peer != SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 1), 67).into()
        || len < 244
        || reply[0] != 2
        || reply[4..8] != packet[4..8]
        || reply[12..16] != address.octets()
        || reply[16..20] != address.octets()
        || reply[240..243] != [53, 1, 5]
    {
        return Err(io::Error::other("invalid rebinding ACK").into());
    }
    println!("dhcp_lab_synthetic_broadcast_rebind=passed");
    Ok(())
}
