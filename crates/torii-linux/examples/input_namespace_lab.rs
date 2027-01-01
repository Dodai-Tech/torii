//! Fixed packet endpoints for the disposable INPUT-policy namespace lab.
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};
use torii_linux::input_policy::{InputPolicy, ManagementAccess, render};

fn serve() -> io::Result<()> {
    let tcp = TcpListener::bind("0.0.0.0:8443")?;
    let dhcp_server = UdpSocket::bind("0.0.0.0:67")?;
    let dhcp_client = UdpSocket::bind("0.0.0.0:68")?;
    tcp.set_nonblocking(true)?;
    dhcp_server.set_nonblocking(true)?;
    dhcp_client.set_nonblocking(true)?;
    println!("input_lab_ready");
    let end = Instant::now() + Duration::from_secs(90);
    while Instant::now() < end {
        match tcp.accept() {
            Ok((connection, _)) => drop(connection),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(e),
        }
        for socket in [&dhcp_server, &dhcp_client] {
            let mut buf = [0; 64];
            match socket.recv_from(&mut buf) {
                Ok((n, peer)) if &buf[..n] == b"torii-input-lab" => {
                    socket.send_to(b"torii-input-reply", peer)?;
                }
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e),
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn tcp(destination: &str) -> io::Result<()> {
    let addr: SocketAddr = destination.parse().map_err(io::Error::other)?;
    TcpStream::connect_timeout(&addr, Duration::from_secs(1)).map(drop)
}

fn udp(source: &str, destination: &str) -> io::Result<()> {
    let socket = UdpSocket::bind(source)?;
    socket.set_broadcast(true)?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    socket.send_to(b"torii-input-lab", destination)?;
    let mut buf = [0; 64];
    let (n, _) = socket.recv_from(&mut buf)?;
    if &buf[..n] != b"torii-input-reply" {
        return Err(io::Error::other("unexpected response"));
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mode = std::env::args().nth(1).ok_or("fixed mode required")?;
    match mode.as_str() {
        "render" => {
            let config = torii_linux::parse_config(include_str!("../assets/gateway.toml"))?;
            let management = [ManagementAccess {
                source: "192.168.10.2/32",
                port: 8443,
            }];
            print!(
                "{}",
                render(
                    &config,
                    &InputPolicy {
                        management: &management,
                        lan_dhcp_server: true,
                        wan_dhcp_client: true
                    }
                )?
            );
        }
        "serve" => serve()?,
        "tcp-lan" => tcp("192.168.10.1:8443")?,
        "tcp-other-destination" => tcp("192.168.10.254:8443")?,
        "tcp-wan" => tcp("198.18.0.1:8443")?,
        "udp-lan-broadcast" => udp("0.0.0.0:68", "255.255.255.255:67")?,
        "udp-lan-unicast" => udp("0.0.0.0:68", "192.168.10.1:67")?,
        "udp-wan" => udp("0.0.0.0:67", "198.18.0.1:68")?,
        "udp-lan-wrong-interface" => udp("0.0.0.0:67", "192.168.10.1:68")?,
        "udp-wan-wrong-interface" => udp("0.0.0.0:68", "198.18.0.1:67")?,
        "udp-lan-wrong-port" => udp("0.0.0.0:1068", "192.168.10.1:67")?,
        _ => return Err("unknown fixed mode".into()),
    }
    Ok(())
}
