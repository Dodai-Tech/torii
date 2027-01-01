//! Fixed hosted-only DHCP namespace fixture; not a production server.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io;

    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let mode = args.first().map(String::as_str);
    if !(matches!(mode, Some("--disposable-ci-client")) && args.len() == 1
        || matches!(mode, Some("--disposable-ci-supervise")) && args.len() == 4)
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
    if mode == Some("--disposable-ci-client") {
        broadcast_rebind()
    } else {
        supervise(&args[1], &args[2], &args[3])
    }
}

// The supervisor starts only the sibling torii-lan-dhcp executable, holds its
// stdin open, and requests graceful shutdown when the fixed fixture signals it.
// A deadline and kill/reap fallback keep failure handling bounded.
#[cfg(target_os = "linux")]
fn supervise(config: &str, stop: &str, fence: &str) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{self, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let executable = std::env::current_exe()?;
    let bin = executable
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("missing target directory"))?
        .join("torii-lan-dhcp");
    let mut child = Command::new(&bin)
        .args(["--fresh-fenced", fence, "--i-verified-unused-pool", config])
        .stdin(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!("DHCP service exited early: {status}")).into());
        }
        if Path::new(stop).exists() {
            let mut input = child
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("stdin unavailable"))?;
            input.write_all(b"s")?;
            drop(input);
            let shutdown_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < shutdown_deadline {
                if let Some(status) = child.try_wait()? {
                    if !status.success() {
                        return Err(
                            io::Error::other(format!("DHCP service shutdown: {status}")).into()
                        );
                    }
                    let dirty = std::fs::read(Path::new(fence).join("dirty.log"))?;
                    if dirty.len() < b"TORII-DHCP-DIRTY\x01\n".len() + 16 {
                        return Err(
                            io::Error::other("fence lacks synced OFFER and ACK markers").into()
                        );
                    }
                    let retry = Command::new(&bin)
                        .args(["--fresh-fenced", fence, "--i-verified-unused-pool", config])
                        .stdin(Stdio::null())
                        .output()?;
                    if retry.status.success()
                        || !String::from_utf8_lossy(&retry.stderr).contains("exists")
                    {
                        return Err(io::Error::other("fenced restart was not refused").into());
                    }
                    println!("dhcp_lab_fenced_restart_refused=passed");
                    println!("dhcp_lab_foreground_shutdown=passed");
                    io::stdout().flush()?;
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            child.kill()?;
            child.wait()?;
            return Err(io::Error::other("DHCP service did not shut down").into());
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::other("DHCP lab supervisor timed out").into());
        }
        std::thread::sleep(Duration::from_millis(20));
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
