//! Fixed WAN DHCP interoperability fixture. Only for a disposable CI namespace.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        io::{self, Write},
        net::Ipv4Addr,
        path::Path,
        thread,
        time::{Duration, Instant},
    };
    use torii_dhcp::{wan_dhcp::Event, wan_linux::WanSocket};

    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2
        || !matches!(
            args[0].as_str(),
            "--disposable-ci-vm" | "--disposable-ci-supervise"
        )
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
    if args[0] == "--disposable-ci-supervise" {
        return supervise(Path::new(&args[1]));
    }
    let assigned = Path::new(&args[1]);
    let mut socket = WanSocket::bind_with_linklayer("eth0", [0x02, 0x54, 0x00, 0x12, 0x34, 0x56])?;
    socket.start(0, [0x12, 0x34, 0x56, 0x78])?;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(25);
    let first = loop {
        // Drive the adapter even when no datagram is received. In particular,
        // initial DISCOVER/REQUEST loss must trigger its bounded backoff.
        let now = start.elapsed().as_secs();
        socket.tick(now, [0x87, 0x65, 0x43, 0x21])?;
        if let Some(Event::Lease(lease)) = socket.receive_once(now)? {
            break lease;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("acquisition timeout").into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    if first.address != Ipv4Addr::new(198, 18, 0, 20)
        || first.server != Ipv4Addr::new(198, 18, 0, 1)
        || first.netmask != Ipv4Addr::new(255, 255, 255, 0)
        || first.router != Some(Ipv4Addr::new(198, 18, 0, 1))
        || first.dns != [Ipv4Addr::new(198, 18, 0, 53)]
    {
        return Err(io::Error::other(format!("unexpected lease {first:?}")).into());
    }
    println!("wan_lab_acquired_preaddress=passed");
    io::stdout().flush()?;
    while !assigned.exists() {
        if Instant::now() >= deadline {
            return Err(io::Error::other("address assignment timeout").into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    socket.tick(first.renew_at, [0x87, 0x65, 0x43, 0x21])?;
    let renewed = loop {
        if let Some(Event::Lease(lease)) = socket.receive_once(first.renew_at)? {
            break lease;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("renewal timeout").into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    if renewed.address != first.address || renewed.server != first.server {
        return Err(io::Error::other("renewal changed client address or server").into());
    }
    println!("wan_lab_client_renewal_ack=passed");
    if socket.tick(renewed.expires_at, [1, 2, 3, 4])? != Some(Event::Expired) {
        return Err(io::Error::other("lease did not expire at simulated deadline").into());
    }
    // Ensure the next phase can bind UDP/68 before reporting completion.
    drop(socket);
    println!("wan_lab_simulated_expiry=passed");
    Ok(())
}

// Fixed lab-only supervisor: no arbitrary executable or arguments accepted.
#[cfg(target_os = "linux")]
fn supervise(stop: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        io::{self, Write},
        path::Path,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let executable = std::env::current_exe()?;
    let binary = executable
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("missing target directory"))?
        .join("torii-wan-dhcp");
    let mut child = Command::new(binary)
        .args(["eth0", "02:54:00:12:34:56", "--link-layer"])
        .stdin(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!("WAN service exited early: {status}")).into());
        }
        if stop.exists() {
            // Dropping the only writer causes EOF, exercising the real shutdown path.
            drop(child.stdin.take());
            let shutdown_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < shutdown_deadline {
                if let Some(status) = child.try_wait()? {
                    if !status.success() {
                        return Err(
                            io::Error::other(format!("WAN service shutdown: {status}")).into()
                        );
                    }
                    println!("wan_lab_foreground_shutdown=passed");
                    io::stdout().flush()?;
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            child.kill()?;
            child.wait()?;
            return Err(io::Error::other("WAN service did not shut down").into());
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::other("WAN lab supervisor timed out").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
}
