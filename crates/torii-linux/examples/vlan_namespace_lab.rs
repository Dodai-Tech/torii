//! Fixed VLAN rules and TCP endpoints for the disposable namespace lab.
use std::io;
use std::net::TcpListener;
use std::time::{Duration, Instant};
use torii_linux::vlan_firewall::{Permission, Protocol, render};
use torii_linux::vlan_plan::{Zone, ZoneKind, plan};

fn serve() -> io::Result<()> {
    let permitted = TcpListener::bind("0.0.0.0:8443")?;
    let denied = TcpListener::bind("0.0.0.0:8444")?;
    permitted.set_nonblocking(true)?;
    denied.set_nonblocking(true)?;
    println!("vlan_lab_ready");
    let end = Instant::now() + Duration::from_secs(120);
    while Instant::now() < end {
        for listener in [&permitted, &denied] {
            match listener.accept() {
                Ok((stream, _)) => drop(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) => return Err(error),
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("serve") => serve()?,
        Some("render") => {
            let zones = [
                Zone {
                    name: "trusted".into(),
                    parent: "eth0".into(),
                    interface: "eth0.10".into(),
                    vid: 10,
                    subnet: "192.168.10.0/24".into(),
                    kind: ZoneKind::Trusted,
                },
                Zone {
                    name: "guest".into(),
                    parent: "eth0".into(),
                    interface: "eth0.20".into(),
                    vid: 20,
                    subnet: "192.168.20.0/24".into(),
                    kind: ZoneKind::Guest,
                },
            ];
            let plan = plan(&["eth0"], &zones, &["198.18.0.0/24"])?;
            let permissions = [Permission {
                source: "trusted",
                destination: "guest",
                protocol: Protocol::Tcp,
                port: 8443,
            }];
            print!("{}", render(&plan, &permissions)?);
        }
        _ => return Err("expected fixed mode: render or serve".into()),
    }
    Ok(())
}
