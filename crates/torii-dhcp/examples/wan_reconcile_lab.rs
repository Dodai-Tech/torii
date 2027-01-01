//! Fixed hosted-fixture executor; never use as a general network executor.
#[cfg(target_os = "linux")]
mod linux {
    use std::{
        cell::RefCell,
        io::{self, Read},
        net::Ipv4Addr,
        process::Command,
        rc::Rc,
    };
    use torii_dhcp::wan_reconcile::{Configuration, Executor, Reconciler, Scope};

    const ADDRESS: &str = "198.18.0.20/24";
    const ROUTER: &str = "198.18.0.1";
    const UNRELATED: &str = "203.0.113.5/32";

    fn ip(args: &[&str]) -> io::Result<String> {
        let output = Command::new("ip").args(args).output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "fixed ip command failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        String::from_utf8(output.stdout).map_err(io::Error::other)
    }

    fn state(present: bool) -> io::Result<()> {
        let addresses = ip(&["-4", "-o", "address", "show", "dev", "eth0"])?;
        let unrelated = ip(&["-4", "-o", "address", "show", "dev", "lo"])?;
        let owned_route = ip(&["-4", "route", "show", "table", "all"])?;
        let other_route = ip(&["-4", "route", "show", "table", "101"])?;
        let route_expected = "default via 198.18.0.1 dev eth0";
        let scoped: Vec<_> = owned_route
            .lines()
            .filter(|line| {
                line.split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|pair| pair == ["table", "100"])
            })
            .collect();
        let route_correct = if present {
            scoped.len() == 1 && scoped[0].starts_with(route_expected)
        } else {
            scoped.is_empty()
        };
        if addresses.contains(ADDRESS) != present
            || !route_correct
            || !unrelated.contains(UNRELATED)
            || !other_route.contains("blackhole 203.0.113.0/24")
        {
            return Err(io::Error::other(format!(
                "unexpected fixture state: {addresses:?} {owned_route:?} {unrelated:?} {other_route:?}"
            )));
        }
        Ok(())
    }

    struct FixedExecutor {
        index: u32,
        address_added: bool,
        route_added: bool,
        dns: Rc<RefCell<Vec<Ipv4Addr>>>,
    }
    impl Executor for FixedExecutor {
        fn replace(&mut self, scope: &Scope, desired: Option<&Configuration>) -> io::Result<()> {
            if scope.interface_index != self.index
                || nix::net::if_::if_nametoindex("eth0").map_err(io::Error::other)? != self.index
                || scope.route_table != 100
                || scope.dns_slot != "fixture"
            {
                return Err(io::Error::other("fixture scope changed"));
            }
            // Never delete an unowned route/address, even when constructor requests cleanup.
            if self.route_added {
                ip(&[
                    "-4", "route", "del", "default", "via", ROUTER, "dev", "eth0", "table", "100",
                ])?;
                self.route_added = false;
            }
            if self.address_added {
                ip(&["-4", "address", "del", ADDRESS, "dev", "eth0"])?;
                self.address_added = false;
            }
            self.dns.borrow_mut().clear();
            if let Some(config) = desired {
                if config.address != Ipv4Addr::new(198, 18, 0, 20)
                    || config.prefix != 24
                    || config.router != Some(Ipv4Addr::new(198, 18, 0, 1))
                    || config.dns != [Ipv4Addr::new(198, 18, 0, 53)]
                {
                    return Err(io::Error::other("unexpected fixture lease"));
                }
                state(false)?;
                ip(&[
                    "-4",
                    "address",
                    "add",
                    ADDRESS,
                    "dev",
                    "eth0",
                    "noprefixroute",
                ])?;
                self.address_added = true;
                ip(&[
                    "-4", "route", "add", "default", "via", ROUTER, "dev", "eth0", "table", "100",
                    "onlink",
                ])?;
                self.route_added = true;
                self.dns.borrow_mut().clone_from(&config.dns);
            }
            Ok(())
        }
    }
    pub(super) fn run() -> Result<(), Box<dyn std::error::Error>> {
        if std::env::args().skip(1).collect::<Vec<_>>() != ["--disposable-ci-vm"]
            || std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
            || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
            || std::env::var("GITHUB_EVENT_NAME").as_deref() != Ok("workflow_dispatch")
            || std::fs::read_link("/proc/self/ns/net")? == std::fs::read_link("/proc/1/ns/net")?
        {
            return Err(
                io::Error::other("requires disposable hosted VM and separate namespace").into(),
            );
        }
        let mut input = String::new();
        io::stdin().take(4097).read_to_string(&mut input)?;
        if input.len() > 4096 {
            return Err(io::Error::other("fixture input too large").into());
        }
        let lines: Vec<_> = input.lines().collect();
        if lines.len() != 3
            || lines[0] != "withdraw reason=startup"
            || !lines[1].starts_with("lease ")
            || lines[2] != "withdraw reason=shutdown"
        {
            return Err(io::Error::other("missing actual supervisor records").into());
        }
        let expires: u64 = lines[1]
            .split(' ')
            .find_map(|v| v.strip_prefix("expires_in="))
            .ok_or_else(|| io::Error::other("expiry absent"))?
            .parse()?;
        if !(10..=120).contains(&expires) {
            return Err(io::Error::other("unexpected fixture expiry").into());
        }
        state(false)?;
        let index = nix::net::if_::if_nametoindex("eth0").map_err(io::Error::other)?;
        let dns = Rc::new(RefCell::new(Vec::new()));
        let executor = FixedExecutor {
            index,
            address_added: false,
            route_added: false,
            dns: dns.clone(),
        };
        let mut reconciler = Reconciler::new(
            executor,
            Scope {
                interface_index: index,
                route_table: 100,
                dns_slot: "fixture".into(),
            },
            vec![],
            0,
            1,
            2,
            200,
        )?;
        reconciler.record(0, true, lines[0])?;
        reconciler.record(1, true, lines[1])?;
        state(true)?;
        if *dns.borrow() != [Ipv4Addr::new(198, 18, 0, 53)] {
            return Err(io::Error::other("DNS slot mismatch").into());
        }
        println!("wan_reconcile_apply=passed");
        for now in 2..expires {
            reconciler.tick(now, true)?;
        }
        if reconciler.tick(expires, true).is_ok() {
            return Err(io::Error::other("expiry not fenced").into());
        }
        state(false)?;
        if !dns.borrow().is_empty() {
            return Err(io::Error::other("DNS slot not cleared").into());
        }
        println!("wan_reconcile_expiry=passed");
        reconciler.record(expires + 1, true, lines[0])?;
        reconciler.record(expires + 2, true, lines[1])?;
        state(true)?;
        reconciler.record(expires + 3, true, lines[2])?;
        state(false)?;
        if !dns.borrow().is_empty() {
            return Err(io::Error::other("DNS slot not cleared on withdrawal").into());
        }
        println!("wan_reconcile_eof_withdrawal=passed");
        Ok(())
    }
}
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::run()
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
}
