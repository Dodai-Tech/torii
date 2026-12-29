//! Explicitly guarded Linux nftables and coordinator experiment, not a router.

use std::io;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    #[cfg(target_os = "linux")]
    if let [flag, mode] = args.as_slice()
        && flag == "--internal-crash-worker"
    {
        return crash::worker(mode).map_err(Into::into);
    }
    if args != ["--disposable-ci-vm"] {
        return Err(io::Error::other("requires --disposable-ci-vm").into());
    }
    let source = include_str!("../../../examples/gateway.toml");
    let initial = torii::parse_config(source).map_err(io::Error::other)?;
    let candidate = torii::parse_config(&source.replace("192.168.10.1", "192.168.20.1"))
        .map_err(io::Error::other)?;
    let mut lab = torii::lab_firewall::LabFirewall::create(true)?;
    lab.apply(&initial)?;
    lab.apply(&candidate)?;
    let proof = lab.verify_atomic_rejection()?;
    if !proof.check_rejected || !proof.apply_rejected || !proof.table_unchanged {
        return Err(io::Error::other(format!("atomic rejection test failed: {proof:?}")).into());
    }
    lab.verify_valid_restoration()?;
    lab.close()?;
    println!("lab_firewall=passed");
    println!("lab_valid_candidate_restoration=passed");

    #[cfg(target_os = "linux")]
    {
        // Each fixture configures gateway-side interfaces and addresses.
        let mut lab = torii::lab_firewall::LabFirewall::create(true)?;
        deadline::run(&mut lab, source)?;
        lab.close()?;
    }
    println!("lab_coordinator_timeout_restoration=passed");
    #[cfg(target_os = "linux")]
    {
        let mut lab = torii::lab_firewall::LabFirewall::create(true)?;
        crash::run(&mut lab)?;
        lab.close()?;
        println!("lab_coordinator_process_recovery=passed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[path = "lab_firewall/crash.rs"]
mod crash;

#[cfg(target_os = "linux")]
mod deadline {
    use super::fixture_check::verify_fixture_table;
    use std::cell::{Cell, RefCell};
    use std::fs::{self, DirBuilder};
    use std::io;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::rc::Rc;
    use torii::Config;
    use torii::coordinator::{Clock, Coordinator, Executor};
    use torii::lab_firewall::{LabFirewall, LabProbes};
    use torii::transaction::Phase;

    const DEADLINE: u64 = 10;

    struct ClockHandle(Rc<Cell<u64>>);
    impl Clock for ClockHandle {
        fn now(&mut self) -> u64 {
            self.0.get()
        }
    }

    struct LabExecutor<'a> {
        lab: &'a mut LabFirewall,
        snapshots: Rc<RefCell<Vec<String>>>,
    }
    impl Executor for LabExecutor<'_> {
        fn apply(&mut self, config: &Config) -> io::Result<()> {
            // This executor is deliberately restricted to the two fixed fixture policies.
            let subnet = match (config.lan_address(), config.lan_prefix()) {
                ("192.168.10.1", 24) => "192.168.10.0/24",
                ("192.168.11.1", 24) => "192.168.11.0/24",
                _ => return Err(io::Error::other("unexpected lab subnet")),
            };
            if config.lan_interface() != "eth1" || config.wan_interface() != "eth0" {
                return Err(io::Error::other("unexpected lab interfaces"));
            }
            self.lab.apply(config)?;
            let snapshot = self.lab.table_snapshot()?;
            verify_fixture_table(&snapshot, subnet)?;
            self.snapshots.borrow_mut().push(snapshot);
            Ok(())
        }
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> io::Result<Self> {
            let path =
                std::env::temp_dir().join(format!("torii-deadline-lab-{}", std::process::id()));
            DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
        fn journal(&self) -> PathBuf {
            self.0.join("journal.toml")
        }
        fn close(self) -> io::Result<()> {
            match fs::remove_file(self.journal()) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            fs::remove_dir(&self.0)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.journal());
            let _ = fs::remove_dir(&self.0);
        }
    }

    fn require(condition: bool, message: &str) -> io::Result<()> {
        if condition {
            Ok(())
        } else {
            Err(io::Error::other(message.to_owned()))
        }
    }

    fn sentinels(probes: &LabProbes, forwarding: bool) -> io::Result<()> {
        probes.gateway()?;
        probes.wan_denied()?;
        probes.forwarding(forwarding)
    }

    pub(super) fn run(lab: &mut LabFirewall, source: &str) -> io::Result<()> {
        let temp = TempDir::new()?;
        let result = lab.with_fixture(|lab, probes| {
            let baseline = torii::parse_config(source).map_err(io::Error::other)?;
            lab.apply(&baseline)?;
            let known_table = lab.table_snapshot()?;
            verify_fixture_table(&known_table, "192.168.10.0/24")?;
            sentinels(probes, true)?;
            println!("lab_deadline_baseline=passed");

            let clock = Rc::new(Cell::new(0));
            let snapshots = Rc::new(RefCell::new(Vec::new()));
            let executor = LabExecutor {
                lab,
                snapshots: Rc::clone(&snapshots),
            };
            let mut coordinator = Coordinator::initialize(
                temp.journal(),
                1,
                source.to_owned(),
                executor,
                ClockHandle(Rc::clone(&clock)),
            )?;
            let candidate = source.replace("192.168.10.1", "192.168.11.1");
            coordinator.begin(1, 2, &candidate, DEADLINE)?;
            require(
                coordinator.phase() == Phase::AwaitingConfirmation,
                "candidate not awaiting confirmation",
            )?;
            require(
                snapshots.borrow().len() == 1 && snapshots.borrow()[0] != known_table,
                "candidate table was not applied",
            )?;
            sentinels(probes, false)?;
            println!("lab_deadline_candidate_disrupted=passed");

            clock.set(DEADLINE - 1);
            coordinator.tick()?;
            require(
                coordinator.phase() == Phase::AwaitingConfirmation && snapshots.borrow().len() == 1,
                "restored before deadline",
            )?;
            sentinels(probes, false)?;
            println!("lab_deadline_before_expiry=passed");

            clock.set(DEADLINE);
            coordinator.tick()?;
            require(
                coordinator.phase() == Phase::Idle,
                "coordinator did not return to idle",
            )?;
            require(
                snapshots.borrow().len() == 2 && snapshots.borrow()[1] == known_table,
                "known-good table was not restored",
            )?;
            sentinels(probes, true)?;
            println!("lab_deadline_expiry_restored=passed");
            Ok(())
        });
        let cleanup = temp.close();
        match (result, cleanup) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
                "lab failed: {error}; journal cleanup failed: {cleanup}"
            ))),
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[path = "lab_firewall/fixture_check.rs"]
mod fixture_check;
