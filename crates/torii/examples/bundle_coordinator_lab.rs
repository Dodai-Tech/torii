//! Fixed, file-brokered coordinator for the disposable bundle lab. No networking.
use std::cell::Cell;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};
use torii::coordinator::{Clock, Coordinator, Executor};
use torii::transaction::Phase;

const BASELINE: &str = include_str!("../../../examples/gateway.toml");
const WAIT: Duration = Duration::from_secs(30);

fn marker(dir: &Path, name: &str) -> io::Result<()> {
    use std::io::Write;
    let target = dir.join(name);
    if target.exists() {
        return Err(io::Error::other("marker already exists"));
    }
    let temporary = dir.join(format!("{name}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(b"ok\n")?;
    drop(file);
    std::fs::rename(temporary, target)
}
fn await_marker(dir: &Path, name: &str) -> io::Result<()> {
    let start = Instant::now();
    while start.elapsed() < WAIT {
        match std::fs::read(dir.join(name)) {
            Ok(value) if value == b"ok\n" => return Ok(()),
            Ok(_) => return Err(io::Error::other("unexpected broker reply")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "broker timed out"))
}
struct FixtureClock(Rc<Cell<u64>>);
impl Clock for FixtureClock {
    fn now(&mut self) -> u64 {
        self.0.get()
    }
}
struct Broker {
    dir: PathBuf,
    baseline: String,
    candidate: String,
}
impl Executor for Broker {
    fn apply(&mut self, config: &torii::Config) -> io::Result<()> {
        let rendered = torii::firewall::render(config).map_err(io::Error::other)?;
        let (request, ack) = if rendered == self.candidate {
            ("candidate-request", "candidate-ack")
        } else if rendered == self.baseline {
            ("baseline-request", "baseline-ack")
        } else {
            return Err(io::Error::other("unexpected fixture config"));
        };
        marker(&self.dir, request)?;
        await_marker(&self.dir, ack)
    }
}
fn run(dir: &Path) -> io::Result<()> {
    let baseline = torii::parse_config(BASELINE).map_err(io::Error::other)?;
    let candidate_text = BASELINE.replace("192.168.10.1", "192.168.11.1");
    let candidate = torii::parse_config(&candidate_text).map_err(io::Error::other)?;
    let clock = Rc::new(Cell::new(0));
    let executor = Broker {
        dir: dir.to_owned(),
        baseline: torii::firewall::render(&baseline).map_err(io::Error::other)?,
        candidate: torii::firewall::render(&candidate).map_err(io::Error::other)?,
    };
    if executor.baseline == executor.candidate {
        return Err(io::Error::other("fixture policies identical"));
    }
    let mut coordinator = Coordinator::initialize(
        dir.join("coordinator-journal"),
        1,
        BASELINE.to_owned(),
        executor,
        FixtureClock(clock.clone()),
    )?;
    coordinator.begin(1, 2, &candidate_text, 10)?;
    if coordinator.phase() != Phase::AwaitingConfirmation {
        return Err(io::Error::other("candidate not awaiting confirmation"));
    }
    marker(dir, "candidate-ready")?;
    await_marker(dir, "expire")?;
    clock.set(10);
    coordinator.tick()?;
    if coordinator.phase() != Phase::Idle {
        return Err(io::Error::other("baseline not restored"));
    }
    marker(dir, "complete")
}
fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let dir = args
        .next()
        .ok_or_else(|| io::Error::other("fixture directory required"))?;
    if args.next().is_some() {
        return Err(io::Error::other("unexpected argument"));
    }
    run(Path::new(&dir))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simulated_deadline_requires_both_broker_acknowledgements() -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("torii-bundle-coordinator-{}", std::process::id()));
        std::fs::create_dir(&dir)?;
        let worker_dir = dir.clone();
        let worker = std::thread::spawn(move || run(&worker_dir));
        await_marker(&dir, "candidate-request")?;
        assert!(dir.join("coordinator-journal").is_file());
        assert!(!dir.join("candidate-ready").exists());
        marker(&dir, "candidate-ack")?;
        await_marker(&dir, "candidate-ready")?;
        marker(&dir, "expire")?;
        await_marker(&dir, "baseline-request")?;
        assert!(!dir.join("complete").exists());
        marker(&dir, "baseline-ack")?;
        worker
            .join()
            .map_err(|_| io::Error::other("worker panicked"))??;
        await_marker(&dir, "complete")?;
        std::fs::remove_dir_all(dir)
    }
}
