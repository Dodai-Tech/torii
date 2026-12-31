//! Unprivileged process-level tests of the advisory guard.
#![cfg(unix)]
use std::fs::{self, DirBuilder};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use torii_gateway::exclusion::GatewayLock;

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "torii-lock-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn helper(role: &str, dir: &Temp) -> io::Result<Child> {
    Command::new(std::env::current_exe()?)
        .args(["--exact", "subprocess_lock_helper", "--nocapture"])
        .env("TORII_LOCK_ROLE", role)
        .env("TORII_LOCK_DIR", &dir.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
}

#[test]
fn subprocess_lock_helper() -> io::Result<()> {
    let Ok(role) = std::env::var("TORII_LOCK_ROLE") else {
        return Ok(());
    };
    let path = PathBuf::from(
        std::env::var_os("TORII_LOCK_DIR").ok_or_else(|| io::Error::other("missing directory"))?,
    );
    if role == "sleeper" {
        let mut signal = [0_u8; 1];
        io::stdin().read_exact(&mut signal)?;
        eprintln!("SLEEPER_DONE");
        return Ok(());
    }
    if role == "contender" {
        assert_eq!(
            GatewayLock::acquire(&path, &path.join("journal.toml"))
                .expect_err("guard must exclude another process")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        return Ok(());
    }
    assert_eq!(role, "holder");
    let _guard = GatewayLock::acquire(&path, &path.join("journal.toml"))?;
    // The test executable has exec'd in this child; it must not inherit the lock.
    let _sleeper = Command::new(std::env::current_exe()?)
        .args(["--exact", "subprocess_lock_helper", "--nocapture"])
        .env("TORII_LOCK_ROLE", "sleeper")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    eprintln!("LOCK_READY");
    loop {
        std::thread::park();
    }
}

#[test]
fn second_process_is_excluded_and_sigkill_releases_despite_exec_child() -> io::Result<()> {
    let tmp = Temp::new()?;
    let mut holder = KillOnDrop(helper("holder", &tmp)?);
    let mut sleeper_stdin = holder
        .0
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no stdin"))?;
    let stderr = holder
        .0
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("no stderr"))?;
    let mut lines = BufReader::new(stderr).lines();
    assert_eq!(lines.next().transpose()?.as_deref(), Some("LOCK_READY"));
    // Replacing the journal must not replace the independently held lock inode.
    fs::write(tmp.0.join("replacement"), "journal")?;
    fs::rename(tmp.0.join("replacement"), tmp.0.join("journal.toml"))?;
    let contender = helper("contender", &tmp)?.wait_with_output()?;
    assert!(
        contender.status.success(),
        "{}",
        String::from_utf8_lossy(&contender.stderr)
    );
    holder.0.kill()?; // Unix Child::kill is SIGKILL.
    holder.0.wait()?;
    let acquired = GatewayLock::acquire(&tmp.0, &tmp.0.join("journal.toml"))?;
    sleeper_stdin.write_all(&[1])?;
    assert_eq!(
        lines.next().transpose()?.as_deref(),
        Some("SLEEPER_DONE"),
        "exec child remained alive after holder died"
    );
    drop(acquired);
    assert!(
        tmp.0.join(".torii-gateway.lock").exists(),
        "release must not unlink stable inode"
    );
    Ok(())
}

#[test]
fn rejects_untrusted_directory_symlinks_hardlinks_and_weak_permissions() -> io::Result<()> {
    let tmp = Temp::new()?;
    let lock = tmp.0.join(".torii-gateway.lock");
    assert!(GatewayLock::acquire(&tmp.0, &lock).is_err());
    assert!(GatewayLock::acquire(&tmp.0, &tmp.0.join("nested/journal")).is_err());
    assert!(
        GatewayLock::acquire(
            std::path::Path::new("relative"),
            std::path::Path::new("relative/journal")
        )
        .is_err()
    );
    let other = tmp.0.join("other");
    fs::write(&other, "unchanged")?;
    symlink(&other, &lock)?;
    assert!(GatewayLock::acquire(&tmp.0, &tmp.0.join("journal.toml")).is_err());
    assert_eq!(fs::read_to_string(&other)?, "unchanged");
    fs::remove_file(&lock)?;
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600))?;
    fs::hard_link(&other, &lock)?;
    assert!(GatewayLock::acquire(&tmp.0, &tmp.0.join("journal.toml")).is_err());
    fs::remove_file(&lock)?;
    fs::write(&lock, "")?;
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644))?;
    assert!(GatewayLock::acquire(&tmp.0, &tmp.0.join("journal.toml")).is_err());
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755))?;
    assert!(GatewayLock::acquire(&tmp.0, &tmp.0.join("journal.toml")).is_err());
    fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o700))?;
    let linked = tmp.0.join("directory-link");
    symlink(&tmp.0, &linked)?;
    assert!(GatewayLock::acquire(&linked, &linked.join("journal.toml")).is_err());
    Ok(())
}
