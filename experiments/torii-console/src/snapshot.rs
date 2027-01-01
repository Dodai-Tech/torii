//! Explicit, trusted local snapshot; read once before the GUI event loop.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message;
use torii::status::v1::GatewayStatus;

const MAX_STATUS: u64 = 65_536;

#[derive(Debug)]
pub(crate) struct Source {
    path: PathBuf,
    max_age: Duration,
}

impl Source {
    fn new(path: PathBuf, seconds: u64) -> io::Result<Self> {
        if !path.is_absolute() || !(1..=86_400).contains(&seconds) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute path and max age 1..=86400 seconds required",
            ));
        }
        Ok(Self {
            path,
            max_age: Duration::from_secs(seconds),
        })
    }

    pub(crate) fn read(&self, now: SystemTime) -> Result<GatewayStatus, Failure> {
        read_at(&self.path, self.max_age, now)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Missing,
    Stale,
    Invalid,
    Unavailable,
}

fn read_at(path: &Path, max_age: Duration, now: SystemTime) -> Result<GatewayStatus, Failure> {
    fn io_error(error: io::Error) -> Failure {
        if error.kind() == io::ErrorKind::NotFound {
            Failure::Missing
        } else {
            Failure::Unavailable
        }
    }
    // These checks do not make a hostile directory safe: require trusted producers.
    if !std::fs::metadata(path).map_err(io_error)?.is_file() {
        return Err(Failure::Invalid);
    }
    let file = std::fs::File::open(path).map_err(io_error)?;
    let before = file.metadata().map_err(io_error)?;
    if !before.is_file() || before.len() > MAX_STATUS {
        return Err(Failure::Invalid);
    }
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_STATUS + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    let after = file.metadata().map_err(io_error)?;
    if bytes.len() as u64 > MAX_STATUS
        || before.len() != after.len()
        || before.modified().map_err(io_error)? != after.modified().map_err(io_error)?
    {
        return Err(Failure::Invalid);
    }
    let status = GatewayStatus::decode(bytes.as_slice()).map_err(|_| Failure::Invalid)?;
    let observed = status.observed_at_unix_ms.ok_or(Failure::Invalid)?;
    let time = UNIX_EPOCH
        .checked_add(Duration::from_millis(observed))
        .ok_or(Failure::Invalid)?;
    let age = now.duration_since(time).map_err(|_| Failure::Invalid)?;
    if age > max_age {
        return Err(Failure::Stale);
    }
    Ok(status)
}

pub(crate) fn parse(args: &[std::ffi::OsString]) -> io::Result<Option<Source>> {
    match args {
        [] => Ok(None),
        [flag, path, age_flag, age] if flag == "--snapshot" && age_flag == "--max-age-secs" => {
            let seconds = age
                .to_str()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid max age"))?;
            Source::new(PathBuf::from(path), seconds).map(Some)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: torii-console-prototype [--snapshot ABSOLUTE_PATH --max-age-secs 1..86400]",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "torii-console-snapshot-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
    #[test]
    fn local_file_is_bounded_and_fresh_only_at_load() -> Result<(), Box<dyn std::error::Error>> {
        let path = path();
        let src = Source::new(path.clone(), 10)?;
        let now = UNIX_EPOCH + Duration::from_secs(100);
        assert_eq!(src.read(now), Err(Failure::Missing));
        let mut status = GatewayStatus {
            observed_at_unix_ms: Some(90_000),
            gateway_id: "fixture".into(),
            ..Default::default()
        };
        std::fs::write(&path, status.encode_to_vec())?;
        assert_eq!(src.read(now).expect("valid fixture").gateway_id, "fixture");
        assert_eq!(
            src.read(now + Duration::from_millis(1)),
            Err(Failure::Stale)
        );
        status.observed_at_unix_ms = Some(100_001);
        std::fs::write(&path, status.encode_to_vec())?;
        assert_eq!(src.read(now), Err(Failure::Invalid));
        status.observed_at_unix_ms = None;
        std::fs::write(&path, status.encode_to_vec())?;
        assert_eq!(src.read(now), Err(Failure::Invalid));
        std::fs::write(&path, [0xff])?;
        assert_eq!(src.read(now), Err(Failure::Invalid));
        std::fs::write(&path, vec![0; MAX_STATUS as usize + 1])?;
        assert_eq!(src.read(now), Err(Failure::Invalid));
        std::fs::remove_file(path)?;
        Ok(())
    }
    #[test]
    fn argument_limits_and_epoch_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let path = path();
        assert!(Source::new(PathBuf::from("relative"), 1).is_err());
        assert!(Source::new(path.clone(), 0).is_err());
        assert!(Source::new(path.clone(), 86_401).is_err());
        assert!(parse(&[])?.is_none());
        assert!(parse(&["--snapshot".into()]).is_err());
        let status = GatewayStatus {
            observed_at_unix_ms: Some(0),
            ..Default::default()
        };
        std::fs::write(&path, status.encode_to_vec())?;
        assert_eq!(
            Source::new(path.clone(), 1)?.read(UNIX_EPOCH - Duration::from_secs(1)),
            Err(Failure::Invalid)
        );
        std::fs::remove_file(path)?;
        Ok(())
    }
}
