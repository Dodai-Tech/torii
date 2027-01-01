//! Fixed offline observer for the disposable policy-bundle fixture. Never invokes nft.
#[cfg(unix)]
mod unix {
    use std::fs::{self, File};
    use std::io::{self, Read};
    use std::os::unix::fs::DirBuilderExt;
    use std::path::Path;
    use torii_gateway::recovery::Journal;
    use torii_gateway::uncertain::{
        Attempt, Classification, OwnedPolicy, Quiescence, UncertainSubmission,
        persistence::AttemptFile,
    };
    use torii_linux::policy_evidence::{self, Binding, Snapshot, Table};

    const CONFIG: &str = include_str!("../../../examples/gateway.toml");
    const BINDING: Binding = Binding {
        baseline_revision: 10,
        candidate_revision: 11,
        epoch: 9,
        sequence: 3,
    };
    const ATTEMPT: Attempt = Attempt {
        epoch: BINDING.epoch,
        sequence: BINDING.sequence,
    };
    const LIMIT: u64 = 256 * 1024;

    fn journal() -> io::Result<Journal> {
        Journal::prepare(
            BINDING.baseline_revision,
            BINDING.candidate_revision,
            CONFIG.into(),
        )
    }

    fn listings(dir: &Path, prefix: &str) -> io::Result<[String; 3]> {
        let mut result = [String::new(), String::new(), String::new()];
        for (index, suffix) in ["gateway", "input", "ipv6"].into_iter().enumerate() {
            let mut reader = File::open(dir.join(format!("{prefix}-{suffix}")))?.take(LIMIT + 1);
            reader.read_to_string(&mut result[index])?;
            if result[index].len() as u64 > LIMIT {
                return Err(io::Error::other("fixture listing too large"));
            }
        }
        Ok(result)
    }

    fn tables(listings: &[String; 3]) -> [Table<'_>; 3] {
        [
            Table {
                family: "ip",
                name: "torii_gateway",
                listing: &listings[0],
            },
            Table {
                family: "ip",
                name: "torii_input",
                listing: &listings[1],
            },
            Table {
                family: "ip6",
                name: "torii_ipv6_block",
                listing: &listings[2],
            },
        ]
    }

    fn create(dir: &Path) -> io::Result<()> {
        let baseline = listings(dir, "baseline")?;
        let candidate = listings(dir, "candidate-expected")?;
        let baseline_tables = tables(&baseline);
        let candidate_tables = tables(&candidate);
        let bound = policy_evidence::bind(
            BINDING,
            Snapshot {
                binding: BINDING,
                revision: BINDING.baseline_revision,
                tables: &baseline_tables,
            },
            Snapshot {
                binding: BINDING,
                revision: BINDING.candidate_revision,
                tables: &candidate_tables,
            },
        )
        .map_err(io::Error::other)?;
        let record = UncertainSubmission::new(
            &journal()?,
            ATTEMPT,
            OwnedPolicy::new(
                bound
                    .baseline(BINDING)
                    .ok_or_else(|| io::Error::other("baseline binding"))?
                    .to_vec(),
            )?,
            OwnedPolicy::new(
                bound
                    .candidate(BINDING)
                    .ok_or_else(|| io::Error::other("candidate binding"))?
                    .to_vec(),
            )?,
        )?;
        let store = dir.join("attempt-evidence");
        fs::DirBuilder::new().mode(0o700).create(&store)?;
        drop(AttemptFile::create(&store, record)?);
        Ok(())
    }

    fn observe(dir: &Path, expected: Classification) -> io::Result<()> {
        let observed = listings(dir, "observed")?;
        let encoded = policy_evidence::encode(&tables(&observed)).map_err(io::Error::other)?;
        let observation = OwnedPolicy::new(encoded)?;
        let store = AttemptFile::reopen(&dir.join("attempt-evidence"))?;
        let journal = journal()?;
        let classify = |quiescence| {
            store
                .evidence()
                .classify(Some(&journal), ATTEMPT, quiescence, Some(&observation))
        };
        if classify(Quiescence::Unknown) != Classification::Quarantine {
            return Err(io::Error::other("unknown quiescence was not quarantined"));
        }
        // This assertion is supplied by the fixed parent only after its nft child
        // has exited and been reaped. The observer cannot establish quiescence.
        if classify(Quiescence::Established) != expected {
            return Err(io::Error::other("unexpected observed policy"));
        }
        Ok(())
    }

    pub(super) fn main() -> io::Result<()> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let [mode, dir] = args.as_slice() else {
            return Err(io::Error::other("expected mode and fixture directory"));
        };
        let dir = Path::new(dir);
        match mode.to_str() {
            Some("create") => create(dir),
            Some("baseline") => observe(dir, Classification::BaselineObserved),
            Some("candidate") => observe(dir, Classification::CandidateObserved),
            _ => Err(io::Error::other("invalid fixed fixture mode")),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        struct Temp(std::path::PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        #[test]
        fn persisted_exact_observations_and_unexpected_listing() -> io::Result<()> {
            let dir = std::env::temp_dir().join(format!(
                "torii-real-attempt-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let _guard = Temp(dir.clone());
            for (suffix, family, name) in [
                ("gateway", "ip", "torii_gateway"),
                ("input", "ip", "torii_input"),
                ("ipv6", "ip6", "torii_ipv6_block"),
            ] {
                for (prefix, kind) in [
                    ("baseline", "baseline"),
                    ("candidate-expected", "candidate"),
                    ("observed", "baseline"),
                ] {
                    fs::write(
                        dir.join(format!("{prefix}-{suffix}")),
                        format!("table {family} {name} {{ {kind} }}\n"),
                    )?;
                }
            }
            create(&dir)?;
            observe(&dir, Classification::BaselineObserved)?;
            for suffix in ["gateway", "input", "ipv6"] {
                fs::copy(
                    dir.join(format!("candidate-expected-{suffix}")),
                    dir.join(format!("observed-{suffix}")),
                )?;
            }
            observe(&dir, Classification::CandidateObserved)?;
            assert!(observe(&dir, Classification::BaselineObserved).is_err());
            fs::remove_file(dir.join("observed-ipv6"))?;
            assert!(observe(&dir, Classification::CandidateObserved).is_err());
            assert!(create(&dir).is_err());
            Ok(())
        }
    }
}

#[cfg(unix)]
fn main() -> std::io::Result<()> {
    unix::main()
}
#[cfg(not(unix))]
fn main() {
    eprintln!("Unix only");
}
