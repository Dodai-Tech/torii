# Gateway checkpoint dependency decision

**Status (2027-01-01): blocked; no dependency or MSRV change.** Torii's gateway
checkpoint is intended to use upstream SQLx and local SQLite, independently of
any controller. The existing journal does not provide durable confirmation; no
SQLx checkpoint is integrated into the gateway. A separate experimental worktree
is uncommitted and must not be treated as a completed or production-ready store.

## Published-version evidence

The following comes from crates.io version/dependency metadata and the upstream
RustSec advisory, checked on 2027-01-01. It is an assessment of the published
versions listed here, not a guarantee about unpublished branches or future
releases.

| Published component | Requirement / declared Rust version | Consequence |
| --- | --- | --- |
| [`sqlx` 0.8.6](https://crates.io/api/v1/crates/sqlx/0.8.6) | Its `sqlite` feature enables `sqlx-sqlite/bundled`; no `rust_version` is declared in the metadata. | A previously tested SQLx 0.8.6 checkpoint resolves the bundled SQLite dependency below; absence of a declared MSRV is not evidence that every dependency resolution builds on Rust 1.90. |
| [`sqlx-sqlite` 0.8.6 dependencies](https://crates.io/api/v1/crates/sqlx-sqlite/0.8.6/dependencies) | `libsqlite3-sys ^0.30.1` | Cargo's caret range permits `>=0.30.1, <0.31.0`; it cannot select a patched `0.39.x` or `0.40.x` version. |
| [`sqlx-sqlite` 0.9.0-alpha.1 dependencies](https://crates.io/api/v1/crates/sqlx-sqlite/0.9.0-alpha.1/dependencies) | `libsqlite3-sys >=0.30.0, <0.36.0` | Its published range also excludes the patched versions. Its SQLx metadata declares Rust 1.86, but that does not make its bundled SQLite safe under this advisory. |
| [`sqlx-sqlite` 0.9.0 dependencies](https://crates.io/api/v1/crates/sqlx-sqlite/0.9.0/dependencies) | `libsqlite3-sys >=0.30.1, <0.38.0` | This published range excludes the patched versions. |
| [`sqlx-sqlite` 0.9.1 dependencies](https://crates.io/api/v1/crates/sqlx-sqlite/0.9.1/dependencies) | `libsqlite3-sys >=0.30.1, <0.41.0` | The range permits patched `0.39.0`, `0.39.1` and `0.40.0`, but does not force Cargo to choose one. [`sqlx` 0.9.1](https://crates.io/api/v1/crates/sqlx/0.9.1) and `sqlx-sqlite` 0.9.1 both declare Rust 1.94.0, above Torii's 1.90 MSRV. The 0.9.1 combination has not been built or audited for Torii. |
| [`libsqlite3-sys` versions](https://crates.io/api/v1/crates/libsqlite3-sys) | 0.39.0 and 0.39.1 declare Rust 1.88.0; 0.40.0 also declares 1.88.0. | The SQLite binding's declared MSRV is not itself the blocker; SQLx 0.8.6 excludes it and SQLx 0.9.1 requires a newer compiler. Metadata alone does not establish a working build. |

[RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html)
identifies the affected bundled SQLite range in `libsqlite3-sys` as 0.6.0
through 0.38.2 and marks versions `>=0.39.0` patched. The advisory describes
local information disclosure when a process opens a database and a crafted
sibling WAL with incompatible page size. A private gateway database directory
reduces exposure but does not make an affected dependency pass Torii's advisory
gate. The advisory's SQLCipher caveat must also be reviewed separately if that
feature is ever considered.

## Decision and next steps

Continue to preserve the experimental worktree without integrating it. Do not
suppress the advisory, substitute a system SQLite silently, downgrade to an
affected release, or change the project's Rust 1.90 minimum as a side effect.
There is no established compliant *published SQLx + bundled SQLite* combination
for this workspace under the current constraints. This assessment did not test
a hypothetical patched fork or unreleased SQLx branch.

Revisit only with one of these explicit decisions:

1. An upstream SQLx release compatible with Rust 1.90 accepts a patched bundled
   `libsqlite3-sys`; pin the resolved versions and verify the actual feature graph.
2. Separately approve and review a maintained patch, including provenance,
   ongoing security maintenance, license, feature compatibility, and the same
   dependency and platform gates. A version-range edit alone is not proof of API
   or behavioral compatibility.
3. Explicitly approve an MSRV increase as a separate project decision, then test
   SQLx 0.9.1 or a newer release with an explicitly resolved patched binding;
   its broad range can otherwise select an affected version. Update all compiler,
   release-target and lockfile policies together.

For any proposed resolution, require a clean isolated Rust 1.90 locked build
(or the separately approved new MSRV), `cargo deny check` without suppression,
root/fuzz/Console lockfile checks, and supported Linux x86-64/ARM64 build and
runtime checks. Review database migration, crash consistency, private local
storage, process-death behavior and restore/confirmation semantics before wiring
the checkpoint to the coordinator. A successful dependency build alone does not
establish durable confirmation, an independent watchdog, or recovery after a
whole service or host failure.
