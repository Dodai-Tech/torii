# Console CI gate (Linux desktop)

The Console is a **separate workspace** (`experiments/torii-console`), so the root
quality gate, the MSRV job and the root `cargo deny` never compile it. That keeps
every headless build free of a GUI toolkit, and leaves the Console without a gate
of its own. `.github/workflows/console-linux.yml` is that gate.

## When it runs

Push to `main`, `master` or `develop`, a pull request, or a manual dispatch, on
its own hosted `ubuntu-24.04` runner with `contents: read`. Push and pull-request
runs are filtered to paths that can change the Console: `experiments/torii-console/**`,
`crates/**` (the Console uses the `torii` facade and its embedded catalog), the
gate script and the scripts it calls, and the workflow itself. A change outside
those paths does not run it and reports nothing.

It is GitHub-only: it compiles a desktop GUI with system libraries, so it does
not run on the owner's Gitea runners. `scripts/tests/test_workflows.nu` asserts
that the workflow exists on GitHub, does **not** exist under `.gitea`, and is
therefore in that parity test's exemption list.

## What it runs

The workflow installs Rust `1.90` — the `rust-version` the Console manifest
declares, checked against the manifest by a conformance test — with `rustfmt`
and `clippy`, caches only the Console's own `target/` directory, installs the
system packages (`nu scripts/ci/apt.nu`, empty today), and then runs one entry
point:

```
nu scripts/ci/console_linux.nu
```

which fails on the first problem and prints `console_linux=passed` at the end:

1. `cargo fmt --manifest-path experiments/torii-console/Cargo.toml --all -- --check`
2. `cargo clippy --locked --manifest-path experiments/torii-console/Cargo.toml --all-targets -- -D warnings`
3. `cargo test --locked --manifest-path experiments/torii-console/Cargo.toml`
4. `cargo deny --manifest-path experiments/torii-console/Cargo.toml --config experiments/torii-console/deny.toml check`
   (advisories, licences, bans, sources). Hosted CI installs `cargo-deny` with
   stable Rust because the tool itself requires a newer compiler than the Console.
   The Console build and tests still use Rust 1.90.

The gate emits `console_snapshot_fixture=passed` only if the locked suite
reports successful execution of the startup argument parser, bounded local file
reader, and historical provenance widget-tree tests. These are separate fixture
checks, not an end-to-end desktop launch or visual inspection.

Run it locally with `nu scripts/ci/console_linux.nu` (add `--skip-deny` if
`cargo-deny` is not installed). `just test-console` runs only step 3. A local run
uses whichever toolchain is the default; the hosted job is what pins 1.90.

## The one dependency exception

`experiments/torii-console/deny.toml` ignores `RUSTSEC-2026-0192` for the
unmaintained, build-only `ttf-parser` reached through Fusuma's font and atlas
dependencies. A conformance test asserts that the ignore list holds exactly that
one advisory and that wildcard requirements stay denied. Do not widen it, do not
copy it into another package, and treat it as a release blocker for the Console
itself: [the font qualification](console-font-qualification.md) found no Fusuma
0.3.1 or 0.4.0 feature set that removes the dependency, and
[the web probe](console-web-probe.md) shows a browser host failing the same
check. Any future Console release needs that reviewed or removed.

## What passing does not mean

This is a compile, test and dependency-policy gate for the native desktop host.
It does not open a window, so it says nothing about layout, rendering, focus,
keyboard or pointer behaviour, narrow or wide layouts, or assistive technology —
the Console's widget-tree tests are not a render. It does not read a snapshot,
so it covers neither the local reader's trusted-file assumptions nor a controller
connection. It builds no wasm and serves no browser assets. It does not package,
sign or release the Console, and the hosted runner is not a router or a Pi.

**Evidence:** the local run of `nu scripts/ci/console_linux.nu` passed on macOS
with the default toolchain; the four conformance tests were mutation-checked
(altered toolchain, dropped `--config`, removed parity exemption, removed the
package-install step — each one failed the intended test). The hosted Linux job
itself had not been dispatched when this gate was added, so its first green run
is still owed; until then the Linux desktop compile and the 1.90 Clippy result are
unverified.
