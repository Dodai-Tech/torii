# Torii Console prototype

An experimental **read-only native desktop window** using published Fusuma 0.3.1. It reads Torii's actual built-in Apps catalog, shows app names and descriptive ports, and displays a catalog error if loading fails. It has no controller connection, device discovery, install, DNS, or host-management actions. Ports are not published and app presence in the catalog does not mean an app is installed.

From the repository root:

```text
cargo run --locked --manifest-path experiments/torii-console/Cargo.toml
cargo test --locked --manifest-path experiments/torii-console/Cargo.toml
cargo deny --manifest-path experiments/torii-console/Cargo.toml --config experiments/torii-console/deny.toml check
```

This directory is an independent Cargo workspace with its own lockfile. Torii's headless `just check-all`, CI and release build do not test or ship it. The standalone manifest depends on the local Torii library and Rust 1.90. Linux needs the normal Fusuma desktop build dependencies and a graphical display server; package requirements and cross-platform desktop behavior have not been verified here.

Verification in this change: the 3 model and Fusuma widget-tree tests, standalone clippy, and macOS ARM64 Rust 1.90 check passed; the native process stayed running for a four-second smoke test before it was stopped. No screenshot was inspected, so rendering, responsive layout, focus, contrast and accessibility remain unverified. `cargo deny` passes with the local policy and warns on duplicate dependency versions; the prototype-specific policy records the `ttf-parser` unmaintained build-dependency exception (RUSTSEC-2026-0192). Review that exception before release. The main workspace gate does not include this separate workspace.
