# Torii Console prototype

An experimental **read-only native desktop window**, built entirely with published Fusuma 0.3.1 and its desktop host. It remains a separate Cargo workspace: the headless gateway does not depend on Fusuma.

The Gateway status page starts at **missing**, with no gateway connection. Its selectable observation, missing, stale and error examples are all **simulated**. The observation example uses Torii's generated `GatewayStatus` message type; no real Protobuf file is read or decoded and no controller connection is made. The page shows an inventory example, not applied policy, reachability, installed apps or router health. The actual catalog page uses Torii's embedded Apps catalog; catalog presence does not mean installation or port exposure. No install, DNS, provisioning, or host-management actions exist.

From the repository root:

```text
cargo run --locked --manifest-path experiments/torii-console/Cargo.toml
cargo test --locked --manifest-path experiments/torii-console/Cargo.toml
cargo deny --manifest-path experiments/torii-console/Cargo.toml --config experiments/torii-console/deny.toml check
```

This directory has its own lockfile. Torii's headless `just check-all`, CI and release build do not test or ship it. The standalone manifest depends on the local Torii library and Rust 1.90. Linux needs the normal Fusuma desktop build dependencies and a graphical display server; package requirements and cross-platform desktop behavior have not been verified here.

A real source needs a separately reviewed bounded decoder, freshness and provenance checks, a nonblocking refresh boundary, and secure access to the snapshot or mTLS endpoint. Neither fixture labels nor the interface-name escaping here establish those properties. The native process stayed running in a brief macOS smoke test, but no screenshot was inspected: rendering, responsive layout, focus, contrast and accessibility have not been visually verified. `cargo deny` uses a prototype-specific policy with a `ttf-parser` unmaintained build-dependency exception (RUSTSEC-2026-0192); review that exception before release.
