# Torii Console prototype

An experimental **read-only native desktop window**, built entirely with published Fusuma 0.3.1 and its desktop host. It remains a separate Cargo workspace: the headless gateway does not depend on Fusuma.

By default the Gateway status page starts at **missing**, with no gateway connection. Its selectable observation, missing, stale and error examples are all **simulated**. The observation example uses Torii's generated `GatewayStatus` message type. The page shows an inventory example, not applied policy, reachability, installed apps or router health. The actual catalog page uses Torii's embedded Apps catalog; catalog presence does not mean installation or port exposure. No install, DNS, provisioning, or host-management actions exist.

From the repository root:

```text
cargo run --locked --manifest-path experiments/torii-console/Cargo.toml
cargo run --locked --manifest-path experiments/torii-console/Cargo.toml -- --snapshot /absolute/trusted/status.pb --max-age-secs 30
cargo test --locked --manifest-path experiments/torii-console/Cargo.toml
cargo deny --manifest-path experiments/torii-console/Cargo.toml --config experiments/torii-console/deny.toml check
```

This directory has its own lockfile. Torii's headless `just check-all`, CI and release build do not test or ship it. The standalone manifest depends on the local Torii library and Rust 1.90. Linux needs the normal Fusuma desktop build dependencies and a graphical display server; package requirements and cross-platform desktop behavior have not been verified here.

Every dynamic string is bounded before it reaches Fusuma, which stores a label in 64 bytes and would otherwise cut longer text without saying so. Shortened text ends in ` ...`, control characters are escaped, and opaque interface names are escaped as bytes. Long lists are paged, not cut: the catalog shows 40 apps per page with `Apps 1-40 of 45 · page 1 of 2` and Previous/Next controls that appear only where a page exists, and four ports per app followed by an explicit count of the rest; the status page pages interfaces 16 at a time with the same indicator, and says `No interfaces reported` when the inventory is empty. Narrow windows scroll the page; wide windows are not given a maximum reading width because Fusuma 0.3.1 exposes no max-width, so long lines stretch. The prototype has no keyboard focus model, no text wrapping for dynamic strings (only Fusuma's static `paragraph` wraps), and no accessibility verification. Page state lives in the presentation state, so paging is covered by widget-tree tests rather than a rendered window.

The Fusuma presentation module takes injected catalog and status values; it does not open files, read clocks, or connect to a network. The desktop entry point loads the embedded catalog and optional snapshot before handing state to the view. Its default program state reports an unavailable catalog until a host supplies one. This is a source-level seam, not yet a separate shared crate or a verified browser build.

The optional local snapshot mode reads a Protobuf file once, **before** the event loop, from a trusted absolute path. It applies the controller file source’s 65,536-byte, regular-file, stable metadata and timestamp rules; max age is explicit and must be 1–86,400 seconds. Missing, stale, future-dated, malformed, oversized or unavailable data is withheld. The window labels successful data historical, and warns it may now be stale; restart to read again. It never polls, checks gateway reachability, or connects to an mTLS endpoint. The path, its directories and the atomic-rename producer must be trusted; metadata checks do not protect against a hostile writer, prove authenticity or establish clock correctness. Filesystem reads can block before the window opens. This does not solve secure separate-UID snapshot access. The native process stayed running in a brief macOS smoke test, but no screenshot was inspected: rendering, responsive layout, focus, contrast and accessibility have not been visually verified. `cargo deny` uses a prototype-specific policy with a `ttf-parser` unmaintained build-dependency exception (RUSTSEC-2026-0192); review that exception before release.
