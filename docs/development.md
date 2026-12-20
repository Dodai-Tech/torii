# Development notes

Parsing, validation, and nftables rendering are pure library functions. The `interfaces` command reads only local Linux sysfs; its output is not an atomic snapshot and does not establish connectivity. Future apply work needs a separate Linux implementation, isolated network tests, safe defaults, recovery and rollback before use as a gateway.

The `gateway_config` fuzz target checks deterministic plans and firewall previews for successfully parsed arbitrary input, including a default-drop forward chain. `cargo test --workspace` exercises the example, invalid values, schema freshness and real CLI execution. `just check-all` is the project gate. Run fuzzing separately with a nightly toolchain (`just fuzz-all`); the gate does not run fuzzing or test real networking. A macOS run seeded with `examples/gateway.toml` completed 468,150 inputs in 11 seconds without a failure. This short run is not exhaustive.

## Security and bounded verification

The existing scheduled security workflows run `cargo audit`, `cargo deny check`, and additional dependency checks; a separate workflow runs Gitleaks over git history and fuzz workflows exercise every target. Locally, `cargo audit`, `cargo deny check`, and `gitleaks git --redact --no-banner .` passed; `cargo deny` warned about unused license allowances and duplicate `winnow` versions. These checks do not establish that the router is secure. At `d143682`, GitHub CI, Fuzz and Secrets succeeded; the latest Security success was at `724d6ba`.

The GitHub-only `Kani` workflow runs on schedule or manually, independently of releases. It pins Kani 0.68.0 and its bundled Rust toolchain. With that Kani version installed, run `cargo kani -p torii --lib`. The `subnet_mask_invariants` harness checks the private renderer helper for every 32-bit IP and prefix 1–30: preserved network bits, cleared host bits, and containment. A deliberate expected-panic negative control checks that the verifier detects a failing assertion. This verifies neither the parser nor the rendered rules, Linux, nftables, connectivity, or router security. **Kani was not available locally and neither harness nor the CI job has been run yet**; run the workflow and check both results before describing these as proven. As a sensitivity check, deliberately alter the real subnet helper in a disposable checkout and confirm the harness fails, then restore it. That mutation check has not yet been performed.

No VM, hardware, controller, LXC, appliance media, IPv6 or actual firewall operation has been verified.

## Controller direction

Build the headless controller and a separate Fusuma Console. The gateway must keep forwarding under its last applied policy during controller loss. Use checked-in Protobuf schemas and `prost` for typed messages, starting with the first real endpoint. Keep messages independent of transport: start with HTTPS and rustls, using mutual TLS for gateway identity; trial `noq` only when QUIC offers a concrete benefit and retain an HTTPS path. TOML remains the operator-facing config. Consider `zerovec` for large immutable datasets after profiling on Raspberry Pi, and `stem-mqtt` for optional outbound events to an existing broker, not a second control path. None of these controller dependencies are wired in yet.

Developer scripts and workflow commands use Nushell; end users of the binary do not need Nushell. Project release automation is scaffolded but no release is implied by its presence.
