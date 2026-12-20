# Development notes

Parsing, validation, and nftables rendering are pure library functions. The `interfaces` command reads only local Linux sysfs; its output is not an atomic snapshot and does not establish connectivity. Future apply work needs a separate Linux implementation, isolated network tests, safe defaults, recovery and rollback before use as a gateway.

The `gateway_config` fuzz target checks deterministic plans for successfully parsed arbitrary input. `cargo test --workspace` exercises the example, invalid values, schema freshness and real CLI execution. `just check-all` is the project gate. Run fuzzing separately with a nightly toolchain (`just fuzz-all`); the gate does not run fuzzing or test real networking. A local macOS run passed `just check-all`; `cargo +nightly fuzz run gateway_config -- -max_total_time=10` completed 537,161 inputs without a failure. This short run is not exhaustive. No VM, hardware, controller, LXC, appliance media, IPv6 or actual firewall operation has been verified.

## Controller direction

Build the headless controller and a separate Fusuma Console. The gateway must keep forwarding under its last applied policy during controller loss. Use checked-in Protobuf schemas and `prost` for typed messages, starting with the first real endpoint. Keep messages independent of transport: start with HTTPS and rustls, using mutual TLS for gateway identity; trial `noq` only when QUIC offers a concrete benefit and retain an HTTPS path. TOML remains the operator-facing config. Consider `zerovec` for large immutable datasets after profiling on Raspberry Pi, and `stem-mqtt` for optional outbound events to an existing broker, not a second control path. None of these controller dependencies are wired in yet.

Developer scripts and workflow commands use Nushell; end users of the binary do not need Nushell. Project release automation is scaffolded but no release is implied by its presence.
