# Development notes

The first slice is deliberately offline: parsing and validation are pure library functions and the CLI only reads the specified file. Never imply that a plan enforces a policy. Future apply work needs a separate Linux implementation, isolated network tests, safe defaults, recovery and rollback before use as a gateway.

The `gateway_config` fuzz target checks deterministic plans for successfully parsed arbitrary input. `cargo test --workspace` exercises the example, invalid values, schema freshness and real CLI execution. `just check-all` is the project gate. Run fuzzing separately with a nightly toolchain (`just fuzz-all`); the gate does not run fuzzing or test real networking. A local macOS run passed `just check-all`; `cargo +nightly fuzz run gateway_config -- -max_total_time=10` completed 537,161 inputs without a failure. This short run is not exhaustive. No VM, hardware, controller, LXC, appliance media, IPv6 or actual firewall operation has been verified.

Developer scripts and workflow commands use Nushell; end users of the binary do not need Nushell. Project release automation is scaffolded but no release is implied by its presence.
