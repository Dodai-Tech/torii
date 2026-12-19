# Torii

[![CI](https://github.com/Dodai-Tech/torii/actions/workflows/ci.yml/badge.svg)](https://github.com/Dodai-Tech/torii/actions/workflows/ci.yml)
[![Security](https://github.com/Dodai-Tech/torii/actions/workflows/security.yml/badge.svg)](https://github.com/Dodai-Tech/torii/actions/workflows/security.yml)

A Rust-native network gateway and controller for your own hardware.

**Early prototype:** Torii currently validates a small gateway configuration and prints an offline plan. It does not configure interfaces, forward traffic, enforce a firewall, provide DHCP, or operate as a router. Do not rely on it for network security.

## Install and use

Build from a checkout with Rust 1.90 or later:

```text
cargo build --release
./target/release/torii validate examples/gateway.toml
./target/release/torii plan examples/gateway.toml
```

The commands read only the named file, require no elevated privileges, and make no network or system changes. A valid plan expresses **intent**, not the host's current state and not an enforced rule. Invalid configuration or file errors exit nonzero; invalid command syntax exits 2.

The file requires distinct WAN and LAN interface names, WAN IPv4 DHCP, a LAN IPv4 host address and prefix, and explicit `wan_ingress = "deny"`. Unknown fields are rejected. See [configuration](docs/configuration.md) and [the example](examples/gateway.toml).

## Roadmap

- **Now:** offline validation and deterministic intent plan.
- **Future:** safe Linux apply/reconciliation with transactional rollback and firewall enforcement.
- **Future:** integration tests and deployment in an isolated Linux VM.
- **Future:** controller/dashboard and Proxmox LXC controller packaging.
- **Future:** bootable appliance images and installer.

## Development

`just check-all` runs formatting, Clippy, tests, documentation, version checks, unused dependency checks and Nushell tests. `just fuzz-all` runs fuzz targets on nightly. See [development notes](docs/development.md). The workspace has a pure logic library and thin CLI in `crates/torii`, fuzz targets in `fuzz/`, and Nushell development tooling in `scripts/`. GitHub, Gitea and Codeberg workflow templates are provided; they are not evidence that a remote CI run has passed. Releases and the changelog use the scaffold's tooling.

## License

MIT.
