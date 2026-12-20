# Torii

[![CI](https://github.com/Dodai-Tech/torii/actions/workflows/ci.yml/badge.svg)](https://github.com/Dodai-Tech/torii/actions/workflows/ci.yml)
[![Security](https://github.com/Dodai-Tech/torii/actions/workflows/security.yml/badge.svg)](https://github.com/Dodai-Tech/torii/actions/workflows/security.yml)

A Rust-native network gateway and controller for your own hardware.

**Early prototype:** Torii validates gateway configuration, previews an IPv4 firewall policy, and lists local Linux interfaces. It does not configure interfaces, forward traffic, enforce a firewall, provide DHCP, or operate as a router. Do not rely on it for network security.

## Install and use

Build from a checkout with Rust 1.90 or later:

```text
cargo build --release
./target/release/torii validate examples/gateway.toml
./target/release/torii plan examples/gateway.toml
./target/release/torii firewall-preview examples/gateway.toml
./target/release/torii interfaces   # Linux only
```

The first three commands read only the named file; `interfaces` reads local Linux sysfs. None requires elevated privileges or changes network settings. A valid plan expresses **intent**, not an enforced rule. The nftables output is a preview for a fresh isolated IPv4 ruleset: its default-drop forward chain can affect unrelated IPv4 forwarding, and it does not protect router-local services or manage IPv6. Do not apply it to a live host. Invalid configuration or read errors exit nonzero; invalid command syntax exits 2.

The file requires distinct WAN and LAN interface names, WAN IPv4 DHCP, a LAN IPv4 host address and prefix, and explicit `wan_ingress = "deny"`. Unknown fields are rejected. See [configuration](docs/configuration.md) and [the example](examples/gateway.toml).

## Roadmap

- **Now:** offline validation, deterministic intent and nftables previews, and read-only Linux interface inventory.
- **Router foundation:** [IPv4 forwarding lab and roadmap](docs/router-roadmap.md), [apply/rollback state model](docs/transactions.md), [offline DHCP allocator and narrow wire codec](docs/dhcp.md), and [Protobuf gateway status](docs/gateway-status.md). Next: a live apply executor with persistent rollback, then WAN and LAN services.
- **Apps foundation:** a declarative [app catalog](docs/apps-catalog.md), an [Incus request draft](docs/incus.md), and a [non-graphical console example](docs/console-apps.md). Run `cargo run --locked --example apps_console` to preview AdGuard Home on a sample host. Torii cannot install containers or change DNS yet.
- **Future:** controller, Fusuma Console, and Proxmox LXC packaging for the controller.
- **Future:** bootable appliance images and installer. See [deployment targets](docs/deployment.md) for ARM64 Raspberry Pi and x86-64 laptops, PCs, and servers.

## Development

`just check-all` runs formatting, Clippy, tests, documentation, version checks, unused dependency checks and Nushell tests. `just fuzz-all` runs fuzz targets on nightly. Security workflows run cargo-audit, cargo-deny and Gitleaks. A separate scheduled/manual GitHub Kani job is configured to check IPv4 subnet-mask arithmetic for all 32-bit addresses with prefixes 1–30; Kani has not yet been run on this change. This narrow check does not verify the router, TOML parser, rendered firewall, or live nftables behavior. See [development notes](docs/development.md). The workspace has a pure logic library and thin CLI in `crates/torii`, fuzz targets in `fuzz/`, and Nushell development tooling in `scripts/`. GitHub, Gitea and Codeberg workflow templates are provided; they are not evidence that a remote CI run has passed. Releases and the changelog use the scaffold's tooling.

## License

MIT.
