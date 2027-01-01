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
# Explicit local snapshot; directory must already be private and trusted:
./target/release/torii status-publish examples/gateway.toml gateway-1 /absolute/private/snapshot.pb
```

The first three commands read only the named file; `interfaces` reads local Linux sysfs. `status-publish` additionally atomically replaces its explicit local output file in a private trusted directory. None requires elevated privileges or changes network settings. A valid plan expresses **intent**, not an enforced rule. The nftables output is a preview for a fresh isolated IPv4 ruleset: its default-drop forward chain can affect unrelated IPv4 forwarding, and it does not protect router-local services or manage IPv6. Do not apply it to a live host. Invalid configuration or read errors exit nonzero; invalid command syntax exits 2.

The file requires distinct WAN and LAN interface names, WAN IPv4 DHCP, a LAN IPv4 host address and prefix, and explicit `wan_ingress = "deny"`. Unknown fields are rejected. See [configuration](docs/configuration.md) and [the example](examples/gateway.toml).

## Roadmap

- **Now:** offline validation, deterministic intent and nftables previews, and read-only Linux interface inventory.
- **Router foundation:** [IPv4 forwarding lab and roadmap](docs/router-roadmap.md), an [experimental apply/rollback coordinator](docs/transactions.md), [offline DHCP sessions](docs/dhcp.md), and [Protobuf gateway status](docs/gateway-status.md). The [Linux lab](docs/lab-firewall.md) exercises explicit restoration; its new coordinator-driven expiry phase awaits a hosted run. Production apply, durable confirmation, and a DHCP listener are not available.
- **Apps foundation:** a declarative [app catalog](docs/apps-catalog.md), an [offline Incus lifecycle plan](docs/incus.md), and a [read-only Fusuma desktop prototype](docs/console-apps.md). Torii cannot install containers or change DNS yet.
- **Future:** controller, Fusuma Console, and Proxmox LXC packaging for the controller.
- **Future:** bootable appliance images and installer. See [deployment targets](docs/deployment.md) for ARM64 Raspberry Pi and x86-64 laptops, PCs, and servers.

## Site mesh

An [offline IPv4 site-link firewall preview and manually dispatched Noren integration lab](docs/site-mesh.md) are available. The lab has not yet been run; neither constitutes a production provisioning path.

## Development

Run `just --list` for the recipe index. `just run-console` and `just test-console` use the standalone Fusuma workspace. `just kani-now` and `just linux-lab-now` dispatch the GitHub-only proof and disposable Linux lab workflows, respectively.

For repository maintenance, `just setup-remotes` adds missing remote entries without replacing existing URLs; `just remotes` shows them and `just fetch-all` checks access. The four configured destinations use `origin` (GitHub), `gitea-starscream`, `gitea-microlab`, and `codeberg`. Use `just push-all` for the current branch and its annotated tags, or the per-host `push`, `pull`, and `release` recipes. Fetch and rebase against GitHub before syncing a rewritten branch; `just push-all-force` uses branch leases and does not overwrite existing tags.

`just check-all` runs formatting, Clippy, tests, documentation, version checks, unused dependency checks and Nushell tests. `just fuzz-all` runs fuzz targets on nightly. Security workflows run cargo-audit, cargo-deny and Gitleaks. A separate scheduled/manual GitHub Kani job is configured to check IPv4 subnet-mask arithmetic for all 32-bit addresses with prefixes 1–30; Kani has not yet been run on this change. This narrow check does not verify the router, TOML parser, rendered firewall, or live nftables behavior. See [development notes](docs/development.md). The workspace separates validated gateway configuration (`torii-config`), transactions and recovery (`torii-gateway`), Linux inventory and firewall integration (`torii-linux`), DHCP (`torii-dhcp`), transport-neutral Protobuf (`torii-protocol`), and the app catalog and Incus plans (`torii-apps`). `torii` composes those crates as the CLI and compatibility facade; fuzz targets live in `fuzz/` and Nushell development tooling in `scripts/`. The Fusuma prototype remains a standalone workspace. Embedded catalog and example assets are mirrored into the crates for packaging and checked against the root copies by `asset_sync`. GitHub, Gitea and Codeberg workflow templates are provided; they are not evidence that a remote CI run has passed. Releases and the changelog use the scaffold's tooling.

## License

MIT.
