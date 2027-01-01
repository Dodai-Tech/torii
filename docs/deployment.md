# Deployment targets and verification

Torii has experimental networking components and a loopback-only read-only status service, but is **not a production router or controller**. Its firewall previews do not enforce policy; experimental DHCP requires explicit startup. A successful build or preview does not protect a network. Keep an existing router in service; do not expose this prototype to the Internet or install it as a gateway.

## Target hardware and roles

| Target | Intended starting point | Current evidence |
|---|---|---|
| Raspberry Pi | A Pi capable of running a **64-bit ARM Linux OS** (`aarch64`); for a future gateway, use its Ethernet port plus a second Linux-compatible Ethernet adapter, such as USB Ethernet. Check driver, power supply and throughput for the actual adapter. | ARM64 Linux executable cross-built, not run on a Pi. 32-bit Pi OS is not covered. |
| Laptop, PC or server | 64-bit x86 Linux or 64-bit ARM Linux; a future physical gateway needs two independently usable network interfaces for WAN and LAN. USB Ethernet can supply the second port where supported. Keep local console access for recovery. | x86-64 and ARM64 Linux executables cross-built, not run on these Linux devices. |
| Proxmox or other virtualization host | For a future gateway, a Linux VM with two virtual NICs connected to separate isolated test networks and a VM console. A controller-only LXC is a future separate role; it would share the host kernel. | Namespace and disposable Incus labs have run on GitHub-hosted Linux; Proxmox integration and a production gateway have not. |
| Controller-only machine | Eventually manage gateways separately without handling their packets. A gateway should keep its last applied configuration when its controller is down. | A loopback-only read-only mTLS status service is tested; enrollment, configuration management and a deployed controller do not exist yet. |

A single physical NIC can be split with VLAN-aware hardware, but that is a later configuration and not a substitute for isolated testing. Wi-Fi clients and access points require separate supported hardware or integration; the current prototype does not manage either. Hardware compatibility, performance, power-loss recovery and wireless support are unverified.

## Build and preview on Linux

Use a trusted checkout on an x86-64 or ARM64 Linux system with Rust 1.90 or later. These commands build and run the preview and read-only inventory CLI; they do not need elevated privileges or change system networking:

```text
cargo build --release --locked
./target/release/torii --version
./target/release/torii validate examples/gateway.toml
./target/release/torii plan examples/gateway.toml
./target/release/torii firewall-preview examples/gateway.toml
./target/release/torii interfaces
```

A valid plan is **intent**, not the host's current state or an applied policy. See [configuration.md](configuration.md). A successful native run verifies only the commands exercised, not routing or hardware support. No prebuilt release, installer, service or bootable image is promised by this document.

## Cross-build the Linux release binaries

The existing `scripts/project.nu` release matrix already selects `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`; no second matrix is needed. With those Rust targets, Zig, `cargo-zigbuild` and Nushell already installed, run the same release build entry point as CI:

```text
nu scripts/ci/build_release.nu x86_64-unknown-linux-musl --zig
nu scripts/ci/build_release.nu aarch64-unknown-linux-musl --zig
```

The output binaries are `target/<target>/release/torii`. Nushell and Zig are build tools, not runtime dependencies of the resulting binary. To smoke-test a build, copy the matching binary and the example configuration to an **isolated matching Linux machine**, then run the commands above as an ordinary user (using the copied paths). Do not execute an ARM binary on x86-64 without an appropriate emulator, and do not infer working routing from this smoke test.

At commit `724d6ba`, both commands succeeded on an Apple Silicon macOS development host with cached dependencies; `file` identified each output as a statically linked 64-bit ELF for its target architecture. The initial combined run timed out during ARM64 linking; the ARM64 command succeeded when rerun separately. Neither binary was executed on Linux or a Raspberry Pi, and no CI release was verified by those local builds.

## Opt-in headless staging

The regular GitHub and Gitea release pipelines still package only `torii`. The separate developer-only [headless manifest](../packaging/headless/manifest.toml) lists `torii`, `torii-lan-dhcp`, `torii-wan-dhcp`, and `torii-status` for x86-64 and ARM64 Linux musl. No workflow publishes this bundle, and no installation, credentials, service units, or network startup are included. Keep it confined to an approved disposable test VM.

With Rust 1.90.0, the relevant installed target, Zig, cargo-zigbuild and Nushell, **explicitly** build the desired target and then stage its already-built binaries into a new directory:

```text
cargo +1.90.0 zigbuild --release --locked --target x86_64-unknown-linux-musl -p torii --bin torii -p torii-dhcp --bin torii-lan-dhcp --bin torii-wan-dhcp -p torii-controller --bin torii-status
nu scripts/ci/stage_headless.nu x86_64-unknown-linux-musl --out /absolute/path/to/new-headless-stage
```

Substitute `aarch64-unknown-linux-musl` for ARM64. The stage script copies from `target/<target>/release`, refuses an existing output, and does not compile, install or start anything. Source paths and parents must be trusted; it is not a privileged installer or a race-free filesystem security boundary. It does not check binary architecture, freshness, provenance, or signatures. The staged README describes suggested operator paths; configuration and credentials are deliberately not bundled. See [DHCP](dhcp.md) and [controller status](controller-status.md) for shutdown, permissions and interoperability limits. The manual [headless Linux staging workflow](../.github/workflows/headless-linux.yml) builds and stages both targets, and performs argument-only smoke checks for the native x86-64 bundle. It neither publishes artifacts nor invokes network services. [Hosted run 53071904213](https://github.com/Dodai-Tech/torii/actions/runs/53071904213) passed staging for both architectures and x86-64 argument-only smoke checks. ARM64 runtime and hardware behavior remain unverified. The regular release assets and tag/publish behavior remain unchanged.

## Isolated VM topology for later gateway work

```text
isolated upstream/test VM -- [test WAN bridge] -- Torii Linux VM -- [test LAN bridge] -- test client VM
                                                    |
                                             VM console / recovery
```

The two bridges must be separate, isolated from production and from the Internet. Connect the gateway VM's two virtual NICs to their respective test bridges; keep a hypervisor console for recovery. Do not attach this prototype to a real WAN or change the Proxmox host's own management interface. Future apply work needs explicit tests of WAN and LAN isolation, forwarded traffic, host protection, rollback after a bad change, and operation during controller loss before hardware deployment. This topology is a test plan, not an implemented installer or a claim that Torii currently routes.

### Supervision contract (offline only)

The staged bundle includes a checked [supervision contract](../packaging/headless/supervision.toml)
for the three explicitly selected foreground services. It is not a service-manager
unit or installer, and does not create paths, grant capabilities, start processes,
or assert operational readiness. Run `nu scripts/ci/supervision_contract.nu` in a
trusted checkout to check it against the current reviewed service boundaries.
The [headless README](../packaging/headless/README.md#offline-supervision-contract)
explains the required open-stdin/EOF stop handshake, per-service failure domains,
capability ceiling, private path assumptions, lease-loss quarantine and WAN
withdrawal. No supervisor integration has been run or verified.
