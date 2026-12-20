# Router implementation and isolated forwarding lab

Torii is a gateway **preview**, not yet a working or secure router. The app platform does not replace the router work below. No automatic apply, DHCP service, controller, management UI or fail-safe rollback exists yet.

## Isolated Linux lab

On a **disposable Linux VM** with `iproute2`, `iputils-ping`, `nftables`, root access, Rust and Nushell, build as the unprivileged user, then run:

```text
cargo build --locked
sudo /absolute/path/to/nu scripts/ci/forwarding_lab.nu --disposable-vm
```

The `--torii /absolute/path/to/torii` option selects a prebuilt binary instead of `target/debug/torii`. Never run this privileged test on a production host or host carrying real traffic. The explicit flag is an operator acknowledgement, **not an automatic VM detector**. The script creates three uniquely named Linux network namespaces and veth pairs. It applies the real `torii firewall-preview examples/gateway.toml` via nft **only in the gateway namespace**. It enables IPv4 forwarding in that namespace; it does not modify host routes, host firewall or DNS. It deletes namespaces on normal success or caught errors, but SIGKILL or host failure can leave them behind. Check `ip netns list` and clean up only the exact lab namespace names if interrupted. Do not remove any other namespaces.

The LAN and WAN endpoints are synthetic namespaces with no connection to real networks. The test verifies local gateway IP reachability from both endpoints, that a reachable LAN endpoint does not respond to an unsolicited WAN ping when the WAN has an explicit LAN route, and that LAN-to-WAN ping and reply work with masquerading when the WAN has **no return route** to the LAN. Ping reachability to the gateway is a local IP sentinel, not proof of Console or controller availability.

The same namespaces remain up for a second phase. The lab sends an intentionally invalid nftables batch that deletes the Torii table then adds a rule to a nonexistent chain. It checks that nft rejects the batch, the active table is unchanged, and the same WAN denial and LAN sentinels still work. This checks kernel nftables batch atomicity, not a Torii apply executor, timed rollback, or restoration of a successfully applied policy. The script accepts no app or arbitrary-command callback. Re-running before and after stopping an app uses separate namespaces and cannot establish app coexistence on one gateway.

The original forwarding checks passed on a GitHub-hosted Ubuntu VM in run `50649297595`. The new atomic-rejection phase and continued-sentinel check are not yet verified on Linux. Ordinary Nushell tests check the guard, command construction and fixed candidate without executing privileged networking. Passing the lab covers only selected IPv4 ICMP paths and does not establish host INPUT protection, IPv6, concurrency, persistence, update safety, real management service, or live rollback.

## Roadmap — none implemented yet

1. **Safe gateway apply:** test Torii-generated nftables in an isolated VM, then build explicit privileged apply, validate-before-commit, local recovery, transactional persistence and timed rollback. Protect router-local INPUT separately; handle existing firewall coexistence and IPv6 deliberately. Prove restoration after failures and loss of management.
2. **Basic IPv4 gateway:** discover/select NICs; acquire and renew WAN DHCP; manage LAN address, routes, forwarding and NAT; provide LAN DHCP with reservations and an explicitly chosen DNS resolver and fallback. Prove reboot behavior and controller-loss continuity.
3. **Networks and policy:** VLANs and guest isolation, port forwarding and IPv6 addressing/delegation, firewall and DNS. Test cross-network isolation and IPv6 separately; avoid silently leaving IPv6 unfiltered.
4. **Operations and security:** WireGuard using maintained implementations, traffic metrics and client inventory, backups, audit events, updates and recovery. Later consider multi-WAN, SQM and application identification.
5. **Platform:** controller API and Fusuma Console for configuration, status and apps; optional Incus and Proxmox backends. Running or stopping an app must not reload the gateway policy, and DNS behavior on app failure must be explicit.
6. **Deployment:** exercise in a disposable VM first, then test x86-64 and ARM64 Raspberry Pi hardware, image installation, recovery and upgrades. A cross-build is not a hardware test.
