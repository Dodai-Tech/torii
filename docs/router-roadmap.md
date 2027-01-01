# Router implementation and isolated forwarding lab

Torii is a gateway **prototype**, not ready to replace a production router. The app platform does not replace the router work below. Production apply, a DHCP listener, a controller, and fail-safe rollback remain unimplemented.

## Isolated Linux lab

On a **disposable Linux VM** with `iproute2`, `iputils-ping`, `nftables`, root access, Rust and Nushell, build as the unprivileged user, then run:

```text
cargo build --locked
sudo /absolute/path/to/nu scripts/ci/forwarding_lab.nu --disposable-vm
```

The `--torii /absolute/path/to/torii` option selects a prebuilt binary instead of `target/debug/torii`. Never run this privileged test on a production host or host carrying real traffic. The explicit flag is an operator acknowledgement, **not an automatic VM detector**. The script creates three uniquely named Linux network namespaces and veth pairs. It applies the real `torii firewall-preview examples/gateway.toml` via nft **only in the gateway namespace**. It enables IPv4 forwarding in that namespace; it does not modify host routes, host firewall or DNS. It deletes namespaces on normal success or caught errors, but SIGKILL or host failure can leave them behind. Check `ip netns list` and clean up only the exact lab namespace names if interrupted. Do not remove any other namespaces.

The LAN and WAN endpoints are synthetic namespaces with no connection to real networks. The test verifies local gateway IP reachability from both endpoints, that a reachable LAN endpoint does not respond to an unsolicited WAN ping when the WAN has an explicit LAN route, and that LAN-to-WAN ping and reply work with masquerading when the WAN has **no return route** to the LAN. Ping reachability to the gateway is a local IP sentinel, not proof of Console or controller availability.

The same namespaces remain up for a second phase. The lab sends an intentionally invalid nftables batch that deletes the Torii table then adds a rule to a nonexistent chain. It checks that nft rejects the batch, the active table is unchanged, and the same WAN denial and LAN sentinels still work. This checks kernel nftables batch atomicity, not a Torii apply executor, timed rollback, or restoration of a successfully applied policy. The script accepts no app or arbitrary-command callback. The separate combined Incus lab keeps one topology alive across the app lifecycle.

The [GitHub-hosted Linux run](https://github.com/Dodai-Tech/torii/actions/runs/50667956005) passed the forwarding and atomic-rejection checks. The separate [Rust executor example](lab-firewall.md) also applied a valid but disruptive policy and explicitly restored forwarding in the same topology. The [hosted executor lab](lab-firewall.md) also verified coordinator-driven expiry and worker-death recovery. This covers selected IPv4 ICMP paths, not host INPUT protection, IPv6, or a real management service. The [combined Incus lab](incus.md) verified same-VM lifecycle coexistence with a disconnected app bridge; it did not test LAN DNS adoption.

## Workspace boundaries

The existing implementation is divided into `torii-config` (validated configuration), `torii-gateway` (transactions and recovery), `torii-linux` (inventory and namespace firewall lab), `torii-dhcp` (offline allocation, codec, and sessions), `torii-protocol` (transport-neutral status messages), `torii-apps` (catalog and Incus plans), and `torii` (CLI and compatibility facade). These crate boundaries do not imply a production-ready router or controller.

## Current foundations

- **Gateway:** Namespace-only firewall executor and [experimental apply coordinator](transactions.md). A lab-only adapter demonstrated deadline-driven restoration of forwarding in the same topology in [hosted Linux run 50867611122](https://github.com/Dodai-Tech/torii/actions/runs/50867611122). Confirmation is not durable and no independent watchdog exists.
- **IPv4 services:** Read-only Linux NIC inventory and [DHCP sessions with a bounded datagram bridge and loopback UDP harness](dhcp.md). OFFER and ACK can include a validated subnet mask, router, and explicitly configured DNS. Matching active leases can renew through the offline session API. An opt-in Linux listener passed initial acquisition, direct unicast renewal and unrelated-interface isolation with BusyBox in the disposable namespace lab. No production service, broadcast rebinding, persistent leases, or WAN DHCP client.
- **Platform:** [Protobuf status contract](gateway-status.md), an opt-in [loopback-only mTLS status service](controller-status.md), and an [injected Incus lifecycle boundary](incus.md) tested against a fake transport. No gateway enrollment, controller writes or live Incus backend.

## Remaining roadmap

1. **Safe gateway apply:** the [disposable namespace lab](lab-firewall.md) verified forwarding recovery after the apply worker was killed and a separate worker reopened its journal. The lab parent stayed alive. Guarded startup can retain an advisory Unix lock for cooperating writers. Lock contention and file-backed restart passed on macOS and Linux. A separate hosted namespace test verified live nftables restart after a quiescent candidate apply. Opt-in file-journal durable confirmation is implemented; the hosted fixed watchdog fixture restored a stalled candidate and preserved a durably confirmed candidate. Production watchdog ownership and recovery from uncertain submissions remain open. The separate [IPv4 INPUT preview](input-policy.md) passed fixed nftables namespace probes; it is not integrated into gateway apply or rollback. Protect router-local INPUT, handle firewall coexistence and IPv6 deliberately, and test loss of real management access.
2. **Basic IPv4 gateway:** the [WAN DHCP client](wan-dhcp.md) emits acquire, renew, rebind and expiry events and has an experimental interface-scoped UDP adapter. Hosted link-layer acquisition passed without a server-subnet reverse route, using a fixture-only broadcast-send route; renewal used UDP after the fixture installed the address. Production WAN service and address/route/DNS application remain open. [LAN DHCP](dhcp.md) accepts operator TOML for reservations and explicit advertised DNS; add persistence and explicit fallback behavior. Prove reboot behavior and controller-loss continuity.
3. **Networks and policy:** [VLAN/guest plans](vlan-plan.md) validate topology; the opt-in IPv4 policy passed tagged namespace probes for directional access and default denial. Add production enforcement, port forwarding and IPv6 addressing/delegation, firewall and DNS. The [site-mesh lab](site-mesh.md) verified default isolation, approved traffic, and synthetic WAN continuity in one disposable VM and across two physical hosts via a Noren relay over SSH. Torii validates the full proposed IPv4 route set offline, rejecting duplicates and nested overlaps, including between remote sites. This does not verify coordinator approval. Native UDP and NAT traversal remain unverified. Test cross-network isolation and IPv6 separately; avoid silently leaving IPv6 unfiltered.
4. **Operations and security:** WireGuard using maintained implementations, traffic metrics and client inventory, backups, audit events, updates and recovery. Later consider multi-WAN, SQM and application identification.
5. **Platform:** controller API and Fusuma Console for configuration, status and apps; optional Incus and Proxmox backends. Running or stopping an app must not reload the gateway policy, and DNS behavior on app failure must be explicit.
6. **Deployment:** exercise in a disposable VM first, then test x86-64 and ARM64 Raspberry Pi hardware, image installation, recovery and upgrades. A cross-build is not a hardware test.
