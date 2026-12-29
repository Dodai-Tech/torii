# Site mesh: offline firewall preview

`torii-linux::firewall::render_site_link` is an **offline preview**, not a working Noren integration or a production apply path. The default `firewall::render` remains unchanged and emits no tunnel forwarding. The site-link preview takes one explicit remote IPv4 subnet and tunnel interface, rejects overlapping local and remote subnets, then scopes bidirectional new forwarding to those two subnets and that interface. A higher-priority forward rule drops LAN traffic to that remote subnet on the WAN interface if its tunnel route is absent. Other LAN-to-WAN forwarding remains as in the original preview. It does not configure routes, Noren, or a watchdog; it does not protect router-local traffic, INPUT, IPv6, or other firewall tables, and presumes a fresh isolated ruleset. A second base chain can change results. The caller must independently verify that Noren approved the precise route and peer: generating this text is **not** an authorization check.

The integration reference is Noren revision `9cd1d20fe220a205a1af391c1a68ce417f5f5da1`. At that revision, `noren coordinator enroll NAME --route CIDR` approves a route; its `crates/noren-cli/tests/mesh_e2e.rs` shows a coordinator reached through a bootstrap peer over a real tunnel. Noren requires Rust 1.93; Torii remains on Rust 1.90. The manual lab checks out that exact revision and builds it separately with `--locked`; Torii does not link Noren. Noren's cross-node route check rejects an identical route; do not assume it rejects every nested overlap. Use `torii_linux::firewall::validate_site_routes` with **all** proposed local and remote LAN prefixes before multi-site activation. It accepts canonical IPv4 network CIDRs with prefix lengths 1–30, rejects duplicates and nested overlaps across any two sites, and returns deterministic errors independent of input order. An empty set allows no links. The fixed lab fixture validates its complete two-site set before creating namespaces and before each preview; a caller must independently verify peer identities and Noren route approval. This offline validation installs nothing and is not yet wired to a production activation service.

## Disposable Linux integration lab

Run `.github/workflows/site-mesh-lab.yml` manually on a disposable GitHub-hosted Ubuntu VM. The Nushell fixture builds Torii and the pinned Noren with `--locked`, then creates five isolated namespaces: two LANs, two Torii-policy gateways, and a synthetic WAN. A third Noren node and its coordinator live in the WAN namespace. This extra node is essential: a static bootstrap peer remains fixed and cannot also learn a site's approved LAN subnet. No relay or real internet is used.

The fixture checks distinct and overlapping LANs before namespace creation; baseline internet-like NAT; established Noren tunnel without LAN sharing; coordinator route enrollment and bidirectional site traffic; an unapproved tunnel destination counted at the Torii default-drop chain; and stopping Noren on B while both LANs retain their independent synthetic WAN access. An additional counter in the WAN namespace proves the anti-leak control is sensitive: removing B's site policy makes a packet for A appear on the WAN; restoring it blocks that packet. The last negative control covers B-to-A only. The lab installs preview rules solely in its gateway namespaces and destroys its own jobs, namespaces, and temporary keys. A SIGKILL or host failure may leave resources behind. The GitHub event and runner checks are guardrails, not a VM attestation.

### Run in an authorized disposable VM

Use a fresh Linux VM (not a physical host, LXC, or shared CI runner) with `sudo`, `iproute2`, `ping`, `nft`, `/dev/net/tun`, Nushell 0.116.1, and Rust 1.93 or later for Noren. Obtain a clean Noren checkout at the pinned revision through authorized access; the script never clones it or requests credentials. From the Torii checkout, run as a normal user:

```text
nu scripts/ci/site_mesh_lab.nu --disposable-vm --noren-source /path/to/noren-vpn
```

The command builds both binaries before using `sudo` to run the same five-namespace fixture. `systemd-detect-virt --vm` is an additional guard, not a guarantee that a VM is safe to use. This mode does not test connectivity between physical hosts.

**Verified:** the five-namespace fixture passed in one disposable Ubuntu KVM guest on Nadia with Torii `76d7d3f` and Noren `9cd1d20`. The separately orchestrated cross-host check below is not part of this script.

**Hosted run blocked before execution:** [hosted run `50940895976`](https://github.com/Dodai-Tech/torii/actions/runs/50940895976) could not check out the pinned Noren revision because the repository is private and Torii's workflow token cannot read it. Use a disposable VM with separately authorized source access, or rerun hosted CI once the pinned source is publicly accessible.

## Cross-host verification

A separate functional test passed with the same revisions in two disposable KVM guests on different physical hosts. Both peers reported using Noren's TCP relay, carried over loopback-bound SSH forwards. LAN traffic was blocked before approval, passed bidirectionally after approval, and incremented Torii's drop counter when sent to an unapproved destination. Closing the SSH path stopped approved site traffic; restoring it brought traffic back. Stopping Noren on one site stopped site traffic while both synthetic WAN paths remained reachable.

This verifies cross-host policy and connectivity **over the relay**, not native UDP, NAT traversal, or real internet continuity. The lab does not provide production provisioning, persistent peer state, gateway HA, a watchdog, INPUT protection, IPv6, or authenticated Console integration.
