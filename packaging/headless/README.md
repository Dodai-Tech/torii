# Torii experimental headless bundle

This opt-in bundle contains `bin/torii`, `bin/torii-lan-dhcp`,
`bin/torii-wan-dhcp` and `bin/torii-status`. It is staged offline from locally
built binaries: it is not an installer, service definition, boot image or
production gateway. It contains
no configuration, credentials or automatically started service.

`torii` is a CLI. The DHCP binary is experimental, requires explicitly supplied
operator TOML and a suitable isolated Linux network; it loses all leases on exit.
Never run it on a real LAN. `torii-wan-dhcp` is an experimental opt-in WAN
lease-event producer, requires an explicit interface and MAC and Linux
capabilities, and does not apply addresses, routes or DNS. The status binary
requires an explicit TOML file, DER server certificate and private key, client
trust anchors and a Protobuf snapshot; it listens only on loopback with mutual
TLS. All three service processes stop on
stdin byte or EOF, including under a supervisor with closed stdin. Protect the
controller private key and all parent directories; no credentials are included.

Choose trusted absolute paths for configuration and state, for example
`/etc/torii/gateway.toml`, `/etc/torii/status.toml`, and a private local
`/var/lib/torii` directory. These are operator examples, not paths created or
read automatically by the bundle. Configuration and interface setup are separate
operator responsibilities. Do not assign production capabilities or install units
based on this staging experiment. See the checkout's `docs/dhcp.md`,
`docs/wan-dhcp.md`, `docs/controller-status.md` and `docs/deployment.md` for prerequisites and
verification limits.

## Offline supervision contract

`supervision.toml` is **reviewable intent, not an executable unit, installer, or
supervisor**. `nu scripts/ci/supervision_contract.nu` validates the source
checkout's exact contract during development; staging validates and copies it.
The placeholder arguments must be supplied by an operator and are not shell
commands. The validator rejects changes until the contract and its tests are
explicitly reviewed; it does not inspect a live supervisor or enforce settings.
The example config and state paths are not created, and ancestors must be trusted.
Use private, dedicated ownership (for example 0700 directories and 0600 secrets);
check key and snapshot readability by the status identity without sharing write
access. Independent service identities and failure domains must not imply shared
privileges or a dependency that stops router forwarding when status or an app dies.

A future supervisor must retain an open stdin pipe per child and close it for a
graceful stop; EOF at startup immediately requests shutdown. Wait for exit and
report failure; there is no signal-driven drain or readiness protocol. Automatic
restart is intentionally unspecified and disabled in the contract: an operator
must resolve LAN lease loss and pool quarantine before restarting, and consumers
must withdraw WAN configuration on supervisor loss, failed output, or stale
lease, not just on a clean shutdown event. A blocked stdout or filesystem can
stall shutdown. For LAN DHCP, require explicitly validated config and interface;
for WAN DHCP require the explicit interface and MAC; for status require a
loopback-only listener, bounded admission, mTLS credentials and a trusted snapshot.
No external/WAN status exposure, automatic DNS adoption, gateway policy reload,
or default WAN-facing port is authorized by this file.

Capability lists are a **review ceiling**, not an assertion that any deployment
will work without root: the DHCP binaries may need `CAP_NET_BIND_SERVICE` and
`CAP_NET_RAW` for their bound UDP/link-layer sockets; status needs neither.
Test actual kernel configuration and capability requirements in an approved
isolated VM, never assign `CAP_NET_ADMIN` or blanket root as a fallback. Linux
permits service accounts, ambient capabilities, filesystem permissions and
sandbox settings to interact in platform-specific ways; this manifest does not
apply or verify any of them. It cannot provide durable leases, a watchdog, process
fencing, safe automatic restart, or safe production routing.
