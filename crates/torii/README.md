# torii

Rust gateway configuration validation, offline firewall preview, and read-only Linux interface inventory. See the [workspace README](../../README.md) and [configuration reference](../../docs/configuration.md).

- [Incus lifecycle plan and request draft](../../docs/incus.md): offline; does not contact Incus or install apps.
- [Transaction and recovery](../../docs/transactions.md): experimental coordinator, rollback model and journal; connected to the namespace-only executor in a lab example, not production apply.
- [Firewall executor](../../docs/lab-firewall.md): writes only in a namespace it creates on a disposable GitHub-hosted Linux VM. Normal CLI commands make no network changes.
- [DHCPv4](../../docs/dhcp.md): offline lease allocator and bounded wire codec; no listener or lease issuance.
- [Headless preflight](../../docs/headless-preflight.md): read-only, always-blocking deployment checklist; no production readiness claim.
- [Status supervision plan](../../docs/status-supervision-plan.md): offline, always-blocking checklist for the status reader and separate one-shot publisher; no service units or host checks.
- [Development](../../docs/development.md): tests, security tooling, fuzzing, and bounded IPv4 subnet proofs.

- [Gateway snapshots](../../docs/gateway-status.md): `torii status-publish` writes one private, atomic local Protobuf observation; no listener or network configuration is started.
