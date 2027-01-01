# torii-linux

Read-only interface inventory, nftables rendering, and disposable namespace-only firewall experiments.

The [site-mesh policy preview](../../docs/site-mesh.md) is offline only; it does not apply or authorize a tunnel. An opt-in [IPv4 INPUT policy preview](../../docs/input-policy.md) is also offline only and is not part of the default firewall renderer or CLI; it has not been tested with live nftables.

The [VLAN and guest-zone plan](../../docs/vlan-plan.md) validates offline intent with default inter-zone deny; a separate opt-in IPv4 forwarding preview renders explicit directional service grants. Neither creates interfaces nor enforces isolation.

See the workspace README for current status and verification.
