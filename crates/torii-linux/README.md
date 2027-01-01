# torii-linux

Read-only interface inventory, nftables rendering, and disposable namespace-only firewall experiments.

The [site-mesh policy preview](../../docs/site-mesh.md) is offline only; it does not apply or authorize a tunnel. An opt-in [IPv4 INPUT policy preview](../../docs/input-policy.md) is also offline only and is not part of the default firewall renderer or CLI; it has not been tested with live nftables.

The [VLAN and guest-zone plan](../../docs/vlan-plan.md) validates offline intent with default inter-zone deny; a separate opt-in IPv4 forwarding preview renders explicit directional service grants. Neither creates interfaces nor enforces isolation.

The separate [IPv6 block preview](../../docs/ipv6-policy.md) is deliberately disruptive and offline only. It does not configure IPv6 or make the default firewall protect it.

See the workspace README for current status and verification.

The experimental [`policy_bundle`](../../docs/policy-bundle.md) API composes an explicit standalone IPv4 INPUT/forwarding and IPv6 block **first-install preview**. Its combined batch has not been tested with nftables; it neither applies policy nor supports Site Mesh or VLAN composition.

The experimental [managed replacement preview](../../docs/policy-update.md) checks caller-supplied prior and current table listings before constructing one fixed-table update or restoration batch. It is not connected to the coordinator or production apply; ownership, exclusivity and Linux replacement-batch atomicity remain unverified.
