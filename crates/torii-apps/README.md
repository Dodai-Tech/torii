# torii-apps

Declarative app catalog and offline Incus container lifecycle plans. No container provisioning or DNS changes.

See the workspace README for current status and verification.

The injected Incus lifecycle boundary can inspect and request conditional start/stop for an explicitly approved existing catalog app, but has no concrete lifecycle transport, provisioning, DNS adoption or host verification. A separate bounded local Unix-socket inspector provides informational reads only. A conservative audit compares reported settings against an offline plan, but both keep effective isolation unsupported and cannot authorize lifecycle actions. See `docs/incus.md` for required adapter guarantees and limitations.

A separate bounded read-only known-operation inspection reports typed status with lifecycle blockers; it cannot establish a conditional write or quiescence.

`dns_adoption` builds a separately approved offline LAN DNS intent with an explicit proxy fallback. It does not install apps, start a proxy, or change DHCP. See `docs/lan-dns-adoption.md`.

`dns_proxy_policy` models bounded, single-flight proxy fallback decisions without sockets or DNS parsing; see `docs/lan-dns-adoption.md` for correlation and privacy limits.

The opt-in `dns_loopback_lab` example checks a fixed synthetic UDP exchange on ephemeral loopback sockets only; it is not a DNS proxy. See `docs/lan-dns-adoption.md`.

`dns_rollout` compares explicit adoption or withdrawal intent with caller-asserted readiness, DHCP ownership and a validated prior resolver list; it only produces an offline preview. See `docs/dns-rollout.md`.
