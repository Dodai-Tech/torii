# torii-apps

Declarative app catalog and offline Incus container lifecycle plans. No container provisioning or DNS changes.

See the workspace README for current status and verification.

The injected Incus lifecycle boundary can inspect and request conditional start/stop for an explicitly approved existing catalog app, but has no concrete lifecycle transport, provisioning, DNS adoption or host verification. A separate bounded local Unix-socket inspector provides informational reads only and always marks effective isolation unsupported. See `docs/incus.md` for required adapter guarantees and limitations.
