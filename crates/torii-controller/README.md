# torii-controller

Opt-in experimental read-only mTLS status endpoint and loopback-only foreground
service. An operator supplies TOML configuration, a snapshot, TLS identity and
client trust anchors. An optional local, bounded file source refreshes the snapshot
per request and fails closed on missing, invalid or stale data. Nothing starts or
binds automatically. The service is not
a gateway transport or production management system; see
`docs/controller-status.md` for trust boundaries, invocation and verification.
