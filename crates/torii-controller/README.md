# torii-controller

Opt-in experimental read-only mTLS status endpoint. The caller supplies a
snapshot, TLS identity and client trust anchors, and explicitly accepts sockets;
no listener or service is started automatically. See `docs/controller-status.md`
for trust boundaries, limits and verification.
