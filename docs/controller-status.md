# Experimental mTLS status responder

`torii-controller::StatusEndpoint` is an opt-in, read-only library seam, **not a
running controller**. The caller constructs it from a `GatewayStatus` snapshot,
DER server certificate chain and private key, and one or more DER client CA
trust anchors. rustls (with its aws-lc-rs provider) validates client certificate
chains; anonymous clients are not allowed. The caller supplies and protects the
keys and chooses which certificates to trust. Every certificate accepted by the
configured client CA has identical access to the snapshot. There is no enrollment,
per-identity authorization, revocation checking, certificate reload, or mapping
of a gateway ID to an authenticated identity. Deployments must not treat a
certificate or a self-reported gateway ID as authorization for other operations.
No configuration writes or gateway forwarding dependencies are introduced.

The library does not bind or accept sockets or spawn threads: the caller passes
one accepted `TcpStream` to `serve_connection`. It then handles one HTTP/1.1
request and closes the connection. Only `GET /v1/status` returns the supplied
snapshot as `application/protobuf`; other GET paths return 404, other methods
return 405. A single nonempty Host is required. Request bodies and transfer or
content-length framing are not supported. Requests are limited to 8192 bytes and
32 headers; the encoded snapshot must not exceed 65536 bytes. A five-second
absolute socket-I/O deadline covers TLS handshake, headers and response. A peer
that stalls, sends invalid framing or fails mTLS gets no status. This is not a
full-featured HTTP server. The library does not limit concurrent callers or the
listener's backlog: the embedding application must enforce connection admission,
thread and resource limits, trusted listener scope, certificate lifetimes and
secure configuration. Do not expose it on WAN by default.

The status snapshot is supplied by the caller at construction and never updates
itself. There is no storage, freshness or heartbeat calculation, live controller
or transport to gateways. Unknown Protobuf values must still be handled as
unknown, and untrusted status data requires bounds and identity validation at its
point of receipt. TLS authentication does not certify the contents of a status
snapshot, or make it current. The CA and source snapshot are explicit trust
boundaries. Interface names may be opaque bytes and must be escaped for display.

## Verification

`cargo +1.90.0 test -p torii-controller --locked` exercises localhost-only TLS
with newly generated in-memory CA/server/client keys, authorized status decoding,
missing and untrusted client certificate rejection, request method/path/framing
and size limits, empty trust roots, and handshake timeout. The checks do not
exercise a deployed network, persistence, certificate revocation, hardware, a
separate implementation, or live gateway observation. Linux musl builds for
x86-64 and ARM64 were cross-compiled from macOS, not run there.
