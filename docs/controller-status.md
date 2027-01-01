# Experimental mTLS status responder

`torii-controller::StatusEndpoint` is an opt-in, read-only library seam, **not a
complete controller**. The caller constructs it from a `GatewayStatus` snapshot,
DER server certificate chain and private key, and one or more DER client CA
trust anchors. rustls (with its aws-lc-rs provider) validates client certificate
chains; anonymous clients are not allowed. The caller supplies and protects the
keys and chooses which certificates to trust. Every certificate accepted by the
configured client CA has identical access to the snapshot. There is no enrollment,
per-identity authorization, revocation checking, certificate reload, or mapping
of a gateway ID to an authenticated identity. Deployments must not treat a
certificate or a self-reported gateway ID as authorization for other operations.
No configuration writes or gateway forwarding dependencies are introduced.

The `StatusEndpoint` itself does not bind or accept sockets or spawn threads: the caller passes
one accepted `TcpStream` to `serve_connection`. It then handles one HTTP/1.1
request and closes the connection. Only `GET /v1/status` returns the supplied
snapshot as `application/protobuf`; other GET paths return 404, other methods
return 405. A single nonempty Host is required. Request bodies and transfer or
content-length framing are not supported. Requests are limited to 8192 bytes and
32 headers; the encoded snapshot must not exceed 65536 bytes. A five-second
absolute socket-I/O deadline covers TLS handshake, headers and response. A peer
that stalls, sends invalid framing or fails mTLS gets no status. This is not a
full-featured HTTP server. The endpoint alone does not limit concurrent callers or the listener's backlog. The optional loopback service below supplies bounded admission.
The operator is responsible for certificate lifetimes and secure configuration.

The status snapshot is supplied by the caller at construction and never updates
itself. There is no storage, freshness or heartbeat calculation, gateway ingestion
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

## Opt-in loopback service

`torii-status` is a foreground experimental executable. It only binds a literal
loopback IPv4 or IPv6 address, requires an explicit TOML file, and never starts
on its own. It exposes the same static snapshot to every mTLS client trusted by
the supplied CA; it does not refresh status, provision identities, authorize
individual clients, or offer any configuration writes. Example (replace paths;
all paths, including the config filename, must be absolute):

```toml
listen = "127.0.0.1:8443"
max_workers = 4
server_cert_der = "/secure/torii/server-cert.der"
server_key_pkcs8_der = "/secure/torii/server-key-pkcs8.der"
client_ca_der = ["/secure/torii/client-ca.der"]
snapshot_protobuf = "/secure/torii/status.pb"
```

Start explicitly using `cargo run --locked -p torii-controller --bin torii-status
-- /absolute/path/status.toml`. The server certificate is one DER leaf with no
extra intermediates; its PKCS#8 private key is DER. The 1–16 client trust anchors
are each DER certificates. The snapshot is a prost-encoded `GatewayStatus`.
Files are read once before binding; configuration is limited to 16 KiB, and each
certificate, private key and snapshot to 64 KiB. Unknown TOML fields are errors.
The operator must protect key files, verify the CA, and select a suitable snapshot;
file ownership and permissions are not validated. Changing files has no effect
until restart. A port of zero requests an OS-assigned port, which is printed on
startup.

The configured worker limit is 1–32. At capacity, accepted connections are closed
without a response; the kernel listen backlog is OS-controlled. The existing
five-second absolute I/O deadline applies to every worker. Type Enter or close
standard input for graceful shutdown: the listener stops accepting and waits for
active workers to finish or time out. **EOF also stops the server**; an unattended
supervisor must keep stdin open and close it for graceful shutdown. No signal
handler is installed; SIGTERM/SIGKILL do not provide this drain guarantee. Loopback
scope still permits access from other local processes, and client certificates do
not provide per-client authorization or revocation checking.

Localhost tests cover the binary with generated certificates and snapshot,
mutual-TLS access, shutdown, capacity rejection, and worker timeout. The manually
dispatched, unprivileged [controller Linux workflow](../.github/workflows/controller-linux.yml)
runs all controller targets' tests on GitHub-hosted Ubuntu using locked Rust 1.90.0,
and cross-builds the opt-in binary for x86-64 and ARM64 Linux musl. This workflow
passed in [hosted run 53065805448](https://github.com/Dodai-Tech/torii/actions/runs/53065805448). The Ubuntu localhost suite ran; musl cross-builds are not runtime or hardware verification and
it does not change the release binary set. Tests do not verify WAN use, independent
clients, production secrets, service-manager integration, or a changing status source.
