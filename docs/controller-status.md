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

By default, the status snapshot is supplied at construction and never updates. An
opt-in local file source is described below. There is no gateway heartbeat, gateway ingestion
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
on its own. It exposes the current configured snapshot to every mTLS client trusted by
the supplied CA; by default it does not refresh status, provision identities, authorize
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
By default files are read once before binding; configuration is limited to 16 KiB, and each
certificate, private key and snapshot to 64 KiB. Unknown TOML fields are errors.
The operator must protect key files, verify the CA, and select a suitable snapshot;
file ownership and permissions are not validated. In static mode, changing files has no effect
until restart. A port of zero requests an OS-assigned port, which is printed on
startup.

### Opt-in dynamic snapshot

Add `snapshot_max_age_secs = 30` (an integer from 1 to 86400) to enable
file refresh. Each authenticated `GET /v1/status` opens `snapshot_protobuf` once,
reads at most 65537 bytes, decodes a bounded `GatewayStatus`, and serves one
consistent encoded frame. The producer must write a complete regular file in
the same local trusted directory and atomically rename it over the configured
path; never update it in place. The service does not write or watch the file.
Changing keys and other configuration still requires restart.

The snapshot must include `observed_at_unix_ms`, not in the future and no older
than the configured age according to the host wall clock. Missing files, unreadable
or non-regular files, oversized or malformed Protobuf, missing, stale or future
observation times and detected concurrent file changes return HTTP 503 with an
empty body; no last-known snapshot is served. If a valid file later appears,
the next request can succeed. Protobuf validity and timestamp freshness do not
authenticate the producer, prove the data is truthful or establish gateway
reachability. Clock changes affect freshness. Unknown protobuf fields may be lost
when decoding/re-encoding.

The operator must secure the file and every ancestor against untrusted modification,
use a local filesystem with expected atomic-rename semantics, and ensure the
producer follows the replacement protocol. The regular-file checks are not a
race-free security boundary against a malicious writer. File operations can block:
the five-second deadline is for **socket I/O only**, so inaccessible or stalled
filesystems may occupy a worker or delay shutdown. Do not use FIFOs, devices,
network filesystems, or paths writable by an untrusted process.

The configured worker limit is 1–32. At capacity, accepted connections are closed
without a response; the kernel listen backlog is OS-controlled. The existing
five-second absolute I/O deadline applies to every worker. Type Enter or close
standard input for graceful shutdown: the listener stops accepting and waits for
active workers to finish or time out. **EOF also stops the server**; an unattended
supervisor must keep stdin open and close it for graceful shutdown. The default
mode does not handle SIGTERM. On Linux only, `torii-status --sigterm
/absolute/path/status.toml` explicitly selects signal-driven shutdown: stdin is
ignored, SIGTERM is blocked before TLS initialization and future worker threads
and consumed by a dedicated `sigwait` thread, then the listener stops accepting
and joins active workers. A SIGTERM delivered before the process has blocked it
can still terminate it without drain, and SIGKILL never drains. The caller must
also ensure a normal inherited SIGTERM disposition and signal mask; this mode
does not validate or repair supervisor signal policy. Startup, stdout,
filesystem operations and scheduler delays are not bounded by the socket I/O
deadline; a supervisor must impose its own timeout and escalation, and cannot
infer a hard process-exit deadline from this mode. This is not a service-manager
integration. Loopback scope still permits access from other local processes, and
client certificates do not provide per-client authorization or revocation checking.

[Hosted Linux run 53141765089](https://github.com/Dodai-Tech/torii/actions/runs/53141765089) passed the loopback subprocess test: closed stdin did not stop the service, mTLS remained available, and SIGTERM drained an in-flight partial request before exit. This is not a service-manager or hard shutdown-bound test.

Localhost tests cover the binary with generated certificates and snapshot,
mutual-TLS access, shutdown, capacity rejection, and worker timeout. The manually
dispatched, unprivileged [controller Linux workflow](../.github/workflows/controller-linux.yml)
runs all controller targets' tests on GitHub-hosted Ubuntu using locked Rust 1.90.0,
and cross-builds the opt-in binary for x86-64 and ARM64 Linux musl. This workflow
passed in [hosted run 53065805448](https://github.com/Dodai-Tech/torii/actions/runs/53065805448). The Ubuntu localhost suite ran; musl cross-builds are not runtime or hardware verification and
it does not change the release binary set. Tests do not verify WAN use, independent
clients, production secrets, service-manager integration, or a deployed dynamic status producer. Local tests cover file replacement, failures, freshness and mTLS framing. The fixed Linux publisher-to-service test now also starts a real publisher with a missing config and requires its unsuccessful exit to leave the last file unchanged. It checks that the independently running status process serves that still-fresh file, returns 503 after it ages past a five-second limit, and serves the newly published file after a successful retry. The publisher processes and staleness polling have bounded waits; the test uses loopback mTLS and a private temporary directory. [Hosted run 53139944075](https://github.com/Dodai-Tech/torii/actions/runs/53139944075) passed last-valid snapshot retention, stale HTTP 503, and recovery after republication. It exercises an ordinary publisher error, not a kill or in-flight partial publication, stalled filesystem, clock discontinuity, production supervisor or guaranteed recovery latency.
