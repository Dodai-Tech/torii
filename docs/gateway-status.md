# Gateway status contract

`crates/torii-protocol/proto/torii/gateway/v1/status.proto` defines a transport-neutral,
read-only Protobuf message. The crate generates `torii::status::v1` with prost at
build time using a vendored `protoc`; no system `protoc` is required. The schema
ships with the crate. See `cargo test -p torii --test status_wire` for a
cross-check between protoc and prost encoders/decoders.

`torii::status::observed` maps an explicitly supplied local interface inventory
into an available snapshot. Missing MTU/index values remain absent; interface
names are opaque platform bytes (raw Linux bytes), not necessarily UTF-8. Do
not render names without escaping. No hardware addresses, configuration, tokens,
or other secrets are included. A successfully read empty inventory is different
from an unavailable or unknown one. The timestamp is optional and supplied by
the caller; zero is distinct from absent. Gateway ID is opaque, supplied by the
caller and not authenticated. Interface state reflects Linux operational state,
not link-to-internet, host reachability or forwarding health.

The controller must derive online/offline/stale from its own authenticated
session/heartbeat and a defined clock/expiry policy; absence of a report is not a
self-reported offline state. None of those mechanisms exists yet. The code does
not open a socket, listen, enroll, authenticate or send data. The contract does
not set message or string size bounds; a future receiver must enforce explicit
frame, field and collection limits before accepting untrusted data. Protobuf
unknown enum numbers must be treated as unknown, not as online. Unknown fields
may be discarded by prost and should not be used as a transparent forwarding
mechanism.

Schema evolution is additive: never reuse field numbers or enum values, reserve
removed names/numbers, and preserve the `v1` package's wire semantics. When a
real controller exists, authenticate the gateway before trusting its ID or status,
and test independently versioned implementations over the selected transport.
The local wire test verifies message compatibility only. The separate
[controller status responder](controller-status.md) serves a caller-supplied
snapshot over mutual TLS; it does not ingest gateway reports or run a service.

## Verification

The local quality gate, Rust 1.90 workspace check, nightly Clippy, cargo-deny,
and compile checks for ARM64 and x86-64 Linux musl passed. The wire test uses
vendored protoc to encode data for prost to decode, then decodes prost output
with protoc. The Linux targets were cross-checked from macOS, not run; Kani and a
live controller were not tested. `cargo deny` reports duplicate `syn` and
`winnow` versions and unused license allowances.
