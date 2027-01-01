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
snapshot over mutual TLS; the loopback foreground service does not ingest remote gateway reports.

## Local snapshot publication

`torii status-publish <config.toml> <gateway-id> </absolute/path/snapshot.pb>` is an explicit **one-shot** Linux inventory producer for the [loopback status service's refresh mode](controller-status.md). It reads and validates the bounded operator configuration before collecting local Linux sysfs inventory; validation is a precondition only, not a claim that the config is applied, and no config or hardware addresses appear in the Protobuf. The operator supplies an opaque 1–128 byte ASCII ID (`A–Z`, `a–z`, `0–9`, `_`, `.`, `-`); it is not authenticated. The timestamp is local wall-clock Unix milliseconds. Inventory collection errors fail the command; missing individual sysfs attributes remain absent, and the sysfs view itself is not atomic. Inventory is sorted, capped at 1024 interfaces with names at most 255 bytes, and the encoded file is capped at 65536 bytes. It does not collect traffic or reachability and never modifies network state.

The absolute output must be a dedicated filename in an existing private local directory (no group/other access); its parent must not be a symlink, and **the directory and every ancestor must be trusted and non-replaceable by untrusted users**. Existing outputs must be singly linked regular files, never symlinks. The producer creates a same-directory exclusive temporary file with permissions at most `0600` (further restricted by umask), synchronizes it, renames it over the destination, and synchronizes the directory. A failure before rename preserves the old file; a directory-sync failure after rename can report failure even though the new file is present. Neither atomic replacement nor file synchronization guarantees power-loss durability on every filesystem. Only trusted, serialized producers may write to that directory. The controller process must be able to traverse and read this private path (normally run it as the same service UID); do not broaden access by making the directory world-readable. Never select an unrelated important file as the destination; the CLI rejects the input config itself but cannot identify every important file. Changing a trusted path concurrently violates the security boundary.

Nothing is scheduled automatically. An operator must run the one-shot command repeatedly at an interval shorter than the controller's configured `snapshot_max_age_secs`, ensure a working wall clock and monitor failures. If publication stops, the existing last snapshot remains on disk; the refresh service returns HTTP 503 after it ages out, or immediately if the timestamp is in the future. Non-Linux inventory fails rather than publishing an empty observation. This is local publication, not gateway enrollment, controller transport, online detection, authorization, or evidence of forwarding health.

## Verification

The manually dispatched [controller Linux workflow](../.github/workflows/controller-linux.yml) includes an end-to-end loopback test that runs the actual `torii status-publish` against Linux sysfs and serves that file through the actual refresh-mode `torii-status` binary using generated test certificates. It checks the published ID and loopback interface, a successful mTLS Protobuf response, stale and malformed snapshots returning 503, recovery after republishing, and shutdown. The [first hosted run](https://github.com/Dodai-Tech/torii/actions/runs/53071898520) stopped at a Linux detection check that compared the distribution name with `Linux`. After correcting the check, the [hosted rerun](https://github.com/Dodai-Tech/torii/actions/runs/53072202490) passed. The test does not cover deployed certificates, remote transport, or controller/gateway enrollment.

The local quality gate, Rust 1.90 workspace check, nightly Clippy, cargo-deny,
and compile checks for ARM64 and x86-64 Linux musl passed. The wire test uses
vendored protoc to encode data for prost to decode, then decodes prost output
with protoc. The Linux targets were cross-checked from macOS, not run; Kani and a
live controller were not tested. `cargo deny` reports duplicate `syn` and
`winnow` versions and unused license allowances.
