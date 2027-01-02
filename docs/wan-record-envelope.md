# WAN record envelope experiment

`torii_dhcp::wan_record_envelope` is an **offline, opt-in** framing and sender-sequencing codec for the WAN lease records that `torii-wan-dhcp` already prints to stdout. It changes no producer, no wire or stdout format used today, no service, and no executor. The foreground supervisor still emits bare records; `wan_reconcile::Reconciler` is untouched. Nothing in this experiment is wired into a running process.

The module exists because `wan_record_admission::Gate` needs an epoch, a contiguous sequence and a sampling time for every record, and the bare text protocol carries none of them. The envelope supplies exactly those three labels and the untouched record text in one bounded line:

```
torii-wan/1 epoch=<n> sequence=<n> sampled_at=<n> <record>
```

`<record>` is the existing line, unmodified: `withdraw reason=<reason>` or `lease address=… netmask=… router=… dns=… server=… renew_in=… rebind_in=… expires_in=…`. The version prefix, the three field names and their order are fixed. A line is at most 1152 bytes including the prefix and at most 1024 bytes of record — the same record bound the reconcile parser applies, so an emitted line always fits and a hostile line is rejected cheaply before any parsing.

## What the codec checks, and what it cannot

`decode` enforces framing only: the version prefix, the three fields in order with no duplicate or missing field, canonical decimal (`0` or no leading zero, no sign, at most 20 digits, u64 range), a nonzero epoch, a nonzero sequence, ASCII, printable record bytes, no leading, trailing or doubled space, and a record that begins with `withdraw ` or `lease `. It returns the labels and a borrowed slice of the record.

That is a **codec**, not authentication and not admission. A decoded frame proves only that those digits and that text arrived in canonical form within the bounds. It does not prove who wrote them, that the epoch was allocated once, that the sequence is contiguous over the whole stream (a truncated middle looks like a gap only to a consumer expecting contiguity), that the sampling clock is continuous or trustworthy, how long delivery took, who owns the WAN scope, or that any change is authorized. `Provenance::evidence(now, producer_alive)` copies the labels into the gate's `Evidence`, but `now` and `producer_alive` remain the caller's own observations. An offline test writes a valid line by hand, never through `Writer`, and shows the gate admitting it: framing is cheap to forge for anyone who can write the stream, which is a same-user or same-supervisor boundary in the current design.

## Sender-side sequencing

`Writer::new(epoch)` starts a stream at sequence zero and refuses epoch zero. The epoch must come from an independently verified, never-reused source — an API cannot detect a reused value, so it only refuses the obviously unusable one. Then, per frame:

- The first frame must be exactly `withdraw reason=startup`, at sequence one. A transient or terminal withdrawal cannot open a stream, and a second startup is refused.
- Every later frame takes the next contiguous sequence; the counter is checked arithmetic, so overflow (unreachable below 2^64 frames) refuses rather than repeats.
- `sampled_at` may not regress. Equal seconds are allowed, and a **forward jump is deliberately accepted**: the writer infers neither suspend nor expiry and never rewrites a record, so a consumer that ignores the jump cannot be saved by the codec. Only the gate's delivery budget converts such a record into a fenced stream.
- `withdraw reason=shutdown` and `withdraw reason=error` seal the writer after they are emitted; `nak` and `expired` do not, because acquisition may continue.
- Any refused frame seals the writer. A sealed writer emits nothing, so a failed stream cannot silently resume: restart means a new producer instance with a new verified epoch and a fresh startup, which is exactly what a gate bound to the old epoch then rejects.

## Limits

The envelope does not authenticate or integrity-protect the stream; it has no secret, no MAC and no signature. It does not allocate or verify epoch uniqueness, does not persist a sequence across process or machine restart, does not bound delivery, does not read a clock, and does not own or clean up WAN state. A non-cooperating writer can forge a canonical frame; a reused epoch is indistinguishable to a consumer that has not retained its own history. There is no consumer-side envelope reader in the runtime, no persistence of `Writer` state, and no evidence from Linux, suspend, a supervisor or a real WAN. Everything here is offline and deterministic.

## Verification

`cargo test --locked -p torii-dhcp --test wan_record_envelope` runs eight deterministic tests with synthetic time: round trip and canonical rendering, reordered/duplicated/non-canonical/oversize/non-ASCII/non-printable rejection, the largest acceptable line, first-startup and duplicate-startup rules, non-decreasing versus regressing sampling clocks, sealing after terminal withdrawals and after failures, producer restart into a gate bound to the old epoch, a suspend-like forward jump that the codec accepts and only the gate fences, and hand-written framing admitted to show the codec authenticates nothing. Five conditions of the codec were mutated by hand (equal-clock boundary, terminal reason set, doubled-space rule, startup rule, leading-zero rule); each mutation failed the suite and was reverted.

`cargo +1.90.0 test --locked -p torii-dhcp --bin torii-wan-dhcp stream_composition` composes the actual foreground notice serializer (with fake transport and clock) with `Writer`, text decoding, and `Gate`. The fixture binds each captured frame to a known epoch, sequence, and sample time before decoding; receive time and the positive liveness assertion are supplied separately. It verifies a conservative renewal deadline, restart fencing (including a timely old-epoch startup) and fresh-epoch acquisition, a missing sequence, and a delayed renewal rejected before the previous lease expires. No channel authentication, external timing bound, socket, or withdrawal executor is exercised.
