# DNS reply admission

`torii_apps::dns_reply_admission` is the bounded, pure validator for one received
DNS datagram. It is the piece the orchestration contract named as missing: the
[orchestrator](../crates/torii-apps/src/dns_proxy_orchestrator.rs) requires a
`Reply::Answer` to be "validated against the expected peer, transport,
transaction ID and complete question", and this module performs exactly that
check over bytes the caller already received.

It opens no socket, sends nothing, reserves no state per client, stores no
payload and never mutates a policy. Nothing in Torii calls it from a running
service yet, no port is bound, and DNS forwarding remains unavailable.

## What is checked, in order

1. **Bounds.** Undersized (< 12 octets) and oversized (> `MAX_DATAGRAM`, 4096
   octets) datagrams are refused before any field is read.
2. **Peer and ID.** The datagram must come from the address the attempt was sent
   to, and carry the transaction ID registered for it. `from` is the peer the
   adapter observed, never a value taken from payload.
3. **Shape.** `QR` must be set, the opcode must be `QUERY`, and the reserved `Z`
   bit must be clear. `AA`, `RD`, `RA`, `AD` and `CD` are accepted.
4. **Truncation.** `TC` yields `Truncated`, a distinct verdict: the upstream did
   answer, so it must not be reported as a transport failure.
5. **One echoed question.** `QDCOUNT` must be exactly 1 and the echoed name,
   type and class must equal the registered question. Names compare as canonical
   wire labels, lowercased once at registration and once at comparison
   ([RFC 4343](https://www.rfc-editor.org/rfc/rfc4343)).
6. **Structure.** Every record in the answer, authority and additional sections
   must lie inside the message and within the record bound. Compression pointers
   must target a strictly earlier offset, and the referenced name must end before
   the pointer. Bytes after the last declared record are rejected.

The reply's answer section is not interpreted: names, chains, bailiwick and
record data are the resolver's business, not this check's.

## Verdicts

| Verdict | Meaning | What the caller may do |
| --- | --- | --- |
| `Answer { answer, rcode, answers }` | A usable reply to this exact question | Report a policy answer for this attempt |
| `Truncated` | `TC` set: answered, but unusable here | Answer the client locally; never fail over |
| `Unrelated` | Another source, ID or question | Drop silently; touch no state or health |
| `Malformed` | Structurally invalid or beyond the bounds | Drop silently; touch no state or health |

Only `Answer` maps to an orchestrator reply, through `Verdict::reply`. `None`
means "no event": a datagram this module refused must never be turned into
`Reply::TransportFailure`, which would let a forged or damaged packet drive
failover. A transport failure is a timeout or socket error the adapter observed.

`NOERROR` with an empty answer section (NODATA) and `NXDOMAIN` are negative
answers ([RFC 2308](https://www.rfc-editor.org/rfc/rfc2308)). Every other
accepted code, `SERVFAIL` and `REFUSED` included, is still a response, so the
client sees the code the upstream sent.

## Bounds and their reasons

| Bound | Value | Reason |
| --- | --- | --- |
| Datagram | 4096 octets | Larger replies are refused rather than parsed |
| Name | 255 octets | RFC 1035 §2.3.4 |
| Records | 64 across all sections | One datagram cannot cost unbounded work |
| Pointers | backwards targets, shrinking read window | Referenced names cannot reach back to the pointer |

A legitimate large reply can exceed the record bound and is refused. That
refusal is deliberate: an unbounded walk is a cost an unauthenticated peer could
drive. Names may be compressed; a pointer is followed only if it targets an
earlier offset. The parser also shrinks the readable window to end at that pointer, preventing forward label walks from re-entering it.
The 255-octet name limit bounds the walk even in the worst legitimate case.

## Limits

- **No authentication of data.** A valid verdict means the datagram is a
  well-formed reply to this question from the configured address. It is not
  DNSSEC validation, does not prove the upstream was honest, and does not make
  the answer trustworthy.
- **No unpredictability.** The caller chooses the transaction ID, source port
  and socket lifetime. Reusing any of them weakens matching; this module cannot
  enforce randomisation and does not claim to.
- **No rate limiting or amplification defence.** A flood of `Unrelated` or
  `Malformed` datagrams is dropped cheaply, but nothing here counts or throttles.
- **No TCP fallback.** `Truncated` is reported and left to the caller. The
  pending attempt is cleared only by its deadline, so a truncated reply costs the
  remaining attempt time rather than an immediate failover.
- **No payload retention.** The caller must hold the reply bytes against the
  returned attempt token and forget both; nothing here stores either.
- **No answer-section policy.** Only structure is checked. An `Answer` may carry
  records the client cannot use.

## Evidence

`crates/torii-apps/tests/dns_reply_admission.rs` uses fixed, benign fixtures and
no sockets: a valid A reply, NXDOMAIN, NODATA, `SERVFAIL`, case-differing echoes,
foreign source, other ID, other name, other type, `TC`, an undersized and an
oversized datagram, an echoed query, a non-QUERY opcode, the reserved `Z` bit,
two questions, a record body past the end, a pointer to itself, a forward
pointer, a dangling pointer, a reserved label type, a name over 255 octets, a
backwards pointer chain that must be followed, and the record bound at 64 and
65. Unit tests in the module cover registration and name parsing.

`crates/torii-apps/tests/dns_proxy_orchestrator.rs` also feeds admission
verdicts into the orchestrator using an in-memory transport and scripted time.
Unrelated or truncated replies produce no policy event before the deadline.
At the deadline the fixture cancels the primary before sending to the fallback;
a matching NXDOMAIN then completes as a negative answer. This checks the
composition, not socket cancellation, resolver behavior, or a deployed proxy.

Mutation probes were run by hand on three conditions. Removing the reserved-`Z`
check made the suite fail; relaxing "strictly earlier" to "not later" made the
name tests hang, because a self-referential pointer no longer terminates. The
remaining conditions were not mutation-checked: the host was busy with an
unrelated build and each probe took several minutes. No packet, resolver, socket
or live network was exercised, and no hosted CI run has covered this change.
