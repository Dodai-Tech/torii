# LAN DNS adoption intent

`torii_apps::dns_adoption::plan` is an **offline, opt-in** plan, separate from `apps::plan_install`. An install intention does not adopt DNS. The caller must explicitly approve adoption, supply the gateway LAN/pool geometry and an app address, and choose either a distinct fallback resolver or fail-closed behavior. The catalog app must declare DNS on both TCP and UDP port 53. Its primary address must be a usable, non-allocatable LAN host distinct from the gateway; an on-LAN fallback must also be outside the DHCP pool. This checks only supplied data, not actual inventory, reservations or a running service.

The plan proposes a **gateway-owned DNS proxy**. The intended DHCP advertisement contains only the gateway proxy address. It deliberately does not advertise an ordered primary/fallback list: clients may use any advertised DNS resolver or cache settings across lease changes. The proxy does not exist yet. Its eventual implementation must define bounded health checks, TCP/UDP forwarding, switching and retry behavior, stale cache policy, and explicit fallback, and must avoid loops. A fallback resolver can bypass the primary's filtering and disclose queries; `FailClosed` can make DNS unavailable. Neither option implies automatic client compliance, DNSSEC behavior, or encrypted transport.

Before adoption, independently verify the app identity and LAN attachment, reserve its address outside the pool, verify both DNS transports and router-local policy, deploy and test the gateway proxy and the chosen fallback, and arrange separate DHCP rollout and rollback with clients' lease timing in mind. The plan does not install or inspect the app, start any service, modify DHCP, touch a firewall or resolver, verify fallback availability, expose WAN ports, or assert runtime health. Users can still manually configure alternate DNS; enforcement is out of scope. Current tests validate offline intent only, not client behavior or live DNS.

## Offline proxy routing policy

`dns_proxy_policy::Policy` is a deterministic, single-flight decision model built from an approved plan, not a DNS proxy. Each new question tries the primary, irrespective of past health. A correlated valid response, including NXDOMAIN, NODATA or another DNS error response, completes the question without fallback. A transport failure or exclusive deadline marks that endpoint unavailable and sends at most one attempt to the explicitly configured fallback; `FailClosed`, fallback failure, or expiry of the overall two-timeout budget returns failure. A stalled caller cannot extend the overall budget. Health is merely the last observed outcome, not a probe, hysteresis, or proof that a resolver is safe or available. Concurrent questions require separately bounded policy instances; the caller must bound their number.

Fallback may disclose the full question to a different operator, bypass filtering, or change answers; timeout does not prove that the primary did not receive the question, so both resolvers may see it. No DNSSEC, encrypted transport, caching, response validation, loop prevention, concurrency control, socket binding, TCP/UDP implementation, or live health checking is provided. Before connecting any adapter, validate the entire response against its upstream address, transport/session, DNS transaction identity and question, and retain an unambiguous per-attempt association across retries and client requests. An opaque policy token only correlates events **within one instance**; it is not random, authenticated, globally unique, or restart-safe. Never reuse it to accept stale packets after restart. The caller must enforce trusted monotonic suspend-aware milliseconds, drive deadlines even when no packets arrive, and terminate/close pending requests if the clock regresses or a policy is sealed. A decision to send is not evidence that a packet was sent or a resolver is reachable. These tests are offline and do not establish forwarding or privacy enforcement.

## Fixed loopback wire lab

`cargo run --locked -p torii-apps --example dns_loopback_lab -- --run` explicitly starts an unprivileged, finite experiment using only IPv4 loopback UDP sockets bound to ephemeral ports. It creates a client, an adapter, synthetic primary and fallback endpoints, and a wrong-source sender. The approved plan's documentation-only addresses select fixed in-process roles; packets are **never sent to those addresses**. One fixed DNS question and exact synthetic responses are supported; this is not a DNS parser or a server, and it accepts no addresses or arbitrary query input.

The first scenario checks that wrong-source and wrong-ID responses do not pass its exact-match correlation, leaves primary unanswered until the real policy deadline, sends a distinct transaction to fallback, ignores the stale primary attempt token, and returns a fixed A response with the client's original ID. The second returns NXDOMAIN from the primary and checks for absence of a fallback datagram over a bounded 100 ms window. All socket reads have timeouts; the lab exits after the scenarios. `cargo test --locked -p torii-apps --example dns_loopback_lab` separately checks exact matching of sender, ID, question, truncated and trailing data. The opt-in lab passed on macOS and [hosted Linux](https://github.com/Dodai-Tech/torii/actions/runs/53136731615). Raspberry Pi runtime remains untested.

These are synthetic loopback checks, not a DNS proxy, a complete DNS wire implementation, authenticated upstream validation, or evidence of production readiness. `Instant` and scheduling are sufficient only for this short experiment; a real service needs a trustworthy suspend-aware deadline clock and bounded concurrent I/O. Fixed transaction IDs and exact byte comparison are not secure DNS transport validation; another local process is outside this lab's trust model. No real resolver, TCP, DNSSEC, DNS caching, failure recovery, app health, DHCP adoption, LAN clients, filtering enforcement or WAN traffic is tested. The fixtures do not establish that a primary receiving a query cannot leak it, or that all client implementations respect the intended proxy.

## Standalone operator TOML

`dns_operator_intent::parse` reads a standalone UTF-8 TOML string, bounded to 16 KiB, not the gateway configuration or the app catalog. An empty document means no adoption intent. A present `[adoption]` section requires every field, including `adopt = true`, and rejects unknown fields. For example:

```toml
[adoption]
adopt = true
app_id = "adguard-home"
network = "home-lan"
gateway = "192.168.10.1"
lan_prefix = 24
pool_start = "192.168.10.100"
pool_end = "192.168.10.200"
primary = "192.168.10.2"
fallback = { mode = "fail_closed" }
```

A deliberately chosen resolver is written as `fallback = { mode = "resolver", address = "192.168.10.3" }`. The address is an example, not a default. Parsing alone does not grant approval. To construct an offline plan, the caller must explicitly supply `Approval::Granted` separately and a catalog `InstallPlan` whose app ID and network match the document. An absent section produces `None` regardless of approval; a present but unapproved intent is an error. The existing adoption planner still checks capability, addresses and pool geometry. `dns_operator_intent::schema()` exposes a generated JSON Schema for the document data model; schema validity does not replace the plan's semantic checks. The explicit offline CLI reads at most 16 KiB, uses only the embedded catalog and requires the separate approval flag even for an empty document:

```text
torii dns-adoption-schema
torii dns-adoption-preview intent.toml adguard-home host-1 aarch64 home-lan --approve-dns-adoption
```

The host, architecture and network are operator-supplied install-intent selections, not discovered facts. The schema command emits JSON; the preview reports unresolved app, proxy, fallback, DHCP, health and deployment blockers and does not authorize or change any runtime. A missing section reports no adoption, rather than a default. Only read an operator-trusted local file; this CLI is not a protected filesystem boundary. There is no DHCP integration or listener behind this API. Tests cover missing and malformed intent, unknown fields, approval, identity matching, fallback choices and semantic validation; they do not prove configuration corresponds to the real host, app, operator identity or service health.
