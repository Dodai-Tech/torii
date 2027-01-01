# Gateway configuration

Torii accepts one explicitly supplied TOML file, with no implicit defaults, layering, environment expansion, secrets, or host inspection. The WAN, LAN, and firewall keys below are required; LAN DHCP is optional. Unknown fields fail validation. The maximum file size is 65,536 bytes. See `examples/gateway.toml` for a complete example and `gateway.schema.json` for editor integration. The schema describes structure; runtime validation also checks the cross-field and IPv4 rules below.

| Key | Meaning |
|---|---|
| `wan.interface` | WAN interface name, 1–15 ASCII letters, digits, `.`, `_` or `-`, excluding `.` and `..`. |
| `wan.address` | `"dhcp"` (the only supported WAN intent). |
| `lan.interface` | LAN interface name under the same rules; must differ from WAN. |
| `lan.address` | Unicast IPv4 address, not 0/8, loopback, link-local, multicast, reserved class E, or the chosen subnet's network or broadcast address. |
| `lan.prefix` | IPv4 prefix length, 1–30. |
| `firewall.wan_ingress` | Must explicitly be `"deny"`. |

`torii validate FILE` reports validity; `torii plan FILE` prints a deterministic intent summary. Neither checks whether interfaces exist, if a LAN overlaps the WAN, or whether the desired network is usable. The WAN ingress policy is not implemented or enforced. No command currently configures firewall, routing, NAT, DHCP or DNS.

After changing the config model, regenerate the JSON schema with `UPDATE_SCHEMA=1 cargo test schema_is_current` and commit it; the ordinary tests reject stale schema.

## Optional LAN DHCP

Adding this section is explicit operator intent, not an instruction to start a listener. The CLI currently does not start DHCP; `torii_dhcp::configured::sessions` constructs in-memory sessions from validated settings. Existing files without this section remain valid. For example:

```toml
[lan.dhcp]
pool_start = "192.168.10.100"
pool_end = "192.168.10.200"
dns = ["192.168.10.1", "192.168.10.53"]
capacity = 128
offer_seconds = 30
lease_seconds = 3600

[[lan.dhcp.reservations]]
address = "192.168.10.120"
mac = "02:00:00:00:00:01"

[[lan.dhcp.reservations]]
address = "192.168.10.121"
client_id = "01:02:03"
```

The pool is an inclusive usable range within the LAN subnet; it may contain the gateway, which is never allocated. `dns` must contain 1–63 distinct usable IPv4 addresses, none allocatable from the pool. Values are advertised in the operator's chosen order, with **no implicit public resolver**. A list is not a DNS availability check or guaranteed client fallback; adoption of an app as DNS and its failure policy remain separate operator decisions. Capacity must be 1–4096 and both lifetimes must be nonzero seconds.

Reservations are optional and limited to 4096. Each uses an in-pool address other than the gateway and exactly one identity: six colon-separated hexadecimal octets for `mac`, or 2–255 colon-separated hexadecimal bytes for `client_id` (DHCP option 61). Identity and address must each be unique. A MAC reservation matches only requests without option 61; the two identity types are distinct. These identifiers are spoofable, and neither reservations nor leases are persistent. Validation does not detect devices already using an address. The schema describes the fields; config loading enforces subnet, pool, resolver and uniqueness constraints.
