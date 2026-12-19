# Gateway configuration

Torii accepts one explicitly supplied TOML file, with no implicit defaults, layering, environment expansion, secrets, or host inspection. Every table and key below is required; unknown fields fail validation. The maximum file size is 65,536 bytes. See `examples/gateway.toml` for a complete example and `gateway.schema.json` for editor integration. The schema describes structure; runtime validation also checks the cross-field and IPv4 rules below.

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
