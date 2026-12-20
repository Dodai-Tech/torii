# torii

Offline gateway configuration parser, validator, and nftables preview, plus a read-only Linux interface inventory and CLI. See the [workspace README](../../README.md) and [configuration reference](../../docs/configuration.md). No networking or firewall changes are performed. The configured Kani harness targets only subnet-mask arithmetic for all IPv4 bit patterns and prefixes 1–30; Kani has not yet been run on this change. See [development notes](../../docs/development.md) for proof and security test limits.
