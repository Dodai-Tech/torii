# Namespace-only firewall executor

`lab_firewall::LabFirewall` creates and owns an empty Linux network namespace, then applies Torii's generated IPv4 table inside it. Initial creation and replacement go through `nft --check`, then a single nftables batch. Replacement deletes and recreates only `ip torii_gateway` in that batch. The API accepts a validated `Config`, not arbitrary nftables text. Cleanup removes the owned namespace. It does not expose a production apply command.

The executor requires explicit caller opt-in **and** a manually dispatched GitHub-hosted Linux runner. These environment checks prevent accidents, not deliberate bypass by a privileged user. It creates its own namespace rather than accepting a namespace name and refuses a target equal to the current namespace. Do not use on a host with untrusted privileged processes: the namespace name could be replaced between verification and execution. This is not a security sandbox.

The runnable example tests table creation, replacement, and an intentionally invalid two-command batch: it verifies both check and apply fail and the old table listing is unchanged. It then builds a fixed, disconnected two-peer topology: forwarding succeeds, a valid candidate with a mismatched LAN subnet disrupts it while the gateway IP stays reachable, and explicitly reapplying the known-good config restores it in the same topology. On a disposable manually dispatched Ubuntu VM only, build as the normal runner and use the exact binary via `sudo` preserving only the required GitHub environment values:

```text
cargo build --locked --example lab_firewall
sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME target/debug/examples/lab_firewall --disposable-ci-vm
```

An apply submission with an uncertain result marks the lab degraded and prevents further applies; close the namespace and start a fresh lab. The explicit restore is test orchestration, not automatic rollback: there is no timer, journal integration, crash recovery, concurrency control, real management service, DHCP, host routing setup, local-input protection, or IPv6. Atomic rejection and explicit restoration are **not** timed transaction rollback. Cross-platform guard and pure batch tests run locally; the added topology and restoration phase require a disposable Linux VM and remain unverified until run there.
