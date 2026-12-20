# Namespace-only firewall executor

`lab_firewall::LabFirewall` creates and owns an empty Linux network namespace, then applies Torii's generated IPv4 table inside it. Initial creation and replacement go through `nft --check`, then a single nftables batch. Replacement deletes and recreates only `ip torii_gateway` in that batch. The API accepts a validated `Config`, not arbitrary nftables text. Cleanup removes the owned namespace. It does not expose a production apply command.

The executor requires explicit caller opt-in **and** a manually dispatched GitHub-hosted Linux runner. These environment checks prevent accidents, not deliberate bypass by a privileged user. It creates its own namespace rather than accepting a namespace name and refuses a target equal to the current namespace. Do not use on a host with untrusted privileged processes: the namespace name could be replaced between verification and execution. This is not a security sandbox.

The runnable example tests table creation, replacement, and an intentionally invalid two-command batch: it verifies both check and apply fail and the old table listing is unchanged. On a disposable manually dispatched Ubuntu VM only, build as the normal runner and use the exact binary via `sudo` preserving only the required GitHub environment values:

```text
cargo build --locked --example lab_firewall
sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME target/debug/examples/lab_firewall --disposable-ci-vm
```

An apply submission with an uncertain result marks the lab degraded and prevents further applies; close the namespace and start a fresh lab. The implementation has no timer, durable snapshots, crash recovery, concurrency control, transaction integration, management connectivity test, DHCP, routing setup, local-input protection, or IPv6. Atomic rejection of one nftables batch is **not** transaction rollback. Cross-platform guard and pure batch tests run locally; actual Linux nftables execution needs a disposable VM and remains unverified until run there.
