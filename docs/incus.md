# Incus runtime boundary

Torii aims to manage standalone Linux LXC system containers through Incus, separately from a future Proxmox backend. LXC containers share the host kernel: an unprivileged container is not a VM-grade security boundary. Do not run untrusted workloads on the gateway merely because this draft requests an unprivileged container.

## Current implementation

`torii::incus::container_request(name, fingerprint)` creates an **offline request draft** implementing Serde serialization. No command currently exposes it, and it does not connect to a daemon, install Incus or an app, alter networking, or switch DNS. It checks a conservative lowercase ASCII DNS-label name and full lowercase SHA-256 image fingerprint. The fingerprint denotes a local image only; its format is not evidence that the image is present, trusted, for the right architecture, or contains AdGuard.

The draft explicitly sets the instance type to `container`, `security.privileged` and `security.nesting` to `false`, `profiles` to an empty list, `devices` to an empty object, `start` to `false`, and `ephemeral` to `false`. The [Incus server implementation](https://github.com/lxc/incus/blob/main/cmd/incusd/instances_post.go) distinguishes an explicit empty profile list from an omitted one: it inherits the image or default profile only when the list is nil. The empty list avoids inheriting extra devices or security options in that implementation; effective settings still require live verification against the deployed Incus version. **The draft has no root disk and is not ready to send to Incus.** It also has no network attachment, resource limits, update policy, health check, or application installation. Serialized output is not proof of confinement; actual instance and project policies, image trust and the host must be verified.

Incus exposes its REST API over a local Unix socket or TLS; this module has no transport or authentication. Future provisioning must check daemon identity, API extensions and permissions, local image provenance and architecture, and resolved project policies; explicitly select restricted storage and network devices, enforce resource limits, and handle asynchronous operations, retries, recovery and rollback. In particular, Incus documents `start` as requiring the `instance_create_start` API extension. Protect the gateway's routing and management plane even when the app or its runtime stops. Do not grant the Torii UI broad host administration authority just by exposing a local Incus socket.

References: [official REST API overview](https://github.com/lxc/incus/blob/main/doc/rest-api.md), [official OpenAPI definition (`InstancesPost`, `InstanceSource`, and `/1.0/instances`)](https://github.com/lxc/incus/blob/main/doc/rest-api.yaml), and [instance security options](https://linuxcontainers.org/incus/docs/main/reference/instance_options/).

## Verification

Unit tests compare the serialized draft to the expected API-shaped JSON and cover malformed names and image fingerprints. They are mocked/offline checks, not a live Incus request. A real daemon, effective security settings, LXC creation, storage/network isolation, and Raspberry Pi/Proxmox behavior have not been verified. Proxmox uses a separate API and is not implemented here.
