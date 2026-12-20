# Torii Apps catalog: offline foundation

This library prototype describes applications and produces **non-executable intent**. It does not install AdGuard Home, connect to Incus or Proxmox, create containers, validate LAN isolation, publish ports, configure DNS, or change a host. No GUI or CLI is included. None of the metadata is proof that a package, image, app version or architecture works.

## Data and validation

The embedded default is [`catalog/apps.toml`](../catalog/apps.toml), validated through the same parser as overrides. It lists AdGuard Home, declared target architectures (`aarch64`, `x86_64`), descriptive capabilities and example service ports. Ports describe listeners inside the future guest; they are not host bindings or firewall rules. UI port 3000 describes initial setup, not every possible configured admin port. No image, release version, installer or privileged container capability is specified.

`torii::apps::load_catalog` takes optional user and project TOML strings, **not paths**: the caller controls all file I/O. Each supplied file replaces the whole preceding catalog, in built-in → user → project order, and each layer is validated even if a later one replaces it. Invalid layers produce a source-labelled error. Unknown fields, duplicate app IDs, unsafe labels, zero ports, unknown transports, empty capabilities or architectures, and oversized documents are rejected. The committed [JSON schema](apps-catalog.schema.json) tracks structure; Rust validation also applies constraints the schema does not describe. To regenerate it, run `UPDATE_SCHEMA=1 cargo test apps::tests::schema_is_current`.

`InstallRequest` requires an app ID and explicit Incus host, architecture and LAN network identifiers. `plan_install` checks the identifiers, app existence and declared architecture. It returns an immutable snapshot of those selections and descriptive metadata, plus unresolved prerequisites. The identifiers are not discovered or verified; in particular calling a network a LAN does **not** make it isolated. The plan does not assert installation readiness and grants no permissions. A future executor must independently validate identity, authorization, isolation and capabilities immediately before acting.

## Before real installations

- Select and verify immutable container image identities, guest OS and pinned application releases for each architecture; establish provenance and update policy.
- Design Incus authentication and least privilege; use unprivileged containers. Define storage, resource limits, backups, networking, DNS behavior and app health checks.
- Show a preview and ask for confirmation. Installing an app must never silently change DNS or expose it to WAN. Avoid arbitrary scripts and uncontrolled privileges.
- Prove install, update, rollback and removal in an isolated Linux VM, including loss of the app without loss of gateway forwarding or Torii management. Shared-kernel containers are not VM-grade isolation.
- A later Proxmox API backend can manage existing native LXCs. It is not implemented here.

## Verification

The catalog tests exercise valid ARM64/x86-64 plans, deterministic output, malformed and unsafe metadata, unknown/unsupported targets, layer precedence and schema freshness. These are unit tests, not runtime validation: no Linux VM, Incus, container, AdGuard installation, DNS, UI or network integration has been tested by this module.
