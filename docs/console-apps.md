# Torii Apps console prototypes

The product direction is a Fusuma console for one router and homelab platform. Neither prototype below is a controller, LXC manager or installer. An app in the built-in catalog is not necessarily installed. No app, network, host or DNS setting is changed.

## Native Fusuma window

Run `cargo run --locked --manifest-path experiments/torii-console/Cargo.toml` to open a read-only native desktop prototype backed by Torii's actual built-in catalog. It shows app names and descriptive ports, not discovered services or published ports; a failure is presented as an error. This independent workspace uses the published Fusuma desktop stack without adding GUI dependencies to the headless gateway. See [the prototype README](../experiments/torii-console/README.md) for its separate tests, security check, platform limitations and verification status.

## Offline install-plan presentation

Run `cargo run --example apps_console` to print the catalog, AdGuard Home details, its plan for a sample ARM64 host and LAN, and a simulated catalog error. The target is illustrative and unverified. The preview renders the plan's target, runtime and isolation intent, declared app ports, and every unresolved prerequisite; it does not contact Incus or establish that a host, LAN, image, app version, or install method exists.

The state model in `crates/torii/examples/apps_console/model.rs` covers loading, error, browse, selection, preview and back. The current catalog rejects an empty apps list, so an empty catalog cannot be loaded as a successful state. A refresh clears selection and preview; a plan for a different app or a preview in the wrong state is rejected. Tests run through `cargo test --test apps_console_model` and the workspace gate.

## Future integration

The native window currently displays catalog data only, not the install-plan presentation. Connect a future controller through a non-blocking client, and explicitly show loading and retry states. Before enabling an install button, the **backend** must validate the target host, architecture, network, version, image provenance, requested privileges and resource limits; the UI presents the backend's plan and any blockers. Show persistent storage, administrative port exposure, and DNS behavior before confirmation. DNS adoption is a separate explicit operation; unavailable DNS must not silently fall back to unfiltered upstreams. An app restart or failure must not stop forwarding or console access.

The native prototype's unit tests verify catalog mapping and the Fusuma widget tree's success, empty and error text. Its process was smoke-started on macOS, but its window was not visually inspected; responsive and accessibility behavior and real controller integration remain unverified. The headless workspace gate does not include this separate package.
