# Torii Apps console prototype

The product direction is a Fusuma console for one router and homelab platform. This milestone is an **offline, non-graphical presentation prototype**, not a controller, LXC manager or installer. It reads Torii's actual built-in catalog and uses its validated `InstallPlan`; the target is an illustrative, unverified selection. It does not contact Incus or establish that a host, LAN, image, app version, or install method exists.

Run `cargo run --example apps_console` to print the catalog, AdGuard Home details, its plan for a sample ARM64 host and LAN, and a simulated catalog error. The preview renders the plan's target, runtime and isolation intent, declared app ports, and every unresolved prerequisite. The ports are descriptive, not published. The example performs no network connection, host change, installation, or DNS update and exposes no Install action.

The state model in `crates/torii/examples/apps_console/model.rs` covers loading, error, browse, selection, preview and back. The current catalog rejects an empty apps list, so an empty catalog cannot be loaded as a successful state. A refresh clears selection and preview; a plan for a different app or a preview in the wrong state is rejected. Tests run through `cargo test --test apps_console_model` and the workspace gate.

## Fusuma integration path

At investigation time, crates.io listed `fusuma` 0.3.1; the local checkout (`68512b1`) declares Rust 1.90 and its `fusuma::reactive::Program` has a `Copy` message type, `update`, and a separate view. Torii has not added or built that dependency and no rendering, accessibility, interaction, or layout check has been performed. Keep the headless gateway free of UI dependencies: add a separate frontend crate once workspace, packaging, target and MSRV decisions are reviewed. Map the validated controller results into frontend state, use small copyable messages for user actions, and render loading, error, and preview via Fusuma. Keep blocking controller or catalog work out of the UI update/view path.

Before enabling an install button, the **backend** must validate the target host, architecture, network, version, image provenance, requested privileges and resource limits; the UI presents the backend's plan and any blockers. Show persistent storage, administrative port exposure, and DNS behavior before confirmation. DNS adoption is a separate explicit operation; unavailable DNS must not silently fall back to unfiltered upstreams. An app restart or failure must not stop forwarding or console access. No claim is made here that LXC, Incus, Proxmox, a controller, or a runnable appliance exists.

## Verification

The model is exercised with local Rust tests for transitions, absent entries, failure, rejected empty catalogs, mismatched plans and stale previews. The example was not checked visually. Real Fusuma widgets, controller messaging, image trust, network isolation, DNS policy, and live Incus behavior are future work requiring their own tests.
