# Torii Apps console prototype

The product direction is a Fusuma console for one router and homelab platform. This milestone is **not a GUI, catalog, controller, LXC manager or installer**. It is an offline presentation-state prototype with an illustrative AdGuard Home row. It does not read a real catalog or contact Incus, and the sample is not an installable recipe or a verified release.

Run `cargo run --example apps_console` to print the sample browse, details and preview states and a simulated catalog error. The example uses fabricated host information. No command, network connection, host change, installation or DNS update is performed. The preview has no Install action.

The small state model in `crates/torii/examples/apps_console/model.rs` covers loading, empty, error, browse, selection, preview and back. A catalog refresh clears a selection and preview so an old selection cannot survive new data. An unrecognized selection or preview in the wrong state is a no-op. Its tests run as `cargo test --test apps_console_model` and are included in `cargo test --workspace`. This is a demonstration seam, not a second catalog or backend API: replace the example's `App` values and preview text with typed, validated controller/core results when those contracts exist. Do not copy the synthetic entry into an install catalog.

## Fusuma integration path

At investigation time, crates.io listed `fusuma` 0.3.1; the local checkout (`68512b1`) declares Rust 1.90 and its `fusuma::reactive::Program` has a `Copy` message type, `update`, and a separate view. Torii has not added or built that dependency and no rendering, accessibility, interaction, or layout check has been performed. Keep the headless gateway free of UI dependencies: add a separate frontend crate once workspace, packaging, target and MSRV decisions are reviewed. Map controller responses into frontend state, use small copyable messages for user actions, and render loading/empty/error and preview via Fusuma. Keep blocking controller or catalog work out of the UI update/view path.

Before enabling an install button, the **backend** must validate the target host, architecture, network, version, image provenance, requested privileges and resource limits; the UI presents the backend's plan and any blockers. Show persistent storage, administrative port exposure, and DNS behavior before confirmation. DNS adoption is a separate explicit operation; unavailable DNS must not silently fall back to unfiltered upstreams. An app restart or failure must not stop forwarding or console access. No claim is made here that LXC, Incus, Proxmox, a controller, or a runnable appliance exists.

## Verification

The model is exercised with local Rust tests for transitions, absent entries, failure, empty results and stale previews. The example prints only demo data and was not checked visually. Real Fusuma widgets, controller messaging, actual catalog entries, image trust, network isolation, DNS policy, and live Incus behavior are future work requiring their own tests.
