# Fusuma font dependency qualification

This is a dependency investigation, not a vulnerability exploit claim or release approval. Torii's separate desktop prototype currently has an explicit, prototype-only exception for [RUSTSEC-2026-0192](https://rustsec.org/advisories/RUSTSEC-2026-0192): `ttf-parser` is **unmaintained**, not reported here as a particular demonstrated exploit. Do not copy that exception to the web graph or weaken the root policy. No Fusuma or Console dependency was changed in this investigation. See also the [web probe](console-web-probe.md).

## Exact paths and feature behavior

On 2027-01-01, the checked-in Console lock SHA-256 was `1c66fa94918ed85804bb96acbde901d72c563c4df06de5e5f98f44ae56306b13`. `cargo +1.90.0 tree --locked --manifest-path experiments/torii-console/Cargo.toml -i ttf-parser@0.25.1` shows two build-dependency routes under `fusuma-fonts 0.3.1`:

```text
fusuma-fonts --build--> ttf-parser 0.25.1
fusuma-fonts --build--> ab_glyph 0.2.33 --> owned_ttf_parser 0.25.3 --> ttf-parser 0.25.1
```

The second route exists when the `atlas` feature is selected; the first is unconditional whenever `fusuma-fonts` is built. `fusuma-fonts`' published build script uses `ttf-parser` for font-name and weight checks and, for atlas generation, positioning/kerning; `ab_glyph` participates in atlas generation. Replacing only the direct parser leaves the atlas route, and removing only the atlas route leaves the direct build dependency. Build-only means the parser runs during builds, not that it is shipped as a runtime dependency; it does not eliminate dependency-policy or supply-chain concerns.

The published 0.3.1 and 0.4.0 desktop host manifests request Fusuma `std`, `toml`, `sumie`, `text`, and `icons` with Fusuma defaults disabled. The corresponding web hosts request `std`, `toml`, `sumie`, and `text` on wasm, also with defaults disabled. Both versions' Fusuma `text` enables `fonts`; their `fonts` includes `fusuma-fonts` and `sumie?/fonts`. The inspected feature tree for the 0.4.0 web target shows `sumie/fonts` enables the `fusuma-fonts/atlas` feature. Selecting a different bundled family changes font data, not this parser dependency. Turning off Fusuma defaults in the application cannot turn off features required by the host because Cargo features are additive.

## Locked fixture observations

Disposable edition-2024, Rust-1.90 fixtures used exact matching `fusuma` and `fusuma-platform-desktop` or `fusuma-platform-web` versions. In each, Fusuma had `default-features = false`; `bare` had no application-selected Fusuma features, while `legible` added the supported `fonts-legible` preset. The fixture package name was `font-audit-<host>-<variant>`. Each generated its own lock using Cargo 1.90, then ran `cargo +1.90.0 tree --locked --target <target> -i ttf-parser@0.25.1` (desktop: `aarch64-apple-darwin`, web: `wasm32-unknown-unknown`) and unsuppressed `cargo deny check advisories`. All eight selected `ttf-parser 0.25.1` through both build routes and **failed** on RUSTSEC-2026-0192:

| Fusuma / host | Variant | SHA-256 of tested `Cargo.lock` |
| --- | --- | --- |
| 0.3.1 desktop | bare | `4b5721d1f16db4074b32b1739b87d3f16cecae19377c6d8e496c471ee6dadb3f` |
| 0.3.1 desktop | legible | `ad2ea7f2bc175f3ed2a75b88f50304ef44ed32e5d30e250e3550d5cbaeaf91de` |
| 0.3.1 web | bare | `93aad3c5db8e9d186f35a6a0adad7c62cc34ad0500c8e8700fdd4af1c956d238` |
| 0.3.1 web | legible | `470f9e8df9ecc4a93bf9c358c99d3c4f7aafc7e5d14f1ae1d1f41d1e09e2cb39` |
| 0.4.0 desktop | bare | `acd6e9fdaedf208fbcb1153748c534ff9fcad34a014104b77bd4becb07c50c42` |
| 0.4.0 desktop | legible | `a76c1b2ef6293de38798013c03ae5a77ccb00928c6b28611aca997bf6dce008d` |
| 0.4.0 web | bare | `7cac272c2f44b16c4f7cf398dc946b3a296f02801dd27ad59b5a9f8111b82616` |
| 0.4.0 web | legible | `9c1a3812c2bd763f4fb8d54c2e6ce94f23d833a20262a85d344f0d43269e5d36` |

As a control, a 0.4.0 **core-only** fixture with `fusuma = { version = "=0.4.0", default-features = false }` and no host had no selected `ttf-parser` according to `cargo tree -i` and passed unsuppressed `cargo deny check advisories` for its lock (`91cc5ea66df10ead5562d4eb9a35aaebf1785a4c42fbe0e8ddf09d89081a26c8`). It is not a desktop or browser Console and does not qualify text rendering. Separately, running cargo-deny against the actual checked-in Console lock with a temporary config containing `[advisories] yanked = "deny"` and **no ignore list** failed on the same advisory. Existing Console policy was not modified.

These are graph and advisory checks, not successful host or wasm builds, rendering tests, exhaustive tests of all feature combinations, or proof about all published releases. Registry metadata reported 0.4.0 as latest at inspection; later releases and exact transitive resolutions must be checked anew. The fixture locks were temporary and removed, so their hashes identify the observations, not reproducible archived release inputs. A future release needs its own retained exact lock and full policy audit.

## Proposed upstream work and acceptance

Ask Fusuma maintainers to evaluate a maintained parser for bundled font metadata and a maintained atlas rasterization/kerning chain, or another reviewed design that removes **both** routes without dropping required text/atlas behavior. This is a proposal, not a claim that a particular replacement is API-compatible, maintained, licensed suitably, MSRV-compatible, or already available. Preserve reproducible generated font metadata, family/weight validation, kerning behavior, bundled font licenses and the desktop/web text contract. Test malformed font inputs, variable weights, kerning and atlas pixel parity, all supported presets, no-font/no-alloc and atlas feature combinations, and Rust 1.90 builds. Audit all transitive dependencies and publish a reviewed compatible release before Torii adopts it.

For Torii, re-resolve and retain exact candidate desktop and web locks, show `cargo tree -i ttf-parser` contains no selected route, run **unsuppressed** advisory, license, source and MSRV gates for each actual graph, and verify native and wasm rendering and accessibility separately. If an alternative is proposed, review its build-time data provenance and security instead of assuming pre-generated data is inherently safe. No production browser endpoint or bypass of the existing mTLS/authentication requirements follows from resolving a build dependency.
