# Fusuma host API follow-up

**Keep the current desktop pin for prototype testing.** Its published APIs already
support an offscreen CPU frame and synthetic keyboard input. Neither requires a
new dependency, a desktop capture permission, or a browser. This is source
inspection, not proof of working Torii keyboard pagination or rendered layout.

## Existing desktop pin: 0.3.1

- The [desktop host input map](https://github.com/FusumaLabs/fusuma/blob/777957df571f972b944c25781cd9efcecc22d525/crates/fusuma-platform-desktop/README.md#L25-L35)
  maps Tab, Shift+Tab, arrows and Enter into Fusuma key events. The published
  [runner](https://github.com/FusumaLabs/fusuma/blob/777957df571f972b944c25781cd9efcecc22d525/crates/fusuma/src/reactive/program.rs#L708-L734)
  sends unhandled key events to the tree, and the [focus implementation](https://github.com/FusumaLabs/fusuma/blob/777957df571f972b944c25781cd9efcecc22d525/crates/fusuma-ui/src/focus.rs#L130-L225)
  handles activation and focus traversal. Torii has not verified that every
  pagination button is reachable, visible when focused, or usable after the set
  of buttons changes. Lack of those tests does not imply lack of toolkit support.
- The desktop crate publicly exports `Canvas`. The [published surface tests](https://github.com/FusumaLabs/fusuma/blob/777957df571f972b944c25781cd9efcecc22d525/crates/fusuma-platform-desktop/tests/surfaces.rs#L104-L149)
  show `Canvas::new(PixelFormat::Rgba8, width, height, FontSet::default())`,
  `Shell::new(app)`, rendering a frame, and inspecting `Canvas::pixels()`.
  [`Canvas::frame`](https://github.com/FusumaLabs/fusuma/blob/777957df571f972b944c25781cd9efcecc22d525/crates/fusuma-platform-desktop/src/canvas.rs#L230-L239)
  works without a host surface provider. A Torii fixture should fail if its CPU
  canvas is unavailable, not silently skip. Inject only synthetic catalog and
  snapshot data, drive traversal and activation, and check page transitions,
  focus visibility, and clipping at narrow and wide dimensions. This would not
  demonstrate OS event delivery, a physical keyboard, or screen-reader access.
  See the separate [manual review checklist](console-pagination-review.md).

## Registry and policy

On 2027-01-02, the crates.io sparse entries for `fusuma`,
`fusuma-platform-desktop`, and `fusuma-platform-web` still listed 0.4.0 as the
latest non-yanked version, each declaring Rust 1.90. The published 0.4.0 desktop
and wasm web manifests still request Fusuma `text`; the prior [locked feature
probe](console-font-qualification.md) found both build-time routes to
`ttf-parser` for these hosts. A fresh `cargo deny --frozen … check advisories`
against Torii's actual 0.3.1 desktop lock with a temporary config containing no
ignore list failed on [RUSTSEC-2026-0192](https://rustsec.org/advisories/RUSTSEC-2026-0192)
(`ttf-parser` 0.25.1, unmaintained, no patched version). No 0.4.0 fixture lock
was re-resolved in this follow-up. The existing prototype exception was not
changed. Offscreen rendering with the current prototype graph is not an
unsuppressed release path.

The [0.4.0 browser fixture instructions](https://github.com/FusumaLabs/fusuma/blob/b84b9cf2686fcb0e0c762a10c4be5ef4b611dcc9/crates/fusuma-platform-web/tests/host-browser/README.md#L47-L59)
cover canvas Tab, semantic focus, and outside-input isolation, and explicitly
separate synthetic events from owner-operated checks. This follow-up executed
none of them and produced no wasm artifact. The [web qualification blockers](console-web-probe.md)
remain open. Do not upgrade or add a browser host solely to exercise desktop
pagination.
