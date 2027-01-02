# Fusuma Console pagination review

This is a manual checklist, not visual evidence. Use a disposable desktop or
inspect only the Console window. If capturing evidence, target that window
explicitly; skip capture if ownership cannot be confirmed without inspecting
other windows. Do not change screen-recording permissions.

1. Build and launch the standalone Console with `cargo +1.90.0 run --locked
   --manifest-path experiments/torii-console/Cargo.toml`. Use the embedded
   catalog and simulated status to check that navigation and provenance remain
   visible. The embedded catalog may fit on one page.
2. For a two-page visual check, use an isolated fixture build that injects 45
   synthetic apps via the presentation seam, and load a trusted synthetic
   Protobuf snapshot with 20 interfaces and a recent observation time using
   `--snapshot ABSOLUTE_PATH --max-age-secs 3600`. Do not use gateway data.
3. At narrow and wide window sizes, check that the catalog shows rows 1–40,
   then 41–45, and interfaces show rows 1–16, then 17–20. Scroll to the controls
   and click Next and Previous. Check that rows are neither repeated nor
   omitted across the boundary, controls remain reachable, Previous is absent
   on the first page and Next is absent on the last, and switching tabs
   preserves each list's position. Check that historical status stays labeled
   historical and that long labels visibly indicate shortening.
4. Record platform, commit, window sizes, and each observed result separately.
   Pointer navigation does not establish keyboard or screen-reader access.

The fixture values are already exercised by `catalog_pages_reach_every_app_instead_of_only_the_first`
and `interface_rows_are_paged_and_counted_instead_of_cut_off`. These tests check
widget content, not viewport clipping, focus, contrast, or rendered pixels.
