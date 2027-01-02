#!/usr/bin/env nu
# ──────────────────────────────────────────────────────────────────────────────
# Torii — Standalone Fusuma Console gate
# ──────────────────────────────────────────────────────────────────────────────
# The Console is its own workspace, so `just check-all` and the root CI never
# compile it. This is its gate: the native desktop host, the Console's own
# lockfile and its own dependency policy.
#
# The workflow (.github/workflows/console-linux.yml) installs Rust 1.90 as the
# default toolchain, so here the commands run on the project MSRV in CI. A
# local run uses whichever toolchain the developer has; CI decides.
#
# It compiles and tests the Console. It opens no window, reads no snapshot file
# and contacts no gateway, so passing here is not a UI, rendering,
# accessibility, browser or deployment check (docs/console-ci.md).
#
# The advisory exception for the unmaintained, build-only `ttf-parser` lives in
# experiments/torii-console/deny.toml and is reviewed with the Console. Do not
# widen it here, and do not carry it into another package.
#
# Usage: nu scripts/ci/console_linux.nu [--skip-deny]
# ──────────────────────────────────────────────────────────────────────────────

def run_step [label: string, cmd: closure]: nothing -> bool {
    print $"(ansi cyan)▶(ansi reset) ($label)"
    let r = (do $cmd | complete)
    if $r.exit_code == 0 {
        if ($r.stdout | lines | any {|line| $line == "console_snapshot_fixture=passed" }) {
            print "console_snapshot_fixture=passed"
        }
        print $"(ansi green)  ✔ ok(ansi reset)"
        true
    } else {
        print $"(ansi red)  ✗ failed(ansi reset)"
        if ($r.stdout | str trim | is-not-empty) { print $r.stdout }
        if ($r.stderr | str trim | is-not-empty) { print $r.stderr }
        false
    }
}

def main [--skip-deny] {
    print $"(ansi cyan)══ Torii — Console gate ══(ansi reset)"
    mut ok = true
    $ok = (run_step "cargo fmt --manifest-path experiments/torii-console/Cargo.toml --all -- --check" {
        cargo fmt --manifest-path experiments/torii-console/Cargo.toml --all -- --check
    }) and $ok
    $ok = (run_step "cargo clippy --locked --manifest-path experiments/torii-console/Cargo.toml --all-targets -- -D warnings" {
        cargo clippy --locked --manifest-path experiments/torii-console/Cargo.toml --all-targets -- -D warnings
    }) and $ok
    $ok = (run_step "cargo test --locked --manifest-path experiments/torii-console/Cargo.toml" {
        let tests = (cargo test --locked --manifest-path experiments/torii-console/Cargo.toml -- --format pretty | complete)
        if $tests.exit_code != 0 {
            print $tests.stdout
            print $tests.stderr
            exit $tests.exit_code
        }
        for name in [
            "snapshot::tests::argument_limits_and_epoch_fail_closed"
            "snapshot::tests::local_file_is_bounded_and_fresh_only_at_load"
            "status::tests::local_file_view_never_labels_results_live_or_simulated"
        ] {
            if ($tests.stdout | lines | any {|line| $line == $"test ($name) ... ok" }) == false {
                print -e $"Missing successful Console snapshot check: ($name)"
                exit 1
            }
        }
        print "console_snapshot_fixture=passed"
    }) and $ok
    if not $skip_deny {
        $ok = (run_step "cargo deny --manifest-path experiments/torii-console/Cargo.toml --config experiments/torii-console/deny.toml check" {
            nu scripts/tools.nu ensure cargo-deny
            cargo deny --manifest-path experiments/torii-console/Cargo.toml --config experiments/torii-console/deny.toml check
        }) and $ok
    }
    if not $ok {
        print $"(ansi red)✗ Console gate FAILED(ansi reset)"
        exit 1
    }
    print "console_linux=passed"
}
