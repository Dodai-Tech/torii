#!/usr/bin/env nu
# ── Torii · test_workflows.nu ────────────────────────────────────
# GitHub and Gitea run the same CI, except for GitHub-only auto-merge,
# macOS and Kani and Gitea-only actions-update. The shared nightlies keep
# their schedules, the justfile can start them, and scripting is Nushell.

use std/assert
use runner.nu *
use ../ci/deps_update.nu [LOCKFILES]
use ../ci/site_mesh_lab.nu [NOREN_REV node-config]
use ../ci/gateway_restart.nu [cargo_args validate_runner]
use ../project.nu [SHELL_BOOTSTRAP]

def root [] { $env.CURRENT_FILE | path dirname | path join ".." ".." }

def workflows [host: string]: nothing -> list<string> {
    ls (root | path join $host "workflows") | get name | path basename | sort
}

def cron [host: string, file: string]: nothing -> list<string> {
    open (root | path join $host "workflows" $file) | get on | get -o schedule | default [] | get cron
}

# The nightly workflows and their UTC schedule on [GitHub, Gitea].
const NIGHTLIES = [[file github gitea];
    ["deps-update.yml" "0 2 * * *" "30 2 * * *"]
    ["security.yml" "0 3 * * *" "0 3 * * *"]
    ["fuzz.yml" "0 4 * * *" "0 4 * * *"]]

def "test workflows: both hosts have the same workflows" [] {
    let gh = (workflows ".github" | where $it not-in ["auto-merge.yml" "macos.yml" "kani.yml" "incus-lab.yml" "site-mesh-lab.yml" "dhcp-lab.yml" "input-lab.yml" "controller-linux.yml" "wan-dhcp-lab.yml" "vlan-lab.yml" "ipv6-block-lab.yml" "headless-linux.yml" "policy-bundle-lab.yml" "console-linux.yml" "status-handoff-lab.yml"])
    assert equal $gh (workflows ".gitea" | where $it != "actions-update.yml")
}

def "test workflows: headless staging is manual and hosted" [] {
    let wf = open (root | path join .github workflows headless-linux.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.permissions.contents "read"
    assert equal $wf.jobs.staging.runs-on "ubuntu-24.04"
    assert equal $wf.jobs.staging.strategy.matrix.target ["x86_64-unknown-linux-musl" "aarch64-unknown-linux-musl"]
    let toolchain = $wf.jobs.staging.steps | where {|s| $s.with?.toolchain? != null } | first
    assert equal $toolchain.with.toolchain "1.90.0"
    let commands = $wf.jobs.staging.steps | where {|s| $s.run? != null } | get run
    assert equal $commands ['nu scripts/ci/headless_linux.nu "${{ matrix.target }}"']
}

def "test workflows: controller Linux tests are manual and hosted" [] {
    let wf = open (root | path join .github workflows controller-linux.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.permissions.contents "read"
    assert equal $wf.jobs.localhost.runs-on "ubuntu-24.04"
    assert equal $wf.jobs.musl.runs-on "ubuntu-24.04"
    assert equal ($wf.jobs.localhost.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/controller_linux.nu test"]
    assert equal $wf.jobs.musl.strategy.matrix.target ["x86_64-unknown-linux-musl" "aarch64-unknown-linux-musl"]
    let local_toolchain = $wf.jobs.localhost.steps | where {|s| $s.with?.toolchain? != null } | first
    let cross_toolchain = $wf.jobs.musl.steps | where {|s| $s.with?.toolchain? != null } | first
    assert equal $local_toolchain.with.toolchain "1.90.0"
    assert equal $cross_toolchain.with.toolchain "1.90.0"
}

def "test workflows: Incus lab is manual and GitHub hosted only" [] {
    let wf = open (root | path join .github workflows incus-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.incus-lab.runs-on "ubuntu-24.04"
    let run_steps = ($wf.jobs.incus-lab.steps | where {|s| $s.run? != null } | get run)
    assert equal $run_steps ["nu scripts/ci/incus_lab.nu"]
    assert equal $wf.permissions.contents "read"
}

def "test workflows: gateway process restart is unprivileged Linux only" [] {
    let wf = open (root | path join .github workflows incus-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.gateway-process-restart.runs-on "ubuntu-24.04"
    assert equal ($wf.jobs.gateway-process-restart.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/gateway_restart.nu"]
    assert equal (cargo_args) [test --locked -p torii-gateway --test exclusion --test process_restart --test durable_confirmation]
    validate_runner linux '1000'
    assert error { validate_runner linux '0' }
    assert error { validate_runner macos '1000' }
}

def "test workflows: the Console gate is a separate hosted Linux job" [] {
    let wf = open (root | path join .github workflows console-linux.yml)
    assert equal (($wf.on | columns) | sort) [pull_request push workflow_dispatch]
    assert equal $wf.permissions.contents "read"
    assert equal $wf.jobs.desktop.runs-on "ubuntu-24.04"
    # The Console manifest declares its own rust-version: the job runs on it.
    let rust = $wf.jobs.desktop.steps | where {|s| ($s.with?.toolchain? | default null) != null } | first
    let msrv = (open (root | path join experiments torii-console Cargo.toml)).package.rust-version
    assert equal $rust.uses "dtolnay/rust-toolchain@master"
    assert equal ($rust.with.toolchain | into string) $msrv
    assert equal $rust.with.components "rustfmt,clippy"
    let steps = $wf.jobs.desktop.steps | where {|s| $s.run? != null }
    assert equal ($steps | get run) ["nu scripts/ci/apt.nu" "nu scripts/tools.nu ensure cargo-deny" "nu scripts/ci/console_linux.nu"]
    assert equal $steps.1.env.RUSTUP_TOOLCHAIN "stable"
    assert equal ($steps.2.env?.RUSTUP_TOOLCHAIN? | default null) null
}

def "test workflows: the Console gate is GitHub only and keeps its own policy" [] {
    assert (not ((root | path join .gitea workflows console-linux.yml) | path exists)) "the Console gate does not run on the owner's Gitea runners"
    # A separate workspace: the root gate must never gain a GUI dependency.
    assert (not ((open --raw (root | path join Cargo.toml)) | str contains "torii-console")) "the Console stays out of the root workspace"
    let script = (open --raw (root | path join scripts ci console_linux.nu))
    for c in [
        "cargo fmt --manifest-path experiments/torii-console/Cargo.toml --all -- --check"
        "cargo clippy --locked --manifest-path experiments/torii-console/Cargo.toml --all-targets -- -D warnings"
        "cargo test --locked --manifest-path experiments/torii-console/Cargo.toml"
        "cargo deny --manifest-path experiments/torii-console/Cargo.toml --config experiments/torii-console/deny.toml check"
    ] { assert ($script | str contains $c) $"the Console gate runs ($c)" }
    # Only the documented, build-only ttf-parser exception; never a wider waiver.
    let deny = open (root | path join experiments torii-console deny.toml)
    assert equal $deny.advisories.ignore ["RUSTSEC-2026-0192"]
    assert equal $deny.bans.wildcards "deny"
}

def "test workflows: policy bundle lab is manual and hosted only" [] {
    let wf = open (root | path join .github workflows policy-bundle-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.policy-bundle-lab.runs-on "ubuntu-24.04"
    assert equal $wf.permissions.contents "read"
    assert equal ($wf.jobs.policy-bundle-lab.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/policy_bundle_lab.nu"]
}

def "test workflows: policy bundle lab rejects non-hosted invocation" [] {
    let script = (root | path join scripts ci policy_bundle_lab.nu)
    let result = (with-env {GITHUB_ACTIONS: false} { do { ^nu $script } | complete })
    assert ($result.exit_code != 0)
    assert ($result.stderr | str contains 'requires a manually dispatched disposable GitHub Linux VM')
}

def "test workflows: status handoff lab is manual and hosted only" [] {
    let wf = open (root | path join .github workflows status-handoff-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.permissions.contents "read"
    assert equal $wf.jobs.status-handoff-lab.runs-on "ubuntu-24.04"
    assert equal ($wf.jobs.status-handoff-lab.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/status_handoff_lab.nu"]
    # A copy on the owner's Gitea runners would create real local users there.
    assert (not ((root | path join .gitea workflows status-handoff-lab.yml) | path exists)) "the handoff lab runs on disposable GitHub hosts only"
}

def "test workflows: status handoff lab rejects non-hosted invocation" [] {
    let script = (root | path join scripts ci status_handoff_lab.nu)
    let result = (with-env {GITHUB_ACTIONS: false} { do { ^nu $script } | complete })
    assert ($result.exit_code != 0)
    assert ($result.stderr | str contains 'requires a manually dispatched disposable GitHub Linux VM')
}

def "test workflows: IPv6 block lab is manual and hosted only" [] {
    let wf = open (root | path join .github workflows ipv6-block-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.ipv6-block-lab.runs-on "ubuntu-24.04"
    assert equal $wf.permissions.contents "read"
    assert equal ($wf.jobs.ipv6-block-lab.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/ipv6_block_namespace_lab.nu"]
}

def "test workflows: IPv6 block lab rejects non-hosted invocation" [] {
    let script = (root | path join scripts ci ipv6_block_namespace_lab.nu)
    let result = (with-env {GITHUB_ACTIONS: false} { do { ^nu $script } | complete })
    assert ($result.exit_code != 0)
    assert ($result.stderr | str contains 'requires a manually dispatched disposable GitHub Linux VM')
}

def "test workflows: INPUT lab is manual and hosted only" [] {
    let wf = open (root | path join .github workflows input-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.input-lab.runs-on "ubuntu-24.04"
    assert equal $wf.permissions.contents "read"
    assert equal ($wf.jobs.input-lab.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/input_namespace_lab.nu"]
}

def "test workflows: INPUT lab rejects non-hosted invocation" [] {
    let script = (root | path join scripts ci input_namespace_lab.nu)
    let result = (with-env {GITHUB_ACTIONS: false} { do { ^nu $script } | complete })
    assert ($result.exit_code != 0)
    assert ($result.stderr | str contains 'requires a manually dispatched disposable GitHub Linux VM')
}

def "test workflows: VLAN lab is manual and hosted only" [] {
    let wf = open (root | path join .github workflows vlan-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.vlan-lab.runs-on "ubuntu-24.04"
    assert equal $wf.permissions.contents "read"
    assert equal ($wf.jobs.vlan-lab.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/vlan_namespace_lab.nu"]
}

def "test workflows: VLAN lab rejects non-hosted invocation" [] {
    let script = (root | path join scripts ci vlan_namespace_lab.nu)
    let result = (with-env {GITHUB_ACTIONS: false} { do { ^nu $script } | complete })
    assert ($result.exit_code != 0)
    assert ($result.stderr | str contains 'requires a manually dispatched disposable GitHub Linux VM')
}

def "test workflows: WAN DHCP lab is manual and hosted only" [] {
    let wf = open (root | path join .github workflows wan-dhcp-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.wan-dhcp-lab.runs-on "ubuntu-24.04"
    assert equal $wf.permissions.contents "read"
    assert equal ($wf.jobs.wan-dhcp-lab.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/wan_dhcp_namespace_lab.nu"]
}

def "test workflows: WAN DHCP lab rejects non-hosted invocation" [] {
    let script = (root | path join scripts ci wan_dhcp_namespace_lab.nu)
    let result = (with-env {GITHUB_ACTIONS: false} { do { ^nu $script } | complete })
    assert ($result.exit_code != 0)
    assert ($result.stderr | str contains 'requires a manually dispatched disposable GitHub Linux VM')
}

def "test workflows: DHCP lab is manual and hosted only" [] {
    let wf = open (root | path join .github workflows dhcp-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.dhcp-lab.runs-on "ubuntu-24.04"
    assert equal $wf.permissions.contents "read"
    assert equal ($wf.jobs.dhcp-lab.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/dhcp_namespace_lab.nu"]
}

def "test workflows: DHCP lab rejects non-hosted invocation" [] {
    let script = (root | path join scripts ci dhcp_namespace_lab.nu)
    let result = (with-env {GITHUB_ACTIONS: false} { do { ^nu $script } | complete })
    assert ($result.exit_code != 0)
    assert ($result.stderr | str contains 'requires a manually dispatched disposable GitHub Linux VM')
}

def "test workflows: site mesh is manual, hosted, and pins Noren" [] {
    let wf = open (root | path join .github workflows site-mesh-lab.yml)
    assert equal ($wf.on | columns) ["workflow_dispatch"]
    assert equal $wf.jobs.site-mesh.runs-on "ubuntu-24.04"
    let checkout = $wf.jobs.site-mesh.steps | where {|s| $s.with?.repository? == "sorinirimies/noren-vpn" } | first
    assert equal $checkout.with.ref $NOREN_REV
    assert equal $checkout.with.persist-credentials false
    assert equal ($wf.jobs.site-mesh.steps | where {|s| $s.run? != null } | get run) ["nu scripts/ci/site_mesh_lab.nu"]
}

def "test workflows: site mesh bootstrap is separate from route peers" [] {
    let coordinator = (node-config /tmp c 10.100.0.1 198.18.1.2)
    let a = (node-config /tmp a 10.100.0.2 198.18.1.1)
    assert not ($coordinator | str contains '[[peer]]')
    assert ($a | str contains 'name = "c"')
    assert ($a | str contains 'allowed_ips = ["10.100.0.1/32"]')
    assert not ($a | str contains '192.168.10.0/24')
    assert not ($a | str contains '192.168.20.0/24')
}

def "test workflows: site mesh rejects non-hosted invocation" [] {
    let script = (root | path join scripts ci site_mesh_lab.nu)
    let result = (with-env {GITHUB_ACTIONS: false} { do { ^nu $script } | complete })
    assert ($result.exit_code != 0)
    assert ($result.stderr | str contains 'requires a manually dispatched disposable GitHub Linux VM')
}

def "test workflows: bounded proof runs independently on GitHub" [] {
    let wf = open (root | path join .github workflows kani.yml)
    assert equal (cron ".github" "kani.yml") ["30 4 * * *"]
    assert ("workflow_dispatch" in ($wf.on | columns)) "manual Kani run is available"
    let step = $wf.jobs.kani.steps | where {|s| ($s.uses? | default "") | str starts-with "model-checking/kani-github-action@" } | first
    assert equal $step.with.kani-version "0.68.0"
    assert equal $step.with.args "-p torii-linux --lib"
}

def "test workflows: gitea bumps its actions nightly" [] {
    assert equal (cron ".gitea" "actions-update.yml") ["45 2 * * *"]
    assert (root | path join ".github" "dependabot.yml" | path exists) "GitHub uses Dependabot"
}

def "test workflows: dependabot waits a week for new releases" [] {
    let d = open (root | path join ".github" "dependabot.yml")
    assert ((($d.updates | first) | get -o cooldown | get -o default-days | default 0) >= 7) "cooldown default-days >= 7"
}

def "test workflows: cargo deny rejects wildcard requirements" [] {
    assert ((open (root | path join "deny.toml")).bans.wildcards == "deny")
}

def "test workflows: the nightlies are scheduled on both hosts" [] {
    for n in $NIGHTLIES {
        assert equal (cron ".github" $n.file) [$n.github] $"GitHub ($n.file)"
        assert equal (cron ".gitea" $n.file) [$n.gitea] $"Gitea ($n.file)"
    }
}

def "test workflows: deps updates cover the fuzz lockfile" [] {
    assert ("fuzz/Cargo.lock" in $LOCKFILES)
}

def "test workflows: deps updates run the full gate before pushing" [] {
    for host in [".github" ".gitea"] {
        let raw = (open --raw (root | path join $host "workflows" "deps-update.yml"))
        assert ($raw | str contains "nu scripts/ci/quality_gate.nu") $"($host) runs the gate"
        assert ($raw | str contains "nu scripts/ci/deps_update.nu update") $"($host) updates via deps_update.nu"
        assert ($raw | str contains "cancel-in-progress: false") $"($host) never cancels mid-push"
    }
}

def "test workflows: an auto-release nightly releases from GitHub only, after the gate" [] {
    let gh = (open --raw (root | path join .github workflows deps-update.yml))
    assert ($gh | str contains "nu scripts/project.nu auto-release") "GitHub reads AUTO_RELEASE"
    assert ($gh | str contains "nu scripts/ci/deps_update.nu upgrade") "GitHub raises the requirements"
    let gate = ($gh | str index-of "nu scripts/ci/quality_gate.nu")
    let release = ($gh | str index-of "nu scripts/ci/deps_update.nu release")
    assert ($gate > 0 and $release > $gate) "the release comes after the gate"
    assert ($gh | str contains "steps.diff.outputs.release != 'true'") "a release run does not also commit the lockfiles"
    let gitea = (open --raw (root | path join .gitea workflows deps-update.yml))
    assert not ($gitea | str contains "deps_update.nu release") "Gitea never makes its own version"
    assert not ($gitea | str contains "deps_update.nu upgrade") "Gitea updates lockfiles only"
}

def "test workflows: every nightly can be started from the justfile" [] {
    let just = (open --raw (root | path join "justfile"))
    for r in ["deps-update-now:" "security-now:" "fuzz-now:" "gh-run workflow" "gitea-run workflow"] {
        assert ($just | str contains $r) $"justfile has ($r)"
    }
}

def "test workflows: the fuzz workflow fuzzes every target" [] {
    # A target has a fuzz_target!; other files there are shared modules.
    let targets = (ls (root | path join "fuzz" "fuzz_targets") | get name
        | where {|f| open --raw $f | decode utf-8 | str contains "fuzz_target!" } | path parse | get stem)
    let manifest = (open (root | path join "fuzz" "Cargo.toml") | get bin | get name | sort)
    assert equal $manifest ($targets | sort) "every fuzz_targets/*.rs is a [[bin]]"
    for host in [".github" ".gitea"] {
        let raw = (open --raw (root | path join $host "workflows" "fuzz.yml"))
        assert ($raw | str contains "nu scripts/ci/fuzz_all.nu") $"($host) fuzzes all targets"
    }
}

# A run step longer than one line is shell logic. Allowed only to install the
# toolchain and Nushell itself (before nu exists); everything else is a nu script.
def "test workflows: run steps call nushell scripts" [] {
    for host in [".github" ".gitea"] {
        for f in (workflows $host) {
            let wf = open (root | path join $host "workflows" $f)
            for job in ($wf.jobs | values) {
                for s in ($job.steps? | default [] | where {|s| ($s.run? | default "" | str trim | lines | length) > 1 }) {
                    let name = $s.name? | default ""
                    assert ($name | str starts-with "Install") $"($host)/($f): '($name)' is shell logic, move it to scripts/*.nu"
                }
            }
        }
    }
}

def "test workflows: every linux job that compiles installs the system packages first" [] {
    let compiles = '(cargo (build|test|check|clippy|publish|zigbuild)|quality_gate|build_release|check_static|fuzz_all|publish_crate|deps_update\.nu (update|upgrade))'
    for host in [".github" ".gitea"] {
        for f in (workflows $host) {
            let wf = open (root | path join $host "workflows" $f)
            for job in ($wf.jobs | transpose name job) {
                let on = $job.job.runs-on? | default "" | into string
                let matrix = $job.job.strategy?.matrix?
                let oses = if ($matrix | describe | str starts-with "record") { $matrix.os? | default [] } else { [] }
                let linux = ($on | str contains "ubuntu") or ($on | str contains "matrix.runner") or ($oses | any {|o| $o | str contains "ubuntu" })
                let runs = $job.job.steps? | default [] | each {|s| $s.run? | default "" }
                let first = $runs | enumerate | where {|r| $r.item =~ $compiles } | get -o index.0
                if not $linux or $first == null { continue }
                let apt = $runs | enumerate | where {|r| $r.item | str contains "scripts/ci/apt.nu" } | get -o index.0
                assert ($apt != null and $apt < $first) $"($host)/($f) ($job.name): run scripts/ci/apt.nu before it compiles"
            }
        }
    }
}

def "test workflows: no shell or python scripts" [] {
    let found = glob ((root) | path join "**" "*.{sh,bash,zsh,py}") --exclude [**/target/** **/.git/**]
        | each {|f| $f | path expand | path relative-to (root | path expand) }
        | where {|f| $f not-in $SHELL_BOOTSTRAP }
    assert equal $found [] "scripting is Nushell only (a pre-nu installer goes in SHELL_BOOTSTRAP)"
}

def "test workflows: each shell bootstrap exists and hands over to nu" [] {
    for f in $SHELL_BOOTSTRAP {
        let text = open --raw (root | path join $f) | decode utf-8
        assert ($text =~ '\bnu\b') $"($f) never runs nu; port it to Nushell"
    }
}

def "test workflows: justfile recipes run in nushell" [] {
    let just = open --raw (root | path join "justfile")
    assert ($just | str contains 'set shell := ["nu", "-c"]')
    assert not ($just =~ '#!/usr/bin/env (sh|bash)') "no sh/bash shebang recipes"
}

def "test workflows: private repos test macOS and Windows on demand" [] {
    let ci = open (root | path join ".github" "workflows" "ci.yml")
    assert equal $ci.jobs.test.if '${{ !github.event.repository.private || inputs.full_matrix }}'
    assert equal ($ci.on.workflow_dispatch.inputs.full_matrix.type) "boolean"
}

def "test workflows: the msrv job pins the toolchain from Cargo.toml without a version ref" [] {
    let cargo = open (root | path join Cargo.toml)
    let msrv = $cargo | get -o workspace.package.rust-version | default ($cargo | get -o package.rust-version)
    let step = open (root | path join .github workflows ci.yml) | get jobs.msrv.steps
        | where {|s| ($s | get -o uses | default "") | str starts-with "dtolnay/rust-toolchain" } | first
    # A version ref (@1.90) is something Dependabot bumps; @master + toolchain is not.
    assert equal $step.uses "dtolnay/rust-toolchain@master"
    assert equal ($step.with.toolchain | into string) $msrv
}

def "test workflows: rust toolchain refs are channels Dependabot leaves alone" [] {
    let refs = ls (root | path join .github workflows) | get name | each {|f| open --raw $f | decode utf-8 }
        | str join "\n" | parse --regex 'dtolnay/rust-toolchain@(?<ref>\S+)' | get ref | uniq
    assert equal ($refs | where $it not-in [stable beta nightly master]) []
}

# A download piped into tar cannot be retried once it started (a dropped HTTP/2
# stream failed a musl job); curl saves the archive first and retries it whole.
def "test workflows: no download is piped into tar" [] {
    let piped = [".github" ".gitea"] | each {|h| workflows $h | each {|f| $"($h)/workflows/($f)" } } | flatten
        | where {|f| (open --raw (root | path join $f)) =~ '\|\s*tar\s' }
    assert equal $piped []
}

# Gitea checks the MSRV too, with the same toolchain and commands as GitHub.
def "test workflows: gitea checks the msrv like github" [] {
    let gh = open (root | path join .github workflows ci.yml) | get jobs.msrv.steps
    let gt = open (root | path join .gitea workflows ci.yml) | get jobs.msrv.steps
    let msrv = $gh | where {|s| ($s.with?.toolchain? | default null) != null } | first | get with.toolchain | into string
    let install = $gt | where {|s| ($s.name? | default "") starts-with "Install Rust" } | first
    assert ($install.run | str contains $"--default-toolchain ($msrv) ") "gitea installs the msrv toolchain"
    let checks = {|steps| $steps | where {|s| ($s.run? | default "") starts-with "cargo " } | get run }
    assert equal (do $checks $gt) (do $checks $gh)
}

def main [] { run-tests }
