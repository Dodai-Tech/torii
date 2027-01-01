#!/usr/bin/env nu
# Disposable-Linux-VM-only lab. Torii's preview is applied only inside a new
# gateway network namespace. The script never writes host routes, DNS or nftables.

# Names are random per run; each veth name is local to the gateway namespace.
export def names [suffix: string] {
    { gateway: $"tg-($suffix)", lan: $"tl-($suffix)", wan: $"tw-($suffix)" }
}

# Commands to build an entirely disconnected IPv4 topology. No physical NICs,
# host routes, host firewall rules, or host DNS are touched.
export def setup_commands [n: record] {
    [
        [ip -n $n.gateway link set lo up]
        [ip -n $n.lan link set lo up]
        [ip -n $n.wan link set lo up]
        [ip -n $n.gateway link add gl type veth peer name lc]
        [ip -n $n.gateway link set lc netns $n.lan]
        [ip -n $n.gateway link set gl name eth1]
        [ip -n $n.gateway link add gw type veth peer name wc]
        [ip -n $n.gateway link set wc netns $n.wan]
        [ip -n $n.gateway link set gw name eth0]
        [ip -n $n.gateway addr add 192.168.10.1/24 dev eth1]
        [ip -n $n.gateway addr add 198.18.0.1/24 dev eth0]
        [ip -n $n.lan addr add 192.168.10.2/24 dev lc]
        [ip -n $n.wan addr add 198.18.0.2/24 dev wc]
        [ip -n $n.gateway link set eth1 up]
        [ip -n $n.gateway link set eth0 up]
        [ip -n $n.lan link set lc up]
        [ip -n $n.wan link set wc up]
        [ip -n $n.lan route add default via 192.168.10.1]
        [ip netns exec $n.gateway sysctl -q -w net.ipv4.ip_forward=1]
    ]
}

# Lab-only candidate: the delete must not take effect when the subsequent
# operation references a missing chain. No user-provided nft program is accepted.
export def rejected_candidate [] {
    "delete table ip torii_gateway\nadd rule ip torii_gateway nonexistent accept\n"
}

# Namespace-scoped checks run before and after the candidate with the same names.
export def sentinel_commands [n: record] {
    [
        [ip netns exec $n.lan ping -n -c 1 -W 2 192.168.10.1]
        [ip netns exec $n.lan ping -n -c 1 -W 2 198.18.0.2]
    ]
}

# Cleanup only namespaces actually created, in reverse order, even after errors.
export def cleanup_commands [created: list<string>] {
    $created | reverse | each {|ns| [ip netns del $ns] }
}

# Refuse to start mutating anything unless explicitly authorized on Linux.
export def validate_guard [approved: bool, os: string, uid: string] {
    if not $approved { error make {msg: 'requires --disposable-vm on an isolated disposable Linux VM'} }
    if $os != 'linux' { error make {msg: 'requires Linux network namespaces'} }
    if $uid != '0' { error make {msg: 'requires root inside the disposable VM'} }
}

# Never ignore the exit status of an external command.
def checked [command: list] {
    let args = ($command | each {|arg| $arg | into string })
    let r = (do { run-external $args.0 ...($args | skip 1) } | complete)
    if $r.exit_code != 0 { error make {msg: $"command failed: ($args | str join ' ')\n($r.stderr)"} }
    $r.stdout
}

# Test the local IP sentinel and a forwarding/NAT roundtrip. These cannot
# establish that an actual Console process is running.
def sentinels [n: record] {
    for cmd in (sentinel_commands $n) { checked $cmd | ignore }
}

# Test a WAN-originated probe with a return route; remove the route afterwards
# so the next LAN-to-WAN roundtrip depends on masquerading.
def verify_wan_denied [n: record] {
    checked [ip -n $n.wan route add 192.168.10.0/24 via 198.18.0.1] | ignore
    let blocked = (do { ^ip netns exec $n.wan ping -n -c 1 -W 2 192.168.10.2 } | complete)
    if $blocked.exit_code != 1 { error make {msg: $"unsolicited WAN ping was not blocked as expected (exit ($blocked.exit_code)): ($blocked.stderr)"} }
    checked [ip -n $n.wan route del 192.168.10.0/24 via 198.18.0.1] | ignore
}

def 'main hosted' [] {
    if ($env.GITHUB_ACTIONS? != 'true') or ($env.RUNNER_ENVIRONMENT? != 'github-hosted') or ($env.GITHUB_EVENT_NAME? != 'workflow_dispatch') or ($nu.os-info.name != 'linux') {
        error make {msg: 'hosted forwarding lab requires a manually triggered disposable GitHub Linux VM'}
    }
    let script = $env.CURRENT_FILE
    let root = ($script | path dirname | path join .. .. | path expand)
    cd $root
    ^cargo build --locked
    ^cargo build --locked --example lab_firewall
    ^cargo test --locked -p torii --example service_restart_lab
    ^cargo build --locked --example service_restart_lab
    ^sudo $nu.current-exe $script --disposable-vm
    let executor = ($root | path join target debug examples lab_firewall)
    ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $executor --disposable-ci-vm
    let restart = ($root | path join target debug examples service_restart_lab)
    ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $restart --disposable-ci-vm
}

def main [--disposable-vm, --torii: path] {
    # Check before Torii, ip, sysctl, nft or creation of any namespace.
    let uid = if $disposable_vm and $nu.os-info.name == 'linux' { (^id -u | str trim) } else { '' }
    validate_guard $disposable_vm $nu.os-info.name $uid
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    # Build as an unprivileged user first; sudo need not inherit a Rust toolchain.
    let bin = if $torii == null { $root | path join target debug torii } else { $torii | path expand }
    let preview = (do { run-external $bin firewall-preview ($root | path join examples gateway.toml) } | complete)
    if $preview.exit_code != 0 { error make {msg: $"Torii preview failed: ($preview.stderr)"} }
    let n = names (random uuid | str substring 0..7)
    mut created = []
    let result = (try {
        for ns in [$n.gateway $n.lan $n.wan] {
            checked [ip netns add $ns] | ignore
            $created = ($created | append $ns)
        }
        for cmd in (setup_commands $n) { checked $cmd | ignore }
        # stdin, not an interpolated shell command; nft applies solely in gateway.
        let applied = ($preview.stdout | ^ip netns exec $n.gateway nft -f - | complete)
        if $applied.exit_code != 0 { error make {msg: $"nft preview failed: ($applied.stderr)"} }
        checked [ip netns exec $n.wan ping -n -c 1 -W 2 198.18.0.1] | ignore
        checked [ip netns exec $n.gateway ping -n -c 1 -W 2 192.168.10.2] | ignore
        verify_wan_denied $n
        sentinels $n
        let before = checked [ip netns exec $n.gateway nft list table ip torii_gateway]
        # The first command would remove the active table if the batch were not
        # atomic. The second references a nonexistent chain and must fail.
        let bad = (rejected_candidate | ^ip netns exec $n.gateway nft -f - | complete)
        if $bad.exit_code == 0 { error make {msg: 'invalid candidate unexpectedly succeeded'} }
        let after = checked [ip netns exec $n.gateway nft list table ip torii_gateway]
        if $after != $before { error make {msg: 'rejected nft batch changed the active table'} }
        verify_wan_denied $n
        sentinels $n
        print 'forwarding_lab_atomic_rejection=passed'
        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })
    mut cleanup_errors = []
    for cmd in (cleanup_commands $created) {
        let r = (do { run-external $cmd.0 ...($cmd | skip 1) } | complete)
        if $r.exit_code != 0 { $cleanup_errors = ($cleanup_errors | append $"($cmd.3): ($r.stderr)") }
    }
    if not ($cleanup_errors | is-empty) { error make {msg: $"namespace cleanup failed: ($cleanup_errors | str join '; '); lab error: ($result.error)"} }
    if not $result.ok { error make {msg: $result.error} }
    print 'forwarding_lab=passed'
}
