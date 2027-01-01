#!/usr/bin/env nu
# Only a manually dispatched, disposable GitHub-hosted Linux VM. No host sysctls.

def checked [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    if $r.exit_code != 0 { error make {msg: $"command failed: ($command | str join ' ')\n($r.stderr)"} }
    $r.stdout
}

def require [condition: bool, message: string] {
    if not $condition { error make {msg: $message} }
}

# Probe both before and after the block; only ping's unreachable/timeout exit 1
# is a negative result. Execution failures are not mistaken for policy drops.
def probe [ns: string, address: string, family: string, expected: bool] {
    let r = (do { ^ip netns exec $ns ping $family -n -c 1 -W 2 -w 3 $address } | complete)
    if ($expected and $r.exit_code != 0) or (not $expected and $r.exit_code != 1) {
        error make {msg: $"probe ($family) ($address): expected success=($expected), exit=($r.exit_code), stderr=($r.stderr)"}
    }
}

def apply [gateway: string, fixture: string, mode: string] {
    let preview = (checked [$fixture $mode])
    let result = (do { $preview | ^ip netns exec $gateway nft -f - } | complete)
    require ($result.exit_code == 0) $"nft ($mode) failed: ($result.stderr)"
}

def run-lab [fixture: string] {
    let id = (random uuid | str substring 0..7 | str replace --all '-' '')
    let n = {gateway: $"t6($id)g", lan: $"t6($id)l", wan: $"t6($id)w"}
    mut created = []
    let result = (try {
        for name in [$n.gateway $n.lan $n.wan] {
            checked [ip netns add $name] | ignore
            $created = ($created | append $name)
            checked [ip -n $name link set lo up] | ignore
        }
        # Both veth pairs are created in the owned gateway namespace. No host
        # interface, route, firewall, or sysctl is changed.
        checked [ip -n $n.gateway link add eth1 type veth peer name lc] | ignore
        checked [ip -n $n.gateway link set lc netns $n.lan] | ignore
        checked [ip -n $n.gateway link add eth0 type veth peer name wc] | ignore
        checked [ip -n $n.gateway link set wc netns $n.wan] | ignore
        checked [ip -n $n.gateway link set eth1 address 02:00:00:00:01:01] | ignore
        checked [ip -n $n.lan link set lc address 02:00:00:00:01:02] | ignore
        checked [ip -n $n.gateway link set eth0 address 02:00:00:00:02:01] | ignore
        checked [ip -n $n.wan link set wc address 02:00:00:00:02:02] | ignore
        for pair in [[$n.gateway eth1] [$n.gateway eth0] [$n.lan lc] [$n.wan wc]] {
            checked [ip -n $pair.0 link set $pair.1 up] | ignore
        }
        checked [ip -n $n.gateway addr add 192.168.10.1/24 dev eth1] | ignore
        checked [ip -n $n.lan addr add 192.168.10.2/24 dev lc] | ignore
        checked [ip -n $n.gateway addr add 198.18.0.1/24 dev eth0] | ignore
        checked [ip -n $n.wan addr add 198.18.0.2/24 dev wc] | ignore
        checked [ip -n $n.lan route add default via 192.168.10.1] | ignore
        checked [ip netns exec $n.gateway sysctl -q -w net.ipv4.ip_forward=1] | ignore
        checked [ip netns exec $n.gateway sysctl -q -w net.ipv6.conf.all.forwarding=1] | ignore
        checked [ip -n $n.gateway -6 addr add 2001:db8:1::1/64 dev eth1 nodad] | ignore
        checked [ip -n $n.lan -6 addr add 2001:db8:1::2/64 dev lc nodad] | ignore
        checked [ip -n $n.gateway -6 addr add 2001:db8:2::1/64 dev eth0 nodad] | ignore
        checked [ip -n $n.wan -6 addr add 2001:db8:2::2/64 dev wc nodad] | ignore
        checked [ip -n $n.lan -6 route add 2001:db8:2::/64 via 2001:db8:1::1] | ignore
        checked [ip -n $n.wan -6 route add 2001:db8:1::/64 via 2001:db8:2::1] | ignore
        # Permanent neighbours prevent the policy's intentional ICMPv6/NDP
        # block from obscuring whether INPUT and FORWARD drop the echo itself.
        checked [ip -n $n.lan -6 neigh add 2001:db8:1::1 lladdr 02:00:00:00:01:01 nud permanent dev lc] | ignore
        checked [ip -n $n.gateway -6 neigh add 2001:db8:1::2 lladdr 02:00:00:00:01:02 nud permanent dev eth1] | ignore
        checked [ip -n $n.wan -6 neigh add 2001:db8:2::1 lladdr 02:00:00:00:02:01 nud permanent dev wc] | ignore
        checked [ip -n $n.gateway -6 neigh add 2001:db8:2::2 lladdr 02:00:00:00:02:02 nud permanent dev eth0] | ignore
        apply $n.gateway $fixture ipv4
        let before = (checked [ip netns exec $n.gateway nft list tables])
        require ($before | str contains 'table ip torii_gateway') 'default IPv4 table missing'
        require (not ($before | str contains 'torii_ipv6_block')) 'IPv6 block unexpectedly installed by default'
        # Positive controls run after the default IPv4 preview is installed.
        probe $n.lan 192.168.10.1 '-4' true
        probe $n.lan 198.18.0.2 '-4' true
        probe $n.lan 2001:db8:1::1 '-6' true
        probe $n.lan 2001:db8:2::2 '-6' true
        probe $n.wan 2001:db8:1::2 '-6' true
        print 'ipv6_block_baseline=passed'
        apply $n.gateway $fixture ipv6-block
        let after = (checked [ip netns exec $n.gateway nft list tables])
        require ($after | str contains 'table ip6 torii_ipv6_block') 'IPv6 block table missing'
        require ($after | str contains 'table ip torii_gateway') 'default IPv4 table removed'
        probe $n.lan 2001:db8:1::1 '-6' false
        probe $n.lan 2001:db8:2::2 '-6' false
        probe $n.wan 2001:db8:1::2 '-6' false
        probe $n.lan 192.168.10.1 '-4' true
        probe $n.lan 198.18.0.2 '-4' true
        print 'ipv6_block_input_forward=passed'
        print 'ipv6_block_ipv4_continuity=passed'
        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })
    mut failures = []
    for name in ($created | reverse) {
        let removed = (do { ^ip netns del $name } | complete)
        if $removed.exit_code != 0 { $failures = ($failures | append $"cannot delete ($name): ($removed.stderr)") }
    }
    if ($failures | is-not-empty) { error make {msg: $"cleanup failed: ($failures | str join '; '); lab error: ($result.error)"} }
    if not $result.ok { error make {msg: $result.error} }
    print 'ipv6_block_lab=passed'
}

def main [--inside] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    let binary = ($root | path join target debug examples ipv6_block_namespace_lab)
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        run-lab $binary
    } else {
        ^cargo build --locked -p torii-linux --example ipv6_block_namespace_lab
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq nftables iproute2 iputils-ping procps
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside
    }
}
