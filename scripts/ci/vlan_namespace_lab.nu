#!/usr/bin/env nu
# Only a manually dispatched disposable GitHub-hosted Linux VM.

def checked [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    if $r.exit_code != 0 { error make {msg: $"($command.0) failed: ($r.stderr)"} }
    $r.stdout
}

def require [condition: bool, message: string] {
    if not $condition { error make {msg: $message} }
}

# All interface names and both endpoints are fixed by the lab. If setup is
# interrupted after one move, namespace deletion removes the remaining peer.
def link [id: string, index: string, left: string, left_name: string, right: string, right_name: string] {
    let a = $"tv($id)($index)a"
    let b = $"tv($id)($index)b"
    checked [ip link add $a type veth peer name $b] | ignore
    try {
        checked [ip link set $a netns $left] | ignore
        checked [ip link set $b netns $right] | ignore
        checked [ip -n $left link set $a name $left_name] | ignore
        checked [ip -n $right link set $b name $right_name] | ignore
        checked [ip -n $left link set $left_name up] | ignore
        checked [ip -n $right link set $right_name up] | ignore
    } catch {|err|
        do { ^ip link del $a } | complete | ignore
        do { ^ip link del $b } | complete | ignore
        error make {msg: $err.msg}
    }
}

def probe [ns: string, source: string, destination: string, port: string, expected: bool, label: string] {
    let result = (do { ^ip netns exec $ns nc -z -w 2 -s $source $destination $port } | complete)
    if ($result.exit_code == 0) != $expected {
        error make {msg: $"($label): expected success=($expected), exit=($result.exit_code), stderr=($result.stderr)"}
    }
}

def run-lab [fixture: string] {
    let id = (random uuid | str substring 0..7 | str replace --all '-' '')
    let n = {gw: $"tv($id)g", switch: $"tv($id)s", trusted: $"tv($id)t", guest: $"tv($id)u", wan: $"tv($id)w"}
    let dir = (checked [mktemp -d /tmp/torii-vlan.XXXXXXXX] | str trim)
    mut created = []
    mut jobs = []
    let result = (try {
        for ns in [$n.gw $n.switch $n.trusted $n.guest $n.wan] {
            checked [ip netns add $ns] | ignore
            $created = ($created | append $ns)
            checked [ip -n $ns link set lo up] | ignore
        }
        checked [ip -n $n.switch link add br0 type bridge] | ignore
        checked [ip -n $n.switch link set br0 up] | ignore
        link $id 0 $n.gw eth0 $n.switch p0
        link $id 1 $n.trusted eth0 $n.switch p1
        link $id 2 $n.guest eth0 $n.switch p2
        link $id 3 $n.gw eth1 $n.wan eth0
        for port in [p0 p1 p2] { checked [ip -n $n.switch link set $port master br0] | ignore }
        # Gateway and clients use tagged 802.1Q subinterfaces over one trunk.
        for item in [[$n.gw 10] [$n.gw 20] [$n.trusted 10] [$n.guest 20]] {
            let tag = ($item.1 | into string)
            checked [ip -n $item.0 link add link eth0 name $"eth0.($tag)" type vlan id $tag] | ignore
            checked [ip -n $item.0 link set $"eth0.($tag)" up] | ignore
        }
        for item in [[$n.gw eth0.10 192.168.10.1/24] [$n.gw eth0.20 192.168.20.1/24] [$n.trusted eth0.10 192.168.10.2/24] [$n.guest eth0.20 192.168.20.2/24] [$n.gw eth1 198.18.0.1/24] [$n.wan eth0 198.18.0.2/24] [$n.trusted eth0.10 203.0.113.2/32] [$n.guest eth0.20 203.0.113.3/32]] {
            checked [ip -n $item.0 addr add $item.2 dev $item.1] | ignore
        }
        checked [ip netns exec $n.gw sysctl -qw net.ipv4.ip_forward=1] | ignore
        checked [ip -n $n.trusted route add default via 192.168.10.1] | ignore
        checked [ip -n $n.guest route add default via 192.168.20.1] | ignore
        checked [ip -n $n.wan route add default via 198.18.0.1] | ignore
        # Explicit /32 routes make both spoof probes work without the policy,
        # rather than mistaking a routing failure for anti-spoof enforcement.
        checked [ip -n $n.gw route add 203.0.113.2/32 dev eth0.10] | ignore
        checked [ip -n $n.gw route add 203.0.113.3/32 dev eth0.20] | ignore
        for item in [[$n.trusted trusted] [$n.guest guest] [$n.wan wan]] {
            let log = ($dir | path join $"($item.1).log")
            $jobs = ($jobs | append (job spawn { ^ip netns exec $item.0 $fixture serve out+err> $log }))
            mut ready = false
            for _ in 0..49 {
                if ($log | path exists) and ((open --raw $log) | str contains 'vlan_lab_ready') { $ready = true; break }
                sleep 100ms
            }
            require $ready $"($item.1) service failed to bind"
        }
        # Positive baseline for every negative path: no firewall yet.
        let probes = [
            [$n.trusted 192.168.10.2 192.168.20.2 '8443' allowed]
            [$n.guest 192.168.20.2 192.168.10.2 '8443' reverse-unsolicited]
            [$n.trusted 192.168.10.2 192.168.20.2 '8444' other-service]
            [$n.trusted 203.0.113.2 192.168.20.2 '8443' spoof-source]
            [$n.trusted 192.168.10.2 203.0.113.3 '8443' spoof-destination]
            [$n.trusted 192.168.10.2 198.18.0.2 '8443' to-wan]
            [$n.wan 198.18.0.2 192.168.10.2 '8443' from-wan]
        ]
        for item in $probes { probe $item.0 $item.1 $item.2 $item.3 true $item.4 }
        print 'vlan_lab_baseline=passed'
        let preview = (checked [$fixture render])
        let applied = (do { $preview | ^ip netns exec $n.gw nft -f - } | complete)
        require ($applied.exit_code == 0) $"nft apply failed: ($applied.stderr)"
        for item in $probes { probe $item.0 $item.1 $item.2 $item.3 ($item.4 == 'allowed') $item.4 }
        print 'vlan_lab_directional_service=passed'
        print 'vlan_lab_antispoof=passed'
        print 'vlan_lab_no_wan=passed'
        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })
    if not $result.ok {
        for name in [trusted guest wan] {
            let log = ($dir | path join $"($name).log")
            if ($log | path exists) { print -e (open --raw $log) }
        }
    }
    mut failures = []
    for ns in ($created | reverse) {
        let pids = (do { ^ip netns pids $ns } | complete)
        if $pids.exit_code == 0 {
            for pid in ($pids.stdout | lines) { do { ^kill -KILL $pid } | complete | ignore }
        } else { $failures = ($failures | append $"cannot list ($ns) processes") }
        let removed = (do { ^ip netns del $ns } | complete)
        if $removed.exit_code != 0 { $failures = ($failures | append $"cannot delete ($ns): ($removed.stderr)") }
    }
    for job in $jobs { try { job kill $job } catch { } }
    let rm_error = (try { rm -rf $dir; '' } catch {|err| $err.msg })
    if $rm_error != '' { $failures = ($failures | append $rm_error) }
    if ($failures | is-not-empty) { error make {msg: $"cleanup failed: ($failures | str join '; '); lab error: ($result.error)"} }
    if not $result.ok { error make {msg: $result.error} }
    print 'vlan_lab=passed'
}

def main [--inside] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    let binary = ($root | path join target debug examples vlan_namespace_lab)
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        run-lab $binary
    } else {
        ^cargo build --locked -p torii-linux --example vlan_namespace_lab
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq nftables iproute2 netcat-openbsd
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside
    }
}
