#!/usr/bin/env nu
# Disposable, manually dispatched GitHub-hosted VM only.

def checked [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    if $r.exit_code != 0 { error make {msg: $"($command.0) failed: ($r.stderr)"} }
    $r.stdout
}

def require [condition: bool, message: string] {
    if not $condition { error make {msg: $message} }
}

def link [id: string, index: string, gateway: string, peer: string, bridge: bool] {
    let a = $"ti($id)($index)a"
    let b = $"ti($id)($index)b"
    checked [ip link add $a type veth peer name $b] | ignore
    try {
        checked [ip link set $a netns $gateway] | ignore
        checked [ip link set $b netns $peer] | ignore
        if $bridge {
            checked [ip -n $gateway link set $a master eth1] | ignore
        } else {
            checked [ip -n $gateway link set $a name eth0] | ignore
        }
        let local = if $bridge { $a } else { 'eth0' }
        checked [ip -n $gateway link set $local up] | ignore
        checked [ip -n $peer link set $b name eth0] | ignore
        checked [ip -n $peer link set eth0 up] | ignore
    } catch {|err|
        do { ^ip link del $a } | complete | ignore
        do { ^ip link del $b } | complete | ignore
        error make {msg: $err.msg}
    }
}

def probe [ns: string, fixture: string, mode: string, expected: bool] {
    let result = (do { ^ip netns exec $ns $fixture $mode } | complete)
    if ($result.exit_code == 0) != $expected {
        error make {msg: $"($mode): expected success=($expected), exit=($result.exit_code), stderr=($result.stderr)"}
    }
}

def run-lab [fixture: string] {
    let id = (random uuid | str substring 0..7 | str replace --all '-' '')
    let names = {gateway: $"ti($id)g", allowed: $"ti($id)a", other: $"ti($id)b", wan: $"ti($id)w"}
    let dir = (checked [mktemp -d /tmp/torii-input.XXXXXXXX] | str trim)
    let log = ($dir | path join service.log)
    mut created = []
    mut jobs = []
    let result = (try {
        for name in [$names.gateway $names.allowed $names.other $names.wan] {
            checked [ip netns add $name] | ignore
            $created = ($created | append $name)
            checked [ip -n $name link set lo up] | ignore
        }
        checked [ip -n $names.gateway link add eth1 type bridge] | ignore
        checked [ip -n $names.gateway link set eth1 up] | ignore
        link $id 0 $names.gateway $names.allowed true
        link $id 1 $names.gateway $names.other true
        link $id 2 $names.gateway $names.wan false
        checked [ip -n $names.gateway addr add 192.168.10.1/24 dev eth1] | ignore
        checked [ip -n $names.gateway addr add 192.168.10.254/24 dev eth1] | ignore
        checked [ip -n $names.gateway addr add 198.18.0.1/24 dev eth0] | ignore
        checked [ip -n $names.allowed addr add 192.168.10.2/24 dev eth0] | ignore
        # Route only the limited broadcast needed by the fixed DHCP probe.
        checked [ip -n $names.allowed route add broadcast 255.255.255.255/32 dev eth0] | ignore
        checked [ip -n $names.other addr add 192.168.10.3/24 dev eth0] | ignore
        checked [ip -n $names.wan addr add 198.18.0.2/24 dev eth0] | ignore
        $jobs = ($jobs | append (job spawn { ^ip netns exec $names.gateway $fixture serve out+err> $log }))
        mut ready = false
        for _ in 0..49 {
            if ($log | path exists) and ((open --raw $log) | str contains 'input_lab_ready') { $ready = true; break }
            sleep 100ms
        }
        require $ready 'fixed fixture failed to bind'
        # Prove each negative-control path works with no filter, including the
        # disallowed source, alternate local destination and wrong interfaces.
        for item in [[$names.allowed tcp-lan] [$names.other tcp-lan] [$names.allowed tcp-other-destination] [$names.wan tcp-wan] [$names.allowed udp-lan-broadcast] [$names.allowed udp-lan-unicast] [$names.wan udp-wan] [$names.allowed udp-lan-wrong-interface] [$names.wan udp-wan-wrong-interface] [$names.allowed udp-lan-wrong-port]] {
            probe $item.0 $fixture $item.1 true
        }
        print 'input_lab_baseline=passed'
        let preview = (checked [$fixture render])
        let applied = (do { $preview | ^ip netns exec $names.gateway nft -f - } | complete)
        require ($applied.exit_code == 0) $"nft apply failed: ($applied.stderr)"
        probe $names.allowed $fixture tcp-lan true
        probe $names.other $fixture tcp-lan false
        probe $names.allowed $fixture tcp-other-destination false
        probe $names.wan $fixture tcp-wan false
        print 'input_lab_management_scope=passed'
        probe $names.allowed $fixture udp-lan-broadcast true
        probe $names.allowed $fixture udp-lan-unicast true
        probe $names.wan $fixture udp-wan true
        probe $names.allowed $fixture udp-lan-wrong-interface false
        probe $names.wan $fixture udp-wan-wrong-interface false
        probe $names.allowed $fixture udp-lan-wrong-port false
        print 'input_lab_dhcp_port_scope=passed'
        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })
    if not $result.ok and ($log | path exists) { print -e (open --raw $log) }
    mut failures = []
    for name in ($created | reverse) {
        let pids = (do { ^ip netns pids $name } | complete)
        if $pids.exit_code == 0 {
            for pid in ($pids.stdout | lines) { do { ^kill -KILL $pid } | complete | ignore }
        } else { $failures = ($failures | append $"cannot list ($name) processes") }
        let removed = (do { ^ip netns del $name } | complete)
        if $removed.exit_code != 0 { $failures = ($failures | append $"cannot delete ($name): ($removed.stderr)") }
    }
    for job in $jobs { try { job kill $job } catch { } }
    let rm_error = (try { rm -rf $dir; '' } catch {|err| $err.msg })
    if $rm_error != '' { $failures = ($failures | append $rm_error) }
    if ($failures | is-not-empty) { error make {msg: $"cleanup failed: ($failures | str join '; '); lab error: ($result.error)"} }
    if not $result.ok { error make {msg: $result.error} }
    print 'input_lab=passed'
}

def main [--inside] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    let binary = ($root | path join target debug examples input_namespace_lab)
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        run-lab $binary
    } else {
        ^cargo build --locked -p torii-linux --example input_namespace_lab
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq nftables iproute2
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside
    }
}
