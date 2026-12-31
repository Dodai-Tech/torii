#!/usr/bin/env nu
# Manual GitHub-hosted disposable VM only; never run on a shared host.

def checked [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    if $r.exit_code != 0 { error make {msg: $"($command.0) failed: ($r.stderr)"} }
    $r.stdout
}

def require [condition: bool, message: string] {
    if not $condition { error make {msg: $message} }
}

def make-link [id: string, index: string, gateway: string, client: string, device: string] {
    let a = $"td($id)($index)a"
    let b = $"td($id)($index)b"
    checked [ip link add $a type veth peer name $b] | ignore
    try {
        checked [ip link set $a netns $gateway] | ignore
        checked [ip link set $b netns $client] | ignore
        checked [ip -n $gateway link set $a name $device] | ignore
        checked [ip -n $client link set $b name eth0] | ignore
        checked [ip -n $gateway link set $device up] | ignore
        checked [ip -n $client link set eth0 up] | ignore
    } catch {|err|
        do { ^ip link del $a } | complete | ignore
        do { ^ip link del $b } | complete | ignore
        error make {msg: $err.msg}
    }
}

def run-lab [server: string] {
    let id = (random uuid | str substring 0..7 | str replace --all '-' '')
    let names = {gateway: $"td($id)g", lan: $"td($id)a", other: $"td($id)b"}
    let dir = (checked [mktemp -d /tmp/torii-dhcp.XXXXXXXX] | str trim)
    let log = ($dir | path join server.log)
    let client = ($dir | path join client.log)
    let result_file = ($dir | path join result)
    let hook = ($dir | path join hook.nu)
    let hook_body = 'def main [event: string] { if $event == "bound" { [$env.ip $env.subnet $env.router $env.dns] | str join "|" | save --force $env.TORII_DHCP_RESULT } }'
    [$"#!($nu.current-exe)" $hook_body] | str join (char newline) | save $hook
    checked [chmod 700 $hook] | ignore
    mut created = []
    mut jobs = []
    let result = (try {
        for name in [$names.gateway $names.lan $names.other] {
            checked [ip netns add $name] | ignore
            $created = ($created | append $name)
            checked [ip -n $name link set lo up] | ignore
        }
        make-link $id 0 $names.gateway $names.lan eth1
        make-link $id 1 $names.gateway $names.other eth2
        checked [ip -n $names.gateway addr add 192.168.10.1/24 dev eth1] | ignore
        checked [ip -n $names.gateway addr add 192.168.11.1/24 dev eth2] | ignore
        $jobs = ($jobs | append (job spawn { ^ip netns exec $names.gateway $server --disposable-ci-vm out+err> $log }))
        mut ready = false
        for _ in 0..49 {
            if ($log | path exists) and ((open --raw $log) | str contains 'dhcp_lab_ready') { $ready = true; break }
            sleep 100ms
        }
        require $ready 'DHCP server failed to start'
        let wrong = (with-env {TORII_DHCP_RESULT: $result_file} { do { ^ip netns exec $names.other timeout 6s busybox udhcpc -f -q -n -t 2 -T 1 -B -i eth0 -s $hook } | complete })
        require ($wrong.exit_code != 0) 'unrelated interface acquired a lease'
        require (not ($result_file | path exists)) 'unrelated interface received a bound callback'
        require (not ((open --raw $log) | str contains 'dhcp_lab_reply')) 'server responded on unrelated interface'
        print 'dhcp_lab_other_interface_denied=passed'
        let right = (with-env {TORII_DHCP_RESULT: $result_file} { do { ^ip netns exec $names.lan timeout 15s busybox udhcpc -f -q -n -t 5 -T 2 -B -i eth0 -s $hook } | complete })
        $"($right.stdout)\n($right.stderr)" | save --force $client
        require ($right.exit_code == 0) 'real DHCP client did not obtain a lease'
        require ($result_file | path exists) 'client did not report bound state'
        let lease = (open --raw $result_file | str trim)
        require ($lease == '192.168.10.20|255.255.255.0|192.168.10.1|192.168.10.53') $"unexpected DHCP client options: ($lease)"
        require (((open --raw $log | split row 'dhcp_lab_reply' | length) - 1) >= 2) 'server did not send OFFER and ACK'
        print 'dhcp_lab_client_offer_ack_options=passed'
        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })
    if not $result.ok {
        for file in [$log $client] { if ($file | path exists) { print -e (open --raw $file) } }
    }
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
    print 'dhcp_lab=passed'
}

def main [--inside, --server: string] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        require ($server != null) 'requires prebuilt fixture binary'
        run-lab $server
    } else {
        ^cargo build --locked -p torii-dhcp --example dhcp_namespace_lab
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq busybox
        let binary = ($root | path join target debug examples dhcp_namespace_lab)
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside --server $binary
    }
}
