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
    let fence = ($dir | path join fresh-fence)
    let client = ($dir | path join client.log)
    let same_log = ($dir | path join same.log)
    let wrong_capture = ($dir | path join wrong-capture.log)
    # Fixed operator TOML, validated by the foreground binary before binding.
    let config = ($env.CURRENT_FILE | path dirname | path join fixtures dhcp-lab.toml | path expand)
    let stop = ($dir | path join stop)
    let result_file = ($dir | path join result)
    let renew_file = ($dir | path join renewal)
    let client_pid = ($dir | path join client.pid)
    let hook = ($dir | path join hook.nu)
    # The disposable client needs its acquired address for unicast renewal.
    let hook_body = 'def main [event: string] { if $event == "bound" { ^ip addr replace $"($env.ip)/24" dev $env.interface; if $env.LAST_EXIT_CODE != 0 { exit 1 }; [$env.ip $env.subnet $env.router $env.dns] | str join "|" | save --force $env.TORII_DHCP_RESULT }; if $event == "renew" { [$env.ip $env.subnet $env.router $env.dns] | str join "|" | save --force $env.TORII_DHCP_RENEW } }'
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
        $jobs = ($jobs | append (job spawn { ^ip netns exec $names.gateway $server --disposable-ci-supervise $config $stop $fence out+err> $log }))
        mut ready = false
        for _ in 0..49 {
            if ($log | path exists) and ((open --raw $log) | str contains 'experimental LAN DHCP on eth1 (stdin byte or EOF stops)') { $ready = true; break }
            sleep 100ms
        }
        require $ready 'DHCP server failed to start'
        $jobs = ($jobs | append (job spawn {
            ^ip netns exec $names.other timeout 10s tcpdump -l -n -i eth0 'udp and src port 67 and dst port 68' out+err> $wrong_capture
        }))
        mut capture_ready = false
        for _ in 0..49 {
            if ($wrong_capture | path exists) and ((open --raw $wrong_capture) | str contains 'listening on eth0') { $capture_ready = true; break }
            sleep 100ms
        }
        require $capture_ready 'wrong-interface capture did not start'
        let wrong = (with-env {TORII_DHCP_RESULT: $result_file} { do { ^ip netns exec $names.other timeout 6s busybox udhcpc -f -q -n -t 2 -T 1 -B -i eth0 -s $hook } | complete })
        require ($wrong.exit_code != 0) 'unrelated interface acquired a lease'
        require (not ($result_file | path exists)) 'unrelated interface received a bound callback'
        require (not ((open --raw $wrong_capture) | str contains ' > ')) 'unrelated interface received a DHCP server datagram'
        print 'dhcp_lab_other_interface_denied=passed'
        $jobs = ($jobs | append (job spawn {
            with-env {TORII_DHCP_RESULT: $result_file, TORII_DHCP_RENEW: $renew_file} {
                ^ip netns exec $names.lan busybox udhcpc -f -n -t 5 -T 2 -B -C -i eth0 -p $client_pid -s $hook out+err> $client
            }
        }))
        mut bound = false
        for _ in 0..149 {
            if ($result_file | path exists) and ($client_pid | path exists) { $bound = true; break }
            sleep 100ms
        }
        require $bound 'real DHCP client did not obtain a lease'
        let lease = (open --raw $result_file | str trim)
        require ($lease == '192.168.10.20|255.255.255.0|192.168.10.1|192.168.10.53') $"unexpected DHCP client options: ($lease)"
        print 'dhcp_lab_client_offer_ack_options=passed'
        # udhcpc documents SIGUSR1 as an immediate renew request. The client
        # has configured its address and unicasts to the selected server.
        let pid = (open --raw $client_pid | str trim)
        require ($pid =~ '^[0-9]+$') 'invalid DHCP client PID'
        checked [kill -USR1 $pid] | ignore
        mut renewed = false
        for _ in 0..149 {
            if ($renew_file | path exists) { $renewed = true; break }
            sleep 100ms
        }
        require $renewed 'real DHCP client did not renew'
        require ((open --raw $renew_file | str trim) == $lease) 'renewal options differ'
        print 'dhcp_lab_client_unicast_renewal=passed'
        # Stop the real client without releasing its lease. The fixed client
        # reuses its MAC-only identity and sends a broadcast bound REQUEST.
        checked [kill -TERM $pid] | ignore
        sleep 1sec
        let rebind = (checked [ip netns exec $names.lan $server --disposable-ci-client])
        require ($rebind | str contains 'dhcp_lab_synthetic_broadcast_rebind=passed') 'synthetic rebinding ACK missing'
        print 'dhcp_lab_broadcast_rebind=passed'
        # The supervisor writes one byte to the real foreground service's stdin
        # and requires a successful exit; wait is bounded even on failure.
        '' | save $stop
        mut stopped = false
        for _ in 0..79 {
            if ((open --raw $log) | str contains 'dhcp_lab_foreground_shutdown=passed') { $stopped = true; break }
            sleep 100ms
        }
        require $stopped 'foreground DHCP service did not shut down cleanly'
        require ((open --raw $log) | str contains 'dhcp_lab_fenced_restart_refused=passed') 'fenced restart was not refused'
        print 'dhcp_lab_fenced_restart_refused=passed'
        print 'dhcp_lab_foreground_service=passed'
        # A separate fresh store starts only after the fenced service has exited.
        # Reacquire with the same MAC, kill the daemon, reopen, then renew the
        # already configured address; no pool reset or new server is allowed.
        let same_state = ($dir | path join same-boot)
        # Distinct unused pool: the earlier fenced phase still has a live lease.
        let same_config = ($dir | path join same-config.toml)
        open --raw $config | str replace 'pool_start = "192.168.10.20"' 'pool_start = "192.168.10.21"' | str replace 'capacity = 11' 'capacity = 10' | save $same_config
        open --raw $same_config | str replace '192.168.10.53' '192.168.10.54' | save $"($same_config).mismatch"
        let same_lease = '192.168.10.21|255.255.255.0|192.168.10.1|192.168.10.53'
        let alternate_lease = '192.168.10.22|255.255.255.0|192.168.10.1|192.168.10.53'
        let alternate_result = ($dir | path join alternate-result)
        let trigger = ($dir | path join restart-trigger)
        let same_result = ($dir | path join same-result)
        let same_renew = ($dir | path join same-renew)
        let same_pid = ($dir | path join same.pid)
        checked [ip -n $names.lan addr flush dev eth0] | ignore
        $jobs = ($jobs | append (job spawn { ^ip netns exec $names.gateway $server --disposable-ci-persistent $same_config $trigger $same_state out+err> $same_log }))
        mut started = false
        for _ in 0..99 {
            if ($same_log | path exists) and ((open --raw $same_log) | str contains 'same-boot; explicit reopen required') { $started = true; break }
            sleep 100ms
        }
        require $started 'same-boot fresh service failed to start'
        $jobs = ($jobs | append (job spawn {
            with-env {TORII_DHCP_RESULT: $same_result, TORII_DHCP_RENEW: $same_renew} {
                ^ip netns exec $names.lan busybox udhcpc -f -n -t 5 -T 2 -B -C -i eth0 -p $same_pid -s $hook out+err> $client
            }
        }))
        mut same_bound = false
        for _ in 0..149 { if ($same_result | path exists) and ($same_pid | path exists) { $same_bound = true; break }; sleep 100ms }
        require $same_bound 'same-boot client did not acquire'
        require ((open --raw $same_result | str trim) == $same_lease) 'same-boot initial lease differs'
        '' | save $trigger
        mut reopened = false
        for _ in 0..99 {
            if ((open --raw $same_log) | split row 'same-boot; explicit reopen required' | length) >= 3 { $reopened = true; break }
            sleep 100ms
        }
        require $reopened 'same-boot service did not reopen'
        require ((open --raw $same_log) | str contains 'dhcp_lab_same_boot_mismatch_prebind=passed') 'mismatched config pre-bind rejection missing'
        print 'dhcp_lab_same_boot_mismatch_prebind=passed'
        # A distinct macvlan has its own MAC-only DHCP identity. It must acquire
        # the next free address even though it requests the persisted .21.
        # The original udhcpc remains alive and does not share the alternate MAC.
        checked [ip -n $names.lan link add link eth0 name alt0 type macvlan mode bridge] | ignore
        checked [ip -n $names.lan link set dev alt0 address 02:54:00:12:34:57] | ignore
        let original_mac = (checked [ip -n $names.lan -o link show dev eth0])
        require (not ($original_mac | str contains '02:54:00:12:34:57')) 'alternate MAC matches original'
        checked [ip -n $names.lan link set alt0 up] | ignore
        let alternate = (with-env {TORII_DHCP_RESULT: $alternate_result} {
            do { ^ip netns exec $names.lan timeout 15s busybox udhcpc -f -q -n -t 5 -T 2 -B -C -i alt0 -r 192.168.10.21 -s $hook } | complete
        })
        require ($alternate.exit_code == 0) $"alternate client failed: ($alternate.stdout) ($alternate.stderr)"
        require ($alternate_result | path exists) 'alternate client received no bound callback'
        require ((open --raw $alternate_result | str trim) == $alternate_lease) 'alternate client did not receive distinct free lease'
        print 'dhcp_lab_same_boot_distinct_identity=passed'
        let spid = (open --raw $same_pid | str trim)
        require ($spid =~ '^[0-9]+$') 'invalid same-boot client PID'
        checked [kill -USR1 $spid] | ignore
        mut same_renewed = false
        for _ in 0..149 { if ($same_renew | path exists) { $same_renewed = true; break }; sleep 100ms }
        require $same_renewed 'persisted lease did not renew'
        require ((open --raw $same_renew | str trim) == $same_lease) 'persisted renewal differs'
        print 'dhcp_lab_same_boot_kill_reopen_renew=passed'
        checked [kill -TERM $spid] | ignore
        '' | save $"($trigger).stop"
        mut same_stopped = false
        for _ in 0..79 { if ((open --raw $same_log) | str contains 'dhcp_lab_same_boot_shutdown=passed') { $same_stopped = true; break }; sleep 100ms }
        require $same_stopped 'same-boot service did not shut down'

        # Two separate previously unused pools and fence directories. The fixed
        # helper builds each TOML from a real offline preview, then checks the
        # rendered configuration's NetworkOptions equal the preview result.
        # The previous service is fully reaped before each new service starts.
        let preview = ($server | path dirname | path join dns_rollout_fixture)
        for phase in [adopt withdraw] {
            let phase_config = ($dir | path join $'dns-($phase).toml')
            let phase_stop = ($dir | path join $'dns-($phase).stop')
            let phase_fence = ($dir | path join $'dns-($phase).fence')
            let phase_log = ($dir | path join $'dns-($phase).log')
            let phase_result = ($dir | path join $'dns-($phase).result')
            checked [$preview $'--($phase)'] | save $phase_config
            checked [ip -n $names.lan addr flush dev eth0] | ignore
            $jobs = ($jobs | append (job spawn { ^ip netns exec $names.gateway $server --disposable-ci-supervise $phase_config $phase_stop $phase_fence out+err> $phase_log }))
            mut phase_ready = false
            for _ in 0..79 {
                if ($phase_log | path exists) and ((open --raw $phase_log) | str contains 'experimental LAN DHCP on eth1 (stdin byte or EOF stops)') { $phase_ready = true; break }
                sleep 100ms
            }
            require $phase_ready $'($phase) foreground service did not start'
            let acquired = (with-env {TORII_DHCP_RESULT: $phase_result} {
                do { ^ip netns exec $names.lan timeout 15s busybox udhcpc -f -q -n -t 5 -T 2 -B -C -i eth0 -s $hook } | complete
            })
            require ($acquired.exit_code == 0) $'($phase) client failed: ($acquired.stdout) ($acquired.stderr)'
            require ($phase_result | path exists) $'($phase) bound callback missing'
            let expected = (if $phase == 'adopt' { '192.168.10.31|255.255.255.0|192.168.10.1|192.168.10.1' } else { '192.168.10.32|255.255.255.0|192.168.10.1|192.168.10.53 192.168.10.54' })
            require ((open --raw $phase_result | str trim) == $expected) $'($phase) foreground DHCP DNS options differ from preview'
            '' | save $phase_stop
            mut phase_stopped = false
            for _ in 0..79 {
                if ((open --raw $phase_log) | str contains 'dhcp_lab_foreground_shutdown=passed') { $phase_stopped = true; break }
                sleep 100ms
            }
            require $phase_stopped $'($phase) foreground service did not shut down'
            print $'dhcp_lab_dns_preview_($phase)=passed'
        }

        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })
    if not $result.ok {
        for file in [$log $client $wrong_capture $same_log ($dir | path join 'dns-adopt.log') ($dir | path join 'dns-withdraw.log')] { if ($file | path exists) { print -e (open --raw $file) } }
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
        ^cargo test --locked -p torii-dhcp --lib same_boot_store::tests
        ^cargo test --locked -p torii-dhcp --bin torii-lan-dhcp --test checkpoint_guidance
        ^cargo build --locked -p torii-dhcp --example dhcp_namespace_lab --bin torii-lan-dhcp
        ^cargo build --locked -p torii --example dns_rollout_fixture
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq busybox tcpdump
        let binary = ($root | path join target debug examples dhcp_namespace_lab)
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside --server $binary
    }
}
