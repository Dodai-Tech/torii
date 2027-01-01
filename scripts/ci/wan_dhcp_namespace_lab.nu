#!/usr/bin/env nu
# Only a manually dispatched, disposable GitHub-hosted Linux VM.

def checked [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    if $r.exit_code != 0 { error make {msg: $"($command.0) failed: ($r.stderr)"} }
    $r.stdout
}

def require [condition: bool, message: string] {
    if not $condition { error make {msg: $message} }
}

def await-marker [file: string, marker: string, message: string] {
    for _ in 0..299 {
        if ($file | path exists) and ((open --raw $file) | str contains $marker) { return }
        sleep 100ms
    }
    error make {msg: $message}
}

# Each invocation of run-lab creates and tears down its own namespaces.
export def phase_sequence [] { [replay live source] }

# tcpdump's first fixed-port datagram must have the observed fixture source.
# This is a fixed lab predicate, not a general packet parser.
export def has_fixture_broadcast_source [capture: string] {
    $capture | lines | any {|line| $line | str contains '203.0.113.5.68 > 255.255.255.255.67:' }
}

# Match all fixed network settings, not merely the presence of a lease record.
export def matching-lease-count [log: string] {
    $log | lines | where {|line| $line | str starts-with 'lease address=198.18.0.20 netmask=255.255.255.0 router=198.18.0.1 dns=198.18.0.53 server=198.18.0.1 renew_in=' } | length
}

# Select the actual ordered supervisor records, never synthesize lease contents.
export def reconciliation-records [log: string] {
    let rows = ($log | lines | enumerate)
    let startups = ($rows | where {|row| $row.item == 'withdraw reason=startup' })
    let leases = ($rows | where {|row| (matching-lease-count $row.item) == 1 })
    let shutdowns = ($rows | where {|row| $row.item == 'withdraw reason=shutdown' })
    require (($startups | length) == 1 and ($leases | length) >= 1 and ($shutdowns | length) == 1) 'missing or duplicate supervisor records'
    let start = ($startups | first)
    let lease = ($leases | first)
    let stop = ($shutdowns | first)
    require ($start.index < $lease.index and $lease.index < $stop.index) 'supervisor records out of order'
    [$start.item $lease.item $stop.item] | str join "\n"
}

def await-leases [file: string, count: int, iterations: int] {
    for _ in 1..$iterations {
        if ($file | path exists) and ((matching-lease-count (open --raw $file)) >= $count) { return }
        sleep 100ms
    }
    error make {msg: $"foreground WAN service did not emit ($count) matching leases"}
}

def run-lab [fixture: string, phase: string] {
    require ($phase in (phase_sequence)) 'unknown WAN lab phase'
    let id = (random uuid | str substring 0..7 | str replace --all '-' '')
    let server = $"tw($id)s"
    let client = $"tw($id)c"
    let a = $"tw($id)a"
    let b = $"tw($id)b"
    let dir = (checked [mktemp -d /tmp/torii-wan-dhcp.XXXXXXXX] | str trim)
    let server_log = ($dir | path join server.log)
    let client_log = ($dir | path join client.log)
    let capture = ($dir | path join capture.log)
    let acquisition_capture = ($dir | path join acquisition.log)
    let socket_trace = ($dir | path join socket.trace)
    let live_log = ($dir | path join live.log)
    let live_capture = ($dir | path join live-capture.log)
    let foreground_log = ($dir | path join foreground.log)
    let foreground_capture = ($dir | path join foreground-capture.log)
    let stop = ($dir | path join stop)
    let assigned = ($dir | path join assigned)
    let leases = ($dir | path join leases)
    mut created = []
    mut link_created = false
    mut jobs = []
    let result = (try {
        for name in [$server $client] {
            checked [ip netns add $name] | ignore
            $created = ($created | append $name)
            checked [ip -n $name link set lo up] | ignore
        }
        checked [ip link add $a type veth peer name $b] | ignore
        $link_created = true
        checked [ip link set $a netns $server] | ignore
        checked [ip link set $b netns $client] | ignore
        checked [ip -n $server link set $a name eth0] | ignore
        checked [ip -n $client link set $b name eth0] | ignore
        checked [ip -n $client link set eth0 address '02:54:00:12:34:56'] | ignore
        checked [ip -n $server link set eth0 up] | ignore
        checked [ip -n $client link set eth0 up] | ignore
        checked [ip -n $server addr add 198.18.0.1/24 dev eth0] | ignore
        # Broadcast send route only: no route to the unknown DHCP server.
        checked [ip -n $client route add broadcast 255.255.255.255/32 dev eth0] | ignore
        let before = (do { ^ip -n $client -4 route get 198.18.0.1 } | complete)
        require ($before.exit_code != 0) 'unexpected route to server before acquisition'
        require ((checked [ip -n $client -4 -o addr show dev eth0] | str trim) == '') 'client already has an IPv4 address'
        # AF_PACKET observes packets before veth TX offload completion. Force
        # complete wire checksums for this disposable simulated link only.
        checked [ip netns exec $server ethtool -K eth0 tx off] | ignore
        print 'wan_lab_no_reverse_route=passed'
        $jobs = ($jobs | append (job spawn {
            ^ip netns exec $server dnsmasq --no-daemon --user=root --group=root --conf-file=/dev/null --port=0 --no-resolv --no-hosts --bind-interfaces --interface=eth0 --dhcp-range=198.18.0.20,198.18.0.20,255.255.255.0,2m --dhcp-option=3,198.18.0.1 --dhcp-option=6,198.18.0.53 $"--dhcp-leasefile=($leases)" --log-dhcp --log-facility=- out+err> $server_log
        }))
        await-marker $server_log 'started' 'dnsmasq did not start'
        if $phase == 'source' {
            # Own this address only in the new disposable client namespace. Do
            # not alter the route or remove it to influence source selection.
            checked [ip -n $client addr add 203.0.113.5/32 dev lo] | ignore
            $jobs = ($jobs | append (job spawn {
                ^ip netns exec $client tcpdump -l -n -i eth0 -c 1 'udp and src port 68 and dst port 67' out+err> $live_capture
            }))
            await-marker $live_capture 'listening on eth0' 'source tcpdump did not start'
            $jobs = ($jobs | append (job spawn {
                ^ip netns exec $client $fixture --disposable-ci-supervise $stop out+err> $foreground_log
            }))
            await-marker $foreground_log 'withdraw reason=startup' 'source producer did not start'
            await-marker $live_capture '255.255.255.255.67:' 'source capture did not see a DHCP datagram'
            require (has_fixture_broadcast_source (open --raw $live_capture)) 'unexpected pre-address DHCP source; inspect capture'
            require ((checked [ip -n $client -4 -o addr show dev lo] | str contains '203.0.113.5/32') and ((checked [ip -n $client -4 -o addr show dev eth0] | str trim) == '')) 'source fixture address changed'
            '' | save $stop
            await-marker $foreground_log 'wan_lab_foreground_shutdown=passed' 'source producer did not shut down'
            print 'wan_lab_preaddress_unrelated_source=passed'
        } else if $phase == 'live' {
            # This phase gets its own dnsmasq, veth, route and client namespace;
            # no earlier address or route add/delete can affect its kernel state.
            $jobs = ($jobs | append (job spawn {
                ^ip netns exec $client tcpdump -l -n -e -vv -s 256 -i eth0 -c 24 'udp and (port 67 or 68)' out+err> $live_capture
            }))
            await-marker $live_capture 'listening on eth0' 'live tcpdump did not start'
            let reconcile = ($fixture | path dirname | path join wan_reconcile_lab)
            let live_result = (do { ^ip netns exec $client $reconcile --disposable-ci-live } | complete)
            $"($live_result.stdout)\n($live_result.stderr)" | save --force $live_log
            require ($live_result.exit_code == 0) $"live reconcile fixture failed: ($live_result.stderr)"
            for marker in ['wan_reconcile_live_apply=passed' 'wan_reconcile_live_sigkill_withdrawal=passed'] {
                require ($live_result.stdout | str contains $marker) $"missing ($marker)"
                print $marker
            }
        } else {
            # Independent packet capture verifies the renew request is unicast,
            # not merely inferred from the client's state machine.
            $jobs = ($jobs | append (job spawn {
                ^ip netns exec $server tcpdump -l -n -i eth0 -c 1 'udp and src host 198.18.0.20 and dst host 198.18.0.1 and dst port 67' out+err> $capture
            }))
            await-marker $capture 'listening on eth0' 'tcpdump did not start'
            # Fixed synthetic fixture traffic only. Capture both directions at the
            # client to distinguish server transmission from veth delivery; successful
            # socket calls include IP_PKTINFO and source metadata for admission diagnosis.
            $jobs = ($jobs | append (job spawn {
                ^ip netns exec $client tcpdump -l -n -e -vv -i eth0 -c 16 'udp and (port 67 or 68)' out+err> $acquisition_capture
            }))
            await-marker $acquisition_capture 'listening on eth0' 'client tcpdump did not start'
            $jobs = ($jobs | append (job spawn {
                ^ip netns exec $client strace -qq -e trace=recvmsg,sendmsg -e status=successful -s 64 -o $socket_trace $fixture --disposable-ci-vm $assigned out+err> $client_log
            }))
            await-marker $client_log 'wan_lab_acquired_preaddress=passed' 'pre-address DHCP acquisition failed'
            require ((checked [ip -n $client -4 -o addr show dev eth0] | str trim) == '') 'acquisition unexpectedly configured an address'
            print 'wan_lab_acquired_preaddress=passed'
            checked [ip -n $client addr add 198.18.0.20/24 dev eth0] | ignore
            '' | save $assigned
            await-marker $client_log 'wan_lab_client_renewal_ack=passed' 'real server renewal did not complete'
            await-marker $capture '198.18.0.20.68 > 198.18.0.1.67' 'unicast renewal packet not observed'
            await-marker $client_log 'wan_lab_simulated_expiry=passed' 'simulated expiry event not emitted'
            print 'wan_lab_unicast_renewal=passed'
            print 'wan_lab_simulated_expiry=passed'
            # Repeat using the actual foreground binary and real elapsed time. The
            # socket fixture drops its socket before its final marker, so UDP/68 is free.
            checked [ip -n $client addr del 198.18.0.20/24 dev eth0] | ignore
            let before_service = (do { ^ip -n $client -4 route get 198.18.0.1 } | complete)
            require ($before_service.exit_code != 0) 'unexpected route to server before foreground acquisition'
            require ((checked [ip -n $client -4 -o addr show dev eth0] | str trim) == '') 'foreground client already has an IPv4 address'
            $jobs = ($jobs | append (job spawn {
                ^ip netns exec $server tcpdump -l -n -i eth0 -c 1 'udp and src host 198.18.0.20 and dst host 198.18.0.1 and dst port 67' out+err> $foreground_capture
            }))
            await-marker $foreground_capture 'listening on eth0' 'foreground tcpdump did not start'
            $jobs = ($jobs | append (job spawn {
                ^ip netns exec $client $fixture --disposable-ci-supervise $stop out+err> $foreground_log
            }))
            await-leases $foreground_log 1 300
            require ((checked [ip -n $client -4 -o addr show dev eth0] | str trim) == '') 'foreground service unexpectedly configured an address'
            print 'wan_lab_foreground_preaddress=passed'
            checked [ip -n $client addr add 198.18.0.20/24 dev eth0] | ignore
            # dnsmasq's fixed 2-minute lease has T1 near 60 seconds; wait for
            # both the real unicast packet and a second validated lease record.
            await-leases $foreground_log 2 1000
            await-marker $foreground_capture '198.18.0.20.68 > 198.18.0.1.67' 'foreground unicast renewal packet not observed'
            require ((open --raw $foreground_log) | str contains 'withdraw reason=startup') 'startup withdrawal missing'
            print 'wan_lab_foreground_unicast_renewal=passed'
            '' | save $stop
            await-marker $foreground_log 'wan_lab_foreground_shutdown=passed' 'foreground WAN service did not shut down cleanly'
            require ((open --raw $foreground_log) | str contains 'withdraw reason=shutdown') 'shutdown withdrawal missing'
            print 'wan_lab_foreground_stdin_eof=passed'
            # Feed exact captured supervisor records to a fixed in-namespace executor.
            # Preserve a distinct address and route across both withdrawal paths.
            checked [ip -n $client addr del 198.18.0.20/24 dev eth0] | ignore
            checked [ip -n $client addr add 203.0.113.5/32 dev lo] | ignore
            checked [ip -n $client route add blackhole 203.0.113.0/24 table 101] | ignore
            let records = (reconciliation-records (open --raw $foreground_log))
            let reconcile = ($fixture | path dirname | path join wan_reconcile_lab)
            let reconciled = (do { $records | ^ip netns exec $client $reconcile --disposable-ci-vm } | complete)
            if $reconciled.exit_code != 0 { error make {msg: $"WAN reconcile fixture failed: ($reconciled.stderr)"} }
            for marker in ['wan_reconcile_apply=passed' 'wan_reconcile_expiry=passed' 'wan_reconcile_eof_withdrawal=passed' 'wan_ownership_matching_unowned_rejected=passed' 'wan_ownership_scoped_transitions=passed'] {
                require ($reconciled.stdout | str contains $marker) $"missing ($marker)"
                print $marker
            }
        }
        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })
    if not $result.ok {
        for file in [$server_log $client_log $capture $acquisition_capture $socket_trace $foreground_log $foreground_capture $live_log $live_capture] { if ($file | path exists) { print -e (open --raw $file) } }
        if $client in $created {
            # Diagnose reverse-path filtering without weakening it or changing routes.
            for command in [
                [ip -n $client -4 route show table all]
                [ip -n $client -4 route get 198.18.0.1]
                [ip -n $client -4 route get 255.255.255.255 oif eth0]
                [ip -n $client -4 -o address show]
                [ip netns exec $client cat /proc/sys/net/ipv4/conf/all/rp_filter]
                [ip netns exec $client cat /proc/sys/net/ipv4/conf/eth0/rp_filter]
            ] {
                let diag = (do { run-external $command.0 ...($command | skip 1) } | complete)
                print -e $"diagnostic ($command | str join ' '): ($diag.stdout) ($diag.stderr)"
            }
        }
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
    # Covers failures before both ends were moved into their namespaces.
    if $link_created {
        for name in [$a $b] { do { ^ip link del $name } | complete | ignore }
    }
    for job in $jobs { try { job kill $job } catch { } }
    let rm_error = (try { rm -rf $dir; '' } catch {|err| $err.msg })
    if $rm_error != '' { $failures = ($failures | append $rm_error) }
    if ($failures | is-not-empty) { error make {msg: $"cleanup failed: ($failures | str join '; '); lab error: ($result.error)"} }
    if not $result.ok { error make {msg: $result.error} }
    print $'wan_lab_($phase)_phase=passed'
}

def main [--inside, --fixture: string] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        require ($fixture != null) 'requires prebuilt fixture binary'
        for phase in (phase_sequence) { run-lab $fixture $phase }
        print 'wan_lab=passed'
    } else {
        ^cargo build --locked -p torii-dhcp --example wan_namespace_lab --example wan_reconcile_lab --bin torii-wan-dhcp
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq dnsmasq-base tcpdump strace ethtool
        let binary = ($root | path join target debug examples wan_namespace_lab)
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside --fixture $binary
    }
}
