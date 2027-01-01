#!/usr/bin/env nu
# Only a manually dispatched, disposable GitHub-hosted Linux VM.

def checked [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    if $r.exit_code != 0 { error make {msg: $"command failed: ($command | str join ' ')\n($r.stderr)"} }
    $r.stdout
}

def require [condition: bool, message: string] {
    if not $condition { error make {msg: $message} }
}

# Negatives only accept ping's unreachable/timeout exit 1, not execution errors.
def ping-probe [ns: string, address: string, family: string, expected: bool] {
    let r = (do { ^ip netns exec $ns ping $family -n -c 1 -W 2 -w 3 $address } | complete)
    if ($expected and $r.exit_code != 0) or (not $expected and $r.exit_code != 1) {
        error make {msg: $"ping ($family) ($address): expected=($expected), exit=($r.exit_code), stderr=($r.stderr)"}
    }
}

def tcp-probe [ns: string, fixture: string, mode: string, expected: bool] {
    let r = (do { ^ip netns exec $ns $fixture $mode } | complete)
    if ($expected and $r.exit_code != 0) or (not $expected and $r.exit_code != 1) {
        error make {msg: $"($mode): expected=($expected), exit=($r.exit_code), stderr=($r.stderr)"}
    }
}

def link-lan [id: string, index: string, gateway: string, peer: string] {
    let a = $"bp($id)($index)a"
    let b = $"bp($id)($index)b"
    # Create veth in owned gateway, not host, so namespace deletion cleans it.
    checked [ip -n $gateway link add $a type veth peer name $b] | ignore
    checked [ip -n $gateway link set $b netns $peer] | ignore
    checked [ip -n $gateway link set $a master eth1] | ignore
    checked [ip -n $gateway link set $a up] | ignore
    checked [ip -n $peer link set $b name eth0] | ignore
    checked [ip -n $peer link set eth0 up] | ignore
}

# Only the fixed Torii table set; deterministic nft output is compared as bytes.
def snapshot [ns: string, dir: string, prefix: string] {
    for row in [[ip torii_gateway gateway] [ip torii_input input] [ip6 torii_ipv6_block ipv6]] {
        let listing = (checked [ip netns exec $ns nft list table $row.0 $row.1])
        $listing | save --force --raw ($dir | path join $"($prefix)-($row.2)")
    }
}

def same-snapshots [dir: string, left: string, right: string] {
    for name in [gateway input ipv6] {
        let a = (open --raw ($dir | path join $"($left)-($name)"))
        let b = (open --raw ($dir | path join $"($right)-($name)"))
        require ($a == $b) $"table ($name) differs between ($left) and ($right)"
    }
}

def wait-marker [dir: string, name: string] {
    for _ in 0..299 {
        let path = ($dir | path join $name)
        if ($path | path exists) {
            require ((open --raw $path) == "ok\n") $"unexpected marker ($name)"
            return
        }
        sleep 100ms
    }
    error make {msg: $"timed out waiting for ($name)"}
}

def send-marker [dir: string, name: string] {
    let tmp = ($dir | path join $"($name).tmp")
    "ok\n" | save --raw $tmp
    mv $tmp ($dir | path join $name)
}

def run-lab [bundle: string, fixture: string, coordinator: string, evidence: string] {
    let id = (random uuid | str substring 0..7 | str replace --all '-' '')
    let n = {gateway: $"bp($id)g", allowed: $"bp($id)a", other: $"bp($id)o", wan: $"bp($id)w", c1: $"bp($id)1", c2: $"bp($id)2", c3: $"bp($id)3"}
    let dir = (checked [mktemp -d /tmp/torii-bundle.XXXXXXXX] | str trim)
    let log = ($dir | path join service.log)
    mut created = []
    mut jobs = []
    let result = (try {
        let preview = (checked [$bundle])
        for name in [$n.gateway $n.allowed $n.other $n.wan $n.c1 $n.c2 $n.c3] {
            checked [ip netns add $name] | ignore
            $created = ($created | append $name)
            checked [ip -n $name link set lo up] | ignore
        }
        # Test each exclusive create position, not merely a second full install.
        # A persistent unrelated table and its chain are part of each snapshot.
        for row in [[$n.c1 ip torii_gateway] [$n.c2 ip torii_input] [$n.c3 ip6 torii_ipv6_block]] {
            checked [ip netns exec $row.0 nft add table ip unrelated] | ignore
            checked [ip netns exec $row.0 nft add chain ip unrelated keep] | ignore
            checked [ip netns exec $row.0 nft add table $row.1 $row.2] | ignore
            checked [ip netns exec $row.0 nft add chain $row.1 $row.2 keep] | ignore
            let before = (checked [ip netns exec $row.0 nft list ruleset])
            let rejected = (do { $preview | ^ip netns exec $row.0 nft -f - } | complete)
            require (($rejected.exit_code != 0) and ($rejected.stderr | str contains 'File exists')) $"collision ($row.2) was not rejected as existing: ($rejected.stderr)"
            let after = (checked [ip netns exec $row.0 nft list ruleset])
            require ($after == $before) $"collision ($row.2) changed the ruleset"
        }
        print 'bundle_lab_collision_atomic=passed'
        checked [ip -n $n.gateway link add eth1 type bridge] | ignore
        checked [ip -n $n.gateway link set eth1 address 02:00:00:00:01:01] | ignore
        checked [ip -n $n.gateway link set eth1 up] | ignore
        link-lan $id 0 $n.gateway $n.allowed
        link-lan $id 1 $n.gateway $n.other
        checked [ip -n $n.gateway link add eth0 type veth peer name wc] | ignore
        checked [ip -n $n.gateway link set wc netns $n.wan] | ignore
        checked [ip -n $n.gateway link set eth0 address 02:00:00:00:02:01] | ignore
        checked [ip -n $n.wan link set wc address 02:00:00:00:02:02] | ignore
        checked [ip -n $n.gateway link set eth0 up] | ignore
        checked [ip -n $n.wan link set wc up] | ignore
        checked [ip -n $n.gateway addr add 192.168.10.1/24 dev eth1] | ignore
        checked [ip -n $n.allowed addr add 192.168.10.2/24 dev eth0] | ignore
        checked [ip -n $n.other addr add 192.168.10.3/24 dev eth0] | ignore
        checked [ip -n $n.gateway addr add 198.18.0.1/24 dev eth0] | ignore
        checked [ip -n $n.wan addr add 198.18.0.2/24 dev wc] | ignore
        checked [ip -n $n.allowed route add default via 192.168.10.1] | ignore
        checked [ip -n $n.other route add default via 192.168.10.1] | ignore
        checked [ip netns exec $n.gateway sysctl -q -w net.ipv4.ip_forward=1] | ignore
        checked [ip netns exec $n.gateway sysctl -q -w net.ipv6.conf.all.forwarding=1] | ignore
        checked [ip -n $n.gateway -6 addr add 2001:db8:1::1/64 dev eth1 nodad] | ignore
        checked [ip -n $n.allowed -6 addr add 2001:db8:1::2/64 dev eth0 nodad] | ignore
        checked [ip -n $n.gateway -6 addr add 2001:db8:2::1/64 dev eth0 nodad] | ignore
        checked [ip -n $n.wan -6 addr add 2001:db8:2::2/64 dev wc nodad] | ignore
        checked [ip -n $n.allowed -6 route add 2001:db8:2::/64 via 2001:db8:1::1] | ignore
        checked [ip -n $n.wan -6 route add 2001:db8:1::/64 via 2001:db8:2::1] | ignore
        let lanmac = (checked [ip -n $n.allowed -o link show eth0] | parse -r 'link/ether (?<mac>[0-9a-f:]+)' | get 0.mac)
        checked [ip -n $n.allowed -6 neigh add 2001:db8:1::1 lladdr 02:00:00:00:01:01 nud permanent dev eth0] | ignore
        checked [ip -n $n.gateway -6 neigh add 2001:db8:1::2 lladdr $lanmac nud permanent dev eth1] | ignore
        checked [ip -n $n.wan -6 neigh add 2001:db8:2::1 lladdr 02:00:00:00:02:01 nud permanent dev wc] | ignore
        checked [ip -n $n.gateway -6 neigh add 2001:db8:2::2 lladdr 02:00:00:00:02:02 nud permanent dev eth0] | ignore
        checked [ip netns exec $n.gateway nft add table ip unrelated] | ignore
        checked [ip netns exec $n.gateway nft add chain ip unrelated keep] | ignore
        let unrelated = (checked [ip netns exec $n.gateway nft list table ip unrelated])
        $jobs = ($jobs | append (job spawn { ^ip netns exec $n.gateway $fixture serve out+err> $log }))
        mut ready = false
        for _ in 0..49 {
            if ($log | path exists) and ((open --raw $log) | str contains 'input_lab_ready') { $ready = true; break }
            sleep 100ms
        }
        require $ready 'fixed TCP service failed to bind'
        # Each denial is preceded by a positive control before policy install.
        tcp-probe $n.allowed $fixture tcp-lan true
        tcp-probe $n.other $fixture tcp-lan true
        tcp-probe $n.wan $fixture tcp-wan true
        checked [ip -n $n.wan route add 192.168.10.0/24 via 198.18.0.1] | ignore
        ping-probe $n.wan 192.168.10.2 '-4' true
        checked [ip -n $n.wan route del 192.168.10.0/24 via 198.18.0.1] | ignore
        ping-probe $n.allowed 2001:db8:1::1 '-6' true
        ping-probe $n.allowed 2001:db8:2::2 '-6' true
        let applied = (do { $preview | ^ip netns exec $n.gateway nft -f - } | complete)
        require ($applied.exit_code == 0) $"bundle install failed: ($applied.stderr)"
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'install changed unrelated table'
        let before = (checked [ip netns exec $n.gateway nft list ruleset])
        let second = (do { $preview | ^ip netns exec $n.gateway nft -f - } | complete)
        require (($second.exit_code != 0) and ($second.stderr | str contains 'File exists')) 'second install did not reject existing table'
        require ((checked [ip netns exec $n.gateway nft list ruleset]) == $before) 'rejected second install changed ruleset'
        print 'bundle_lab_first_install=passed'
        tcp-probe $n.allowed $fixture tcp-lan true
        tcp-probe $n.other $fixture tcp-lan false
        tcp-probe $n.wan $fixture tcp-wan false
        print 'bundle_lab_management=passed'
        # WAN has no route to LAN: the successful echo reply requires NAT.
        ping-probe $n.allowed 198.18.0.2 '-4' true
        # Provide a return route so unsolicited WAN denial is meaningful.
        checked [ip -n $n.wan route add 192.168.10.0/24 via 198.18.0.1] | ignore
        ping-probe $n.wan 192.168.10.2 '-4' false
        print 'bundle_lab_nat_and_wan_denial=passed'
        ping-probe $n.allowed 2001:db8:1::1 '-6' false
        ping-probe $n.allowed 2001:db8:2::2 '-6' false
        print 'bundle_lab_ipv6_block=passed'

        # This parent owns the fresh namespace throughout and is its only policy
        # writer. The service is a packet endpoint, never a policy executor.
        snapshot $n.gateway $dir saved
        snapshot $n.gateway $dir observed
        same-snapshots $dir saved observed
        let candidate = (checked [$bundle candidate $dir])
        # A failed batch must not partially delete any owned or unrelated table.
        let before_invalid = (checked [ip netns exec $n.gateway nft list ruleset])
        let invalid = (do { ($candidate + "\nadd rule ip torii_gateway torii_nonexistent_chain counter\n") | ^ip netns exec $n.gateway nft -f - } | complete)
        require ($invalid.exit_code != 0) 'invalid replacement unexpectedly succeeded'
        require ((checked [ip netns exec $n.gateway nft list ruleset]) == $before_invalid) 'invalid replacement changed ruleset'
        print 'bundle_update_invalid_atomic=passed'

        # A missing observation must not even produce a replacement batch.
        rm ($dir | path join observed-ipv6)
        let missing = (do { ^$bundle candidate $dir } | complete)
        require (($missing.exit_code != 0) and ($missing.stdout == '')) 'missing observation generated a batch'
        require ((checked [ip netns exec $n.gateway nft list ruleset]) == $before_invalid) 'missing observation changed ruleset'
        snapshot $n.gateway $dir observed
        let applied_candidate = (do { $candidate | ^ip netns exec $n.gateway nft -f - } | complete)
        require ($applied_candidate.exit_code == 0) $"candidate replacement failed: ($applied_candidate.stderr)"
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'candidate changed unrelated table'
        tcp-probe $n.allowed $fixture tcp-lan false
        tcp-probe $n.other $fixture tcp-lan true
        ping-probe $n.allowed 198.18.0.2 '-4' true
        snapshot $n.gateway $dir observed
        for name in [gateway ipv6] {
            require ((open --raw ($dir | path join $"saved-($name)")) == (open --raw ($dir | path join $"observed-($name)"))) $"candidate changed unexpected ($name) table"
        }
        let candidate_input = (open --raw ($dir | path join observed-input))
        require (($candidate_input | str contains '192.168.10.3') and not ($candidate_input | str contains '192.168.10.2')) 'candidate INPUT does not contain the fixed management source'
        # saved is still the baseline: an old observation cannot authorize rollback.
        let candidate_ruleset = (checked [ip netns exec $n.gateway nft list ruleset])
        let stale = (do { ^$bundle baseline $dir } | complete)
        require (($stale.exit_code != 0) and ($stale.stdout == '')) 'stale observation generated a rollback batch'
        require ((checked [ip netns exec $n.gateway nft list ruleset]) == $candidate_ruleset) 'stale check changed ruleset'
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'stale check changed unrelated table'
        print 'bundle_update_candidate_and_rejection=passed'

        # Save verified candidate; retain original baseline separately. Rollback
        # must compare against candidate, never the apply-time baseline snapshot.
        for name in [gateway input ipv6] {
            cp ($dir | path join $"saved-($name)") ($dir | path join $"baseline-($name)")
            cp ($dir | path join $"observed-($name)") ($dir | path join $"saved-($name)")
        }
        snapshot $n.gateway $dir observed
        let rollback = (checked [$bundle baseline $dir])
        let restored = (do { $rollback | ^ip netns exec $n.gateway nft -f - } | complete)
        require ($restored.exit_code == 0) $"rollback failed: ($restored.stderr)"
        snapshot $n.gateway $dir observed
        same-snapshots $dir baseline observed
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'rollback changed unrelated table'
        tcp-probe $n.allowed $fixture tcp-lan true
        tcp-probe $n.other $fixture tcp-lan false
        ping-probe $n.allowed 198.18.0.2 '-4' true
        ping-probe $n.allowed 2001:db8:1::1 '-6' false
        print 'bundle_update_rollback_exact=passed'

        # A non-networking coordinator communicates only fixed requests through
        # this private fixture directory. This parent remains the sole namespace
        # policy owner and waits for each nft child before acknowledging it.
        for name in [gateway input ipv6] {
            cp ($dir | path join $"saved-($name)") ($dir | path join $"candidate-expected-($name)")
            cp ($dir | path join $"baseline-($name)") ($dir | path join $"saved-($name)")
        }
        # Persist only previously verified real table listings before this
        # coordinator attempt. The parent owns the fresh namespace, and all
        # prior nft invocations ran synchronously and were reaped by `complete`.
        checked [$evidence create $dir] | ignore
        snapshot $n.gateway $dir observed
        same-snapshots $dir baseline observed
        checked [$evidence baseline $dir] | ignore
        print 'bundle_attempt_baseline_classified=passed'
        let coord = ($dir | path join coordinator)
        mkdir $coord
        $jobs = ($jobs | append (job spawn { ^$coordinator $coord out+err> ($coord | path join log) }))
        wait-marker $coord candidate-request
        require (($coord | path join coordinator-journal | path exists)) 'coordinator did not journal before candidate'
        snapshot $n.gateway $dir observed
        same-snapshots $dir baseline observed
        let staged = (checked [$bundle candidate $dir])
        let applied = (do { $staged | ^ip netns exec $n.gateway nft -f - } | complete)
        require ($applied.exit_code == 0) $"coordinator candidate apply failed: ($applied.stderr)"
        snapshot $n.gateway $dir observed
        same-snapshots $dir candidate-expected observed
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'coordinator candidate changed unrelated table'
        # `applied` has completed and been reaped. The observer separately
        # checks unknown-quiescence quarantine and exact candidate classification.
        checked [$evidence candidate $dir] | ignore
        print 'bundle_attempt_candidate_classified=passed'
        send-marker $coord candidate-ack
        wait-marker $coord candidate-ready
        tcp-probe $n.allowed $fixture tcp-lan false
        tcp-probe $n.other $fixture tcp-lan true
        print 'bundle_coordinator_candidate=passed'
        for name in [gateway input ipv6] {
            cp ($dir | path join $"candidate-expected-($name)") ($dir | path join $"saved-($name)")
        }
        send-marker $coord expire
        wait-marker $coord baseline-request
        snapshot $n.gateway $dir observed
        same-snapshots $dir candidate-expected observed
        let restore = (checked [$bundle baseline $dir])
        let restored = (do { $restore | ^ip netns exec $n.gateway nft -f - } | complete)
        require ($restored.exit_code == 0) $"coordinator restore failed: ($restored.stderr)"
        snapshot $n.gateway $dir observed
        same-snapshots $dir baseline observed
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'coordinator restore changed unrelated table'
        checked [$evidence baseline $dir] | ignore
        print 'bundle_attempt_restored_classified=passed'
        tcp-probe $n.allowed $fixture tcp-lan true
        tcp-probe $n.other $fixture tcp-lan false
        ping-probe $n.allowed 198.18.0.2 '-4' true
        send-marker $coord baseline-ack
        wait-marker $coord complete
        print 'bundle_coordinator_deadline_restore=passed'

        # Fresh private journal: baseline and candidate snapshots were derived
        # from this very topology and independently verified above. Only this
        # parent can issue nft; the coordinator requests compiled policies.
        for name in [gateway input ipv6] {
            cp ($dir | path join $"baseline-($name)") ($dir | path join $"saved-($name)")
        }
        let durable = ($dir | path join durable)
        mkdir $durable
        $jobs = ($jobs | append (job spawn {
            let r = (do { ^$coordinator $durable confirm } | complete)
            $r.stderr | save --force --raw ($durable | path join confirm-log)
            if $r.exit_code == 0 { send-marker $durable confirm-process-exited }
        }))
        wait-marker $durable candidate-request
        snapshot $n.gateway $dir observed
        same-snapshots $dir baseline observed
        let staged = (checked [$bundle candidate $dir])
        let applied = (do { $staged | ^ip netns exec $n.gateway nft -f - } | complete)
        require ($applied.exit_code == 0) $"durable candidate apply failed: ($applied.stderr)"
        snapshot $n.gateway $dir observed
        same-snapshots $dir candidate-expected observed
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'durable candidate changed unrelated table'
        send-marker $durable candidate-ack
        wait-marker $durable candidate-ready
        tcp-probe $n.allowed $fixture tcp-lan false
        tcp-probe $n.other $fixture tcp-lan true
        send-marker $durable confirm
        wait-marker $durable confirmed
        # This marker is emitted only after the actual coordinator subprocess
        # exits successfully and is reaped by the job, not merely after a reply.
        wait-marker $durable confirm-process-exited
        snapshot $n.gateway $dir observed
        same-snapshots $dir candidate-expected observed
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'confirmation changed unrelated table'
        print 'bundle_coordinator_durable_confirmed=passed'

        for name in [gateway input ipv6] {
            cp ($dir | path join $"candidate-expected-($name)") ($dir | path join $"saved-($name)")
        }
        $jobs = ($jobs | append (job spawn {
            let r = (do { ^$coordinator $durable recover } | complete)
            $r.stderr | save --force --raw ($durable | path join recovery-log)
            if $r.exit_code == 0 { send-marker $durable recovery-process-exited }
        }))
        wait-marker $durable recovery-candidate-request
        require (not ($durable | path join recovery-baseline-request | path exists)) 'recovery requested baseline instead of confirmed candidate'
        snapshot $n.gateway $dir observed
        same-snapshots $dir candidate-expected observed
        let recovered = (checked [$bundle candidate $dir])
        let applied = (do { $recovered | ^ip netns exec $n.gateway nft -f - } | complete)
        require ($applied.exit_code == 0) $"confirmed recovery apply failed: ($applied.stderr)"
        snapshot $n.gateway $dir observed
        same-snapshots $dir candidate-expected observed
        require ((checked [ip netns exec $n.gateway nft list table ip unrelated]) == $unrelated) 'confirmed recovery changed unrelated table'
        tcp-probe $n.allowed $fixture tcp-lan false
        tcp-probe $n.other $fixture tcp-lan true
        ping-probe $n.allowed 198.18.0.2 '-4' true
        ping-probe $n.allowed 2001:db8:1::1 '-6' false
        send-marker $durable recovery-candidate-ack
        wait-marker $durable recovery-complete
        wait-marker $durable recovery-process-exited
        require (not ($durable | path join recovery-baseline-request | path exists)) 'recovery requested baseline unexpectedly'
        print 'bundle_coordinator_confirmed_restart=passed'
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
    print 'bundle_lab=passed'
}

def main [--inside] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    let bundle = ($root | path join target debug examples policy_bundle_lab)
    let fixture = ($root | path join target debug examples input_namespace_lab)
    let coordinator = ($root | path join target debug examples bundle_coordinator_lab)
    let evidence = ($root | path join target debug examples bundle_attempt_lab)
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        run-lab $bundle $fixture $coordinator $evidence
    } else {
        ^cargo build --locked -p torii-linux --example policy_bundle_lab --example input_namespace_lab
        ^cargo build --locked -p torii --example bundle_coordinator_lab --example bundle_attempt_lab
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq nftables iproute2 iputils-ping procps
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside
    }
}
