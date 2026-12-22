#!/usr/bin/env nu
# Only disposable, manually dispatched GitHub-hosted Linux VMs. The child
# processes and every namespace below are unique to this run.
export const NOREN_REV = '9cd1d20fe220a205a1af391c1a68ce417f5f5da1'

def checked [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    if $r.exit_code != 0 { error make {msg: $"($command.0) failed: ($r.stderr)"} }
    $r.stdout
}

def net [namespace: string, command: list<string>] {
    checked ([ip netns exec $namespace] | append $command)
}

def ping [namespace: string, address: string] {
    let r = (do { ^ip netns exec $namespace ping -n -c 1 -W 1 $address } | complete)
    if $r.exit_code not-in [0 1] { error make {msg: $"ping command failed: ($r.stderr)"} }
    $r.exit_code == 0
}

def require [condition: bool, message: string] {
    if not $condition { error make {msg: $message} }
}

def wait-for [what: string, condition: closure, count: int = 160] {
    for _ in 0..<$count {
        if (do $condition) { return }
        sleep 500ms
    }
    error make {msg: $"timed out waiting for ($what)"}
}

def install [namespace: string, policy: string, replace: bool] {
    let batch = if $replace { $"delete table ip torii_gateway\n($policy)" } else { $policy }
    let result = ($batch | ^ip netns exec $namespace nft -f - | complete)
    if $result.exit_code != 0 { error make {msg: $"nft failed: ($result.stderr)"} }
}

def make-link [id: string, index: string, left: string, left_if: string, right: string, right_if: string] {
    let a = $"t($id)a($index)"
    let b = $"t($id)b($index)"
    checked [ip link add $a type veth peer name $b] | ignore
    let result = (try {
        checked [ip link set $a netns $left] | ignore
        checked [ip -n $left link set $a name $left_if] | ignore
        checked [ip -n $left link set $left_if up] | ignore
        checked [ip link set $b netns $right] | ignore
        checked [ip -n $right link set $b name $right_if] | ignore
        checked [ip -n $right link set $right_if up] | ignore
        ''
    } catch {|err| $err.msg })
    if $result != '' {
        # Only the just-created, still-hosted link names are eligible here.
        for name in [$a $b] { do { ^ip link del $name } | complete | ignore }
        error make {msg: $result}
    }
}

def admin [wan: string, noren: string, args: list<string>] {
    net $wan ([ $noren coordinator ] | append $args | append [--server '10.100.0.1:7000' --as c])
}

def enroll [wan: string, noren: string, dir: string, name: string, address: string, endpoint: string, route: string = ''] {
    let key = ($dir | path join $"($name).pub")
    let base = [enroll $name --key $key --address $address --endpoint $endpoint]
    let args = if $route == '' { $base } else { $base | append [--route $route] }
    admin $wan $noren $args | ignore
}

export def node-config [dir: string, name: string, address: string, underlay: string] {
    let key = ($dir | path join $"($name).key")
    let signing = ($dir | path join coordinator.pub)
    let head = $"[interface]\nkey_file = \"($key)\"\naddress = \"($address)/24\"\nlisten = \"($underlay):51820\"\n\n[coordinator]\nname = \"($name)\"\nserver = \"10.100.0.1:7000\"\nrefresh_secs = 10\npublic_key_file = \"($signing)\"\n"
    if $name == 'c' { return $head }
    let public = ($dir | path join c.pub)
    $"($head)\n[[peer]]\nname = \"c\"\npublic_key_file = \"($public)\"\nendpoint = \"198.18.1.2:51820\"\nallowed_ips = [\"10.100.0.1/32\"]\npersistent_keepalive = 5\n"
}

def probe-logs [dir: string] {
    for name in [c.log coordinator.log a.log b.log] {
        let file = ($dir | path join $name)
        if ($file | path exists) { print $"--- ($name) ---\n(open --raw $file)" }
    }
}

def run-lab [noren: string, preview: string] {
    let id = (random uuid | str substring 0..7 | str replace --all '-' '')
    let names = {a: $"ts($id)a", b: $"ts($id)b", la: $"ts($id)la", lb: $"ts($id)lb", wan: $"ts($id)wan"}
    let dir = (checked [mktemp -d /tmp/torii-site.XXXXXXXX] | str trim)
    mut created = []
    mut jobs = []
    let result = (try {
        checked [$preview overlap-check] | ignore
        for m in [a-site b-site] { checked [$preview $m] | ignore }
        print 'site_mesh_overlap_rejected=passed'
        for name in [$names.a $names.b $names.la $names.lb $names.wan] {
            checked [ip netns add $name] | ignore
            $created = ($created | append $name)
            checked [ip -n $name link set lo up] | ignore
        }
        make-link $id 0 $names.a eth0 $names.wan wa
        make-link $id 1 $names.b eth0 $names.wan wb
        make-link $id 2 $names.a eth1 $names.la eth0
        make-link $id 3 $names.b eth1 $names.lb eth0
        for item in [
            [$names.a eth0 '198.18.1.1/24'] [$names.wan wa '198.18.1.2/24']
            [$names.b eth0 '198.18.2.1/24'] [$names.wan wb '198.18.2.2/24']
            [$names.a eth1 '192.168.10.1/24'] [$names.la eth0 '192.168.10.2/24']
            [$names.b eth1 '192.168.20.1/24'] [$names.lb eth0 '192.168.20.2/24']
            [$names.wan lo '203.0.113.1/32']
        ] { checked [ip -n $item.0 addr add $item.2 dev $item.1] | ignore }
        for item in [[$names.a 198.18.1.2] [$names.b 198.18.2.2] [$names.la 192.168.10.1] [$names.lb 192.168.20.1]] {
            checked [ip -n $item.0 route add default via $item.1] | ignore
        }
        for item in [['192.168.10.0/24' 198.18.1.1] ['192.168.20.0/24' 198.18.2.1]] {
            checked [ip -n $names.wan route add $item.0 via $item.1] | ignore
        }
        for n in [$names.a $names.b $names.wan] { net $n [sysctl -q -w net.ipv4.ip_forward=1] | ignore }
        let wan_table = "table ip torii_lab_wan {\n counter leaks { }\n chain forward {\n type filter hook forward priority 0; policy accept;\n ip daddr 192.168.10.0/24 counter name leaks\n }\n}\n"
        install $names.wan $wan_table false
        install $names.a (checked [$preview a-base]) false
        install $names.b (checked [$preview b-base]) false
        for n in [$names.la $names.lb] { require (ping $n 203.0.113.1) 'baseline WAN failed' }
        for name in [a b c] {
            let key = ($dir | path join $"($name).key")
            checked [$noren genkey $key] | ignore
            checked [$noren pubkey $key] | save --force ($dir | path join $"($name).pub")
        }
        let registry = ($dir | path join registry)
        checked [$noren coordinator init --dir $registry --network '10.100.0.0/24' --admin c --address 10.100.0.1 --key ($dir | path join c.key)] | ignore
        checked [$noren coordinator signing-key --dir $registry] | str trim | save --force ($dir | path join coordinator.pub)
        'allow * *' | save --force ($dir | path join rules.acl)
        for row in [[c 10.100.0.1 198.18.1.2] [a 10.100.0.2 198.18.1.1] [b 10.100.0.3 198.18.2.1]] {
            let conf = ($dir | path join $"($row.0).toml")
            node-config $dir $row.0 $row.1 $row.2 | save --force $conf
            checked [$noren check $conf] | ignore
        }
        let c_conf = ($dir | path join c.toml)
        let c_log = ($dir | path join c.log)
        $jobs = ($jobs | append (job spawn { ^ip netns exec $names.wan $noren up $c_conf out+err> $c_log }))
        wait-for 'coordinator TUN' {|| (do { ^ip -n $names.wan link show noren0 } | complete).exit_code == 0 }
        let coord_log = ($dir | path join coordinator.log)
        $jobs = ($jobs | append (job spawn { ^ip netns exec $names.wan $noren coordinator serve --dir $registry --listen '10.100.0.1:7000' out+err> $coord_log }))
        wait-for 'coordinator service' {|| (try { admin $names.wan $noren [nodes] | ignore; true } catch { false }) } 40
        enroll $names.wan $noren $dir a 10.100.0.2 '198.18.1.1:51820'
        enroll $names.wan $noren $dir b 10.100.0.3 '198.18.2.1:51820'
        admin $names.wan $noren [acl set ($dir | path join rules.acl)] | ignore
        let a_conf = ($dir | path join a.toml); let a_log = ($dir | path join a.log)
        $jobs = ($jobs | append (job spawn { ^ip netns exec $names.a $noren up $a_conf out+err> $a_log }))
        let b_conf = ($dir | path join b.toml); let b_log = ($dir | path join b.log)
        $jobs = ($jobs | append (job spawn { ^ip netns exec $names.b $noren up $b_conf out+err> $b_log }))
        wait-for 'A to B tunnel' {|| ping $names.a 10.100.0.3 }
        require (not (ping $names.la 192.168.20.2) and not (ping $names.lb 192.168.10.2)) 'unapproved LAN reachable'
        print 'site_mesh_default_no_lan_sharing=passed'
        enroll $names.wan $noren $dir a 10.100.0.2 '198.18.1.1:51820' '192.168.10.0/24'
        enroll $names.wan $noren $dir b 10.100.0.3 '198.18.2.1:51820' '192.168.20.0/24'
        install $names.a (checked [$preview a-site]) true
        install $names.b (checked [$preview b-site]) true
        wait-for 'approved A to B LAN' {|| ping $names.la 192.168.20.2 } 180
        wait-for 'approved B to A LAN' {|| ping $names.lb 192.168.10.2 } 90
        print 'site_mesh_approved_bidirectional=passed'
        checked [ip -n $names.a route add '192.168.30.0/24' dev noren0] | ignore
        net $names.a [nft add counter ip torii_gateway denied] | ignore
        net $names.a [nft add rule ip torii_gateway forward ip daddr '192.168.30.0/24' counter name denied] | ignore
        require (not (ping $names.la 192.168.30.2)) 'unapproved destination reachable'
        let count = (net $names.a [nft list counter ip torii_gateway denied])
        require (($count | str contains 'packets ') and not ($count | str contains 'packets 0 bytes 0')) 'unapproved packet missed forward drop'
        print 'site_mesh_unapproved_drop=passed'
        for pid in (checked [ip netns pids $names.b] | lines) { checked [kill -TERM $pid] | ignore }
        wait-for 'B tunnel removal' {|| (do { ^ip -n $names.b link show noren0 } | complete).exit_code != 0 } 30
        require (not (ping $names.la 192.168.20.2) and not (ping $names.lb 192.168.10.2)) 'site link survived Noren stop'
        for n in [$names.la $names.lb] { require (ping $n 203.0.113.1) 'WAN failed after Noren stop' }
        # Positive sensitivity control: without the site policy the packet is
        # visible at the WAN forward chain; putting it back must block it.
        install $names.b (checked [$preview b-base]) true
        net $names.wan [nft reset counter ip torii_lab_wan leaks] | ignore
        require (not (ping $names.lb 192.168.10.2)) 'negative control unexpectedly reached A'
        let leaked = (net $names.wan [nft list counter ip torii_lab_wan leaks])
        require (($leaked | str contains 'packets ') and not ($leaked | str contains 'packets 0 bytes 0')) 'negative control missed WAN leak'
        install $names.b (checked [$preview b-site]) true
        net $names.wan [nft reset counter ip torii_lab_wan leaks] | ignore
        require (not (ping $names.lb 192.168.10.2)) 'remote LAN unexpectedly reachable'
        require ((net $names.wan [nft list counter ip torii_lab_wan leaks]) | str contains 'packets 0 bytes 0') 'site packet leaked to WAN'
        print 'site_mesh_wan_leak_negative_control=passed'
        print 'site_mesh_stop_preserves_wan=passed'
        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })
    if not $result.ok { probe-logs $dir }
    mut failures = []
    for name in ($created | reverse) {
        let pids = (do { ^ip netns pids $name } | complete)
        if $pids.exit_code == 0 {
            for pid in ($pids.stdout | lines) { do { ^kill -KILL $pid } | complete | ignore }
            let wait_error = (try {
                wait-for $"cleanup of ($name) processes" {||
                    let remaining = (do { ^ip netns pids $name } | complete)
                    $remaining.exit_code == 0 and ($remaining.stdout | str trim | is-empty)
                } 20
                ''
            } catch {|err| $err.msg })
            if $wait_error != '' { $failures = ($failures | append $wait_error) }
        } else {
            $failures = ($failures | append $"cannot list ($name) processes: ($pids.stderr)")
        }
        let deleted = (do { ^ip netns del $name } | complete)
        if $deleted.exit_code != 0 { $failures = ($failures | append $"($name): ($deleted.stderr)") }
    }
    for id in $jobs { try { job kill $id } catch { } }
    let rm_error = (try { rm -rf $dir; '' } catch {|err| $err.msg })
    if $rm_error != '' { $failures = ($failures | append $rm_error) }
    if ($failures | is-not-empty) { error make {msg: $"cleanup failed: ($failures | str join '; '); lab error: ($result.error)"} }
    if not $result.ok { error make {msg: $result.error} }
    print 'site_mesh_lab=passed'
}

def main [--disposable-vm, --noren-source: string, --inside, --noren: string, --preview: string] {
    if $disposable_vm {
        require ($nu.os-info.name == 'linux') '--disposable-vm requires a Linux VM'
        let vm = (do { ^systemd-detect-virt --vm --quiet } | complete)
        require ($vm.exit_code == 0) '--disposable-vm requires a detected Linux VM; do not use a physical host or LXC'
        require ($env.GITHUB_ACTIONS? != 'true') '--disposable-vm is not a CI runner override'
    } else if ($nu.os-info.name != 'linux') or ($env.GITHUB_ACTIONS? != 'true') or ($env.RUNNER_ENVIRONMENT? != 'github-hosted') or ($env.GITHUB_EVENT_NAME? != 'workflow_dispatch') {
        error make {msg: 'site mesh lab requires a manually dispatched disposable GitHub Linux VM or explicit --disposable-vm'}
    }
    require ($noren_source == null or ($disposable_vm and not $inside)) '--noren-source is only for building in a disposable VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    let source = if $noren_source == null { $root | path join .noren-lab-source } else { $noren_source | path expand }
    cd $root
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        require ($noren != null and $preview != null) 'requires prebuilt fixture binaries'
        run-lab $noren $preview
    } else {
        require ((^git -C $source rev-parse HEAD | str trim) == $NOREN_REV) 'unexpected Noren revision'
        require ((^git -C $source status --porcelain --untracked-files=no | str trim) == '') 'Noren checkout has modified tracked files'
        let torii_target = ($root | path join target)
        let noren_target = ($source | path join target)
        ^cargo build --locked --target-dir $torii_target --example site_mesh_lab
        ^cargo build --locked --target-dir $noren_target --manifest-path ($source | path join Cargo.toml) -p noren-cli
        let lab = ($torii_target | path join debug examples site_mesh_lab)
        let bin = ($noren_target | path join debug noren)
        if $disposable_vm {
            ^sudo $nu.current-exe $env.CURRENT_FILE --disposable-vm --inside --noren $bin --preview $lab
        } else {
            ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside --noren $bin --preview $lab
        }
    }
}
