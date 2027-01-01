#!/usr/bin/env nu
# Disposable GitHub-hosted Ubuntu VM only. Torii networking is namespace-only.
use forwarding_lab.nu [names setup_commands sentinel_commands cleanup_commands]

export const INCUS_VERSION = "6.0.0-1ubuntu0.3"
export const ADGUARD_VERSION = "v1.0.2"
# GitHub release asset digest, published by AdGuard at the v1.0.2 release API.
export const ADGUARD_SHA256 = "65272303eebdbf85f12a752e3c6e779c2761aa77f98ee03f9ff20134314fec2c"
# Debian 12/bookworm amd64 default container, 20261230_05:24, root.tar.xz.
# The first-party SimpleStreams index's combined_rootxz_sha256; see docs/incus.md.
# The upstream stream expires old fingerprints; update deliberately, never by alias.
export const IMAGE_FINGERPRINT = "eea3476fe431d1213e72200e088aea3eebf1f8fe57675d9365a999c99c4fe298"
export const BRIDGE_ADDRESS = "10.247.83.1"
export const APP_ADDRESS = "10.247.83.10"

# This gate protects against accidental execution; it is not an attestation of
# the runner. The workflow's fixed GitHub-hosted label is the security boundary.
export def guard [vars: record, os: string]: nothing -> bool {
    (
        $os == "linux" and
        ($vars.GITHUB_ACTIONS? == "true") and
        ($vars.GITHUB_EVENT_NAME? == "workflow_dispatch") and
        ($vars.RUNNER_ENVIRONMENT? == "github-hosted") and
        ($vars.RUNNER_OS? == "Linux") and
        ($vars.RUNNER_ARCH? == "X64") and
        (($vars.GITHUB_RUN_ID? | default "") =~ '^\d+$') and
        (($vars.GITHUB_RUN_ATTEMPT? | default "") =~ '^\d+$')
    )
}

# A bounded name derived only from a GitHub-generated numeric run identity.
export def instance_name [run_id: string, attempt: string]: nothing -> string {
    if not ($run_id =~ '^\d{1,15}$') or not ($attempt =~ '^\d{1,4}$') {
        error make {msg: "invalid runner identity"}
    }
    $"torii-lab-($run_id)-($attempt)"
}

export def fingerprint [info: string]: nothing -> string {
    let matches = ($info | lines | where {|line| $line =~ '^Fingerprint:\s+[a-f0-9]{64}\s*$' })
    if ($matches | length) != 1 { error make {msg: "remote did not return one full image fingerprint"} }
    $matches.0 | split words | last
}

# Check the remote's full fingerprint against the reviewed pin, not an alias.
export def pinned_fingerprint [info: string]: nothing -> string {
    let actual = fingerprint $info
    if $actual != $IMAGE_FINGERPRINT { error make {msg: "remote image fingerprint differs from pinned image"} }
    $actual
}

# Only an async response for a canonical operation path from our own fixed PUT.
export def operation_id [raw: string]: nothing -> string {
    if ($raw | str length) > 16384 { error make {msg: "operation response too large"} }
    let response = (try { $raw | from json } catch { error make {msg: "malformed operation response"} })
    let path = ($response.operation? | default "")
    if ($response.type? != "async") or (($path | describe) != "string") or not ($path =~ '^/1\.0/operations/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$') {
        error make {msg: "invalid asynchronous operation path"}
    }
    $path | str replace '/1.0/operations/' ''
}

# Wait responses are point-in-time; validate the same operation reached success.
export def operation_wait_succeeded [raw: string, id: string]: nothing -> bool {
    if ($raw | str length) > 16384 { return false }
    let response = (try { $raw | from json } catch { return false })
    ($response.type? == "sync") and ($response.metadata.id? == $id) and ($response.metadata.status_code? == 200)
}

export def digest_matches [actual: string]: nothing -> bool {
    ($actual | str lowercase | str trim) == $ADGUARD_SHA256
}

export def unprivileged_uid_map [mapping: string]: nothing -> bool {
    let fields = ($mapping | lines | first | split words)
    if ($fields | length) != 3 { return false }
    let inner = (try { $fields.0 | into int } catch { -1 })
    let host = (try { $fields.1 | into int } catch { -1 })
    let count = (try { $fields.2 | into int } catch { -1 })
    $inner == 0 and $host > 0 and $count > 0
}

export def unit_file []: nothing -> string {
    "[Unit]\nDescription=Disposable Torii lab AdGuard Home\nAfter=network.target\n[Service]\nType=simple\nExecStart=/opt/AdGuardHome/AdGuardHome --config /var/lib/torii-adguard/AdGuardHome.yaml --work-dir /var/lib/torii-adguard\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n"
}

def check_dns [] {
    let result = (^dig +short +tries=1 +time=2 $"@($APP_ADDRESS)" fixture.torii.test A | str trim)
    if $result != "192.0.2.42" { error make {msg: $"unexpected DNS reply: ($result)"} }
}

def wait_http [url: string] {
    for _ in 0..<30 {
        let result = (do { ^curl --noproxy '*' -fsS --connect-timeout 2 --max-time 3 $url } | complete)
        if $result.exit_code == 0 { return }
        sleep 1sec
    }
    error make {msg: $"HTTP service unavailable: ($url)"}
}

def wait_systemd [name: string] {
    for _ in 0..<60 {
        let result = (do { ^sudo -n incus exec $name -- systemctl show --property=Version --value } | complete)
        if $result.exit_code == 0 and ($result.stdout | str trim | is-not-empty) { return }
        sleep 1sec
    }
    error make {msg: "container systemd did not finish booting"}
}

def address_app [name: string] {
    ^sudo -n incus exec $name -- ip link set eth0 up
    ^sudo -n incus exec $name -- ip address replace $"($APP_ADDRESS)/24" dev eth0
}

# Fixed tests from the forwarding fixture; no operator-supplied commands.
def checked_root [command: list] {
    let args = ($command | each {|arg| $arg | into string })
    let result = (do { ^sudo -n ...$args } | complete)
    if $result.exit_code != 0 { error make {msg: $"command failed: ($args | str join ' ')\n($result.stderr)"} }
    $result.stdout
}

# The explicit WAN route makes denial meaningful; removing it makes the
# LAN-to-WAN roundtrip depend on masquerading. No host route is touched.
export def wan_probe_commands [n: record] {
    {
        add: [ip -n $n.wan route add 192.168.10.0/24 via 198.18.0.1],
        probe: [ip netns exec $n.wan ping -n -c 1 -W 2 192.168.10.2],
        remove: [ip -n $n.wan route del 192.168.10.0/24 via 198.18.0.1],
    }
}

def forwarding_checks [n: record] {
    let commands = (wan_probe_commands $n)
    # Check both sides are reachable independently before testing denial.
    checked_root [ip netns exec $n.wan ping -n -c 1 -W 2 198.18.0.1] | ignore
    checked_root [ip netns exec $n.gateway ping -n -c 1 -W 2 192.168.10.2] | ignore
    checked_root $commands.add | ignore
    let blocked = (do { ^sudo -n ...$commands.probe } | complete)
    if $blocked.exit_code != 1 { error make {msg: $"unsolicited WAN ping was not blocked (exit ($blocked.exit_code)): ($blocked.stderr)"} }
    checked_root $commands.remove | ignore
    for command in (sentinel_commands $n) { checked_root $command | ignore }
}

def install_dependencies [] {
    # Pin Incus; apt verifies signed repository metadata on the disposable VM.
    ^sudo -n apt-get -o Acquire::Retries=5 update -qq
    ^sudo -n apt-get -o Acquire::Retries=5 install -y --no-install-recommends $"incus=($INCUS_VERSION)" dnsutils dnsmasq-base btrfs-progs nftables iproute2 iputils-ping
}

def lab [name: string, temp: string, topology: record] {
    let archive = ($temp | path join adguard.tar.gz)
    let binary = ($temp | path join AdGuardHome)
    let unit = ($temp | path join torii-adguard.service)
    let download = $"https://github.com/AdguardTeam/AdGuardHome/releases/download/($ADGUARD_VERSION)/AdGuardHome_linux_amd64.tar.gz"
    ^curl --proto '=https' --tlsv1.2 --fail --location --retry 3 --output $archive $download
    let hash = (^sha256sum $archive | split words | first)
    if not (digest_matches $hash) { error make {msg: "AdGuard release digest mismatch"} }
    # Extract just the named regular binary to a new file, never archive paths.
    ^tar -xOzf $archive ./AdGuardHome/AdGuardHome | save --raw $binary
    unit_file | save --raw $unit

    ^sudo -n incus admin init --minimal
    let instances = (^sudo -n incus list --format=json | from json)
    if not ($instances | is-empty) { error make {msg: "Incus is not empty; refusing to run"} }
    # Use only the reviewed full fingerprint. A missing image fails closed.
    let image = pinned_fingerprint (^sudo -n incus image info $"images:($IMAGE_FINGERPRINT)")
    print -e $"Pinned Debian image fingerprint from images.linuxcontainers.org: ($image)"
    ^sudo -n incus image copy $"images:($image)" local:
    let bridge = $"t($env.GITHUB_RUN_ID | str substring 0..7)($env.GITHUB_RUN_ATTEMPT)"
    if ($bridge | str length) > 15 { error make {msg: "bridge name too long"} }
    ^sudo -n incus network create $bridge $"ipv4.address=($BRIDGE_ADDRESS)/24" ipv4.nat=false ipv4.routing=false ipv4.dhcp=false ipv6.address=none
    # The loop-backed Btrfs pool bounds aggregate container disk usage.
    ^sudo -n incus storage create $name btrfs size=3GiB
    ^sudo -n incus init $image $name --no-profiles -s $name -c security.privileged=false -c security.nesting=false -c limits.cpu=2 -c limits.memory=512MiB
    ^sudo -n incus config device add $name eth0 nic $"network=($bridge)" name=eth0
    ^sudo -n incus start $name
    if not (unprivileged_uid_map (^sudo -n incus exec $name -- cat /proc/self/uid_map)) {
        error make {msg: "container does not have an unprivileged root UID map"}
    }
    # The helper targets only the package's local socket and this run's fixed
    # instance name. Inspection is read-only and cannot establish isolation.
    ^sudo -n ./target/debug/examples/incus_inspection_lab $env.GITHUB_RUN_ID $env.GITHUB_RUN_ATTEMPT
    address_app $name
    wait_systemd $name
    ^sudo -n incus exec $name -- mkdir -p /opt/AdGuardHome /var/lib/torii-adguard
    ^sudo -n incus file push $binary $"($name)/opt/AdGuardHome/AdGuardHome" --mode 0755
    ^sudo -n incus file push $unit $"($name)/etc/systemd/system/torii-adguard.service" --mode 0644
    ^sudo -n incus exec $name -- systemctl daemon-reload
    ^sudo -n incus exec $name -- systemctl enable --now torii-adguard.service
    wait_http $"http://($APP_ADDRESS):3000/"
    let password = $"T(random uuid | str replace --all '-' '')!"
    let setup = ({dns: {ip: $APP_ADDRESS, port: 53}, web: {ip: $APP_ADDRESS, port: 3001}, username: "torii-lab", password: $password} | to json -r)
    ^curl --noproxy '*' -fsS --max-time 20 -X POST -H 'Content-Type: application/json' --data $setup $"http://($APP_ADDRESS):3000/control/install/configure" | ignore
    wait_http $"http://($APP_ADDRESS):3001/"
    let rewrite = ({domain: "fixture.torii.test", answer: "192.0.2.42"} | to json -r)
    ^curl --noproxy '*' -fsS --max-time 10 -u $"torii-lab:($password)" -H 'Content-Type: application/json' --data $rewrite $"http://($APP_ADDRESS):3001/control/rewrite/add" | ignore
    check_dns
    forwarding_checks $topology
    print 'incus_forwarding_before_stop=passed'
    # The existing stop is issued by the Incus CLI (not Torii). Capture this
    # exact async response, rather than guessing from the daemon operation list.
    let response = (^sudo -n timeout 30s incus query --raw -X PUT $"/1.0/instances/($name)/state" -d '{"action":"stop","timeout":0,"force":true}')
    let operation = (operation_id $response)
    # Completed operations are retained only briefly; inspect immediately and
    # fail the lab if the daemon has already removed it. No retry or inference.
    ^sudo -n timeout 10s ./target/debug/examples/incus_inspection_lab $env.GITHUB_RUN_ID $env.GITHUB_RUN_ATTEMPT $operation
    let waited = (^sudo -n timeout 35s incus query --raw $"/1.0/operations/($operation)/wait?timeout=30")
    if not (operation_wait_succeeded $waited $operation) { error make {msg: "stop operation did not report success"} }
    let stopped = (do { ^dig +short +tries=1 +time=2 $"@($APP_ADDRESS)" fixture.torii.test A } | complete)
    if $stopped.exit_code == 0 { error make {msg: "DNS unexpectedly answered after container stop"} }
    forwarding_checks $topology
    print 'incus_forwarding_while_stopped=passed'
    ^sudo -n incus start $name
    address_app $name
    wait_systemd $name
    ^sudo -n incus exec $name -- systemctl restart torii-adguard.service
    wait_http $"http://($APP_ADDRESS):3001/"
    check_dns
    forwarding_checks $topology
    print 'incus_forwarding_after_restart=passed'
    print -e "AdGuard DNS rewrite succeeded before stop and after restart."
}

# Determine presence by exact name; malformed listings fail closed rather than
# treating a daemon/authorization error as a successful cleanup.
export def contains_resource [items: list, name: string]: nothing -> bool {
    $items | any {|item| ($item.name? | default "") == $name }
}

def cleanup_resource [kind: string, name: string]: nothing -> bool {
    let listing = if $kind == "instance" {
        do { ^sudo -n incus list --format=json } | complete
    } else {
        do { ^sudo -n incus $kind list --format=json } | complete
    }
    if $listing.exit_code != 0 { return false }
    let items = (try { $listing.stdout | from json } catch { return false })
    if ($items | describe -d | get type) != "list" { return false }
    if not (contains_resource $items $name) { return true }
    let removed = if $kind == "instance" {
        do { ^sudo -n incus delete $name --force } | complete
    } else {
        do { ^sudo -n incus $kind delete $name } | complete
    }
    if $removed.exit_code != 0 { print -e $"cleanup ($kind): ($removed.stderr | str trim)" }
    $removed.exit_code == 0
}

def main [] {
    if not (guard $env $nu.os-info.name) { error make {msg: "refusing: manual GitHub-hosted x86_64 Linux runner required"} }
    let name = instance_name $env.GITHUB_RUN_ID $env.GITHUB_RUN_ATTEMPT
    # Do not initialize an existing Incus installation or touch a host-managed daemon.
    let installed = (do { ^which incus } | complete)
    if $installed.exit_code == 0 { error make {msg: "Incus already installed; disposable fresh runner required"} }
    let bridge = $"t($env.GITHUB_RUN_ID | str substring 0..7)($env.GITHUB_RUN_ATTEMPT)"
    let temp = (^mktemp -d | str trim)
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    let topology = (names (random uuid | str substring 0..7))
    mut created = []
    let result = (try {
        cd $root
        ^cargo build --locked
        ^cargo build --locked -p torii-apps --example incus_inspection_lab
        let preview = (do { ^./target/debug/torii firewall-preview ($root | path join examples gateway.toml) } | complete)
        if $preview.exit_code != 0 { error make {msg: $"Torii preview failed: ($preview.stderr)"} }
        install_dependencies
        for ns in [$topology.gateway $topology.lan $topology.wan] {
            checked_root [ip netns add $ns] | ignore
            $created = ($created | append $ns)
        }
        for command in (setup_commands $topology) { checked_root $command | ignore }
        let applied = ($preview.stdout | ^sudo -n ip netns exec $topology.gateway nft -f - | complete)
        if $applied.exit_code != 0 { error make {msg: $"Torii preview apply failed: ($applied.stderr)"} }
        lab $name $temp $topology
        null
    } catch {|err| $err })
    mut cleanup_errors = []
    for command in (cleanup_commands $created) {
        let args = ($command | each {|arg| $arg | into string })
        let removed = (do { ^sudo -n ...$args } | complete)
        if $removed.exit_code != 0 { $cleanup_errors = ($cleanup_errors | append $"($args.3): ($removed.stderr)") }
    }
    # Names are derived only from validated run IDs; cleanup never deletes unrelated instances.
    let removed_instance = cleanup_resource instance $name
    let removed_network = cleanup_resource network $bridge
    let removed_pool = cleanup_resource storage $name
    rm -rf $temp
    let lab_error = if $result == null { "none" } else { $result.msg }
    if not ($cleanup_errors | is-empty) { error make {msg: $"namespace cleanup failed: ($cleanup_errors | str join '; '); lab error: ($lab_error)"} }
    if $result != null { error make {msg: $"lab failed: ($result.msg)"} }
    if not $removed_instance or not $removed_network or not $removed_pool { error make {msg: "cleanup failed"} }
}
