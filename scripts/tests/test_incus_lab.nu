#!/usr/bin/env nu
use std/assert
use runner.nu *
use ../ci/incus_lab.nu [guard instance_name fingerprint pinned_fingerprint digest_matches unprivileged_uid_map contains_resource wan_probe_commands ADGUARD_SHA256 IMAGE_FINGERPRINT]
use ../ci/forwarding_lab.nu [names sentinel_commands cleanup_commands]

def valid_runner [] {
    {GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "workflow_dispatch", RUNNER_ENVIRONMENT: "github-hosted", RUNNER_OS: "Linux", RUNNER_ARCH: "X64", GITHUB_RUN_ID: "12345", GITHUB_RUN_ATTEMPT: "1"}
}

def "test guard: only manual GitHub Linux host" [] {
    let good = valid_runner
    assert (guard $good linux)
    assert not (guard $good macos)
    for change in [{GITHUB_EVENT_NAME: "push"} {RUNNER_ENVIRONMENT: "self-hosted"} {GITHUB_ACTIONS: "false"} {RUNNER_OS: "macOS"} {RUNNER_ARCH: "ARM64"} {RUNNER_ARCH: ""} {GITHUB_RUN_ID: "bad"} {GITHUB_RUN_ATTEMPT: "1;rm"}] {
        assert not (guard ($good | merge $change) linux)
    }
    assert not (guard ($good | reject RUNNER_ARCH) linux)
    assert not (guard {} linux)
}

def "test instance name: only bounded numeric identities" [] {
    assert equal (instance_name "123" "2") "torii-lab-123-2"
    for bad in ["" "../root" "1;rm" "1234567890123456"] {
        assert ((try { instance_name $bad "1"; false } catch { true }))
    }
}

def "test digest: exact upstream digest required" [] {
    assert (digest_matches $ADGUARD_SHA256)
    assert not (digest_matches "")
    assert not (digest_matches $"($ADGUARD_SHA256)0")
}

def "test fingerprint: only one complete fingerprint" [] {
    let value = ('a' | fill -w 64 -c 'a')
    assert equal (fingerprint $"Fingerprint: ($value)\nSize: 1B\n") $value
    for bad in ["" "Fingerprint: abc" "Fingerprint: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"] {
        assert ((try { fingerprint $bad; false } catch { true }))
    }
    assert ((try { fingerprint $"Fingerprint: ($value)\nFingerprint: ($value)"; false } catch { true }))
}

def "test image pin: accepts only reviewed fingerprint" [] {
    assert equal (pinned_fingerprint $"Fingerprint: ($IMAGE_FINGERPRINT)\n") $IMAGE_FINGERPRINT
    let other = ('a' | fill -w 64 -c 'a')
    assert ((try { pinned_fingerprint $"Fingerprint: ($other)\n"; false } catch { true }))
    assert ((try { pinned_fingerprint ""; false } catch { true }))
}

def "test image pin: rejects the retired Debian image" [] {
    let retired = "223ea0c5c173ea8457565b3251f2df0152b1d39307d7a27167e4bc6ba5b550ea"
    assert ($IMAGE_FINGERPRINT != $retired)
    assert ((try { pinned_fingerprint $"Fingerprint: ($retired)\n"; false } catch { true }))
}

def "test uid map: rejects privileged or malformed containers" [] {
    assert (unprivileged_uid_map "0 100000 65536\n")
    assert not (unprivileged_uid_map "0 0 4294967295")
    assert not (unprivileged_uid_map "junk")
    assert not (unprivileged_uid_map "1 100000 65536")
}

def "test cleanup: match only exact owned resource" [] {
    let resources = [{name: "torii-lab-123-1"} {name: "some-other-vm"}]
    assert (contains_resource $resources "torii-lab-123-1")
    assert not (contains_resource $resources "torii-lab-123")
    assert not (contains_resource [] "torii-lab-123-1")
}

def "test coexistence: WAN route and probes stay in fixed namespaces" [] {
    let n = (names abc123)
    let c = (wan_probe_commands $n)
    assert equal $c.add [ip -n tw-abc123 route add 192.168.10.0/24 via 198.18.0.1]
    assert equal $c.probe [ip netns exec tw-abc123 ping -n -c 1 -W 2 192.168.10.2]
    assert equal $c.remove [ip -n tw-abc123 route del 192.168.10.0/24 via 198.18.0.1]
    assert equal (sentinel_commands $n | length) 2
    assert equal (cleanup_commands [$n.gateway $n.lan $n.wan]) [[ip netns del tw-abc123] [ip netns del tl-abc123] [ip netns del tg-abc123]]
}

def "test coexistence: check same topology at all lifecycle stages" [] {
    let source = (open --raw ($env.CURRENT_FILE | path dirname | path join .. ci incus_lab.nu))
    let before = ($source | str index-of "incus_forwarding_before_stop=passed")
    let stop = ($source | str index-of '^sudo -n incus stop $name --force')
    let stopped = ($source | str index-of "incus_forwarding_while_stopped=passed")
    let restart = ($source | str index-of '^sudo -n incus start $name' --end)
    let after = ($source | str index-of "incus_forwarding_after_restart=passed")
    assert ($before < $stop and $stop < $stopped and $stopped < $restart and $restart < $after)
    assert equal ($source | split row 'forwarding_checks $topology' | length) 4
}

def "test inspection: fixed helper runs only after fixture starts" [] {
    let source = (open --raw ($env.CURRENT_FILE | path dirname | path join .. ci incus_lab.nu))
    let build = ($source | str index-of '^cargo build --locked -p torii-apps --example incus_inspection_lab')
    let start = ($source | str index-of '^sudo -n incus start $name')
    let inspect = ($source | str index-of '^sudo -n ./target/debug/examples/incus_inspection_lab $env.GITHUB_RUN_ID $env.GITHUB_RUN_ATTEMPT')
    let stop = ($source | str index-of '^sudo -n incus stop $name --force')
    assert ($build != -1 and $start < $inspect and $inspect < $stop)
}

def main [] { run-tests }
