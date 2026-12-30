#!/usr/bin/env nu
use std/assert
use runner.nu *
use ../ci/incus_lab.nu [guard instance_name fingerprint pinned_fingerprint digest_matches unprivileged_uid_map contains_resource ADGUARD_SHA256 IMAGE_FINGERPRINT]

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

def main [] { run-tests }
