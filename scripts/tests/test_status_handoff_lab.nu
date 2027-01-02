#!/usr/bin/env nu
# ── Torii · test_status_handoff_lab.nu ──────────────────────────────────────
# Static checks for the disposable separate-UID handoff lab: the mode-only
# prediction, the fixed matrix and the strict report parser. Nothing here
# creates a user, a group or a permission.
use std/assert
use runner.nu *
use ../ci/status_handoff_lab.nu [accepted-cases access cases octal-mode parse-report]

def "test handoff lab: a reader needs directory search and file read" [] {
    assert equal (access "750" "640") {group_read: true, other_read: false, write: false}
    assert equal (access "750" "600") {group_read: false, other_read: false, write: false}
    assert equal (access "700" "640") {group_read: false, other_read: false, write: false}
    assert equal (access "755" "644") {group_read: true, other_read: true, write: false}
    # A group-writable directory lets the reader add or replace the snapshot.
    assert equal (access "770" "640") {group_read: true, other_read: false, write: true}
    # World read on the file alone is useless without directory search.
    assert equal (access "744" "644") {group_read: false, other_read: false, write: false}
    assert equal (access "751" "645") {group_read: true, other_read: true, write: false}
    # World search on the directory does not read a file without world read.
    assert equal (access "751" "640") {group_read: true, other_read: false, write: false}
    # World write on the file is not world read of it.
    assert equal (access "751" "642") {group_read: true, other_read: false, write: false}
    # World write on the directory is the other escape a mode must expose.
    assert equal (access "702" "640") {group_read: false, other_read: false, write: true}
}

def "test handoff lab: only whole octal modes are accepted" [] {
    assert equal (octal-mode "750") 0o750
    for bad in ["", "75", "0750", "780", "rwx", "-1", "7500"] {
        assert error { octal-mode $bad } $"($bad) was accepted as a mode"
    }
}

def "test handoff lab: exactly one matrix case is an accepted handoff" [] {
    let predicted = (cases | each {|case| $case | insert access (access $case.dir_mode $case.observed_file_mode) })
    assert equal (accepted-cases) ["group_handoff"]
    let accepted = ($predicted | where {|case| $case.name == 'group_handoff' } | first)
    assert equal $accepted.dir_mode "750"
    assert equal $accepted.observed_file_mode "640"
    # The accepted row is the only group-readable case without an escape.
    assert equal (accepted-cases | length) 1
    # The broadening and write escapes stay in the matrix as negatives.
    assert equal ($predicted | where {|case| $case.access.other_read } | get name) ["world_readable"]
    assert equal ($predicted | where {|case| $case.access.write } | get name) ["group_writable_directory"]
    assert (($predicted | where {|case| $case.access.group_read } | length) == 3) "three cases share the group bits"
}

def "test handoff lab: reports are parsed strictly" [] {
    let ok = (parse-report "status_handoff_fixture op=read ok bytes=18 id=fixture observed=1700000000000")
    assert equal $ok.op "read"
    assert (not $ok.denied)
    assert equal ($ok.fields | get bytes) "18"
    assert equal ($ok.fields | get observed) "1700000000000"
    let denied = (parse-report "status_handoff_fixture op=probe-write denied kind=PermissionDenied message=snapshot directory must be private and not a symlink")
    assert $denied.denied
    assert equal ($denied.fields | get kind) "PermissionDenied"
    assert equal ($denied.fields | get message) "snapshot directory must be private and not a symlink"
    for bad in [
        ""
        "status_handoff_fixture op=read"
        $'status_handoff_fixture op=read ok bytes=1\nstatus_handoff_fixture op=read ok bytes=1'
        "other op=read ok bytes=1"
        "status_handoff_fixture op= ok bytes=1"
        "status_handoff_fixture op=Read ok bytes=1"
        "status_handoff_fixture op=read maybe bytes=1"
        "status_handoff_fixture op=read ok bytes=1 extra"
        "status_handoff_fixture op=read ok bytes=1 bytes=2"
        "status_handoff_fixture op=read ok =1"
        "status_handoff_fixture op=read ok bytes="
    ] {
        assert error { parse-report $bad } $"($bad) was accepted as a report"
    }
}

def main [] { run-tests }

def "test handoff lab: the service phase keeps TLS, staleness and SIGTERM" [] {
    let script = (open (($env.CURRENT_FILE | path dirname | path join .. ci status_handoff_lab.nu)))
    # The foreground service runs as the reader UID, not as root or the publisher.
    assert ($script | str contains '^setpriv --reuid ($UID_READER | into string)')
    assert ($script | str contains '--sigterm $status_config')
    # Mutual TLS stays mandatory: an anonymous probe must not be served.
    assert ($script | str contains "let anonymous = (mtls-get $port $material false)")
    assert ($script | str contains "require (not ($anonymous.status | str contains ' 200'))")
    # Staleness is a 503 and republication must recover, not be assumed.
    assert ($script | str contains "require ($stale_response.status | str contains ' 503')")
    assert ($script | str contains "require ($refreshed.status | str contains ' 200')")
    # The lab stops the service with SIGTERM and waits for the exit.
    assert ($script | str contains 'checked [kill -TERM $pid]')
}

def "test handoff lab: only the read path reads observation time" [] {
    let script = (open (($env.CURRENT_FILE | path dirname | path join .. ci status_handoff_lab.nu)))
    let uses = ($script | lines | where {|line| $line | str contains 'publish-handoff-descriptor' })
    assert (($uses | length) >= 3)
    # Every descriptor publication passes the observed time explicitly, so a
    # stale case is a published stale snapshot rather than a rewritten file.
    let stale = ($script | str contains 'publish_at ($now_ms - 3_600_000)')
    assert $stale
}
