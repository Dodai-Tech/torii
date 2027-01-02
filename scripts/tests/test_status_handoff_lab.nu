#!/usr/bin/env nu
# ── Torii · test_status_handoff_lab.nu ──────────────────────────────────────
# Static checks for the disposable separate-UID handoff lab: the mode-only
# prediction, the fixed matrix and the strict report parser. Nothing here
# creates a user, a group or a permission.
use std/assert
use runner.nu *
use ../ci/status_handoff_lab.nu [STALE_MARGIN_MS accepted-cases access cases compose-failure describe-error now-ms octal-mode parse-report parse-smoke]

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

def "test handoff lab: a supervision report names its two children" [] {
    let report = (parse-report "status_handoff_fixture op=supervise-inert ok children=2 stdin=eof identity=verified primary=signalled decoy=intact reaped=2 stopped=signalled primary_pid=41 decoy_pid=40")
    assert equal $report.op "supervise-inert"
    assert (not $report.denied)
    assert equal ($report.fields | get children) "2"
    assert equal ($report.fields | get stdin) "eof"
    assert equal ($report.fields | get identity) "verified"
    assert equal ($report.fields | get primary) "signalled"
    assert equal ($report.fields | get decoy) "intact"
    assert equal ($report.fields | get reaped) "2"
    assert equal ($report.fields | get primary_pid) "41"
    # A supervision failure is a denial with its own operation, not a write.
    let denied = (parse-report "status_handoff_fixture op=supervise-inert denied kind=TimedOut message=no readiness report within the deadline")
    assert $denied.denied
    assert equal ($denied.fields | get kind) "TimedOut"
}

def "test handoff lab: failures stay printable and keep the primary reason" [] {
    let caught = (try { ^sh -c 'exit 7' } catch {|err| {ok: false, error: $err} })
    let printable = (describe-error 'lab error' $caught.error)
    assert ($printable | str starts-with "lab error: ") $"unexpected description: ($printable)"
    assert ($printable | str contains "7") $"the exit status is missing: ($printable)"

    # A record without a string `msg` must still describe, never throw, never be empty.
    let record = (describe-error 'lab error' {kind: terminated_by_signal, msg: {}})
    assert ($record | str contains "terminated_by_signal") $"the kind is missing: ($record)"
    assert (($record | str trim | is-not-empty)) "the description is empty"

    let unprintable = (describe-error 'lab error' {msg: {}})
    assert (($unprintable | str trim | is-not-empty)) "an unprintable error produced no text"

    # Cleanup diagnostics are appended after the primary failure, never instead.
    let primary = (try { ^sh -c 'exit 9' } catch {|err| $err })
    let alone = (compose-failure $primary [])
    assert ($alone | str starts-with "lab error: ") $"unexpected composition: ($alone)"
    assert (not ($alone | str contains "cleanup")) $"cleanup appeared without a failure: ($alone)"
    let with_cleanup = (compose-failure $primary ["cannot delete user torii-hp-x-status: userdel: user is currently used by process 12"])
    assert ($with_cleanup | str starts-with "lab error: ") $"the primary failure is not first: ($with_cleanup)"
    assert ($with_cleanup | str contains "9") $"the primary failure was dropped: ($with_cleanup)"
    assert ($with_cleanup | str contains "cleanup also failed: cannot delete user") $"the cleanup detail was dropped: ($with_cleanup)"

    # A run that only failed to clean up reports the cleanup, with no blank prefix.
    let cleanup_only = (compose-failure '' ["cannot delete group torii-hl-x-handoff"])
    assert ($cleanup_only | str starts-with "cleanup failed: ") $"unexpected composition: ($cleanup_only)"
    assert (not ($cleanup_only | str starts-with ";")) $"a blank primary left a separator: ($cleanup_only)"
    # A clean run composes text rather than an empty string.
    assert ((compose-failure '' []) | str trim | is-not-empty) "a clean run produced no text"
}

def "test handoff lab: the service smoke report is parsed strictly" [] {
    let parsed = (parse-smoke 'status_reader_smoke=passed uid=60002 readiness=observed status=200 gateway=reader-smoke stdin=closed sigterm=clean')
    assert $parsed.passed "a passing marker was read as a failure"
    assert equal ($parsed.fields | get uid) "60002"
    assert equal ($parsed.fields | get sigterm) "clean"
    assert equal ($parsed.fields | get gateway) "reader-smoke"
    assert (not (parse-smoke 'status_reader_smoke=failed error=denied').passed) "a failure marker was read as passing"
    # A marker without its outcome token, with a spaced value, or with a
    # duplicated field must stop the lab rather than be half-read.
    for bad in [
        'uid=60002 status=200'
        'status_reader_smoke=passed uid=60002 status=200 exit=1 2'
        'status_reader_smoke=passed uid=60002 uid=0'
        'status_reader_smoke=passed uid='
    ] {
        let refused = (try { parse-smoke $bad } catch {|err| $err })
        # An error record carries `msg`; a successful parse record does not, so
        # this fails if the parser ever half-reads one of these lines.
        assert (($refused | get -o msg) != null) $"the smoke parser accepted ($bad)"
    }
}

def "test handoff lab: the stale margin exceeds the age the smoke advertises" [] {
    # `now-ms` must be epoch *milliseconds*: seconds or nanoseconds would still
    # look "old" to the service and hide the unit mistake instead of failing.
    let now = (now-ms)
    assert equal ($now | describe) 'int'
    assert (((($now - $STALE_MARGIN_MS) | into string) =~ '^\d+$')) 'fixture expects decimal integer milliseconds'
    assert ($now > 1_700_000_000_000) $"now-ms returned ($now), which is not epoch milliseconds"
    assert ($now < 4_000_000_000_000) $"now-ms returned ($now), which is not epoch milliseconds"
    # The refused observation must be older than the age the smoke advertises,
    # read from the Rust source so the two cannot drift apart silently.
    let source = (open --raw (($env.CURRENT_FILE | path dirname | path join .. .. 'crates' 'torii-controller' 'examples' 'status_reader_smoke.rs')))
    let advertised = ($source | parse --regex 'const STALE_MAX_AGE: u64 = (?<secs>\d+);' | get secs | first | into int)
    assert (($STALE_MARGIN_MS / 1000) > ($advertised * 2)) $"a ($STALE_MARGIN_MS) ms margin is too close to the ($advertised) s bound"
}

def main [] { run-tests }
