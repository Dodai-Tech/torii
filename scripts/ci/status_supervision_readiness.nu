#!/usr/bin/env nu
# Offline model only. These values are caller assertions, not filesystem checks.
# No systemd unit is generated, installed, enabled, or started.

export def assess [publisher_uid: int, status_uid: int, directory_mode: int, file_mode: int, stdin: string] {
    if $publisher_uid < 0 or $status_uid < 0 or $directory_mode < 0 or $directory_mode > 511 or $file_mode < 0 or $file_mode > 511 {
        error make {msg: 'UIDs must be nonnegative and permission modes must be integers from 0 to 511'}
    }
    if $stdin not-in ['closed' 'pipe'] { error make {msg: 'stdin must be closed or pipe'} }
    mut blockers = []
    if $publisher_uid == 0 or $status_uid == 0 { $blockers = ($blockers | append 'root-identity') }
    if $publisher_uid == $status_uid { $blockers = ($blockers | append 'identities-not-independent') }
    # Publisher rejects group/other directory mode bits. Atomic replacement
    # creates an owner-only file, with 0600 as a ceiling (umask can reduce it).
    if (($directory_mode | bits and 63) != 0) { $blockers = ($blockers | append 'publisher-rejects-directory-mode') }
    if $file_mode != 384 { $blockers = ($blockers | append 'publisher-replacement-not-assured-0600') }
    if $publisher_uid != $status_uid { $blockers = ($blockers | append 'separate-identity-snapshot-unreadable') }
    if $stdin == 'closed' { $blockers = ($blockers | append 'status-stdin-eof-at-start') }
    # Even asserted mode 0600 and a pipe do not prove access or a retained writer.
    $blockers = ($blockers | append ['snapshot-provenance-and-access-unverified' 'stdin-lifetime-unverified' 'timeouts-and-failure-handling-unverified' 'service-readiness-unverified'])
    {ready: false, blockers: $blockers}
}

def main [] {
    print 'Offline status supervision validation only; no unit can be emitted or authorized.'
    print 'The publisher requires a private snapshot directory and creates owner-only replacement files.'
    print 'An independent status UID cannot read that file using ordinary Unix mode permissions.'
    exit 1
}
