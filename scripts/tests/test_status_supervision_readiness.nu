#!/usr/bin/env nu
use std/assert
use runner.nu *
use ../ci/status_supervision_readiness.nu [assess]

def "test status supervision: separate identity cannot read private replacement" [] {
    let result = (assess 1001 1002 448 384 pipe)
    assert equal $result.ready false
    assert ('separate-identity-snapshot-unreadable' in $result.blockers)
    assert ('stdin-lifetime-unverified' in $result.blockers)
}

def "test status supervision: same UID is not independent" [] {
    let result = (assess 1001 1001 448 384 pipe)
    assert equal $result.ready false
    assert ('identities-not-independent' in $result.blockers)
    assert not ('separate-identity-snapshot-unreadable' in $result.blockers)
    assert ('snapshot-provenance-and-access-unverified' in $result.blockers)
}

def "test status supervision: reject unsafe directory and closed stdin" [] {
    let result = (assess 1001 1002 488 384 closed)
    assert ('publisher-rejects-directory-mode' in $result.blockers)
    assert ('status-stdin-eof-at-start' in $result.blockers)
    assert ('timeouts-and-failure-handling-unverified' in $result.blockers)
    assert ('root-identity' in (assess 0 1002 448 384 pipe).blockers)
    assert ('publisher-replacement-not-assured-0600' in (assess 1001 1002 448 416 pipe).blockers)
}

def "test status supervision: invalid claims are rejected" [] {
    assert error { assess -1 1001 448 384 pipe }
    assert error { assess 1001 1002 512 384 pipe }
    assert error { assess 1001 1002 448 384 socket }
}

def main [] { run-tests }
