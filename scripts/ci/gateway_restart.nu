#!/usr/bin/env nu
# Unprivileged Linux process tests: no namespaces, nftables, or sudo.

export def validate_runner [os: string, uid: string] {
    if $os != 'linux' { error make {msg: 'gateway process tests require Linux'} }
    if $uid == '0' { error make {msg: 'gateway process tests require an unprivileged user'} }
}

export def cargo_args [] {
    [test --locked -p torii-gateway --test exclusion --test process_restart --test durable_confirmation]
}

def main [] {
    let uid = (do { ^id -u } | complete)
    if $uid.exit_code != 0 { error make {msg: 'failed to determine user identity'} }
    validate_runner $nu.os-info.name ($uid.stdout | str trim)
    let result = (do { ^cargo ...(cargo_args) } | complete)
    print -n $result.stdout
    print -e -n $result.stderr
    if $result.exit_code != 0 { error make {msg: 'gateway process tests failed'} }
    print 'gateway_unprivileged_lock_restart=passed'
}
