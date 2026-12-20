#!/usr/bin/env nu
use std/assert
use runner.nu *
use ../ci/forwarding_lab.nu [names setup_commands validate_guard rejected_candidate sentinel_commands cleanup_commands]

def "test forwarding lab: explicit Linux root guard" [] {
    validate_guard true linux '0'
    assert error { validate_guard false linux '0' }
    assert error { validate_guard true macos '0' }
    assert error { validate_guard true linux '1000' }
}

def "test forwarding lab: setup stays in named namespaces" [] {
    let n = names abcdef01
    assert equal $n {gateway: tg-abcdef01, lan: tl-abcdef01, wan: tw-abcdef01}
    let commands = setup_commands $n
    for cmd in $commands {
        assert equal $cmd.0 ip
        assert ($cmd.1 == '-n' or ($cmd.1 == 'netns' and $cmd.2 == 'exec' and $cmd.3 == $n.gateway))
    }
    assert ([ip -n $n.lan route add default via 192.168.10.1] in $commands)
    assert ([ip netns exec $n.gateway sysctl -q -w net.ipv4.ip_forward=1] in $commands)
}

def "test forwarding lab: failed candidate is fixed and local to the Torii table" [] {
    assert equal (rejected_candidate) "delete table ip torii_gateway\nadd rule ip torii_gateway nonexistent accept\n"
}

def "test forwarding lab: same namespaces are used for each sentinel phase" [] {
    let n = names abcdef01
    assert equal (sentinel_commands $n) [
        [ip netns exec $n.lan ping -n -c 1 -W 2 192.168.10.1]
        [ip netns exec $n.lan ping -n -c 1 -W 2 198.18.0.2]
    ]
}

def "test forwarding lab: cleanup targets only successfully created namespaces" [] {
    assert equal (cleanup_commands []) []
    assert equal (cleanup_commands [tg-test tl-test]) [[ip netns del tl-test] [ip netns del tg-test]]
}

def main [] { run-tests }
