#!/usr/bin/env nu
use std/assert
use runner.nu *
use ../ci/supervision_contract.nu [contract validate]
use ../ci/stage_headless.nu [manifest]

def "test supervision: exact contract names staged services" [] {
    let c = (contract)
    validate $c
    assert equal ($c.services | get binary) ((manifest).binaries | get bin | where $it != 'torii')
    assert equal ($c.services | get failure_domain | uniq | length) 3
}

def "test supervision: reject unsafe activation and shutdown" [] {
    let c = (contract)
    for bad in [
        ($c | upsert autostart true)
        ($c | upsert installation true)
        ($c | upsert services.0.stdin closed)
        ($c | upsert services.1.restart always)
        ($c | upsert services.2.admission any-interface)
        ($c | upsert services.2.capabilities [CAP_NET_ADMIN])
        ($c | upsert services.1.capabilities [CAP_NET_ADMIN CAP_NET_RAW])
        ($c | upsert services.0.identity root)
        ($c | upsert services.1.failure_domain lan-dhcp)
        ($c | upsert services.0.state durable)
        ($c | upsert config_root '/tmp')
        ($c | upsert services ($c.services | skip 1))
        ($c | upsert unexpected true)
    ] { assert error { validate $bad } }
}

def main [] { run-tests }
