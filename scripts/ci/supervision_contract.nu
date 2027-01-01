#!/usr/bin/env nu
# Offline developer validation only; never installs, renders units, or starts a process.

export def contract [] {
    open ($env.CURRENT_FILE | path dirname | path join .. .. packaging headless supervision.toml)
}

# Reject any drift from the currently reviewed service contracts. This intentionally
# does not interpret operator paths or act as a general supervisor policy language.
export def validate [actual: record] {
    let expected = {
        schema: 1, autostart: false, installation: false,
        config_root: '/etc/torii', state_root: '/var/lib/torii',
        services: [
            {name: lan-dhcp, binary: torii-lan-dhcp, argv: ['<absolute-gateway-toml>'], identity: dedicated-non-root, capabilities: [CAP_NET_BIND_SERVICE CAP_NET_RAW], stdin: hold-open-close-to-stop, restart: manual, readiness: not-provided, admission: explicit-lan-interface-and-config, failure_domain: lan-dhcp, state: volatile-no-reboot-restoration}
            {name: wan-dhcp, binary: torii-wan-dhcp, argv: ['<wan-interface>' '<wan-mac>' --link-layer], identity: dedicated-non-root, capabilities: [CAP_NET_BIND_SERVICE CAP_NET_RAW], stdin: hold-open-close-to-stop, restart: manual, readiness: not-provided, admission: explicit-wan-interface-and-mac, failure_domain: wan-dhcp, state: volatile-withdraw-on-loss-or-staleness}
            {name: status, binary: torii-status, argv: ['<absolute-status-toml>'], identity: dedicated-non-root, capabilities: [], stdin: hold-open-close-to-stop, restart: manual, readiness: not-provided, admission: loopback-mtls-bounded, failure_domain: status, state: trusted-private-snapshot-and-credentials}
        ]
    }
    if $actual != $expected { error make {msg: 'invalid or unreviewed supervision contract'} }
}

def main [] {
    validate (contract)
    print 'Offline supervision contract matches reviewed constraints; no service was installed or started.'
}
