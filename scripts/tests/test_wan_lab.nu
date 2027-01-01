use std/assert
use runner.nu *
use ../ci/wan_dhcp_namespace_lab.nu [matching-lease-count reconciliation-records phase_sequence has_fixture_broadcast_source]

def "test WAN lab: count only leases with every expected network option" [] {
    let lease = 'lease address=198.18.0.20 netmask=255.255.255.0 router=198.18.0.1 dns=198.18.0.53 server=198.18.0.1 renew_in=60 rebind_in=105 expires_in=120'
    assert equal (matching-lease-count '') 0
    assert equal (matching-lease-count $"withdraw reason=startup\n($lease)\n($lease)\nwithdraw reason=shutdown") 2
    assert equal (matching-lease-count ($lease | str replace 'dns=198.18.0.53' 'dns=198.18.0.54')) 0
    assert equal (matching-lease-count ($lease | str replace 'address=198.18.0.20' 'address=198.18.0.21')) 0
    assert equal (matching-lease-count $"noise ($lease)") 0
}

def "test WAN lab: replay only ordered real supervisor records" [] {
    let lease = 'lease address=198.18.0.20 netmask=255.255.255.0 router=198.18.0.1 dns=198.18.0.53 server=198.18.0.1 renew_in=60 rebind_in=105 expires_in=120'
    let expected = $"withdraw reason=startup\n($lease)\nwithdraw reason=shutdown"
    assert equal (reconciliation-records $"noise\nwithdraw reason=startup\n($lease)\n($lease)\nwithdraw reason=shutdown\nother") $expected
    assert error { reconciliation-records $"($lease)\nwithdraw reason=startup\nwithdraw reason=shutdown" }
    assert error { reconciliation-records $"withdraw reason=startup\n($lease)" }
    assert error { reconciliation-records $"withdraw reason=startup\n($lease | str replace 'dns=198.18.0.53' 'dns=198.18.0.54')\nwithdraw reason=shutdown" }
}

def "test WAN lab: replay, live and source phases use separate invocations" [] {
    assert equal (phase_sequence) [replay live source]
}

def "test WAN lab: source capture checks the fixed UDP broadcast tuple" [] {
    assert (has_fixture_broadcast_source '12:00:00 IP 203.0.113.5.68 > 255.255.255.255.67: BOOTP/DHCP')
    assert not (has_fixture_broadcast_source 'IP 0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP')
    assert not (has_fixture_broadcast_source 'IP 203.0.113.5.68 > 198.18.0.1.67: BOOTP/DHCP')
}

def main [] { run-tests }
