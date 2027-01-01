use std/assert
use runner.nu *
use ../ci/wan_dhcp_namespace_lab.nu matching-lease-count

def "test WAN lab: count only leases with every expected network option" [] {
    let lease = 'lease address=198.18.0.20 netmask=255.255.255.0 router=198.18.0.1 dns=198.18.0.53 server=198.18.0.1 renew_in=60 rebind_in=105 expires_in=120'
    assert equal (matching-lease-count '') 0
    assert equal (matching-lease-count $"withdraw reason=startup\n($lease)\n($lease)\nwithdraw reason=shutdown") 2
    assert equal (matching-lease-count ($lease | str replace 'dns=198.18.0.53' 'dns=198.18.0.54')) 0
    assert equal (matching-lease-count ($lease | str replace 'address=198.18.0.20' 'address=198.18.0.21')) 0
    assert equal (matching-lease-count $"noise ($lease)") 0
}

def main [] { run-tests }
