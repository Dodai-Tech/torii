#![no_main]
//! Parsing arbitrary input must not panic; successful previews are deterministic.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(config) = torii::parse_config(text) {
            let first = torii::plan(&config);
            assert_eq!(first, torii::plan(&config));
            assert!(first.contains("deny unsolicited WAN ingress by default"));
            let firewall = torii::firewall::render(&config).expect("validated IPv4 address");
            assert_eq!(
                firewall,
                torii::firewall::render(&config).expect("repeat render")
            );
            assert!(firewall.contains("type filter hook forward priority filter; policy drop;"));
        }
    }
});
