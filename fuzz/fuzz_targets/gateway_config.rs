#![no_main]
//! Parsing arbitrary input must not panic; successful plans are deterministic.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(config) = torii::parse_config(text) {
            let first = torii::plan(&config);
            assert_eq!(first, torii::plan(&config));
            assert!(first.contains("deny unsolicited WAN ingress by default"));
        }
    }
});
