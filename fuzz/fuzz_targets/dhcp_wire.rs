#![no_main]
//! Untrusted DHCP packets must be bounded and deterministic.

use libfuzzer_sys::fuzz_target;
use std::net::Ipv4Addr;
use torii::dhcp_wire::{ReplySettings, parse, reply};

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = parse(data) {
        assert_eq!(parse(data), Ok(request));
        let settings = ReplySettings {
            address: request.client_address.or(request.requested_address).unwrap_or(Ipv4Addr::new(192, 168, 1, 2)),
            server: request.selected_server.unwrap_or(Ipv4Addr::new(192, 168, 1, 1)),
            lease_seconds: 3600,
        };
        let output = reply(&request, settings).expect("parsed addresses are usable");
        assert_eq!(output, reply(&request, settings).expect("repeat reply"));
        assert_eq!(&output[4..8], &request.xid);
        assert_eq!(&output[28..34], &request.mac);
        assert!(output.len() >= 300 && output.len() <= 513);
        assert_eq!(output[242], if request.kind == torii::dhcp_wire::Kind::Discover { 2 } else { 5 });
    }
});
