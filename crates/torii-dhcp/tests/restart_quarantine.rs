//! A reboot cannot safely restore or reissue addresses from an incomplete snapshot.
use std::net::Ipv4Addr;
use torii_dhcp::dhcp::Pool;
use torii_dhcp::dhcp_session::{Sessions, Settings};
use torii_dhcp::restart_quarantine::{MAX_CHECKPOINT_BYTES, QuarantineReason, RestartQuarantine};

fn packet(mac: u8, xid: u8, selecting: bool) -> Vec<u8> {
    let mut p = vec![0; 240];
    p[..4].copy_from_slice(&[1, 1, 6, 0]);
    p[7] = xid;
    p[28..34].copy_from_slice(&[2, 0, 0, 0, 0, mac]);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, if selecting { 3 } else { 1 }]);
    if selecting {
        p.extend_from_slice(&[50, 4, 192, 168, 10, 2, 54, 4, 192, 168, 10, 1]);
    }
    p.push(255);
    p
}

fn active_session() -> Result<Sessions, Box<dyn std::error::Error>> {
    let config =
        torii_config::parse_config(include_str!("../../torii-config/assets/gateway.toml"))?;
    let pool = Pool::from_gateway(
        &config,
        Ipv4Addr::new(192, 168, 10, 2),
        Ipv4Addr::new(192, 168, 10, 3),
    )?;
    let mut sessions = Sessions::new(
        pool,
        Settings {
            server: Ipv4Addr::new(192, 168, 10, 1),
            capacity: 4,
            offer_seconds: 10,
            lease_seconds: 60,
        },
    )?;
    assert!(sessions.handle(&packet(1, 1, false), 10)?.is_some());
    assert!(sessions.handle(&packet(1, 1, true), 11)?.is_some());
    Ok(sessions)
}

#[test]
fn no_checkpoint_blocks_the_entire_pool_including_a_previously_acked_lease()
-> Result<(), Box<dyn std::error::Error>> {
    let quarantine = RestartQuarantine::new(active_session()?, None);
    assert_eq!(quarantine.reason(), QuarantineReason::Missing);
    assert!(quarantine.handle(&packet(2, 2, false)).is_none());
    assert!(quarantine.handle(&packet(1, 1, true)).is_none());
    Ok(())
}

#[test]
fn malformed_empty_versioned_or_oversized_checkpoint_never_releases_the_pool()
-> Result<(), Box<dyn std::error::Error>> {
    let large = vec![0; MAX_CHECKPOINT_BYTES + 1];
    let max = vec![0; MAX_CHECKPOINT_BYTES];
    for (bytes, reason) in [
        (&[][..], QuarantineReason::Unverifiable),
        (&b"invalid"[..], QuarantineReason::Unverifiable),
        (&b"TORII-LEASE-V1\0"[..], QuarantineReason::Unverifiable),
        (&max[..], QuarantineReason::Unverifiable),
        (&large[..], QuarantineReason::Oversized),
    ] {
        let quarantine = RestartQuarantine::new(active_session()?, Some(bytes));
        assert_eq!(quarantine.reason(), reason);
        for _ in 0..3 {
            assert!(quarantine.handle(&packet(2, 2, false)).is_none());
            assert!(quarantine.handle(&packet(1, 1, true)).is_none());
            assert!(quarantine.handle(&[]).is_none());
        }
    }
    Ok(())
}
