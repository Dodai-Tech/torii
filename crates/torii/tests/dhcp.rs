//! Offline LAN pool behavior tests.
use std::net::Ipv4Addr;

use torii::dhcp::{Lease, Pool, PoolError, Reservation};

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

fn config() -> torii::Config {
    torii::parse_config(include_str!("../../../examples/gateway.toml")).expect("example config")
}

fn pool(start: u8, end: u8) -> Pool {
    Pool::from_gateway(&config(), ip(192, 168, 10, start), ip(192, 168, 10, end)).expect("pool")
}

#[test]
fn rejects_network_broadcast_out_of_subnet_and_reverse_ranges() {
    let config = config();
    for (start, end) in [
        (ip(192, 168, 10, 0), ip(192, 168, 10, 5)),
        (ip(192, 168, 10, 2), ip(192, 168, 10, 255)),
        (ip(192, 168, 9, 255), ip(192, 168, 10, 10)),
        (ip(192, 168, 10, 2), ip(192, 168, 11, 1)),
        (ip(192, 168, 10, 20), ip(192, 168, 10, 2)),
    ] {
        assert_eq!(
            Pool::from_gateway(&config, start, end),
            Err(PoolError::InvalidRange)
        );
    }
}

#[test]
fn allocation_skips_router_reservations_and_active_leases() -> Result<(), PoolError> {
    let pool = pool(1, 5);
    let reservations = [Reservation {
        client: b"reserved",
        address: ip(192, 168, 10, 2),
    }];
    let leases = [Lease {
        client: b"active",
        address: ip(192, 168, 10, 3),
        expires_at: 11,
    }];
    assert_eq!(
        pool.candidate(b"new", &reservations, &leases, 10)?,
        Some(ip(192, 168, 10, 4))
    );
    assert_eq!(
        pool.candidate(b"reserved", &reservations, &leases, 10)?,
        Some(ip(192, 168, 10, 2))
    );
    assert_eq!(
        pool.candidate(b"active", &reservations, &leases, 10)?,
        Some(ip(192, 168, 10, 3))
    );
    assert_eq!(
        pool.candidate(b"new", &reservations, &leases, 11)?,
        Some(ip(192, 168, 10, 3))
    );
    Ok(())
}

#[test]
fn exhausted_and_single_router_address_pools_return_none() -> Result<(), PoolError> {
    assert_eq!(pool(1, 1).candidate(b"client", &[], &[], 0)?, None);
    let reservation = [Reservation {
        client: b"other",
        address: ip(192, 168, 10, 2),
    }];
    assert_eq!(pool(1, 2).candidate(b"client", &reservation, &[], 0)?, None);
    Ok(())
}

#[test]
fn rejects_invalid_and_duplicate_reservations_and_active_leases() {
    let p = pool(1, 10);
    let reservation = |client, address| Reservation { client, address };
    let lease = |client, address| Lease {
        client,
        address,
        expires_at: 20,
    };
    let a = ip(192, 168, 10, 2);
    let b = ip(192, 168, 10, 3);
    assert_eq!(p.candidate(b"", &[], &[], 0), Err(PoolError::InvalidClient));
    assert_eq!(
        p.candidate(&[0; 256], &[], &[], 0),
        Err(PoolError::InvalidClient)
    );
    assert_eq!(
        p.candidate(b"x", &[reservation(b"a", ip(192, 168, 10, 1))], &[], 0),
        Err(PoolError::InvalidBinding)
    );
    assert_eq!(
        p.candidate(b"x", &[reservation(b"a", a), reservation(b"a", b)], &[], 0),
        Err(PoolError::DuplicateReservation)
    );
    assert_eq!(
        p.candidate(b"x", &[reservation(b"a", a), reservation(b"b", a)], &[], 0),
        Err(PoolError::DuplicateReservation)
    );
    assert_eq!(
        p.candidate(b"x", &[], &[lease(b"a", a), lease(b"a", b)], 0),
        Err(PoolError::DuplicateLease)
    );
    assert_eq!(
        p.candidate(b"x", &[], &[lease(b"a", a), lease(b"b", a)], 0),
        Err(PoolError::DuplicateLease)
    );
    assert_eq!(
        p.candidate(b"x", &[reservation(b"a", a)], &[lease(b"a", b)], 0),
        Err(PoolError::ConflictingBinding)
    );
    assert_eq!(
        p.candidate(b"x", &[reservation(b"a", a)], &[lease(b"b", a)], 0),
        Err(PoolError::ConflictingBinding)
    );
}

#[test]
fn matching_reservation_and_lease_and_expired_invalid_lease_are_safe() -> Result<(), PoolError> {
    let p = pool(2, 4);
    let address = ip(192, 168, 10, 2);
    let reservations = [Reservation {
        client: b"a",
        address,
    }];
    let leases = [
        Lease {
            client: b"a",
            address,
            expires_at: 2,
        },
        Lease {
            client: b"",
            address: Ipv4Addr::UNSPECIFIED,
            expires_at: 1,
        },
    ];
    assert_eq!(p.candidate(b"a", &reservations, &leases, 1)?, Some(address));
    assert_eq!(
        p.candidate(b"b", &reservations, &leases, 1)?,
        Some(ip(192, 168, 10, 3))
    );
    Ok(())
}

#[test]
fn rejects_wide_range_crossing_link_local_even_if_endpoints_are_unicast() {
    let input = include_str!("../../../examples/gateway.toml").replace("prefix = 24", "prefix = 1");
    let config = torii::parse_config(&input).expect("wide subnet");
    assert_eq!(
        Pool::from_gateway(&config, ip(169, 253, 255, 254), ip(169, 255, 0, 1)),
        Err(PoolError::InvalidRange)
    );
    assert_eq!(
        Pool::from_gateway(&config, ip(223, 255, 255, 254), ip(224, 0, 0, 1)),
        Err(PoolError::InvalidRange)
    );
}

#[test]
fn wide_subnet_allocation_uses_occupied_addresses_not_subnet_walk() -> Result<(), PoolError> {
    let input = include_str!("../../../examples/gateway.toml")
        .replace("192.168.10.1", "10.0.0.1")
        .replace("prefix = 24", "prefix = 1");
    let config = torii::parse_config(&input).expect("wide subnet");
    let p = Pool::from_gateway(&config, ip(1, 0, 0, 1), ip(126, 255, 255, 254))?;
    let reserved = [Reservation {
        client: b"a",
        address: ip(1, 0, 0, 1),
    }];
    assert_eq!(p.candidate(b"b", &reserved, &[], 0)?, Some(ip(1, 0, 0, 2)));
    Ok(())
}
