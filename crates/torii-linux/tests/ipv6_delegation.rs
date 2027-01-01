//! Offline delegated-prefix validation and lifecycle tests.

use std::net::Ipv6Addr;
use torii_linux::ipv6_delegation::{Exposure, Lan, Lifecycle, plan};

fn addr(s: &str) -> Ipv6Addr {
    s.parse().expect("valid test fixture")
}
fn lan(name: &str, subnet_index: u64) -> Lan {
    Lan {
        name: name.into(),
        subnet_index,
    }
}

#[test]
fn explicit_slots_are_canonical_disjoint_and_order_independent() {
    let input = [lan("z", 255), lan("a", 1), lan("b", 0)];
    let p = plan(true, addr("2001:db8:1234:5600::"), 56, &input, 100, 50, 100)
        .expect("valid test fixture");
    let mut reversed = input.clone();
    reversed.reverse();
    assert_eq!(
        p,
        plan(
            true,
            addr("2001:db8:1234:5600::"),
            56,
            &reversed,
            100,
            50,
            100
        )
        .expect("valid test fixture")
    );
    assert_eq!(p.assignments()[0].network, addr("2001:db8:1234:5601::"));
    assert_eq!(p.assignments()[1].network, addr("2001:db8:1234:5600::"));
    assert_eq!(p.assignments()[2].network, addr("2001:db8:1234:56ff::"));
    let smaller = plan(
        true,
        addr("2001:db8:1234:5600::"),
        56,
        &input[1..],
        100,
        50,
        100,
    )
    .expect("valid test fixture");
    assert_eq!(smaller.assignments(), &p.assignments()[..2]);
}

#[test]
fn largest_supported_prefix_and_last_slot_remain_canonical() {
    let last = (1_u64 << 61) - 1;
    let delegation =
        plan(true, addr("2000::"), 3, &[lan("last", last)], 0, 1, 2).expect("last slot");
    assert_eq!(
        delegation.assignments()[0].network,
        addr("3fff:ffff:ffff:ffff::")
    );
    assert!(
        plan(
            true,
            addr("2000::"),
            3,
            &[lan("overflow", last + 1)],
            0,
            1,
            2
        )
        .is_err()
    );
}

#[test]
fn lifecycle_is_fail_closed_and_uses_exact_deadline_boundaries() {
    let p = plan(
        true,
        addr("fd00:1234::"),
        48,
        &[lan("lan", 42)],
        100,
        20,
        40,
    )
    .expect("valid test fixture");
    assert!(p.lifecycle(true, 99).is_err());
    assert_eq!(p.lifecycle(true, 119), Ok(Lifecycle::Preferred));
    assert_eq!(p.lifecycle(true, 120), Ok(Lifecycle::Deprecated));
    assert_eq!(p.lifecycle(true, 139), Ok(Lifecycle::Deprecated));
    assert_eq!(p.lifecycle(true, 140), Ok(Lifecycle::Withdraw));
    assert_eq!(p.lifecycle(false, 100), Ok(Lifecycle::Withdraw));
    assert_eq!(p.assignments()[0].network, addr("fd00:1234:0:2a::"));
    let deprecated =
        plan(true, addr("fd00::"), 64, &[lan("lan", 0)], 5, 0, 1).expect("valid test fixture");
    assert_eq!(deprecated.lifecycle(true, 5), Ok(Lifecycle::Deprecated));
}

#[test]
fn rejects_implicit_approval_noncanonical_and_special_address_classes() {
    let l = [lan("lan", 0)];
    assert!(plan(false, addr("2001:db8::"), 32, &l, 0, 1, 2).is_err());
    assert!(plan(true, addr("2001:db8::1"), 64, &l, 0, 1, 2).is_err());
    for (p, len) in [
        ("::", 0),
        ("::", 64),
        ("fe80::", 64),
        ("ff00::", 8),
        ("fc00::", 6),
        ("2001:db8::", 65),
    ] {
        assert!(plan(true, addr(p), len, &l, 0, 1, 2).is_err(), "{p}/{len}");
    }
}

#[test]
fn rejects_overlaps_invalid_slots_lifetimes_and_overflow() {
    let prefix = addr("2001:db8::");
    for lans in [
        vec![],
        vec![lan("a", 0), lan("b", 0)],
        vec![lan("a", 0), lan("a", 1)],
        vec![lan("a", 256)],
        vec![lan("bad name", 0)],
        (0..257).map(|i| lan(&format!("l{i}"), i)).collect(),
    ] {
        assert!(plan(true, prefix, 56, &lans, 0, 1, 2).is_err());
    }
    let l = [lan("a", 0)];
    assert!(plan(true, prefix, 64, &[lan("a", 1)], 0, 1, 2).is_err());
    assert!(plan(true, prefix, 64, &l, 0, 1, 0).is_err());
    assert!(plan(true, prefix, 64, &l, 0, 2, 1).is_err());
    assert!(plan(true, prefix, 64, &l, u64::MAX, 0, 1).is_err());
}

#[test]
fn planning_never_changes_existing_ipv6_block_preview() {
    let before = torii_linux::ipv6_policy::render_block();
    let delegation =
        plan(true, addr("2001:db8::"), 32, &[lan("lan", 2)], 0, 5, 10).expect("valid test fixture");
    assert_eq!(delegation.exposure(), Exposure::Deny);
    assert_eq!(torii_linux::ipv6_policy::render_block(), before);
    assert!(before.contains("policy drop"));
}
