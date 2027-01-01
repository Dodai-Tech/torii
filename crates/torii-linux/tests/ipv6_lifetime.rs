//! Offline transitions only; clock and ownership are fixture assertions.
use std::net::Ipv6Addr;
use torii_linux::ipv6_delegation::{self, Delegation, Lan, Lifecycle};
use torii_linux::ipv6_lifetime::{Clock, Intent, Observation, Reconciler, Update};

fn prefix(value: &str, at: u64, preferred: u64, valid: u64) -> Delegation {
    ipv6_delegation::plan(
        true,
        value.parse::<Ipv6Addr>().expect("fixture prefix"),
        56,
        &[Lan {
            name: "lan".into(),
            subnet_index: 1,
        }],
        at,
        preferred,
        valid,
    )
    .expect("fixture delegation")
}
fn obs(revision: u64, token: u64, now: u64) -> Observation {
    Observation {
        expected_revision: revision,
        token,
        clock: Clock::Established(7),
        now,
    }
}
fn states(actions: &[Intent]) -> Vec<Lifecycle> {
    actions.iter().map(|x| x.lifecycle).collect()
}

#[test]
fn replacement_deprecates_old_and_withdraws_only_expired_prefix() {
    let mut r = Reconciler::new(Clock::Established(7), 100).expect("clock");
    let a = r
        .reconcile(
            obs(0, 1, 100),
            Update::Delegation(prefix("2001:db8:1::", 100, 10, 20)),
        )
        .expect("first");
    assert_eq!(states(&a), [Lifecycle::Preferred]);
    let b = r
        .reconcile(
            obs(1, 2, 105),
            Update::Delegation(prefix("2001:db8:2::", 105, 30, 40)),
        )
        .expect("replace");
    assert_eq!(states(&b), [Lifecycle::Deprecated, Lifecycle::Preferred]);
    let c = r.reconcile(obs(2, 3, 120), Update::Tick).expect("expiry");
    assert_eq!(states(&c), [Lifecycle::Withdraw, Lifecycle::Preferred]);
    assert_eq!(c[0].assignment, a[0].assignment);
    assert_eq!(c[1].assignment, b[1].assignment);
    let d = r
        .reconcile(obs(3, 4, 135), Update::Tick)
        .expect("deprecate");
    assert_eq!(states(&d), [Lifecycle::Deprecated]);
    let e = r.reconcile(obs(4, 5, 145), Update::Tick).expect("expire");
    assert_eq!(states(&e), [Lifecycle::Withdraw]);
    assert!(
        r.reconcile(obs(5, 6, 146), Update::Tick)
            .expect("empty")
            .is_empty()
    );
}

#[test]
fn explicit_withdraw_and_refresh_are_scoped() {
    let mut r = Reconciler::new(Clock::Established(7), 10).expect("clock");
    r.reconcile(
        obs(0, 1, 10),
        Update::Delegation(prefix("fd00:1::", 10, 2, 8)),
    )
    .expect("add");
    let x = r
        .reconcile(
            obs(1, 2, 12),
            Update::Delegation(prefix("fd00:1::", 12, 4, 8)),
        )
        .expect("refresh");
    assert_eq!(states(&x), [Lifecycle::Preferred]);
    assert_eq!(
        states(
            &r.reconcile(obs(2, 3, 19), Update::Withdraw)
                .expect("withdraw")
        ),
        [Lifecycle::Withdraw]
    );
    assert!(
        r.reconcile(obs(3, 4, 20), Update::Tick)
            .expect("empty")
            .is_empty()
    );
}

#[test]
fn invalid_clock_revision_or_overlapping_replacement_does_not_change_state() {
    assert!(Reconciler::new(Clock::Unknown, 0).is_err());
    assert!(Reconciler::new(Clock::Established(0), 0).is_err());
    let mut r = Reconciler::new(Clock::Established(7), 100).expect("clock");
    r.reconcile(
        obs(0, 1, 100),
        Update::Delegation(prefix("2001:db8:1::", 100, 10, 20)),
    )
    .expect("add");
    let before = r.clone();
    let invalid = [
        Observation {
            clock: Clock::Unknown,
            ..obs(1, 2, 101)
        },
        Observation {
            clock: Clock::Established(8),
            ..obs(1, 2, 101)
        },
        obs(1, 2, 99),
        obs(0, 2, 101),
        obs(1, 1, 101),
    ];
    for input in invalid {
        assert!(r.reconcile(input, Update::Tick).is_err());
        assert_eq!(r, before);
    }
    let overlapping = ipv6_delegation::plan(
        true,
        "2001:db8:1::".parse().expect("prefix"),
        56,
        &[Lan {
            name: "other".into(),
            subnet_index: 1,
        }],
        101,
        5,
        10,
    )
    .expect("valid");
    assert!(
        r.reconcile(obs(1, 2, 101), Update::Delegation(overlapping))
            .is_err()
    );
    assert!(
        r.reconcile(
            obs(1, 2, 102),
            Update::Delegation(prefix("2001:db8:2::", 101, 5, 10))
        )
        .is_err()
    );
    assert_eq!(r, before);
}

#[test]
fn cannot_reuse_expired_prefix_in_same_observation_or_revive_superseded_prefix() {
    let mut r = Reconciler::new(Clock::Established(7), 0).expect("clock");
    r.reconcile(
        obs(0, 1, 0),
        Update::Delegation(prefix("fd00:1::", 0, 1, 5)),
    )
    .expect("first");
    r.reconcile(
        obs(1, 2, 1),
        Update::Delegation(prefix("fd00:2::", 1, 5, 10)),
    )
    .expect("second");
    assert!(
        r.reconcile(
            obs(2, 3, 2),
            Update::Delegation(prefix("fd00:1::", 2, 5, 10))
        )
        .is_err()
    );
    assert!(
        r.reconcile(
            obs(2, 3, 5),
            Update::Delegation(prefix("fd00:1::", 5, 5, 10))
        )
        .is_err()
    );
    assert_eq!(
        states(&r.reconcile(obs(2, 3, 5), Update::Tick).expect("expire")),
        [Lifecycle::Withdraw, Lifecycle::Preferred]
    );
}

#[test]
fn bounded_generations_never_change_ipv6_block() {
    let firewall = torii_linux::ipv6_policy::render_block();
    let mut r = Reconciler::new(Clock::Established(7), 0).expect("clock");
    for i in 0..4 {
        let prefix = format!("fd00:{:x}::", i + 1);
        r.reconcile(
            obs(i, i + 1, i),
            Update::Delegation(self::prefix(&prefix, i, 50, 100)),
        )
        .expect("within cap");
    }
    let before = r.clone();
    assert!(
        r.reconcile(
            obs(4, 5, 4),
            Update::Delegation(prefix("fd00:5::", 4, 50, 100))
        )
        .is_err()
    );
    assert_eq!(r, before);
    assert_eq!(torii_linux::ipv6_policy::render_block(), firewall);
}
