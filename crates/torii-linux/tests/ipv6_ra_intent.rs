//! Pure fixture assertions: no advertisements or networking are performed.
use torii_linux::ipv6_delegation::{self, Delegation, Lan, Lifecycle};
use torii_linux::ipv6_lifetime::{Clock, Intent, Observation, Reconciler, Update};
use torii_linux::ipv6_ra_intent::{Context, Ownership, project};

fn delegation(prefix: &str, at: u64, preferred: u64, valid: u64) -> Delegation {
    ipv6_delegation::plan(
        true,
        prefix.parse().expect("prefix"),
        56,
        &[Lan {
            name: "home".into(),
            subnet_index: 1,
        }],
        at,
        preferred,
        valid,
    )
    .expect("delegation")
}
fn obs(revision: u64, now: u64) -> Observation {
    Observation {
        expected_revision: revision,
        token: revision + 1,
        clock: Clock::Established(7),
        now,
    }
}
fn context(intent: &Intent, now: u64) -> Context {
    Context {
        scope: intent.assignment.clone(),
        ownership: Ownership::Established,
        clock: Clock::Established(7),
        now,
        delivery_bound_seconds: 2,
    }
}
fn first() -> (Reconciler, Intent) {
    let mut r = Reconciler::new(Clock::Established(7), 100).expect("clock");
    let intent = r
        .reconcile(
            obs(0, 100),
            Update::Delegation(delegation("fd00:1::", 100, 10, 20)),
        )
        .expect("intent")
        .remove(0);
    (r, intent)
}

#[test]
fn delivery_budget_and_tick_rounding_never_extend_lifetimes() {
    let (r, i) = first();
    let a = project(&r, &i, &context(&i, 103)).expect("project");
    assert_eq!((a.preferred_seconds, a.valid_seconds), (4, 14));
    let a = project(&r, &i, &context(&i, 110)).expect("deprecate by time");
    assert_eq!((a.preferred_seconds, a.valid_seconds), (0, 7));
    let a = project(&r, &i, &context(&i, 120)).expect("expire by time");
    assert_eq!((a.preferred_seconds, a.valid_seconds), (0, 0));
    let mut c = context(&i, 100);
    c.delivery_bound_seconds = u64::MAX;
    assert_eq!(project(&r, &i, &c).expect("bound").valid_seconds, 0);
}

#[test]
fn every_projected_second_stays_within_the_original_deadlines() {
    let (r, i) = first();
    for now in 100..=125 {
        for delay in 0..=25 {
            let mut c = context(&i, now);
            c.delivery_bound_seconds = delay;
            let a = project(&r, &i, &c).expect("bounded projection");
            assert!(
                u64::from(a.valid_seconds) <= 120_u64.saturating_sub(now).saturating_sub(delay)
            );
            assert!(
                u64::from(a.preferred_seconds) <= 110_u64.saturating_sub(now).saturating_sub(delay)
            );
            assert!(a.preferred_seconds <= a.valid_seconds);
        }
    }
}

#[test]
fn replacement_deprecates_early_and_withdrawals_are_scoped() {
    let (mut r, old) = first();
    let actions = r
        .reconcile(
            obs(1, 105),
            Update::Delegation(delegation("fd00:2::", 105, 30, 40)),
        )
        .expect("replace");
    assert!(project(&r, &old, &context(&old, 105)).is_err());
    let deprecated = &actions[0];
    assert_eq!(deprecated.lifecycle, Lifecycle::Deprecated);
    let a = project(&r, deprecated, &context(deprecated, 105)).expect("deprecated");
    assert_eq!((a.preferred_seconds, a.valid_seconds), (0, 12));
    assert!(project(&r, deprecated, &context(&actions[1], 105)).is_err());
    let expired = r.reconcile(obs(2, 120), Update::Tick).expect("expiry");
    assert_eq!(expired[0].lifecycle, Lifecycle::Withdraw);
    let a = project(&r, &expired[0], &context(&expired[0], 120)).expect("withdraw");
    assert_eq!((a.preferred_seconds, a.valid_seconds), (0, 0));
    let explicit = r
        .reconcile(obs(3, 121), Update::Withdraw)
        .expect("withdraw");
    assert_eq!(
        project(&r, &explicit[0], &context(&explicit[0], 121))
            .expect("explicit")
            .valid_seconds,
        0
    );
}

#[test]
fn rejects_unknown_or_mismatched_scope_clock_and_modified_fields() {
    let (r, i) = first();
    let mut c = context(&i, 100);
    c.ownership = Ownership::Unknown;
    assert!(project(&r, &i, &c).is_err());
    c.ownership = Ownership::Established;
    c.scope.name = "other".into();
    assert!(project(&r, &i, &c).is_err());
    c = context(&i, 100);
    c.scope.network = "fd00:2::".parse().expect("prefix");
    assert!(project(&r, &i, &c).is_err());
    c = context(&i, 99);
    assert!(project(&r, &i, &c).is_err());
    c = context(&i, 100);
    c.clock = Clock::Unknown;
    assert!(project(&r, &i, &c).is_err());
    c.clock = Clock::Established(8);
    assert!(project(&r, &i, &c).is_err());
    let other = Reconciler::new(Clock::Established(8), 0).expect("other clock");
    assert!(project(&other, &i, &context(&i, 100)).is_err());
    let mut other = Reconciler::new(Clock::Established(7), 100).expect("clock");
    other
        .reconcile(
            obs(0, 100),
            Update::Delegation(delegation("fd00:2::", 100, 10, 20)),
        )
        .expect("other intent");
    assert!(project(&other, &i, &context(&i, 100)).is_err());
    let mut changed = i.clone();
    changed.lifecycle = Lifecycle::Withdraw;
    assert!(project(&r, &changed, &context(&i, 100)).is_err());
    changed = i.clone();
    changed.assignment.name = "other".into();
    assert!(project(&r, &changed, &context(&i, 100)).is_err());
}

#[test]
fn never_uses_infinite_lifetime_even_for_large_deadlines() {
    let mut r = Reconciler::new(Clock::Established(7), 1).expect("clock");
    let i = r
        .reconcile(
            obs(0, 1),
            Update::Delegation(delegation(
                "fd00:1::",
                1,
                u64::from(u32::MAX) + 10,
                u64::from(u32::MAX) + 20,
            )),
        )
        .expect("intent")
        .remove(0);
    let a = project(&r, &i, &context(&i, 1)).expect("finite");
    assert_eq!(a.valid_seconds, u32::MAX - 1);
    assert_eq!(a.preferred_seconds, u32::MAX - 1);
}

#[test]
fn adjacent_lans_roll_over_without_cross_scope_or_firewall_changes() {
    let firewall = torii_linux::ipv6_policy::render_block().to_owned();
    let lans = [
        Lan {
            name: "home".into(),
            subnet_index: 1,
        },
        Lan {
            name: "guest".into(),
            subnet_index: 2,
        },
    ];
    let plan = |prefix: &str, now| {
        ipv6_delegation::plan(
            true,
            prefix.parse().expect("prefix"),
            56,
            &lans,
            now,
            10,
            20,
        )
        .expect("delegation")
    };
    let mut r = Reconciler::new(Clock::Established(7), 100).expect("clock");
    let old = r
        .reconcile(obs(0, 100), Update::Delegation(plan("fd00:1::", 100)))
        .expect("initial");
    assert_eq!(old.len(), 2);
    assert!(project(&r, &old[0], &context(&old[1], 100)).is_err());
    let rollover = r
        .reconcile(obs(1, 105), Update::Delegation(plan("fd00:2::", 105)))
        .expect("rollover");
    assert_eq!(rollover.len(), 4);
    for initial in &old {
        assert!(project(&r, initial, &context(initial, 105)).is_err());
        let deprecated = rollover
            .iter()
            .find(|i| i.assignment == initial.assignment)
            .expect("old scope");
        let a = project(&r, deprecated, &context(deprecated, 105)).expect("deprecated");
        assert_eq!((a.preferred_seconds, a.valid_seconds), (0, 12));
    }
    let tick = r.reconcile(obs(2, 120), Update::Tick).expect("expiry");
    for initial in &old {
        let withdrawal = tick
            .iter()
            .find(|i| i.assignment == initial.assignment)
            .expect("withdrawal");
        assert_eq!(withdrawal.lifecycle, Lifecycle::Withdraw);
        assert_eq!(
            project(&r, withdrawal, &context(withdrawal, 120))
                .expect("project withdrawal")
                .valid_seconds,
            0
        );
    }
    assert_eq!(
        tick.iter()
            .filter(|i| i.lifecycle != Lifecycle::Withdraw)
            .count(),
        2
    );
    assert_eq!(torii_linux::ipv6_policy::render_block(), firewall);
}
