//! Conservative WAN ownership evidence regression tests.

use std::net::Ipv4Addr;
use torii_dhcp::wan_ownership::{
    Address, Claim, DefaultRoute, Observation, Observed, Quiescence, Rejection, Scope, State, plan,
};

const SCOPE: Scope = Scope {
    interface_index: 4,
    route_table: 100,
    epoch: 7,
};
const OWNER: u64 = 9;
const TOKEN: u64 = 42;
const ADDRESS: Address = Address {
    ip: Ipv4Addr::new(198, 18, 0, 20),
    prefix: 24,
};
const ROUTE: DefaultRoute = DefaultRoute {
    gateway: Ipv4Addr::new(198, 18, 0, 1),
};
const LEASE: State = State {
    address: Some(ADDRESS),
    route: Some(ROUTE),
};

fn evidence(state: State) -> (Claim, Observation) {
    (
        Claim {
            scope: SCOPE,
            owner: OWNER,
            state,
        },
        Observation {
            scope: SCOPE,
            token: TOKEN,
            quiescence: Quiescence::Established,
            address: state
                .address
                .map_or(Observed::Empty, |value| Observed::One {
                    value,
                    owner: OWNER,
                }),
            route: state.route.map_or(Observed::Empty, |value| Observed::One {
                value,
                owner: OWNER,
            }),
        },
    )
}

#[test]
fn exact_claims_only_produce_before_after_intent() {
    let (empty_claim, empty_obs) = evidence(State::default());
    let created = plan(SCOPE, TOKEN, empty_claim, empty_obs, LEASE).unwrap();
    assert_eq!(created.before, State::default());
    assert_eq!(created.after, LEASE);
    let (claim, obs) = evidence(LEASE);
    assert_eq!(plan(SCOPE, TOKEN, claim, obs, LEASE).unwrap().before, LEASE);
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, State::default())
            .unwrap()
            .after,
        State::default()
    );
}

#[test]
fn matching_but_unowned_and_incomplete_evidence_never_allows_takeover() {
    let (claim, mut obs) = evidence(State::default());
    obs.address = Observed::One {
        value: ADDRESS,
        owner: 8,
    };
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, LEASE),
        Err(Rejection::Conflict)
    );
    let (claim, mut obs) = evidence(LEASE);
    obs.address = Observed::One {
        value: ADDRESS,
        owner: 8,
    };
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, LEASE),
        Err(Rejection::Conflict)
    );
    obs.address = Observed::Ambiguous;
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, State::default()),
        Err(Rejection::Conflict)
    );
    let (_, mut obs) = evidence(LEASE);
    obs.route = Observed::Empty;
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, LEASE),
        Err(Rejection::Conflict)
    );
    obs.route = Observed::One {
        value: ROUTE,
        owner: 0,
    };
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, LEASE),
        Err(Rejection::Conflict)
    );
}

#[test]
fn stale_scope_and_tokens_block_even_identical_state() {
    let (claim, mut obs) = evidence(LEASE);
    obs.quiescence = Quiescence::Unknown;
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, LEASE),
        Err(Rejection::Conflict)
    );
    obs.quiescence = Quiescence::Established;
    obs.scope.epoch += 1;
    assert_eq!(plan(SCOPE, TOKEN, claim, obs, LEASE), Err(Rejection::Stale));
    obs.scope = SCOPE;
    assert_eq!(
        plan(SCOPE, TOKEN + 1, claim, obs, LEASE),
        Err(Rejection::Stale)
    );
    let mut stale_claim = claim;
    stale_claim.scope.interface_index += 1;
    assert_eq!(
        plan(SCOPE, TOKEN, stale_claim, obs, LEASE),
        Err(Rejection::Stale)
    );
    assert_eq!(plan(SCOPE, 0, claim, obs, LEASE), Err(Rejection::Invalid));
}

#[test]
fn invalid_state_and_partial_mutations_are_not_guessed_away() {
    let (claim, mut obs) = evidence(LEASE);
    let orphan_route = State {
        address: None,
        route: Some(ROUTE),
    };
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, orphan_route),
        Err(Rejection::Invalid)
    );
    let outside = State {
        address: Some(ADDRESS),
        route: Some(DefaultRoute {
            gateway: Ipv4Addr::new(203, 0, 113, 1),
        }),
    };
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, outside),
        Err(Rejection::Invalid)
    );
    let bad = State {
        address: Some(Address {
            prefix: 32,
            ..ADDRESS
        }),
        route: None,
    };
    assert_eq!(plan(SCOPE, TOKEN, claim, obs, bad), Err(Rejection::Invalid));
    // A previous partial removal cannot be presumed to have rolled back.
    obs.route = Observed::Empty;
    assert_eq!(
        plan(SCOPE, TOKEN, claim, obs, State::default()),
        Err(Rejection::Conflict)
    );
}
