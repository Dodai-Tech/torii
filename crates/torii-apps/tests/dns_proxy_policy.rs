//! Offline proxy routing, deadline and correlation regressions.
use std::net::Ipv4Addr;
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::dns_adoption::{self, Fallback, Request};
use torii_apps::dns_proxy_policy::{Answer, Attempt, Decision, Error, Health, Policy};

fn plan(fallback: Fallback) -> Result<dns_adoption::Plan, String> {
    let app = apps::plan_install(
        &apps::load_catalog(None, None)?,
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture: Architecture::Aarch64,
            network: "home-lan".into(),
        },
    )?;
    dns_adoption::plan(
        &app,
        Request {
            adopt: true,
            gateway: Ipv4Addr::new(192, 168, 10, 1),
            lan_prefix: 24,
            pool_start: Ipv4Addr::new(192, 168, 10, 100),
            pool_end: Ipv4Addr::new(192, 168, 10, 200),
            primary: Ipv4Addr::new(192, 168, 10, 2),
            fallback,
        },
    )
}
fn policy(fallback: Fallback) -> Result<Policy, String> {
    Policy::new(&plan(fallback)?, 100).map_err(|e| format!("{e:?}"))
}
fn resolver() -> Fallback {
    Fallback::Resolver(Ipv4Addr::new(1, 1, 1, 1))
}
fn sent(d: Decision, expected: Ipv4Addr, deadline: u64) -> Attempt {
    match d {
        Decision::Send {
            address,
            attempt,
            deadline: actual,
        } => {
            assert_eq!(address, expected);
            assert_eq!(actual, deadline);
            attempt
        }
        _ => panic!("expected send, got {d:?}"),
    }
}
fn primary() -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 10, 2)
}
fn secondary() -> Ipv4Addr {
    Ipv4Addr::new(1, 1, 1, 1)
}

#[test]
fn rejects_unbounded_timeout() -> Result<(), String> {
    let plan = plan(resolver())?;
    assert!(matches!(Policy::new(&plan, 0), Err(Error::InvalidTimeout)));
    assert!(matches!(
        Policy::new(&plan, 30_001),
        Err(Error::InvalidTimeout)
    ));
    assert!(Policy::new(&plan, 1).is_ok());
    assert!(Policy::new(&plan, 30_000).is_ok());
    Ok(())
}

#[test]
fn negative_answer_never_leaks_to_fallback() -> Result<(), String> {
    let mut p = policy(resolver())?;
    let id = sent(p.start(10).map_err(|e| format!("{e:?}"))?, primary(), 110);
    assert_eq!(
        p.outcome(109, id, Some(Answer::Negative)),
        Ok(Decision::Complete(Answer::Negative))
    );
    assert_eq!(p.primary_health(), Health::Responding);
    assert_eq!(p.fallback_health(), Health::Unknown);
    assert_eq!(p.tick(110), Ok(Decision::None));
    Ok(())
}

#[test]
fn failure_falls_back_and_old_response_cannot_complete_new_attempt() -> Result<(), String> {
    let mut p = policy(resolver())?;
    let first = sent(p.start(0).map_err(|e| format!("{e:?}"))?, primary(), 100);
    assert_eq!(p.start(1), Err(Error::Busy));
    let second = sent(
        p.outcome(2, first, None).map_err(|e| format!("{e:?}"))?,
        secondary(),
        102,
    );
    assert_eq!(p.primary_health(), Health::Unavailable);
    assert_eq!(
        p.outcome(3, first, Some(Answer::Response)),
        Ok(Decision::None)
    );
    assert_eq!(
        p.outcome(4, second, Some(Answer::Response)),
        Ok(Decision::Complete(Answer::Response))
    );
    assert_eq!(p.fallback_health(), Health::Responding);
    let third = sent(p.start(5).map_err(|e| format!("{e:?}"))?, primary(), 105);
    assert_eq!(
        p.outcome(6, second, Some(Answer::Negative)),
        Ok(Decision::None)
    );
    assert_eq!(
        p.outcome(7, third, Some(Answer::Response)),
        Ok(Decision::Complete(Answer::Response))
    );
    Ok(())
}

#[test]
fn deadlines_are_exclusive_and_total_is_bounded() -> Result<(), String> {
    let mut p = policy(resolver())?;
    let first = sent(p.start(0).map_err(|e| format!("{e:?}"))?, primary(), 100);
    assert_eq!(p.tick(99), Ok(Decision::None));
    let fallback = sent(
        p.outcome(100, first, Some(Answer::Response))
            .map_err(|e| format!("{e:?}"))?,
        secondary(),
        200,
    );
    assert_eq!(
        p.outcome(200, fallback, Some(Answer::Response)),
        Ok(Decision::Fail)
    );
    assert_eq!(p.fallback_health(), Health::Unavailable);
    let _ = sent(p.start(300).map_err(|e| format!("{e:?}"))?, primary(), 400);
    assert_eq!(p.tick(500), Ok(Decision::Fail));
    Ok(())
}

#[test]
fn absent_fallback_fails_closed_and_regressed_clock_seals() -> Result<(), String> {
    let mut p = policy(Fallback::FailClosed)?;
    let first = sent(p.start(10).map_err(|e| format!("{e:?}"))?, primary(), 110);
    assert_eq!(p.outcome(11, first, None), Ok(Decision::Fail));
    assert_eq!(p.fallback_health(), Health::Unknown);
    let _ = sent(p.start(12).map_err(|e| format!("{e:?}"))?, primary(), 112);
    assert_eq!(p.tick(11), Err(Error::Sealed));
    assert_eq!(p.start(13), Err(Error::Sealed));
    let mut other = policy(resolver())?;
    assert_eq!(other.start(u64::MAX - 10), Err(Error::Sealed));
    assert_eq!(other.start(u64::MAX), Err(Error::Sealed));
    Ok(())
}
