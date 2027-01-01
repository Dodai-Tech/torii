//! Fake transport tests: no sockets or DNS packets.
use std::net::Ipv4Addr;
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::dns_adoption::{self, Fallback, Request};
use torii_apps::dns_proxy_orchestrator::{Error, Orchestrator, Reply, Step, Transport};
use torii_apps::dns_proxy_policy::{Answer, Attempt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Send(Ipv4Addr, Attempt, u64),
    Cancel(Attempt),
}
#[derive(Debug, Default)]
struct Fake {
    calls: Vec<Call>,
    fail_send: bool,
    fail_cancel: bool,
}
impl Transport for Fake {
    type Error = &'static str;
    fn send(
        &mut self,
        address: Ipv4Addr,
        attempt: Attempt,
        deadline: u64,
    ) -> Result<(), Self::Error> {
        self.calls.push(Call::Send(address, attempt, deadline));
        if self.fail_send { Err("send") } else { Ok(()) }
    }
    fn cancel(&mut self, attempt: Attempt) -> Result<(), Self::Error> {
        self.calls.push(Call::Cancel(attempt));
        if self.fail_cancel {
            Err("cancel")
        } else {
            Ok(())
        }
    }
}
fn primary() -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 10, 2)
}
fn fallback() -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 10, 3)
}
fn proxy(fake: Fake) -> Result<Orchestrator<Fake>, String> {
    let app = apps::plan_install(
        &apps::load_catalog(None, None)?,
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture: Architecture::Aarch64,
            network: "home-lan".into(),
        },
    )?;
    let plan = dns_adoption::plan(
        &app,
        Request {
            adopt: true,
            gateway: Ipv4Addr::new(192, 168, 10, 1),
            lan_prefix: 24,
            pool_start: Ipv4Addr::new(192, 168, 10, 100),
            pool_end: Ipv4Addr::new(192, 168, 10, 200),
            primary: primary(),
            fallback: Fallback::Resolver(fallback()),
        },
    )?;
    Orchestrator::new(&plan, 100, fake).map_err(|e| format!("{e:?}"))
}
fn last_send(p: &Orchestrator<Fake>) -> Attempt {
    match p.transport().calls.last() {
        Some(Call::Send(_, id, _)) => *id,
        other => panic!("expected send, got {other:?}"),
    }
}

#[test]
fn timeout_cancels_before_fallback_and_stale_reply_is_ignored() -> Result<(), String> {
    let mut p = proxy(Fake::default())?;
    assert_eq!(p.start(0), Ok(Step::Pending));
    let first = last_send(&p);
    assert_eq!(p.start(1), Err(Error::Busy));
    assert_eq!(p.tick(100), Ok(Step::Pending));
    let second = last_send(&p);
    assert_ne!(first, second);
    assert_eq!(
        p.transport().calls,
        [
            Call::Send(primary(), first, 100),
            Call::Cancel(first),
            Call::Send(fallback(), second, 200)
        ]
    );
    assert_eq!(
        p.reply(101, first, Reply::Answer(Answer::Negative)),
        Ok(Step::Pending)
    );
    assert_eq!(
        p.reply(102, second, Reply::Answer(Answer::Response)),
        Ok(Step::Complete {
            attempt: second,
            answer: Answer::Response
        })
    );
    assert_eq!(p.transport().calls.last(), Some(&Call::Cancel(second)));
    Ok(())
}

#[test]
fn negative_is_completed_not_retried_and_cancel_fences_old_token() -> Result<(), String> {
    let mut p = proxy(Fake::default())?;
    p.start(0).map_err(|e| format!("{e:?}"))?;
    let first = last_send(&p);
    assert_eq!(
        p.reply(1, first, Reply::Answer(Answer::Negative)),
        Ok(Step::Complete {
            attempt: first,
            answer: Answer::Negative
        })
    );
    assert_eq!(
        p.transport().calls,
        [Call::Send(primary(), first, 100), Call::Cancel(first)]
    );
    assert_eq!(p.start(2), Ok(Step::Pending));
    let second = last_send(&p);
    assert_eq!(p.cancel(3), Ok(Step::Cancelled));
    assert_eq!(p.start(4), Ok(Step::Pending));
    let third = last_send(&p);
    assert_eq!(
        p.reply(5, second, Reply::Answer(Answer::Response)),
        Ok(Step::Pending)
    );
    assert_eq!(
        p.reply(6, third, Reply::Answer(Answer::Response)),
        Ok(Step::Complete {
            attempt: third,
            answer: Answer::Response
        })
    );
    Ok(())
}

#[test]
fn ambiguous_transport_failure_seals_and_no_fallback_is_sent() -> Result<(), String> {
    let mut p = proxy(Fake {
        fail_send: true,
        ..Fake::default()
    })?;
    assert_eq!(p.start(0), Err(Error::Transport("send")));
    assert_eq!(p.start(1), Err(Error::Sealed));
    assert_eq!(p.transport().calls.len(), 2); // send then best-effort cancellation
    let mut p = proxy(Fake {
        fail_cancel: true,
        ..Fake::default()
    })?;
    p.start(0).map_err(|e| format!("{e:?}"))?;
    assert_eq!(p.tick(100), Err(Error::Transport("cancel")));
    assert_eq!(p.tick(101), Err(Error::Sealed));
    assert_eq!(p.transport().calls.len(), 2);
    Ok(())
}

#[test]
fn transport_failure_falls_back_and_regressing_clock_seals() -> Result<(), String> {
    let mut p = proxy(Fake::default())?;
    p.start(10).map_err(|e| format!("{e:?}"))?;
    let first = last_send(&p);
    assert_eq!(
        p.reply(11, first, Reply::TransportFailure),
        Ok(Step::Pending)
    );
    let second = last_send(&p);
    assert_eq!(p.transport().calls[1], Call::Cancel(first));
    assert_eq!(p.tick(10), Err(Error::Sealed));
    assert_eq!(p.transport().calls.last(), Some(&Call::Cancel(second)));
    assert_eq!(p.start(12), Err(Error::Sealed));
    Ok(())
}

#[test]
fn expired_total_budget_fails_without_late_fallback() -> Result<(), String> {
    let mut p = proxy(Fake::default())?;
    p.start(0).map_err(|e| format!("{e:?}"))?;
    let first = last_send(&p);
    assert_eq!(p.tick(200), Ok(Step::Failed));
    assert_eq!(
        p.transport().calls,
        [Call::Send(primary(), first, 100), Call::Cancel(first)]
    );
    assert_eq!(
        p.reply(201, first, Reply::Answer(Answer::Negative)),
        Ok(Step::Pending)
    );
    assert_eq!(p.transport().calls.len(), 2);
    Ok(())
}

#[test]
fn failed_cancellation_withholds_even_a_valid_answer() -> Result<(), String> {
    let mut p = proxy(Fake {
        fail_cancel: true,
        ..Fake::default()
    })?;
    p.start(0).map_err(|e| format!("{e:?}"))?;
    let first = last_send(&p);
    assert_eq!(
        p.reply(1, first, Reply::Answer(Answer::Negative)),
        Err(Error::Transport("cancel"))
    );
    assert_eq!(p.start(2), Err(Error::Sealed));
    Ok(())
}
