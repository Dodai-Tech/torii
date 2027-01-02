//! Fake transport tests: no sockets; DNS datagrams are in-memory fixtures.
use std::net::Ipv4Addr;
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::dns_adoption::{self, Fallback, Request};
use torii_apps::dns_proxy_orchestrator::{Error, Orchestrator, Reply, Step, Transport};
use torii_apps::dns_proxy_policy::{Answer, Attempt};
use torii_apps::dns_reply_admission::{self, Outstanding, Question, Verdict};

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

#[test]
fn ignored_datagrams_wait_for_deadline_before_fallback_nxdomain_completes() -> Result<(), String> {
    // Fixed A IN query for www.example.com. No resolver or socket is involved.
    const QUERY: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01";

    let route = |p: &mut Orchestrator<Fake>, now, attempt, verdict: Verdict| {
        verdict
            .reply()
            .map(|reply| p.reply(now, attempt, reply))
            .transpose()
    };

    let question = Question::from_query(QUERY).expect("fixture query");
    let primary_question = Outstanding::new(question.clone(), 0x1234, primary());
    let fallback_question = Outstanding::new(question, 0x1235, fallback());

    let mut p = proxy(Fake::default())?;
    assert_eq!(p.start(0), Ok(Step::Pending));
    let first = last_send(&p);

    let mut nxdomain = QUERY.to_vec();
    nxdomain[2..4].copy_from_slice(&[0x81, 0x83]); // QR, RD, RA, NXDOMAIN
    let unrelated = dns_reply_admission::admit(&primary_question, fallback(), &nxdomain);
    assert_eq!(unrelated, Verdict::Unrelated);
    assert_eq!(route(&mut p, 1, first, unrelated), Ok(None));

    let mut truncated = QUERY.to_vec();
    truncated[2..4].copy_from_slice(&[0x83, 0x80]); // QR, TC, RD, RA
    let truncated = dns_reply_admission::admit(&primary_question, primary(), &truncated);
    assert_eq!(truncated, Verdict::Truncated);
    assert_eq!(route(&mut p, 99, first, truncated), Ok(None));
    assert_eq!(p.tick(99), Ok(Step::Pending));
    assert_eq!(p.transport().calls, [Call::Send(primary(), first, 100)]);

    // The independent clock reaches the deadline; successful cancellation
    // must precede a send to the fallback.
    assert_eq!(p.tick(100), Ok(Step::Pending));
    let second = last_send(&p);
    assert_ne!(first, second);
    assert_eq!(
        p.transport().calls,
        [
            Call::Send(primary(), first, 100),
            Call::Cancel(first),
            Call::Send(fallback(), second, 200),
        ]
    );

    nxdomain[..2].copy_from_slice(&0x1235_u16.to_be_bytes());
    let matched = dns_reply_admission::admit(&fallback_question, fallback(), &nxdomain);
    assert_eq!(
        matched,
        Verdict::Answer {
            answer: Answer::Negative,
            rcode: 3,
            answers: 0,
        }
    );
    assert_eq!(
        route(&mut p, 101, second, matched),
        Ok(Some(Step::Complete {
            attempt: second,
            answer: Answer::Negative,
        }))
    );
    assert_eq!(&p.transport().calls[3..], &[Call::Cancel(second)]);
    Ok(())
}
