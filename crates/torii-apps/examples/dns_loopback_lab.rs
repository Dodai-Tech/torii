//! Explicit, fixed DNS-policy experiment. Only ephemeral IPv4 loopback UDP sockets.
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use torii_apps::apps::{self, Architecture, InstallRequest};
use torii_apps::dns_adoption::{self, Fallback, Request};
use torii_apps::dns_proxy_policy::{Answer, Decision, Policy};

// A single fixed question; this lab deliberately does not implement a DNS parser.
const QUESTION: &[u8] = b"\x07fixture\x05torii\x04test\0\0\x01\0\x01";
const PRIMARY: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 2);
const FALLBACK: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 3);
const TIMEOUT_MS: u64 = 1_000;

fn error(message: impl std::fmt::Display) -> io::Error {
    io::Error::other(message.to_string())
}

fn policy() -> io::Result<Policy> {
    let app = apps::plan_install(
        &apps::load_catalog(None, None).map_err(error)?,
        &InstallRequest {
            app_id: "adguard-home".into(),
            host: "host-1".into(),
            architecture: Architecture::Aarch64,
            network: "home-lan".into(),
        },
    )
    .map_err(error)?;
    let plan = dns_adoption::plan(
        &app,
        Request {
            adopt: true,
            gateway: Ipv4Addr::new(192, 168, 10, 1),
            lan_prefix: 24,
            pool_start: Ipv4Addr::new(192, 168, 10, 100),
            pool_end: Ipv4Addr::new(192, 168, 10, 200),
            primary: PRIMARY,
            fallback: Fallback::Resolver(FALLBACK),
        },
    )
    .map_err(error)?;
    Policy::new(&plan, TIMEOUT_MS).map_err(|e| error(format!("policy: {e:?}")))
}

fn packet(id: u16, flags: u16) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    bytes[2..4].copy_from_slice(&flags.to_be_bytes());
    bytes[5] = 1; // QDCOUNT
    bytes.extend_from_slice(QUESTION);
    if flags == 0x8180 {
        bytes[7] = 1; // ANCOUNT: one fixed A record for the original question.
        bytes.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x0a");
    }
    bytes
}

// This exact synthetic response (including ID, question, flags and counts) is
// deliberately narrower than DNS. An actual proxy needs a real DNS validator.
fn matches_response(
    source: SocketAddr,
    expected_source: SocketAddr,
    actual: &[u8],
    id: u16,
    flags: u16,
) -> bool {
    source == expected_source && actual == packet(id, flags)
}

fn socket() -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    Ok(socket)
}

fn recv(socket: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
    let mut buf = [0; 512];
    let (len, from) = socket.recv_from(&mut buf)?;
    Ok((buf[..len].to_vec(), from))
}

fn elapsed(start: Instant) -> io::Result<u64> {
    u64::try_from(start.elapsed().as_millis()).map_err(error)
}

fn send_expected(socket: &UdpSocket, to: SocketAddr, data: &[u8]) -> io::Result<()> {
    if socket.send_to(data, to)? == data.len() {
        Ok(())
    } else {
        Err(error("short datagram"))
    }
}

fn start(policy: &mut Policy) -> io::Result<(torii_apps::dns_proxy_policy::Attempt, u64)> {
    match policy.start(0).map_err(|e| error(format!("{e:?}")))? {
        Decision::Send {
            address: PRIMARY,
            attempt,
            deadline,
        } => Ok((attempt, deadline)),
        other => Err(error(format!("expected primary, got {other:?}"))),
    }
}

fn assert_query(upstream: &UdpSocket, from: SocketAddr, id: u16) -> io::Result<()> {
    let (data, source) = recv(upstream)?;
    if source == from && data == packet(id, 0x0100) {
        Ok(())
    } else {
        Err(error("unexpected query"))
    }
}

fn fallback_case() -> io::Result<()> {
    let primary = socket()?;
    let fallback = socket()?;
    let proxy = socket()?;
    let client = socket()?;
    let attacker = socket()?;
    let mut policy = policy()?;
    let now = Instant::now();
    let (first, deadline) = start(&mut policy)?;
    let query = packet(0x1234, 0x0100);
    send_expected(&client, proxy.local_addr()?, &query)?;
    let (incoming, client_addr) = recv(&proxy)?;
    if client_addr != client.local_addr()? || incoming != query {
        return Err(error("wrong client query"));
    }
    send_expected(&proxy, primary.local_addr()?, &query)?;
    assert_query(&primary, proxy.local_addr()?, 0x1234)?;
    // Wrong source and wrong transaction/question are discarded, not reported
    // to the policy as either transport failure or a valid response.
    send_expected(&attacker, proxy.local_addr()?, &packet(0x1234, 0x8183))?;
    let (spoof, source) = recv(&proxy)?;
    if matches_response(source, primary.local_addr()?, &spoof, 0x1234, 0x8183) {
        return Err(error("accepted wrong source"));
    }
    send_expected(&primary, proxy.local_addr()?, &packet(0x9999, 0x8183))?;
    let (wrong_id, source) = recv(&proxy)?;
    if matches_response(source, primary.local_addr()?, &wrong_id, 0x1234, 0x8183) {
        return Err(error("accepted wrong transaction"));
    }
    let remaining = deadline.saturating_sub(elapsed(now)?);
    if remaining > 0 {
        std::thread::sleep(Duration::from_millis(remaining));
    }
    let decision = policy
        .tick(elapsed(now)?)
        .map_err(|e| error(format!("{e:?}")))?;
    let second = match decision {
        Decision::Send {
            address: FALLBACK,
            attempt,
            ..
        } => attempt,
        other => return Err(error(format!("expected deadline fallback: {other:?}"))),
    };
    // Same question, distinct transaction ID per attempt; a stale primary reply
    // cannot satisfy this new upstream's response correlation.
    send_expected(&proxy, fallback.local_addr()?, &packet(0x5678, 0x0100))?;
    assert_query(&fallback, proxy.local_addr()?, 0x5678)?;
    let response = packet(0x5678, 0x8180);
    send_expected(&fallback, proxy.local_addr()?, &response)?;
    let (wire, source) = recv(&proxy)?;
    if !matches_response(source, fallback.local_addr()?, &wire, 0x5678, 0x8180) {
        return Err(error("bad fallback response"));
    }
    if policy
        .outcome(elapsed(now)?, first, Some(Answer::Negative))
        .map_err(|e| error(format!("{e:?}")))?
        != Decision::None
    {
        return Err(error("stale attempt was accepted"));
    }
    if policy
        .outcome(elapsed(now)?, second, Some(Answer::Response))
        .map_err(|e| error(format!("{e:?}")))?
        != Decision::Complete(Answer::Response)
    {
        return Err(error("fallback did not complete"));
    }
    // Restore the client's original transaction ID when returning this fixed response.
    send_expected(&proxy, client_addr, &packet(0x1234, 0x8180))?;
    let (reply, source) = recv(&client)?;
    if !matches_response(source, proxy.local_addr()?, &reply, 0x1234, 0x8180) {
        return Err(error("bad client response"));
    }
    println!("dns_lab_deadline_fallback=passed");
    Ok(())
}

fn negative_case() -> io::Result<()> {
    let primary = socket()?;
    let fallback = socket()?;
    let proxy = socket()?;
    let client = socket()?;
    let mut policy = policy()?;
    let now = Instant::now();
    let (attempt, _) = start(&mut policy)?;
    let query = packet(0xabcd, 0x0100);
    send_expected(&client, proxy.local_addr()?, &query)?;
    let (wire, client_addr) = recv(&proxy)?;
    if client_addr != client.local_addr()? || wire != query {
        return Err(error("wrong client query"));
    }
    send_expected(&proxy, primary.local_addr()?, &wire)?;
    assert_query(&primary, proxy.local_addr()?, 0xabcd)?;
    send_expected(&primary, proxy.local_addr()?, &packet(0xabcd, 0x8183))?;
    let (response, source) = recv(&proxy)?;
    if !matches_response(source, primary.local_addr()?, &response, 0xabcd, 0x8183) {
        return Err(error("bad negative response"));
    }
    if policy
        .outcome(elapsed(now)?, attempt, Some(Answer::Negative))
        .map_err(|e| error(format!("{e:?}")))?
        != Decision::Complete(Answer::Negative)
    {
        return Err(error("negative did not complete"));
    }
    send_expected(&proxy, client_addr, &response)?;
    let (reply, from) = recv(&client)?;
    if !matches_response(from, proxy.local_addr()?, &reply, 0xabcd, 0x8183) {
        return Err(error("bad negative client response"));
    }
    fallback.set_read_timeout(Some(Duration::from_millis(100)))?;
    match recv(&fallback) {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) => {}
        Err(e) => return Err(e),
        Ok(_) => return Err(error("negative answer leaked to fallback")),
    }
    println!("dns_lab_negative_no_fallback=passed");
    Ok(())
}

fn main() -> io::Result<()> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--run"] {
        return Err(error("requires explicit --run; loopback sockets only"));
    }
    fallback_case()?;
    negative_case()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlation_rejects_source_id_question_truncation_and_trailing_bytes() {
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 1234));
        let other = SocketAddr::from((Ipv4Addr::LOCALHOST, 1235));
        let response = packet(42, 0x8183);
        assert!(matches_response(source, source, &response, 42, 0x8183));
        assert!(!matches_response(other, source, &response, 42, 0x8183));
        assert!(!matches_response(source, source, &response, 43, 0x8183));
        assert!(!matches_response(
            source,
            source,
            &response[..response.len() - 1],
            42,
            0x8183
        ));
        let mut wrong_question = response.clone();
        wrong_question[13] ^= 1;
        assert!(!matches_response(
            source,
            source,
            &wrong_question,
            42,
            0x8183
        ));
        let mut trailing = response;
        trailing.push(0);
        assert!(!matches_response(source, source, &trailing, 42, 0x8183));
    }
}
