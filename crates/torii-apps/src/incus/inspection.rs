//! Bounded, explicitly invoked, read-only inspection of a local Incus socket.
//!
//! This is not a [`crate::incus::backend::Transport`]. In particular, an observation
//! cannot establish quiescence, isolation, image provenance, or a revision
//! precondition for a lifecycle transition.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
use serde::Deserialize;
use serde_json::Value;

use super::backend::LocalEndpoint;

const MAX_HEADER: usize = 8192;
const MAX_BODY: usize = 262_144;
const DEADLINE: Duration = Duration::from_secs(3);

/// Result of evaluating effective isolation. No configuration is yet supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveAssessment {
    /// A complete isolation and quiescence assessment has not been implemented.
    Unsupported,
}

/// An informational observation, never evidence that lifecycle actions are safe.
#[derive(Debug)]
pub struct Inspection {
    /// Effective isolation cannot currently be established.
    pub assessment: EffectiveAssessment,
    /// Reported instance name.
    pub name: String,
    /// Reported runtime state; daemon-specific strings are not interpreted.
    pub status: String,
    /// Reported effective configuration; unrecognized keys are preserved.
    pub expanded_config: Value,
    /// Reported effective devices; unrecognized keys are preserved.
    pub expanded_devices: Value,
}

/// Inspect one existing instance through a trusted local Unix endpoint.
///
/// Both the socket's owner and the connected peer's kernel-reported UID must
/// equal `expected_uid`. The endpoint and every ancestor must reside in a
/// caller-trusted, non-replaceable directory. UID and API identity checks do
/// not authenticate a particular daemon executable, and a malicious process
/// running as that UID can impersonate it. Do not use this API for lifecycle
/// authorization or with an untrusted daemon. No connection is made until this
/// function is called, and it sends only the two fixed GET requests.
///
/// # Errors
/// Fails closed for untrusted endpoints, peer credentials, unsupported daemon
/// identity, malformed or oversized responses, unknown instance type, and I/O.
/// The result is informational only: effective isolation remains unsupported.
pub fn inspect(endpoint: &LocalEndpoint, expected_uid: u32, name: &str) -> io::Result<Inspection> {
    if !valid_instance_name(name) {
        return Err(invalid("invalid instance name"));
    }
    let deadline = Instant::now() + DEADLINE;
    let api: Envelope<Api> = request(endpoint, expected_uid, "/1.0", deadline)?;
    verify_api(&api.metadata)?;
    let item: Envelope<Instance> = request(
        endpoint,
        expected_uid,
        &format!("/1.0/instances/{name}"),
        deadline,
    )?;
    if item.metadata.name != name
        || item.metadata.instance_type != "container"
        || !item.metadata.expanded_config.is_object()
        || !item.metadata.expanded_devices.is_object()
    {
        return Err(invalid("unsupported instance or incomplete effective data"));
    }
    Ok(Inspection {
        assessment: EffectiveAssessment::Unsupported,
        name: item.metadata.name,
        status: item.metadata.status,
        expanded_config: item.metadata.expanded_config,
        expanded_devices: item.metadata.expanded_devices,
    })
}

fn valid_instance_name(name: &str) -> bool {
    !(name.is_empty()
        || name.len() > 63
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric))
}

/// The reported state of one specific Incus operation, at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    /// A recognized nonterminal Incus operation status.
    InProgress,
    /// The operation reported success; this is not app health or quiescence.
    Succeeded,
    /// The operation reported failure.
    Failed,
    /// The operation reported cancellation.
    Cancelled,
    /// A status outside the explicitly recognized v6.0.0 operation statuses.
    Unknown,
}

/// Requirements which this point-in-time observation cannot satisfy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleBlocker {
    /// The observation cannot fence concurrent or previously submitted operations.
    QuiescenceNotEstablished,
    /// The state-change endpoint has no verified atomic revision precondition.
    AtomicStatePreconditionNotEstablished,
    /// This read does not assess the effective isolation of the target instance.
    EffectiveIsolationNotEstablished,
}

/// Informational operation result; it can never authorize a lifecycle transition.
#[derive(Debug, PartialEq, Eq)]
pub struct OperationObservation {
    /// Reported operation status, not proof of a stable instance state.
    pub state: OperationState,
    /// Unconditionally unresolved requirements for lifecycle operations.
    pub blockers: [LifecycleBlocker; 3],
}

/// Inspect a known operation UUID using two fixed GET requests over a trusted socket.
///
/// Only canonical lowercase UUIDs and a literal unqualified instance resource path
/// are accepted; the resource path does not establish project identity. A matching
/// reported resource does not authenticate the daemon, establish project or
/// cluster-wide quiescence, or authorize a write. The operation
/// may disappear, be stale, have unknown status, or race with another actor.
/// Endpoint and ancestor trust requirements are identical to [`inspect`].
///
/// # Errors
/// Returns an error for invalid identifiers, transport or response failures,
/// unsupported server identity, or a missing/mismatched instance resource.
pub fn inspect_operation(
    endpoint: &LocalEndpoint,
    expected_uid: u32,
    instance: &str,
    id: &str,
) -> io::Result<OperationObservation> {
    if !valid_instance_name(instance) || !valid_operation_id(id) {
        return Err(invalid("invalid instance name or operation ID"));
    }
    let deadline = Instant::now() + DEADLINE;
    let api: Envelope<Api> = request(endpoint, expected_uid, "/1.0", deadline)?;
    verify_api(&api.metadata)?;
    let operation: Envelope<Operation> = request(
        endpoint,
        expected_uid,
        &format!("/1.0/operations/{id}"),
        deadline,
    )?;
    let expected_resource = format!("/1.0/instances/{instance}");
    if operation.metadata.id != id
        || !operation
            .metadata
            .resources
            .instances
            .iter()
            .any(|r| r == &expected_resource)
    {
        return Err(invalid("operation identity or instance resource mismatch"));
    }
    let state = match operation.metadata.status_code {
        100 | 103..=105 => OperationState::InProgress,
        200 => OperationState::Succeeded,
        400 => OperationState::Failed,
        401 => OperationState::Cancelled,
        _ => OperationState::Unknown,
    };
    Ok(OperationObservation {
        state,
        blockers: [
            LifecycleBlocker::QuiescenceNotEstablished,
            LifecycleBlocker::AtomicStatePreconditionNotEstablished,
            LifecycleBlocker::EffectiveIsolationNotEstablished,
        ],
    })
}

fn valid_operation_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

fn verify_api(api: &Api) -> io::Result<()> {
    if api.api_version != "1.0" || api.auth != "trusted" || api.environment.server != "incus" {
        return Err(invalid("unsupported Incus server identity"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Operation {
    id: String,
    status_code: u16,
    resources: OperationResources,
}

#[derive(Deserialize)]
struct OperationResources {
    instances: Vec<String>,
}

#[derive(Deserialize)]
struct Envelope<T> {
    #[serde(rename = "type")]
    kind: String,
    status_code: u16,
    metadata: T,
}
#[derive(Deserialize)]
struct Api {
    api_version: String,
    auth: String,
    environment: Environment,
}
#[derive(Deserialize)]
struct Environment {
    server: String,
}
#[derive(Deserialize)]
struct Instance {
    name: String,
    #[serde(rename = "type")]
    instance_type: String,
    status: String,
    expanded_config: Value,
    expanded_devices: Value,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "inspection deadline exceeded"))
}

fn open(endpoint: &LocalEndpoint, expected_uid: u32) -> io::Result<UnixStream> {
    let before = std::fs::symlink_metadata(endpoint.path())?;
    if !before.file_type().is_socket() || before.uid() != expected_uid || before.mode() & 0o002 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted socket",
        ));
    }
    #[cfg(target_os = "linux")]
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )
    .map_err(io::Error::other)?;
    #[cfg(target_os = "macos")]
    let fd = {
        use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
        let fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::empty(),
            None,
        )
        .map_err(io::Error::other)?;
        fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(io::Error::other)?;
        fcntl(&fd, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(io::Error::other)?;
        fd
    };
    let address = UnixAddr::new(endpoint.path()).map_err(io::Error::other)?;
    // Fail closed rather than wait if the local listen backlog is full.
    connect(fd.as_raw_fd(), &address).map_err(|e| io::Error::other(format!("connect: {e}")))?;
    let stream = UnixStream::from(fd);
    #[cfg(target_os = "linux")]
    let uid = nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials)
        .map_err(io::Error::other)?
        .uid();
    #[cfg(target_os = "macos")]
    let uid = nix::unistd::getpeereid(&stream)
        .map_err(|e| io::Error::other(format!("peer credentials: {e}")))?
        .0
        .as_raw();
    let after = std::fs::symlink_metadata(endpoint.path())?;
    if uid != expected_uid
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.file_type().is_socket()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket peer identity mismatch",
        ));
    }
    stream
        .set_nonblocking(false)
        .map_err(|e| io::Error::other(format!("blocking mode: {e}")))?;
    Ok(stream)
}

// Check the absolute deadline for each read. The socket idle timeout is set
// once before reading, so the final blocked call is bounded to 500 ms.
fn read_exact_deadline(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        remaining(deadline)?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP response",
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

// Deliberately narrow HTTP/1.1 chunked profile: no extensions or trailers.
// A separate framing budget prevents many tiny chunks from bypassing the body
// limit and consuming unbounded time or memory.
fn read_chunked(stream: &mut UnixStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut framing = 0usize;
    loop {
        let mut size = 0usize;
        let mut digits = 0usize;
        loop {
            framing = framing
                .checked_add(1)
                .ok_or_else(|| invalid("chunk framing exceeds limit"))?;
            if framing > MAX_HEADER {
                return Err(invalid("chunk framing exceeds limit"));
            }
            let mut byte = [0];
            read_exact_deadline(stream, &mut byte, deadline)?;
            if byte[0] == b'\r' {
                break;
            }
            let digit = char::from(byte[0])
                .to_digit(16)
                .ok_or_else(|| invalid("invalid chunk size"))?;
            digits += 1;
            if digits > 16 {
                return Err(invalid("invalid chunk size"));
            }
            size = size
                .checked_mul(16)
                .and_then(|n| n.checked_add(digit as usize))
                .ok_or_else(|| invalid("chunk size overflow"))?;
        }
        if digits == 0 {
            return Err(invalid("empty chunk size"));
        }
        framing = framing
            .checked_add(1)
            .ok_or_else(|| invalid("chunk framing exceeds limit"))?;
        if framing > MAX_HEADER {
            return Err(invalid("chunk framing exceeds limit"));
        }
        let mut lf = [0];
        read_exact_deadline(stream, &mut lf, deadline)?;
        if lf != *b"\n" {
            return Err(invalid("invalid chunk size terminator"));
        }
        let new_len = body
            .len()
            .checked_add(size)
            .filter(|n| *n <= MAX_BODY)
            .ok_or_else(|| invalid("body exceeds limit"))?;
        body.resize(new_len, 0);
        read_exact_deadline(stream, &mut body[new_len - size..], deadline)?;
        framing = framing
            .checked_add(2)
            .ok_or_else(|| invalid("chunk framing exceeds limit"))?;
        if framing > MAX_HEADER {
            return Err(invalid("chunk framing exceeds limit"));
        }
        let mut terminator = [0; 2];
        read_exact_deadline(stream, &mut terminator, deadline)?;
        if terminator != *b"\r\n" {
            return Err(invalid("invalid chunk terminator or unsupported trailers"));
        }
        if size == 0 {
            return Ok(body);
        }
    }
}

fn request<T: for<'de> Deserialize<'de>>(
    endpoint: &LocalEndpoint,
    expected_uid: u32,
    path: &str,
    deadline: Instant,
) -> io::Result<Envelope<T>> {
    remaining(deadline)?;
    let mut stream = open(endpoint, expected_uid)?;
    stream
        .set_write_timeout(Some(remaining(deadline)?.min(Duration::from_millis(500))))
        .map_err(|e| io::Error::other(format!("write timeout: {e}")))?;
    stream.set_read_timeout(Some(remaining(deadline)?.min(Duration::from_millis(500))))?;
    stream.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )?;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() == MAX_HEADER {
            return Err(invalid("HTTP header exceeds limit"));
        }
        remaining(deadline)?;
        let mut byte = [0];
        read_exact_deadline(&mut stream, &mut byte, deadline)?;
        header.push(byte[0]);
    }
    let text = std::str::from_utf8(&header).map_err(io::Error::other)?;
    let mut lines = text.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200 OK") {
        return Err(invalid("unsupported HTTP status"));
    }
    let mut length = None;
    let mut chunked = false;
    for line in lines.filter(|line| !line.is_empty()) {
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("malformed HTTP header"))?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(invalid("malformed HTTP header"));
        }
        if key.eq_ignore_ascii_case("content-encoding") {
            return Err(invalid("content encoding unsupported"));
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(invalid("transfer encoding unsupported or duplicated"));
            }
            chunked = true;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(invalid("duplicate content length"));
            }
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid("invalid content length"));
            }
            let value = value.parse::<usize>().map_err(io::Error::other)?;
            if value > MAX_BODY {
                return Err(invalid("body exceeds limit"));
            }
            length = Some(value);
        }
    }
    if chunked && length.is_some() {
        return Err(invalid("ambiguous HTTP framing"));
    }
    let body = if chunked {
        read_chunked(&mut stream, deadline)?
    } else {
        let mut body = vec![0; length.ok_or_else(|| invalid("missing HTTP framing"))?];
        read_exact_deadline(&mut stream, &mut body, deadline)?;
        body
    };
    let response: Envelope<T> = serde_json::from_slice(&body).map_err(io::Error::other)?;
    if response.kind != "sync" || response.status_code != 200 {
        return Err(invalid("unsupported Incus response"));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::net::UnixListener,
        sync::atomic::{AtomicU64, Ordering},
        thread,
    };

    const API: &str = r#"{"type":"sync","status_code":200,"metadata":{"api_version":"1.0","auth":"trusted","environment":{"server":"incus"}}}"#;
    const INSTANCE: &str = r#"{"type":"sync","status_code":200,"metadata":{"name":"app-1","type":"container","status":"Running","expanded_config":{"security.privileged":"false"},"expanded_devices":{"root":{"type":"disk"}}}}"#;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn fixture(
        responses: Vec<String>,
    ) -> (
        LocalEndpoint,
        u32,
        std::path::PathBuf,
        thread::JoinHandle<Vec<String>>,
    ) {
        let dir = std::path::Path::new("/tmp").join(format!(
            "tii-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("incus.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let uid = std::fs::symlink_metadata(&path).unwrap().uid();
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut client = loop {
                    match listener.accept() {
                        Ok((client, _)) => break client,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(error) => panic!("fixture accept failed: {error}"),
                    }
                };
                client.set_nonblocking(false).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    client.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                requests.push(String::from_utf8(request).unwrap());
                let _ = client.write_all(response.as_bytes());
            }
            requests
        });
        (LocalEndpoint::new(path).unwrap(), uid, dir, handle)
    }
    fn reply(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }
    #[test]
    fn fake_daemon_serves_only_fixed_gets_and_does_not_assert_isolation() {
        let (endpoint, uid, dir, server) = fixture(vec![reply(API), reply(INSTANCE)]);
        let observed = inspect(&endpoint, uid, "app-1").unwrap();
        assert_eq!(observed.assessment, EffectiveAssessment::Unsupported);
        assert_eq!(observed.name, "app-1");
        assert_eq!(observed.status, "Running");
        assert_eq!(observed.expanded_config["security.privileged"], "false");
        let requests = server.join().unwrap();
        assert_eq!(
            requests,
            [
                "GET /1.0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                "GET /1.0/instances/app-1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn known_operation_observation_is_read_only_and_always_blocked() {
        let id = "6916c8a6-9b7d-4abd-90b3-aedfec7ec7da";
        for (code, expected) in [
            (103, OperationState::InProgress),
            (200, OperationState::Succeeded),
            (400, OperationState::Failed),
            (401, OperationState::Cancelled),
            (299, OperationState::Unknown),
        ] {
            let response = format!(
                r#"{{"type":"sync","status_code":200,"metadata":{{"id":"{id}","status_code":{code},"resources":{{"instances":["/1.0/instances/app-1"]}},"metadata":{{"secret":"ignored"}}}}}}"#
            );
            let (endpoint, uid, dir, server) = fixture(vec![reply(API), reply(&response)]);
            let observed = inspect_operation(&endpoint, uid, "app-1", id).unwrap();
            assert_eq!(observed.state, expected);
            assert_eq!(
                observed.blockers,
                [
                    LifecycleBlocker::QuiescenceNotEstablished,
                    LifecycleBlocker::AtomicStatePreconditionNotEstablished,
                    LifecycleBlocker::EffectiveIsolationNotEstablished
                ]
            );
            let requests = server.join().unwrap();
            assert_eq!(
                requests,
                [
                    "GET /1.0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    &format!(
                        "GET /1.0/operations/{id} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                    )
                ]
            );
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn operation_rejects_mismatched_target_id_and_incomplete_data() {
        let id = "6916c8a6-9b7d-4abd-90b3-aedfec7ec7da";
        for metadata in [
            format!(r#"{{"id":"{id}","status_code":200,"resources":{{"instances":["/1.0/instances/other"]}}}}"#),
            r#"{"id":"other","status_code":200,"resources":{"instances":["/1.0/instances/app-1"]}}"#.to_owned(),
            format!(r#"{{"id":"{id}","status_code":200,"resources":{{}}}}"#),
            format!(r#"{{"id":"{id}","resources":{{"instances":["/1.0/instances/app-1"]}}}}"#),
        ] {
            let response = format!(r#"{{"type":"sync","status_code":200,"metadata":{metadata}}}"#);
            let (endpoint, uid, dir, server) = fixture(vec![reply(API), reply(&response)]);
            assert!(inspect_operation(&endpoint, uid, "app-1", id).is_err());
            assert_eq!(server.join().unwrap().len(), 2);
            std::fs::remove_dir_all(dir).unwrap();
        }
        let nonexistent = LocalEndpoint::new("/torii-nonexistent/incus.sock").unwrap();
        for (instance, operation) in [
            ("app-1", "../../anything"),
            ("app-1", "6916C8A6-9b7d-4abd-90b3-aedfec7ec7da"),
            ("../other", id),
        ] {
            assert_eq!(
                inspect_operation(&nonexistent, 0, instance, operation)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    fn chunked(body: &str) -> String {
        let split = body.len() / 2;
        let (first, second) = body.split_at(split);
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: ChUnKeD\r\n\r\n{:X}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\n\r\n",
            first.len(),
            second.len()
        )
    }

    #[test]
    fn chunked_fake_incus_responses_regression() {
        let (endpoint, uid, dir, server) = fixture(vec![chunked(API), chunked(INSTANCE)]);
        let observed = inspect(&endpoint, uid, "app-1").unwrap();
        assert_eq!(observed.assessment, EffectiveAssessment::Unsupported);
        assert_eq!(observed.status, "Running");
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("GET /1.0 HTTP/1.1\r\n"));
        assert!(requests[1].starts_with("GET /1.0/instances/app-1 HTTP/1.1\r\n"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_ambiguous_malformed_truncated_and_oversize_chunked() {
        let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let cases = [
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_owned(),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_owned(),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n".to_owned(),
            format!("{header}z\r\n"),
            format!("{header}1;foo=bar\r\na\r\n0\r\n\r\n"),
            format!("{header}\r\n"),
            format!("{header}1\r\naX\n0\r\n\r\n"),
            format!("{header}0\r\nFoo: bar\r\n\r\n"),
            format!("{header}2\r\na"),
            format!("{header}1\r\na\r\n0\r\n"),
            format!("{header}40001\r\n"),
            format!("{header}fffffffffffffffff\r\n"),
            format!("{header}{}0\r\n\r\n", "1\r\na\r\n".repeat(MAX_HEADER)),
        ];
        for response in cases {
            let (endpoint, uid, dir, server) = fixture(vec![response]);
            assert!(inspect(&endpoint, uid, "app-1").is_err());
            assert_eq!(server.join().unwrap().len(), 1);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
    #[test]
    fn rejects_bad_http_and_wrong_daemon_identity() {
        let bad = [
            "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n".to_string(),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"
                .to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 262145\r\n\r\n".to_string(),
            reply(&API.replace("incus", "other")),
        ];
        for response in bad {
            let (endpoint, uid, dir, server) = fixture(vec![response]);
            assert!(inspect(&endpoint, uid, "app-1").is_err());
            assert_eq!(server.join().unwrap().len(), 1);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
    #[test]
    fn rejects_mismatched_names_and_incomplete_effective_properties() {
        for body in [
            INSTANCE.replace("app-1", "other"),
            INSTANCE.replace("expanded_devices", "devices"),
            INSTANCE.replace("container", "virtual-machine"),
        ] {
            let (endpoint, uid, dir, server) = fixture(vec![reply(API), reply(&body)]);
            assert!(inspect(&endpoint, uid, "app-1").is_err());
            assert_eq!(server.join().unwrap().len(), 2);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
    #[test]
    fn slow_daemon_is_bounded_and_world_writable_socket_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::path::Path::new("/tmp").join(format!("tii-slow-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        let uid = std::fs::symlink_metadata(&path).unwrap().uid();
        let endpoint = LocalEndpoint::new(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            inspect(&endpoint, uid, "app-1").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            inspect(&endpoint, uid.wrapping_add(1), "app-1")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let thread = thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut input = [0; 128];
            let _ = client.read(&mut input).unwrap();
            thread::sleep(Duration::from_millis(800));
        });
        let start = Instant::now();
        assert!(inspect(&endpoint, uid, "app-1").is_err());
        assert!(start.elapsed() < Duration::from_secs(3));
        thread.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_unsafe_path_and_invalid_name_before_connect() {
        let dir = std::env::temp_dir().join(format!(
            "torii-inspection-not-socket-{}",
            std::process::id()
        ));
        std::fs::write(&dir, "not a socket").unwrap();
        let endpoint = LocalEndpoint::new(&dir).unwrap();
        let uid = std::fs::symlink_metadata(&dir).unwrap().uid();
        assert!(inspect(&endpoint, uid, "app-1").is_err());
        assert!(inspect(&endpoint, uid, "../bad").is_err());
        std::fs::remove_file(dir).unwrap();
    }
}
