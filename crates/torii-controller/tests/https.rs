//! Localhost-only mutual TLS endpoint integration tests.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use prost::Message;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use torii_controller::StatusEndpoint;
use torii_protocol::v1::GatewayStatus;

struct Authority {
    cert: Certificate,
    issuer: Issuer<'static, KeyPair>,
}

fn authority() -> Authority {
    let mut params = CertificateParams::new(Vec::new()).expect("CA parameters");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key = KeyPair::generate().expect("CA key");
    let cert = params.self_signed(&key).expect("CA cert");
    Authority {
        cert,
        issuer: Issuer::new(params, key),
    }
}

fn leaf(
    ca: &Authority,
    usage: ExtendedKeyUsagePurpose,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf parameters");
    params.extended_key_usages = vec![usage];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let key = KeyPair::generate().expect("leaf key");
    let cert = params.signed_by(&key, &ca.issuer).expect("signed leaf");
    (
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
}

fn pair(client_ca_matches: bool, use_cert: bool) -> (StatusEndpoint, ClientConfig) {
    let ca = authority();
    let other = authority();
    let (server_cert, server_key) = leaf(&ca, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf(
        if client_ca_matches { &ca } else { &other },
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let status = GatewayStatus {
        gateway_id: "gateway-test".into(),
        observed_at_unix_ms: Some(42),
        ..Default::default()
    };
    let endpoint = StatusEndpoint::new(
        vec![server_cert],
        server_key,
        vec![ca.cert.der().clone()],
        &status,
    )
    .expect("endpoint");
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert.der().clone()).expect("root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots);
    let config = if use_cert {
        builder
            .with_client_auth_cert(vec![client_cert], client_key)
            .expect("client auth")
    } else {
        builder.with_no_client_auth()
    };
    (endpoint, config)
}

fn exchange(
    endpoint: StatusEndpoint,
    config: ClientConfig,
    request: &[u8],
) -> (io::Result<()>, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let address = listener.local_addr().expect("local address");
    let server =
        thread::spawn(move || endpoint.serve_connection(listener.accept().expect("accept").0));
    let socket = TcpStream::connect(address).expect("loopback client");
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("timeout");
    let client = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("localhost").expect("server name"),
    )
    .expect("TLS client");
    let mut tls = StreamOwned::new(client, socket);
    let mut response = Vec::new();
    if tls.write_all(request).is_ok() {
        let _ = tls.read_to_end(&mut response);
    }
    (server.join().expect("server thread"), response)
}

#[test]
fn authenticated_client_gets_protobuf_snapshot() {
    let (endpoint, client) = pair(true, true);
    let (result, response) = exchange(
        endpoint,
        client,
        b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    result.expect("response");
    let boundary = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("headers")
        + 4;
    let headers = std::str::from_utf8(&response[..boundary]).expect("HTTP headers");
    assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(headers.contains("Content-Type: application/protobuf\r\n"));
    let status = GatewayStatus::decode(&response[boundary..]).expect("protobuf");
    assert_eq!(status.gateway_id, "gateway-test");
    assert_eq!(status.observed_at_unix_ms, Some(42));
}

#[test]
fn anonymous_and_untrusted_clients_cannot_read() {
    for (trusted, present) in [(true, false), (false, true)] {
        let (endpoint, client) = pair(trusted, present);
        let (result, response) = exchange(
            endpoint,
            client,
            b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(result.is_err());
        assert!(!response.starts_with(b"HTTP/1.1 200"));
    }
}

#[test]
fn only_the_exact_get_route_is_readable() {
    for (request, expected) in [
        (
            b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
            "404",
        ),
        (
            b"POST /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
            "405",
        ),
    ] {
        let (endpoint, client) = pair(true, true);
        let (result, response) = exchange(endpoint, client, request);
        result.expect("response");
        assert!(response.starts_with(format!("HTTP/1.1 {expected}").as_bytes()));
        assert!(!response.windows(12).any(|w| w == b"gateway-test"));
    }
}

#[test]
fn malformed_and_body_framed_requests_fail_closed() {
    for request in [
        b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
            .as_slice(),
        b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\nx".as_slice(),
    ] {
        let (endpoint, client) = pair(true, true);
        let (result, response) = exchange(endpoint, client, request);
        assert!(result.is_err());
        assert!(!response.starts_with(b"HTTP/1.1 200"));
    }
}

#[test]
fn oversized_request_and_snapshot_are_rejected() {
    let (endpoint, client) = pair(true, true);
    let request = format!("GET /v1/status HTTP/1.1\r\nX-Big: {}", "a".repeat(9000));
    let (result, response) = exchange(endpoint, client, request.as_bytes());
    assert!(result.is_err());
    assert!(response.is_empty());
    let ca = authority();
    let (cert, key) = leaf(&ca, ExtendedKeyUsagePurpose::ServerAuth);
    let status = GatewayStatus {
        gateway_id: "x".repeat(65_536),
        ..Default::default()
    };
    assert!(StatusEndpoint::new(vec![cert], key, vec![ca.cert.der().clone()], &status).is_err());
}

#[test]
fn stalled_tls_handshake_is_bounded() {
    let (endpoint, _) = pair(true, true);
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let address = listener.local_addr().expect("address");
    let server =
        thread::spawn(move || endpoint.serve_connection(listener.accept().expect("accept").0));
    let _socket = TcpStream::connect(address).expect("client");
    let start = Instant::now();
    assert!(server.join().expect("server").is_err());
    assert!(start.elapsed() < Duration::from_secs(8));
}

#[test]
fn invalid_trust_and_bad_host_fail_closed() {
    let ca = authority();
    let (cert, key) = leaf(&ca, ExtendedKeyUsagePurpose::ServerAuth);
    assert!(StatusEndpoint::new(vec![cert], key, Vec::new(), &GatewayStatus::default()).is_err());
    for request in [
        b"GET /v1/status HTTP/1.1\r\n\r\n".as_slice(),
        b"GET /v1/status HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n".as_slice(),
        b"GET /v1/status HTTP/1.1\r\nHost: \r\n\r\n".as_slice(),
    ] {
        let (endpoint, client) = pair(true, true);
        let (result, response) = exchange(endpoint, client, request);
        assert!(result.is_err());
        assert!(response.is_empty());
    }
}

#[test]
fn incomplete_authenticated_request_has_absolute_deadline() {
    let (endpoint, config) = pair(true, true);
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let address = listener.local_addr().expect("address");
    let server =
        thread::spawn(move || endpoint.serve_connection(listener.accept().expect("accept").0));
    let socket = TcpStream::connect(address).expect("client");
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("timeout");
    let tls = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("localhost").expect("name"),
    )
    .expect("TLS");
    let mut client = StreamOwned::new(tls, socket);
    client
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost: local")
        .expect("partial request");
    let start = Instant::now();
    // Sending more bytes before the deadline must not reset the total budget.
    thread::sleep(Duration::from_secs(3));
    client.write_all(b"host\r\n").expect("more headers");
    assert!(server.join().expect("server").is_err());
    assert!(start.elapsed() < Duration::from_secs(7));
}

#[test]
fn loopback_service_serves_and_shuts_down() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use torii_controller::service::StatusService;

    let (endpoint, client) = pair(true, true);
    let service =
        StatusService::bind("127.0.0.1:0".parse().expect("address"), 2, endpoint).expect("bind");
    let address = service.local_addr().expect("address");
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&shutdown);
    let worker = thread::spawn(move || service.run(&signal));
    let socket = TcpStream::connect(address).expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("timeout");
    let tls = ClientConnection::new(
        Arc::new(client),
        ServerName::try_from("localhost").expect("name"),
    )
    .expect("TLS");
    let mut tls = StreamOwned::new(tls, socket);
    tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .expect("request");
    let mut response = Vec::new();
    tls.read_to_end(&mut response).expect("response");
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    shutdown.store(true, Ordering::Release);
    worker.join().expect("worker").expect("service");
    assert!(TcpStream::connect(address).is_err());
}

#[test]
fn service_rejects_non_loopback_and_bad_worker_limit() {
    use torii_controller::service::StatusService;
    for (address, count) in [("0.0.0.0:0", 1), ("127.0.0.1:0", 0), ("127.0.0.1:0", 33)] {
        let (endpoint, _) = pair(true, true);
        assert_eq!(
            StatusService::bind(address.parse().expect("address"), count, endpoint)
                .expect_err("rejected")
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn service_drops_excess_and_drains_existing_connection() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use torii_controller::service::StatusService;
    let (endpoint, client) = pair(true, true);
    let service =
        StatusService::bind("127.0.0.1:0".parse().expect("address"), 1, endpoint).expect("bind");
    let address = service.local_addr().expect("address");
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&shutdown);
    let worker = thread::spawn(move || service.run(&signal));
    let mut socket = TcpStream::connect(address).expect("first client");
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("timeout");
    let mut conn = ClientConnection::new(
        Arc::new(client),
        ServerName::try_from("localhost").expect("name"),
    )
    .expect("TLS");
    while conn.is_handshaking() {
        conn.complete_io(&mut socket).expect("handshake");
    }
    let mut excess = TcpStream::connect(address).expect("excess client");
    excess
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let mut byte = [0];
    let outcome = excess.read(&mut byte);
    assert!(
        matches!(outcome, Ok(0))
            || outcome.is_err_and(|e| e.kind() == io::ErrorKind::ConnectionReset)
    );
    let start = Instant::now();
    shutdown.store(true, Ordering::Release);
    worker.join().expect("worker").expect("service");
    assert!(start.elapsed() < Duration::from_secs(8));
    assert!(TcpStream::connect(address).is_err());
}

#[test]
fn configured_binary_runs_localhost_mtls_and_stops_on_stdin() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};
    let ca = authority();
    let (cert, key) = leaf(&ca, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf(&ca, ExtendedKeyUsagePurpose::ClientAuth);
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert.der().clone()).expect("root");
    let client = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_client_auth_cert(vec![client_cert], client_key)
    .expect("client auth");
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("torii-status-{}-{id}", std::process::id()));
    std::fs::create_dir(&directory).expect("tempdir");
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    std::fs::write(directory.join("cert.der"), cert.as_ref()).expect("cert");
    std::fs::write(directory.join("key.der"), key.secret_der()).expect("key");
    std::fs::write(directory.join("ca.der"), ca.cert.der().as_ref()).expect("ca");
    let status = GatewayStatus {
        gateway_id: "binary-test".into(),
        ..Default::default()
    };
    std::fs::write(directory.join("snapshot.pb"), status.encode_to_vec()).expect("status");
    let path = |name| directory.join(name).display().to_string();
    let config = format!(
        "listen = '127.0.0.1:0'\nmax_workers = 2\nserver_cert_der = '{}'\nserver_key_pkcs8_der = '{}'\nclient_ca_der = ['{}']\nsnapshot_protobuf = '{}'\n",
        path("cert.der"),
        path("key.der"),
        path("ca.der"),
        path("snapshot.pb")
    );
    let config_path = directory.join("config.toml");
    std::fs::write(&config_path, config).expect("config");
    let mut child = Command::new(env!("CARGO_BIN_EXE_torii-status"))
        .arg(config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("listen line");
    let address = line.split_whitespace().nth(2).expect("listen address");
    let socket = TcpStream::connect(address).expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("timeout");
    let connection = ClientConnection::new(
        Arc::new(client),
        ServerName::try_from("localhost").expect("name"),
    )
    .expect("TLS");
    let mut tls = StreamOwned::new(connection, socket);
    tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .expect("request");
    let mut response = Vec::new();
    tls.read_to_end(&mut response).expect("response");
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"\n")
        .expect("stop");
    assert!(child.wait().expect("wait").success());
}

#[test]
fn file_snapshot_refresh_is_per_request_and_never_serves_stale_content() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use torii_controller::{service::StatusService, snapshot::FileSnapshot};

    let dir = std::env::temp_dir().join(format!("torii-status-refresh-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("isolated directory");
    let path = dir.join("status.pb");
    let replacement = dir.join("replacement.pb");
    let (endpoint, client) = pair(true, true);
    let source = FileSnapshot::new(path.clone(), Duration::from_secs(60)).expect("file source");
    let service = StatusService::bind(
        "127.0.0.1:0".parse().expect("address"),
        2,
        endpoint.with_file_snapshot(source),
    )
    .expect("bind");
    let addr = service.local_addr().expect("local address");
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown);
    let server = thread::spawn(move || service.run(&flag));
    let fetch = || {
        let socket = TcpStream::connect(addr).expect("connect");
        socket
            .set_read_timeout(Some(Duration::from_secs(8)))
            .expect("timeout");
        let conn = ClientConnection::new(
            Arc::new(client.clone()),
            ServerName::try_from("localhost").expect("name"),
        )
        .expect("client");
        let mut tls = StreamOwned::new(conn, socket);
        tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("request");
        let mut bytes = Vec::new();
        tls.read_to_end(&mut bytes).expect("response");
        bytes
    };
    assert!(fetch().starts_with(b"HTTP/1.1 503"));
    let observed = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("timestamp");
    for id in ["first", "second"] {
        let status = GatewayStatus {
            gateway_id: id.into(),
            observed_at_unix_ms: Some(observed),
            ..Default::default()
        };
        std::fs::write(&replacement, status.encode_to_vec()).expect("write");
        std::fs::rename(&replacement, &path).expect("atomic replacement");
        let response = fetch();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let end = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header end")
            + 4;
        let headers = std::str::from_utf8(&response[..end]).expect("headers");
        let length: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .expect("length")
            .parse()
            .expect("integer");
        assert_eq!(response.len() - end, length);
        assert_eq!(
            GatewayStatus::decode(&response[end..])
                .expect("protobuf")
                .gateway_id,
            id
        );
    }
    std::fs::write(&replacement, [0xff]).expect("write invalid");
    std::fs::rename(&replacement, &path).expect("replace invalid");
    let response = fetch();
    assert!(response.starts_with(b"HTTP/1.1 503"));
    assert!(!response.windows(6).any(|w| w == b"second"));
    shutdown.store(true, Ordering::Release);
    server.join().expect("thread").expect("shutdown");
    std::fs::remove_dir_all(dir).expect("cleanup");
}

// Bound each real publisher invocation; never leave it behind on timeout.
#[cfg(target_os = "linux")]
fn run_publisher(
    binary: &std::ffi::OsStr,
    config: &std::path::Path,
    snapshot: &std::path::Path,
) -> std::process::ExitStatus {
    let mut child = std::process::Command::new(binary)
        .args([std::ffi::OsStr::new("status-publish"), config.as_os_str()])
        .arg("sysfs-e2e")
        .arg(snapshot)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn publisher");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("wait for publisher") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("publisher timed out");
        }
        thread::sleep(Duration::from_millis(25));
    }
}

/// Real publisher + foreground server test, run explicitly by the Linux workflow.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Linux sysfs and TORII_STATUS_PUBLISH_BIN"]
#[expect(
    clippy::too_many_lines,
    reason = "Keep setup, refresh assertions, and child teardown in one end-to-end sequence"
)]
fn linux_publisher_to_foreground_refresh_end_to_end() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Cleanup {
        dir: std::path::PathBuf,
        child: Option<Child>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(child) = &mut self.child {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("torii-status-e2e-{}-{id}", std::process::id()));
    std::fs::create_dir(&dir).expect("private directory");
    let mut cleanup = Cleanup {
        dir: dir.clone(),
        child: None,
    };
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
    let ca = authority();
    let (cert, key) = leaf(&ca, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf(&ca, ExtendedKeyUsagePurpose::ClientAuth);
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert.der().clone()).expect("root");
    let client = Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![client_cert], client_key)
        .expect("client auth"),
    );
    std::fs::write(dir.join("cert.der"), cert.as_ref()).expect("cert");
    std::fs::write(dir.join("key.der"), key.secret_der()).expect("key");
    std::fs::write(dir.join("ca.der"), ca.cert.der().as_ref()).expect("ca");
    let snapshot = dir.join("snapshot.pb");
    let publisher = std::env::var_os("TORII_STATUS_PUBLISH_BIN").expect("publisher binary path");
    let config_file =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/gateway.toml");
    let publish = || {
        assert!(run_publisher(&publisher, &config_file, &snapshot).success());
    };
    publish();
    let published = std::fs::read(&snapshot).expect("snapshot");
    let decoded = GatewayStatus::decode(published.as_slice()).expect("protobuf");
    assert_eq!(decoded.gateway_id, "sysfs-e2e");
    assert_eq!(
        decoded.inventory_availability, 1,
        "real Linux sysfs inventory"
    );
    assert!(
        decoded.interfaces.iter().any(|i| i.name == b"lo"),
        "real loopback interface"
    );
    let path = |name| dir.join(name).display().to_string();
    let config = format!(
        "listen = '127.0.0.1:0'\nmax_workers = 2\nserver_cert_der = '{}'\nserver_key_pkcs8_der = '{}'\nclient_ca_der = ['{}']\nsnapshot_protobuf = '{}'\nsnapshot_max_age_secs = 5\n",
        path("cert.der"),
        path("key.der"),
        path("ca.der"),
        path("snapshot.pb")
    );
    let config_path = dir.join("status.toml");
    std::fs::write(&config_path, config).expect("config");
    let child = Command::new(env!("CARGO_BIN_EXE_torii-status"))
        .arg(config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("status service");
    cleanup.child = Some(child);
    let child = cleanup.child.as_mut().expect("child");
    let stdout = child.stdout.take().expect("stdout");
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
        let _ = sender.send(result);
    });
    let line = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("status startup timed out")
        .expect("listen line");
    let address: std::net::SocketAddr = line
        .split_whitespace()
        .nth(2)
        .expect("listen address")
        .parse()
        .expect("address");
    assert!(address.ip().is_loopback());
    let fetch = || {
        let socket = TcpStream::connect(address).expect("connect");
        socket
            .set_read_timeout(Some(Duration::from_secs(8)))
            .expect("timeout");
        let connection = ClientConnection::new(
            Arc::clone(&client),
            ServerName::try_from("localhost").expect("name"),
        )
        .expect("TLS");
        let mut tls = StreamOwned::new(connection, socket);
        tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("request");
        let mut response = Vec::new();
        tls.read_to_end(&mut response).expect("response");
        response
    };
    let response = fetch();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("headers")
        + 4;
    assert_eq!(&response[end..], published.as_slice());

    // A real failed publisher cannot replace the last valid snapshot. The
    // separate status process must remain alive while that file ages out.
    publish();
    let before_failure = std::fs::read(&snapshot).expect("fresh snapshot");
    assert!(!run_publisher(&publisher, &dir.join("missing.toml"), &snapshot).success());
    assert_eq!(
        std::fs::read(&snapshot).expect("unchanged snapshot"),
        before_failure
    );
    assert!(child.try_wait().expect("status liveness").is_none());
    let response = fetch();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("headers")
        + 4;
    assert_eq!(&response[end..], before_failure.as_slice());
    println!("controller_failed_publisher_last_valid=passed");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(child.try_wait().expect("status liveness").is_none());
        let response = fetch();
        if response.starts_with(b"HTTP/1.1 503") {
            assert!(!response.windows(9).any(|w| w == b"sysfs-e2e"));
            break;
        }
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(Instant::now() < deadline, "snapshot did not become stale");
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        std::fs::read(&snapshot).expect("stale snapshot"),
        before_failure
    );
    println!("controller_failed_publisher_stale_503=passed");
    publish();
    assert!(child.try_wait().expect("status liveness").is_none());
    let renewed = std::fs::read(&snapshot).expect("republished snapshot");
    let response = fetch();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("headers")
        + 4;
    assert_eq!(&response[end..], renewed.as_slice());
    println!("controller_failed_publisher_republication=passed");

    let replace = |bytes: &[u8]| {
        let tmp = dir.join("replace.pb");
        std::fs::write(&tmp, bytes).expect("replacement");
        std::fs::rename(tmp, &snapshot).expect("atomic replacement");
    };
    let mut stale = decoded;
    stale.observed_at_unix_ms = Some(1);
    replace(&stale.encode_to_vec());
    let response = fetch();
    assert!(response.starts_with(b"HTTP/1.1 503"));
    assert!(!response.windows(9).any(|w| w == b"sysfs-e2e"));
    replace(&[0xff]);
    assert!(fetch().starts_with(b"HTTP/1.1 503"));
    publish();
    assert!(fetch().starts_with(b"HTTP/1.1 200"));
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"\n")
        .expect("shutdown");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("wait for status shutdown") {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "status shutdown timed out");
        thread::sleep(Duration::from_millis(25));
    }
    cleanup.child = None;
    assert!(TcpStream::connect(address).is_err());
}

#[cfg(target_os = "linux")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Keep process, mTLS request and drain assertions in one end-to-end sequence"
)]
fn sigterm_mode_keeps_running_with_closed_stdin_and_drains() {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Cleanup(std::path::PathBuf, Option<Child>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(child) = &mut self.1 {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("torii-status-signal-{}-{id}", std::process::id()));
    std::fs::create_dir(&dir).expect("tempdir");
    let mut cleanup = Cleanup(dir.clone(), None);
    let ca = authority();
    let (cert, key) = leaf(&ca, ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf(&ca, ExtendedKeyUsagePurpose::ClientAuth);
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert.der().clone()).expect("root");
    let client = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_client_auth_cert(vec![client_cert], client_key)
    .expect("client auth");
    std::fs::write(dir.join("cert.der"), cert.as_ref()).expect("cert");
    std::fs::write(dir.join("key.der"), key.secret_der()).expect("key");
    std::fs::write(dir.join("ca.der"), ca.cert.der().as_ref()).expect("ca");
    std::fs::write(
        dir.join("snapshot.pb"),
        GatewayStatus::default().encode_to_vec(),
    )
    .expect("snapshot");
    let path = |name| dir.join(name).display().to_string();
    let config = format!(
        "listen = '127.0.0.1:0'\nmax_workers = 2\nserver_cert_der = '{}'\nserver_key_pkcs8_der = '{}'\nclient_ca_der = ['{}']\nsnapshot_protobuf = '{}'\n",
        path("cert.der"),
        path("key.der"),
        path("ca.der"),
        path("snapshot.pb")
    );
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, config).expect("config");
    let mut child = Command::new(env!("CARGO_BIN_EXE_torii-status"))
        .arg("--sigterm")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start");
    let stdout = child.stdout.take().expect("stdout");
    cleanup.1 = Some(child);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
        let _ = tx.send(result);
    });
    let line = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("startup deadline")
        .expect("read");
    let address: std::net::SocketAddr = line
        .split_whitespace()
        .nth(2)
        .expect("address")
        .parse()
        .expect("socket");
    assert!(address.ip().is_loopback());
    let socket = TcpStream::connect(address).expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("timeout");
    let client = Arc::new(client);
    let conn = ClientConnection::new(
        Arc::clone(&client),
        ServerName::try_from("localhost").expect("name"),
    )
    .expect("TLS");
    let mut tls = StreamOwned::new(conn, socket);
    tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .expect("request");
    let mut response = Vec::new();
    tls.read_to_end(&mut response).expect("response");
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    let socket = TcpStream::connect(address).expect("in-flight connection");
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("timeout");
    let conn = ClientConnection::new(client, ServerName::try_from("localhost").expect("name"))
        .expect("TLS");
    let mut in_flight = StreamOwned::new(conn, socket);
    in_flight
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost:")
        .expect("partial request");
    in_flight
        .flush()
        .expect("TLS handshake and partial request");
    let child = cleanup.1.as_mut().expect("child");
    assert!(
        child.try_wait().expect("status").is_none(),
        "closed stdin must not stop signal mode"
    );
    assert!(
        Command::new("/bin/kill")
            .arg("-TERM")
            .arg(child.id().to_string())
            .status()
            .expect("signal")
            .success()
    );
    thread::sleep(Duration::from_millis(100));
    assert!(
        child.try_wait().expect("draining status").is_none(),
        "in-flight request should drain"
    );
    drop(in_flight);
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "SIGTERM shutdown timed out");
        thread::sleep(Duration::from_millis(20));
    }
    cleanup.1 = None;
    assert!(TcpStream::connect(address).is_err());
    println!("controller_sigterm_closed_stdin=passed");
}
