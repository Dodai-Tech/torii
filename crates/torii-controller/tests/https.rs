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
