//! Explicit, bounded, single-connection HTTPS status responder.
//!
//! `StatusEndpoint` handles one caller-accepted connection; the optional
//! `service` module adds an explicit loopback-only bounded listener.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use prost::Message;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use torii_protocol::v1::GatewayStatus;

const MAX_REQUEST: usize = 8192;
const MAX_HEADERS: usize = 32;
const MAX_STATUS: usize = 65_536;
const CONNECTION_DEADLINE: Duration = Duration::from_secs(5);

/// Snapshot source and mandatory mutual-TLS configuration.
///
/// Every certificate trusted by `client_roots` can read the entire snapshot;
/// no fine-grained client authorization or certificate revocation is provided.
#[derive(Debug)]
pub struct StatusEndpoint {
    tls: Arc<ServerConfig>,
    source: SnapshotSource,
}

#[derive(Debug)]
enum SnapshotSource {
    Static(Vec<u8>),
    File(snapshot::FileSnapshot),
}

impl StatusEndpoint {
    /// Build a responder from DER certificates, key, nonempty client roots and a
    /// bounded status snapshot. All client certificates must validate against
    /// the supplied roots; there is no anonymous or plaintext fallback.
    ///
    /// # Errors
    /// Returns an error for empty/invalid roots, invalid server identity or a
    /// protobuf snapshot larger than 65536 encoded bytes.
    pub fn new(
        server_chain: Vec<CertificateDer<'static>>,
        server_key: PrivateKeyDer<'static>,
        client_roots: Vec<CertificateDer<'static>>,
        status: &GatewayStatus,
    ) -> io::Result<Self> {
        if status.encoded_len() > MAX_STATUS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "status exceeds size limit",
            ));
        }
        let mut roots = RootCertStore::empty();
        for cert in client_roots {
            roots.add(cert).map_err(invalid_input)?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(invalid_input)?;
        let tls = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(invalid_input)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_chain, server_key)
            .map_err(invalid_input)?;
        Ok(Self {
            tls: Arc::new(tls),
            source: SnapshotSource::Static(status.encode_to_vec()),
        })
    }

    /// Replace the static snapshot with an opt-in, per-request local file source.
    /// File errors and stale observations return HTTP 503, never the old snapshot.
    #[must_use]
    pub fn with_file_snapshot(mut self, source: snapshot::FileSnapshot) -> Self {
        self.source = SnapshotSource::File(source);
        self
    }

    /// Serve one already-accepted TCP connection. This method blocks for at most
    /// five seconds of socket I/O, then returns. It closes the connection after
    /// one request; it does not spawn threads, accept sockets or retry.
    ///
    /// # Errors
    /// Returns an error for TLS authentication, malformed/oversize requests,
    /// deadline expiry, or socket I/O failure.
    pub fn serve_connection(&self, stream: TcpStream) -> io::Result<()> {
        let socket = DeadlineStream {
            stream,
            deadline: Instant::now() + CONNECTION_DEADLINE,
        };
        let tls = ServerConnection::new(self.tls.clone()).map_err(invalid_input)?;
        let mut conn = StreamOwned::new(tls, socket);
        let mut buffer = [0; MAX_REQUEST];
        let mut used = 0;
        loop {
            if used == MAX_REQUEST {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request too large",
                ));
            }
            let n = conn.read(&mut buffer[used..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete request",
                ));
            }
            used += n;
            let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut request = httparse::Request::new(&mut headers);
            let parsed = request.parse(&buffer[..used]).map_err(invalid_data)?;
            if let httparse::Status::Complete(end) = parsed {
                let mut hosts = request
                    .headers
                    .iter()
                    .filter(|h| h.name.eq_ignore_ascii_case("host"));
                let host = hosts.next();
                if end != used
                    || request.version != Some(1)
                    || !host.is_some_and(|h| !h.value.is_empty())
                    || hosts.next().is_some()
                    || request.headers.iter().any(|h| {
                        h.name.eq_ignore_ascii_case("transfer-encoding")
                            || h.name.eq_ignore_ascii_case("content-length")
                    })
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported request framing",
                    ));
                }
                let snapshot = match (&self.source, request.method, request.path) {
                    (SnapshotSource::Static(body), Some("GET"), Some("/v1/status")) => {
                        Some(Ok(body.clone()))
                    }
                    (SnapshotSource::File(source), Some("GET"), Some("/v1/status")) => {
                        Some(source.read())
                    }
                    _ => None,
                };
                let (code, body, content_type) = match (request.method, request.path) {
                    (Some("GET"), Some("/v1/status")) => match snapshot.as_ref() {
                        Some(Ok(body)) => ("200 OK", body.as_slice(), "application/protobuf"),
                        _ => ("503 Service Unavailable", &[][..], "text/plain"),
                    },
                    (Some("GET"), _) => ("404 Not Found", &[][..], "text/plain"),
                    _ => ("405 Method Not Allowed", &[][..], "text/plain"),
                };
                let allow = if code == "405 Method Not Allowed" {
                    "Allow: GET\r\n"
                } else {
                    ""
                };
                write!(
                    conn,
                    "HTTP/1.1 {code}\r\n{allow}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )?;
                conn.write_all(body)?;
                conn.flush()?;
                conn.conn.send_close_notify();
                conn.flush()?;
                return Ok(());
            }
        }
    }
}

fn invalid_input(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

fn invalid_data(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[derive(Debug)]
struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "connection deadline expired"))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.flush()
    }
}

/// Opt-in loopback listener with bounded connection admission.
pub mod service;

/// Opt-in file-backed snapshot source.
pub mod snapshot;
