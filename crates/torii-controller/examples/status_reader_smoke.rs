//! Disposable-lab smoke: the real status service under a reader identity.
//!
//! Run as an unprivileged identity. This example generates fixture-only
//! certificates, writes one fresh snapshot and a config into a directory the
//! caller already owns, spawns `torii-status --sigterm` as its immediate child
//! with stdin closed, waits for the bounded readiness line, performs exactly one
//! mutual-TLS `GET /v1/status`, then signals that recorded child and reaps it.
//!
//! It exists to measure process supervision and mTLS shape, not to authorize a
//! deployment: the certificates are throwaway, the snapshot is written by the
//! same identity that serves it, and nothing here installs, enables or
//! recommends a service.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match run() {
        Ok(line) => {
            println!("{line}");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("status_reader_smoke=failed error={error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("status_reader_smoke=skipped platform=not-linux");
    std::process::ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use prost::Message;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use torii_protocol::v1::GatewayStatus;

    const READY: Duration = Duration::from_secs(15);
    const EXCHANGE: Duration = Duration::from_secs(10);
    const EXIT: Duration = Duration::from_secs(15);
    const REFRESH: Duration = Duration::from_secs(30);
    const POLL: Duration = Duration::from_millis(50);
    const MAX_RESPONSE: usize = 64 * 1024;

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
        let mut params =
            CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf parameters");
        params.extended_key_usages = vec![usage];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let key = KeyPair::generate().expect("leaf key");
        let cert = params.signed_by(&key, &ca.issuer).expect("signed leaf");
        (
            cert.der().clone(),
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
    }

    /// Effective identity from `/proc`, so the lab can prove it is not root.
    fn effective_uid() -> io::Result<u32> {
        let text = std::fs::read_to_string("/proc/self/status")?;
        let line = text
            .lines()
            .find(|line| line.starts_with("Uid:"))
            .ok_or_else(|| io::Error::other("no Uid line in /proc/self/status"))?;
        let effective = line
            .split_whitespace()
            .nth(2)
            .ok_or_else(|| io::Error::other("no effective uid field"))?;
        effective
            .parse()
            .map_err(|_| io::Error::other("unparsable effective uid"))
    }

    /// TOML basic string; the config only ever holds absolute fixture paths.
    fn quote(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for character in value.chars() {
            match character {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    }

    fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = std::fs::File::create(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }

    struct Supervised {
        child: Child,
    }

    impl Supervised {
        /// Bounded SIGTERM, then one SIGKILL escalation, then reaping.
        fn stop(mut self) -> Result<String, String> {
            let pid = self.child.id();
            let killed = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(
                    i32::try_from(pid).map_err(|_| "pid out of range".to_owned())?,
                ),
                nix::sys::signal::Signal::SIGTERM,
            );
            if let Err(error) = killed {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return Err(format!("cannot signal the recorded child: {error}"));
            }
            match wait_until(&mut self.child, Instant::now() + EXIT) {
                Ok(Some(status)) => Ok(if status.success() {
                    "clean".to_owned()
                } else {
                    format!("exit={status}")
                }),
                Ok(None) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    Err("the child did not exit after SIGTERM".to_owned())
                }
                Err(error) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    Err(error)
                }
            }
        }
    }

    impl Drop for Supervised {
        fn drop(&mut self) {
            // Only ever the child this process spawned itself.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn wait_until(
        child: &mut Child,
        deadline: Instant,
    ) -> Result<Option<std::process::ExitStatus>, String> {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(Some(status)),
                Ok(None) if Instant::now() >= deadline => return Ok(None),
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(error) => return Err(format!("cannot poll the child: {error}")),
            }
        }
    }

    fn free_loopback_port() -> io::Result<u16> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        Ok(port)
    }

    fn get_status(address: SocketAddr, config: &ClientConfig) -> Result<GatewayStatus, String> {
        let socket = TcpStream::connect(address).map_err(|error| format!("connect: {error}"))?;
        socket
            .set_read_timeout(Some(EXCHANGE))
            .map_err(|error| format!("read timeout: {error}"))?;
        socket
            .set_write_timeout(Some(EXCHANGE))
            .map_err(|error| format!("write timeout: {error}"))?;
        let client = ClientConnection::new(
            std::sync::Arc::new(config.clone()),
            ServerName::try_from("localhost").map_err(|error| format!("server name: {error}"))?,
        )
        .map_err(|error| format!("tls client: {error}"))?;
        let mut tls = StreamOwned::new(client, socket);
        tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .map_err(|error| format!("request: {error}"))?;
        let mut response = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    response.extend_from_slice(&chunk[..read]);
                    if response.len() > MAX_RESPONSE {
                        return Err("response exceeds the bound".to_owned());
                    }
                    if let Some(body) = body_start(&response) {
                        // One bounded response: stop once the body parses.
                        if GatewayStatus::decode(&response[body..]).is_ok() {
                            break;
                        }
                    }
                }
                Err(error) => return Err(format!("read: {error}")),
            }
        }
        let body = body_start(&response).ok_or("no header terminator in the response")?;
        let headers = std::str::from_utf8(&response[..body]).map_err(|_| "non-UTF-8 headers")?;
        if !headers.starts_with("HTTP/1.1 200 OK\r\n") {
            return Err(format!(
                "status line: {}",
                headers.lines().next().unwrap_or("empty")
            ));
        }
        GatewayStatus::decode(&response[body..]).map_err(|error| format!("protobuf: {error}"))
    }

    /// One bounded mutual-TLS exchange, returned unparsed.
    ///
    /// The 503 path is the reason this exists: [`get_status`] insists on `200`
    /// and a decodable body, so it cannot observe the refusal at all.
    fn get_raw(
        address: SocketAddr,
        config: &ClientConfig,
    ) -> Result<(u16, String, Vec<u8>), String> {
        let socket = TcpStream::connect(address).map_err(|error| format!("connect: {error}"))?;
        socket
            .set_read_timeout(Some(EXCHANGE))
            .map_err(|error| format!("read timeout: {error}"))?;
        socket
            .set_write_timeout(Some(EXCHANGE))
            .map_err(|error| format!("write timeout: {error}"))?;
        let client = ClientConnection::new(
            std::sync::Arc::new(config.clone()),
            ServerName::try_from("localhost").map_err(|error| format!("server name: {error}"))?,
        )
        .map_err(|error| format!("tls client: {error}"))?;
        let mut tls = StreamOwned::new(client, socket);
        tls.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .map_err(|error| format!("request: {error}"))?;
        // The service closes after one response, so reading to EOF is bounded by
        // the response size, not by waiting for a keep-alive peer.
        let mut response = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    response.extend_from_slice(&chunk[..read]);
                    if response.len() > MAX_RESPONSE {
                        return Err("response exceeds the bound".to_owned());
                    }
                }
                Err(error) => return Err(format!("read: {error}")),
            }
        }
        let body = body_start(&response).ok_or("no header terminator in the response")?;
        let headers = std::str::from_utf8(&response[..body])
            .map_err(|_| "non-UTF-8 headers".to_owned())?
            .to_owned();
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| format!("status line: {}", headers.lines().next().unwrap_or("empty")))?;
        Ok((status, headers, response[body..].to_vec()))
    }

    fn body_start(response: &[u8]) -> Option<usize> {
        response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|at| at + 4)
    }

    struct Fixture {
        address: SocketAddr,
        config: PathBuf,
        stderr: PathBuf,
        client: ClientConfig,
    }

    struct Materials {
        server_cert: PathBuf,
        server_key: PathBuf,
        client_ca: PathBuf,
        client: ClientConfig,
    }

    /// Fixture certificates and the matching mutual-TLS client.
    fn materials(directory: &Path) -> Result<Materials, String> {
        let ca = authority();
        let (server_cert, server_key) = leaf(&ca, ExtendedKeyUsagePurpose::ServerAuth);
        let (client_cert, client_key) = leaf(&ca, ExtendedKeyUsagePurpose::ClientAuth);
        let server_cert_path = directory.join("server.der");
        let server_key_path = directory.join("server-key.der");
        let client_ca_path = directory.join("client-ca.der");
        write_private(&server_cert_path, server_cert.as_ref())
            .map_err(|error| format!("server cert: {error}"))?;
        write_private(&server_key_path, server_key.secret_der())
            .map_err(|error| format!("server key: {error}"))?;
        write_private(&client_ca_path, ca.cert.der()).map_err(|error| format!("ca: {error}"))?;
        let mut roots = RootCertStore::empty();
        roots
            .add(ca.cert.der().clone())
            .map_err(|error| format!("root: {error}"))?;
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| format!("versions: {error}"))?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![client_cert], client_key)
            .map_err(|error| format!("client auth: {error}"))?;
        Ok(Materials {
            server_cert: server_cert_path,
            server_key: server_key_path,
            client_ca: client_ca_path,
            client,
        })
    }

    /// Config for one loopback listener over the given snapshot path.
    fn configure(
        directory: &Path,
        materials: &Materials,
        snapshot: &Path,
        max_age_secs: u64,
    ) -> Result<Fixture, String> {
        let port = free_loopback_port().map_err(|error| format!("port: {error}"))?;
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let config = directory.join("status.toml");
        let text = format!(
            "listen = {}\nmax_workers = 2\nserver_cert_der = {}\nserver_key_pkcs8_der = {}\nclient_ca_der = [{}]\nsnapshot_protobuf = {}\nsnapshot_max_age_secs = {max_age_secs}\n",
            quote(&address.to_string()),
            quote(&materials.server_cert.to_string_lossy()),
            quote(&materials.server_key.to_string_lossy()),
            quote(&materials.client_ca.to_string_lossy()),
            quote(&snapshot.to_string_lossy()),
        );
        write_private(&config, text.as_bytes()).map_err(|error| format!("config: {error}"))?;
        Ok(Fixture {
            address,
            config,
            stderr: directory.join("status.stderr"),
            client: materials.client.clone(),
        })
    }

    /// Fixture certificates, one fresh snapshot and the service config.
    fn prepare(directory: &Path) -> Result<Fixture, String> {
        let materials = materials(directory)?;
        let now_ms = now_ms()?;
        let status = GatewayStatus {
            gateway_id: "reader-smoke".into(),
            observed_at_unix_ms: Some(now_ms),
            ..Default::default()
        };
        let snapshot_path = directory.join("snapshot.pb");
        write_private(&snapshot_path, &status.encode_to_vec())
            .map_err(|error| format!("snapshot: {error}"))?;
        configure(directory, &materials, &snapshot_path, 60)
    }

    fn now_ms() -> Result<u64, String> {
        u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| format!("clock: {error}"))?
                .as_millis(),
        )
        .map_err(|_| "clock out of range".to_owned())
    }

    fn spawn(
        fixture: &Fixture,
        binary: &Path,
    ) -> Result<(Supervised, mpsc::Receiver<String>), String> {
        let stderr = std::fs::File::create(&fixture.stderr)
            .map_err(|error| format!("stderr file: {error}"))?;
        let mut child = Command::new(binary)
            .arg("--sigterm")
            .arg(&fixture.config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr))
            .spawn()
            .map_err(|error| format!("spawn: {error}"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "no stdout pipe".to_owned())?;
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Ok((Supervised { child }, receiver))
    }

    fn await_ready(stderr: &Path, receiver: &mpsc::Receiver<String>) -> Result<String, String> {
        let deadline = Instant::now() + READY;
        loop {
            match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(line) if line.contains("listening on") => return Ok(line),
                Ok(_) => {}
                Err(_) => {
                    let diagnostics = std::fs::read_to_string(stderr).unwrap_or_default();
                    return Err(format!(
                        "no readiness line within the bound; stderr: {}",
                        diagnostics.trim()
                    ));
                }
            }
        }
    }

    const USAGE: &str = "usage: status_reader_smoke ABSOLUTE_DIR ABSOLUTE_TORII_STATUS | --handoff ABSOLUTE_WORKDIR ABSOLUTE_SNAPSHOT ABSOLUTE_MARKER AWAIT_ID ABSOLUTE_TORII_STATUS | --stale ABSOLUTE_WORKDIR ABSOLUTE_SNAPSHOT STALE_MARKER FRESH_MARKER ABSOLUTE_TORII_STATUS";

    /// Max age advertised to the service in the staleness mode; a snapshot older
    /// than this must be refused rather than served.
    const STALE_MAX_AGE: u64 = 300;

    /// The caller's own directory, so fixture files are never written elsewhere.
    fn caller_directory(path: &Path, effective: u32) -> Result<(), String> {
        let metadata = std::fs::metadata(path).map_err(|error| format!("dir: {error}"))?;
        if !metadata.is_dir() {
            return Err("the directory argument is not a directory".to_owned());
        }
        if u64::from(effective) != u64::from(metadata.uid()) {
            return Err("the directory is not owned by the calling identity".to_owned());
        }
        Ok(())
    }

    fn unprivileged() -> Result<u32, String> {
        let effective = effective_uid().map_err(|error| format!("uid: {error}"))?;
        if effective == 0 {
            return Err("this smoke must run as an unprivileged identity".to_owned());
        }
        Ok(effective)
    }

    fn report(fixture: &Fixture, stopped: &str) -> Result<(), String> {
        if stopped != "clean" {
            return Err(format!("the service did not stop cleanly: {stopped}"));
        }
        let diagnostics = std::fs::read_to_string(&fixture.stderr).unwrap_or_default();
        if !diagnostics.trim().is_empty() {
            return Err(format!(
                "the service wrote to stderr: {}",
                diagnostics.trim()
            ));
        }
        Ok(())
    }

    /// The opt-in staleness mode: 200, then a refused stale replacement, then 200.
    ///
    /// Every phase writes its marker only after the service's own response was
    /// observed, so the caller cannot publish the next snapshot early.
    struct Stale {
        workdir: PathBuf,
        snapshot: PathBuf,
        stale_marker: PathBuf,
        fresh_marker: PathBuf,
        binary: PathBuf,
        effective: u32,
    }

    impl Stale {
        fn parse(args: &[std::ffi::OsString]) -> Result<Self, String> {
            let [workdir, snapshot, stale_marker, fresh_marker, binary] = args else {
                return Err(USAGE.to_owned());
            };
            let (workdir, snapshot, stale_marker, fresh_marker, binary) = (
                PathBuf::from(workdir),
                PathBuf::from(snapshot),
                PathBuf::from(stale_marker),
                PathBuf::from(fresh_marker),
                PathBuf::from(binary),
            );
            for path in [&workdir, &snapshot, &stale_marker, &fresh_marker, &binary] {
                if !path.is_absolute() {
                    return Err("absolute paths required".to_owned());
                }
            }
            if stale_marker == fresh_marker {
                return Err("the two markers must differ".to_owned());
            }
            let effective = unprivileged()?;
            caller_directory(&workdir, effective)?;
            Ok(Self {
                workdir,
                snapshot,
                stale_marker,
                fresh_marker,
                binary,
                effective,
            })
        }
    }

    /// Prove the service refuses a stale publisher replacement instead of
    /// serving the old bytes, then serves a fresh replacement again.
    ///
    /// The stale and fresh observation times are chosen by the publisher, so the
    /// outcome does not depend on how long this process waits. `--stale` covers
    /// one valid snapshot, one refusal and one recovery from the same service.
    fn staleness(args: &[std::ffi::OsString]) -> Result<String, String> {
        let plan = Stale::parse(args)?;
        let (published, owner) = read_published(&plan.snapshot, plan.effective)?;
        let first = published.gateway_id;
        let materials = materials(&plan.workdir)?;
        let fixture = configure(&plan.workdir, &materials, &plan.snapshot, STALE_MAX_AGE)?;
        let (supervised, receiver) = spawn(&fixture, &plan.binary)?;
        let _ready = await_ready(&fixture.stderr, &receiver)?;

        // Phase one: the valid publisher-owned snapshot is served.
        let served = get_status(fixture.address, &fixture.client)?;
        if served.gateway_id != first {
            return Err(format!(
                "the first response served {} not {first}",
                served.gateway_id
            ));
        }

        // Phase two: a stale replacement must be refused, and the refusal must
        // carry neither the old nor the new observation.
        write_private(&plan.stale_marker, b"first-response\n")
            .map_err(|error| format!("stale marker: {error}"))?;
        let stale = await_change(&plan.snapshot, &first)?;
        let (code, headers, body) = get_raw(fixture.address, &fixture.client)?;
        if code != 503 {
            return Err(format!("the stale replacement was served as {code}"));
        }
        if !body.is_empty() {
            return Err(format!("the refusal carried {} bytes", body.len()));
        }
        if !headers
            .lines()
            .any(|line| line.eq_ignore_ascii_case("content-length: 0"))
        {
            return Err("the refusal did not declare an empty body".to_owned());
        }
        let refused = code;
        let refused_bytes = body.len();
        let leaked = |id: &str| {
            body.windows(id.len()).any(|window| window == id.as_bytes()) || headers.contains(id)
        };
        if leaked(&first) || leaked(&stale) {
            return Err("the refusal echoed a snapshot observation".to_owned());
        }

        // Phase three: a fresh replacement is served again by the same process.
        write_private(&plan.fresh_marker, b"stale-observed\n")
            .map_err(|error| format!("fresh marker: {error}"))?;
        let fresh = await_change(&plan.snapshot, &stale)?;
        let (code, _, body) = get_raw(fixture.address, &fixture.client)?;
        if code != 200 {
            return Err(format!("the fresh replacement was served as {code}"));
        }
        let recovered =
            GatewayStatus::decode(body.as_slice()).map_err(|error| format!("protobuf: {error}"))?;
        if recovered.gateway_id != fresh {
            return Err(format!(
                "the recovery served {} not {fresh}",
                recovered.gateway_id
            ));
        }

        let stopped = supervised.stop()?;
        report(&fixture, &stopped)?;
        Ok(format!(
            "status_reader_smoke=passed mode=staleness uid={} snapshot_uid={owner} first={first} stale={stale} stale_status={refused} stale_bytes={refused_bytes} fresh={fresh} readiness=observed status=200 stdin=closed sigterm={stopped}",
            plan.effective,
        ))
    }

    /// The opt-in handoff mode: serve a snapshot this identity did not write.
    struct Handoff {
        workdir: PathBuf,
        snapshot: PathBuf,
        marker: PathBuf,
        awaited: String,
        binary: PathBuf,
        effective: u32,
    }

    impl Handoff {
        fn parse(args: &[std::ffi::OsString]) -> Result<Self, String> {
            let [workdir, snapshot, marker, awaited, binary] = args else {
                return Err(USAGE.to_owned());
            };
            let (workdir, snapshot, marker, binary) = (
                PathBuf::from(workdir),
                PathBuf::from(snapshot),
                PathBuf::from(marker),
                PathBuf::from(binary),
            );
            for path in [&workdir, &snapshot, &marker, &binary] {
                if !path.is_absolute() {
                    return Err("absolute paths required".to_owned());
                }
            }
            let awaited = awaited
                .to_str()
                .ok_or_else(|| "the awaited id must be UTF-8".to_owned())?
                .to_owned();
            if awaited.is_empty()
                || awaited.len() > 16
                || !awaited
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                return Err("the awaited id must be a short lowercase label".to_owned());
            }
            let effective = unprivileged()?;
            caller_directory(&workdir, effective)?;
            Ok(Self {
                workdir,
                snapshot,
                marker,
                awaited,
                binary,
                effective,
            })
        }
    }

    /// Bounded read of a snapshot this identity is only allowed to read.
    fn read_published(path: &Path, effective: u32) -> Result<(GatewayStatus, u32), String> {
        let metadata = std::fs::metadata(path).map_err(|error| format!("snapshot: {error}"))?;
        if !metadata.is_file() {
            return Err("the handoff snapshot is not a regular file".to_owned());
        }
        if metadata.mode() & 0o022 != 0 {
            return Err("the handoff snapshot is group or world writable".to_owned());
        }
        if u64::from(metadata.uid()) == u64::from(effective) {
            return Err("the snapshot is owned by the serving identity".to_owned());
        }
        let file = std::fs::File::open(path).map_err(|error| format!("open: {error}"))?;
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_RESPONSE as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("read: {error}"))?;
        let status = GatewayStatus::decode(bytes.as_slice())
            .map_err(|error| format!("protobuf: {error}"))?;
        Ok((status, metadata.uid()))
    }

    /// The gateway id currently published at `path`, decoded without trusting it.
    fn published_id(path: &Path) -> Result<String, String> {
        let file = std::fs::File::open(path).map_err(|error| format!("open: {error}"))?;
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_RESPONSE as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("read: {error}"))?;
        GatewayStatus::decode(bytes.as_slice())
            .map(|status| status.gateway_id)
            .map_err(|error| format!("protobuf: {error}"))
    }

    /// Wait, bounded, for the published id to differ from `previous`.
    ///
    /// Only the caller observes this file; the served response is what proves
    /// the service saw the change.
    fn await_change(path: &Path, previous: &str) -> Result<String, String> {
        let deadline = Instant::now() + REFRESH;
        while Instant::now() < deadline {
            let id = published_id(path)?;
            if id != previous {
                return Ok(id);
            }
            std::thread::sleep(POLL);
        }
        Err(format!(
            "no replacement appeared within the bound; the snapshot still says {previous}"
        ))
    }

    /// Wait, bounded, for the publisher to replace the snapshot's observation.
    fn await_replacement(path: &Path, awaited: &str) -> Result<(), String> {
        let deadline = Instant::now() + REFRESH;
        let mut last = String::from("none");
        while Instant::now() < deadline {
            let file = std::fs::File::open(path).map_err(|error| format!("open: {error}"))?;
            let mut bytes = Vec::new();
            (&file)
                .take(MAX_RESPONSE as u64)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("read: {error}"))?;
            let status = GatewayStatus::decode(bytes.as_slice())
                .map_err(|error| format!("protobuf: {error}"))?;
            if status.gateway_id == awaited {
                return Ok(());
            }
            last = status.gateway_id;
            std::thread::sleep(POLL);
        }
        Err(format!(
            "no replacement appeared within the bound; the snapshot still says {last}"
        ))
    }

    /// Serve a publisher-owned snapshot, then prove the service re-reads it
    /// after an atomic replacement. The marker file is written only after the
    /// first response, so the caller cannot publish the replacement earlier.
    fn handoff(args: &[std::ffi::OsString]) -> Result<String, String> {
        let plan = Handoff::parse(args)?;
        let (published, owner) = read_published(&plan.snapshot, plan.effective)?;
        let first = published.gateway_id;
        if first == plan.awaited {
            return Err("the replacement was published before the first response".to_owned());
        }
        let materials = materials(&plan.workdir)?;
        let fixture = configure(&plan.workdir, &materials, &plan.snapshot, 300)?;
        let (supervised, receiver) = spawn(&fixture, &plan.binary)?;
        let _ready = await_ready(&fixture.stderr, &receiver)?;
        let served = get_status(fixture.address, &fixture.client)?;
        if served.gateway_id != first {
            return Err(format!(
                "the first response served {} not {first}",
                served.gateway_id
            ));
        }
        write_private(&plan.marker, b"first-response\n")
            .map_err(|error| format!("marker: {error}"))?;
        await_replacement(&plan.snapshot, &plan.awaited)?;
        let refreshed = get_status(fixture.address, &fixture.client)?;
        if refreshed.gateway_id != plan.awaited {
            return Err(format!(
                "the refresh served {} not {}",
                refreshed.gateway_id, plan.awaited
            ));
        }
        let stopped = supervised.stop()?;
        report(&fixture, &stopped)?;
        Ok(format!(
            "status_reader_smoke=passed mode=handoff uid={} snapshot_uid={owner} first={first} refreshed={} readiness=observed status=200 stdin=closed sigterm={stopped}",
            plan.effective, refreshed.gateway_id,
        ))
    }

    pub(super) fn run() -> Result<String, String> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if args.first().is_some_and(|first| first == "--handoff") {
            return handoff(&args[1..]);
        }
        if args.first().is_some_and(|first| first == "--stale") {
            return staleness(&args[1..]);
        }
        let [directory, binary] = args.as_slice() else {
            return Err(USAGE.to_owned());
        };
        let directory = PathBuf::from(directory);
        let binary = PathBuf::from(binary);
        if !directory.is_absolute() || !binary.is_absolute() {
            return Err("absolute paths required".to_owned());
        }
        let effective = unprivileged()?;
        caller_directory(&directory, effective)?;

        let fixture = prepare(&directory)?;
        let (supervised, receiver) = spawn(&fixture, &binary)?;
        let _ready = await_ready(&fixture.stderr, &receiver)?;
        let served = get_status(fixture.address, &fixture.client)?;
        if served.gateway_id != "reader-smoke" {
            return Err(format!("unexpected gateway id: {}", served.gateway_id));
        }
        let stopped = supervised.stop()?;
        report(&fixture, &stopped)?;
        Ok(format!(
            "status_reader_smoke=passed uid={effective} readiness=observed status=200 gateway={} stdin=closed sigterm={stopped}",
            served.gateway_id,
        ))
    }
}

#[cfg(target_os = "linux")]
fn run() -> Result<String, String> {
    linux::run()
}
