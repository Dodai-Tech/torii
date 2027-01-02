//! Opt-in experimental WAN DHCP foreground supervisor. No network configuration.

#[cfg(any(target_os = "linux", test))]
mod service {
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use torii_dhcp::wan_dhcp::{Event, Lease};

    const POLL_INTERVAL: Duration = Duration::from_millis(10);

    /// Local typed notifications, not a command to install network settings.
    #[derive(Debug, PartialEq, Eq)]
    enum Notice {
        Lease { lease: Lease, observed_at: u64 },
        Withdraw(&'static str),
    }

    trait Transport {
        fn start(&mut self, now: u64, xid: [u8; 4]) -> io::Result<()>;
        fn tick(&mut self, now: u64, xid: [u8; 4]) -> io::Result<Option<Event>>;
        fn receive(&mut self, now: u64) -> io::Result<Option<Event>>;
    }

    #[cfg(target_os = "linux")]
    impl Transport for torii_dhcp::wan_linux::WanSocket {
        fn start(&mut self, now: u64, xid: [u8; 4]) -> io::Result<()> {
            self.start(now, xid)
        }
        fn tick(&mut self, now: u64, xid: [u8; 4]) -> io::Result<Option<Event>> {
            self.tick(now, xid)
        }
        fn receive(&mut self, now: u64) -> io::Result<Option<Event>> {
            self.receive_once(now)
        }
    }

    fn emit(out: &mut impl Write, notice: Notice) -> io::Result<()> {
        match notice {
            Notice::Withdraw(reason) => writeln!(out, "withdraw reason={reason}")?,
            Notice::Lease { lease, observed_at } => {
                let dns = lease
                    .dns
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let router = lease
                    .router
                    .map_or_else(|| "none".into(), |a| a.to_string());
                writeln!(
                    out,
                    "lease address={} netmask={} router={router} dns={dns} server={} renew_in={} rebind_in={} expires_in={}",
                    lease.address,
                    lease.netmask,
                    lease.server,
                    lease.renew_at.saturating_sub(observed_at),
                    lease.rebind_at.saturating_sub(observed_at),
                    lease.expires_at.saturating_sub(observed_at)
                )?;
            }
        }
        out.flush()
    }

    fn handle(event: Event, now: u64, out: &mut impl Write) -> io::Result<bool> {
        match event {
            Event::Lease(lease) => {
                if lease.expires_at <= now {
                    return Err(io::Error::other("expired lease event"));
                }
                emit(
                    out,
                    Notice::Lease {
                        lease,
                        observed_at: now,
                    },
                )?;
                Ok(false)
            }
            Event::Nak => {
                emit(out, Notice::Withdraw("nak"))?;
                Ok(true)
            }
            Event::Expired => {
                emit(out, Notice::Withdraw("expired"))?;
                Ok(true)
            }
            Event::Send { .. } => Err(io::Error::other("transport returned unsent packet")),
        }
    }

    fn checked_time(now: &mut impl FnMut() -> io::Result<u64>, last: &mut u64) -> io::Result<u64> {
        let current = now()?;
        if current < *last {
            return Err(io::Error::other("clock regressed"));
        }
        *last = current;
        Ok(current)
    }

    fn drive(
        socket: &mut impl Transport,
        out: &mut impl Write,
        stop: &AtomicBool,
        mut now: impl FnMut() -> io::Result<u64>,
        mut xid: impl FnMut() -> io::Result<[u8; 4]>,
        mut wait: impl FnMut(Duration),
    ) -> io::Result<()> {
        emit(out, Notice::Withdraw("startup"))?;
        let result = (|| {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            let mut last_time = now()?;
            socket.start(last_time, xid()?)?;
            let mut last_tick = None;
            let mut restart_at = None;
            while !stop.load(Ordering::Acquire) {
                let mut time = checked_time(&mut now, &mut last_time)?;
                if restart_at.is_some_and(|deadline| time >= deadline) {
                    socket.start(time, xid()?)?;
                    restart_at = None;
                    last_tick = None;
                }
                if restart_at.is_none() {
                    if last_tick != Some(time) {
                        last_tick = Some(time);
                        if let Some(event) = socket.tick(time, xid()?)? {
                            time = checked_time(&mut now, &mut last_time)?;
                            if handle(event, time, out)? {
                                restart_at = Some(
                                    time.checked_add(1)
                                        .ok_or_else(|| io::Error::other("clock overflow"))?,
                                );
                            }
                        }
                    }
                    if restart_at.is_none()
                        && let Some(event) = socket.receive(time)?
                    {
                        time = checked_time(&mut now, &mut last_time)?;
                        if handle(event, time, out)? {
                            restart_at = Some(
                                time.checked_add(1)
                                    .ok_or_else(|| io::Error::other("clock overflow"))?,
                            );
                        }
                    }
                }
                wait(POLL_INTERVAL);
            }
            Ok(())
        })();
        let notice = if result.is_ok() { "shutdown" } else { "error" };
        // If output is broken the caller must treat process death as withdrawal.
        let final_result = emit(out, Notice::Withdraw(notice));
        result.and(final_result)
    }

    fn parse_mac(text: &str) -> io::Result<[u8; 6]> {
        let mut mac = [0; 6];
        let parts: Vec<_> = text.split(':').collect();
        if parts.len() != 6
            || parts
                .iter()
                .any(|part| part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected six hexadecimal MAC octets",
            ));
        }
        for (byte, part) in mac.iter_mut().zip(parts) {
            *byte = u8::from_str_radix(part, 16).map_err(io::Error::other)?;
        }
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MAC must be nonzero unicast",
            ));
        }
        Ok(mac)
    }

    fn parse_interface(text: &str) -> io::Result<&str> {
        if text.is_empty()
            || text.len() > 15
            || text == "."
            || text == ".."
            || !text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface name",
            ));
        }
        Ok(text)
    }

    #[cfg(target_os = "linux")]
    fn boot_seconds() -> io::Result<u64> {
        let time = nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME)
            .map_err(io::Error::other)?;
        u64::try_from(time.tv_sec()).map_err(io::Error::other)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn run() -> io::Result<()> {
        use std::io::Read;
        use std::sync::Arc;
        use torii_dhcp::wan_linux::WanSocket;
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args.len() != 3 || args[2] != "--link-layer" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: torii-wan-dhcp <interface> <mac> --link-layer",
            ));
        }
        let interface = parse_interface(&args[0])?;
        let mac = parse_mac(&args[1])?;
        let actual = std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))?;
        if parse_mac(actual.trim())? != mac {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface MAC does not match",
            ));
        }
        let mut entropy = std::fs::File::open("/dev/urandom")?;
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("torii-wan-stdin".into())
            .spawn(move || {
                let _ = io::stdin().read(&mut [0u8; 1]);
                signal.store(true, Ordering::Release);
            })?;
        let mut socket = WanSocket::bind_with_linklayer(interface, mac)?;
        let stdout = io::stdout();
        let mut out = stdout.lock();
        drive(
            &mut socket,
            &mut out,
            &stop,
            boot_seconds,
            || {
                let mut bytes = [0; 4];
                for _ in 0..8 {
                    entropy.read_exact(&mut bytes)?;
                    if bytes != [0; 4] {
                        return Ok(bytes);
                    }
                }
                Err(io::Error::other("random XID unavailable"))
            },
            std::thread::sleep,
        )
    }

    #[cfg(test)]
    mod tests {
        use super::{Transport, drive, handle, parse_interface, parse_mac};
        use std::{
            cell::Cell,
            collections::VecDeque,
            io,
            net::Ipv4Addr,
            sync::atomic::{AtomicBool, Ordering},
        };
        use torii_dhcp::wan_dhcp::{Event, Lease};
        #[derive(Default)]
        struct Fake {
            starts: Vec<u64>,
            ticks: Vec<u64>,
            events: VecDeque<Event>,
            fail: bool,
        }
        impl Transport for Fake {
            fn start(&mut self, now: u64, _: [u8; 4]) -> io::Result<()> {
                self.starts.push(now);
                Ok(())
            }
            fn tick(&mut self, now: u64, _: [u8; 4]) -> io::Result<Option<Event>> {
                self.ticks.push(now);
                if self.fail {
                    Err(io::Error::other("socket"))
                } else {
                    Ok(None)
                }
            }
            fn receive(&mut self, _: u64) -> io::Result<Option<Event>> {
                Ok(self.events.pop_front())
            }
        }
        fn lease() -> Lease {
            Lease {
                address: Ipv4Addr::new(192, 0, 2, 20),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                router: None,
                dns: vec![Ipv4Addr::new(192, 0, 2, 53)],
                server: Ipv4Addr::new(192, 0, 2, 1),
                renew_at: 20,
                rebind_at: 30,
                expires_at: 40,
            }
        }
        #[test]
        fn bounded_polls_emit_lease_withdrawal_restart_and_shutdown() -> io::Result<()> {
            let mut f = Fake {
                events: VecDeque::from([Event::Lease(lease()), Event::Expired]),
                ..Fake::default()
            };
            let mut out = Vec::new();
            let stop = AtomicBool::new(false);
            let time = Cell::new(0);
            let waits = Cell::new(0);
            drive(
                &mut f,
                &mut out,
                &stop,
                || Ok(time.get()),
                || Ok([1, 2, 3, 4]),
                |d| {
                    assert_eq!(d.as_millis(), 10);
                    waits.set(waits.get() + 1);
                    if waits.get() == 2 {
                        time.set(1);
                    }
                    if waits.get() == 4 {
                        stop.store(true, Ordering::Release);
                    }
                },
            )?;
            assert_eq!(f.starts, [0, 1]);
            assert_eq!(f.ticks, [0, 1]);
            let s = String::from_utf8(out).map_err(io::Error::other)?;
            assert!(s.contains("withdraw reason=startup\nlease address=192.0.2.20"));
            assert!(s.contains("expires_in=40\nwithdraw reason=expired\n"));
            assert!(s.ends_with("withdraw reason=shutdown\n"));
            Ok(())
        }
        #[test]
        fn nak_requests_withdrawal_and_expired_lease_is_rejected() -> io::Result<()> {
            let mut out = Vec::new();
            assert!(handle(Event::Nak, 0, &mut out)?);
            assert_eq!(out, b"withdraw reason=nak\n");
            assert!(handle(Event::Lease(lease()), 40, &mut out).is_err());
            assert_eq!(out, b"withdraw reason=nak\n");
            assert!(handle(Event::Nak, 0, &mut io::sink()).is_ok());
            Ok(())
        }

        #[test]
        fn already_stopped_does_not_start_acquisition() -> io::Result<()> {
            let mut f = Fake::default();
            let mut out = Vec::new();
            drive(
                &mut f,
                &mut out,
                &AtomicBool::new(true),
                || Ok(0),
                || Ok([1; 4]),
                |_| panic!("must not wait"),
            )?;
            assert!(f.starts.is_empty());
            assert_eq!(out, b"withdraw reason=startup\nwithdraw reason=shutdown\n");
            Ok(())
        }

        #[test]
        fn errors_and_clock_regression_request_withdrawal() -> io::Result<()> {
            let mut f = Fake {
                fail: true,
                ..Fake::default()
            };
            let mut out = Vec::new();
            assert!(
                drive(
                    &mut f,
                    &mut out,
                    &AtomicBool::new(false),
                    || Ok(0),
                    || Ok([1; 4]),
                    |_| {}
                )
                .is_err()
            );
            assert!(
                String::from_utf8(out)
                    .map_err(io::Error::other)?
                    .ends_with("withdraw reason=error\n")
            );
            let mut f = Fake::default();
            let mut out = Vec::new();
            let count = Cell::new(0);
            assert!(
                drive(
                    &mut f,
                    &mut out,
                    &AtomicBool::new(false),
                    || {
                        count.set(count.get() + 1);
                        Ok(if count.get() == 1 { 2 } else { 1 })
                    },
                    || Ok([1; 4]),
                    |_| {}
                )
                .is_err()
            );
            assert!(
                String::from_utf8(out)
                    .map_err(io::Error::other)?
                    .ends_with("withdraw reason=error\n")
            );
            Ok(())
        }
        #[test]
        fn clock_failure_and_elapsed_receive_never_emit_stale_lease() -> io::Result<()> {
            for times in [
                vec![Err("clock unavailable")],
                vec![Ok(0), Ok(0), Err("clock unavailable")],
                vec![Ok(0), Ok(0), Ok(40)],
                vec![Ok(1), Ok(1), Ok(0)],
            ] {
                let mut times = VecDeque::from(times);
                let mut f = Fake {
                    events: VecDeque::from([Event::Lease(lease())]),
                    ..Fake::default()
                };
                let mut out = Vec::new();
                assert!(
                    drive(
                        &mut f,
                        &mut out,
                        &AtomicBool::new(false),
                        || times
                            .pop_front()
                            .expect("bounded clock samples")
                            .map_err(io::Error::other),
                        || Ok([1; 4]),
                        |_| panic!("must stop before waiting"),
                    )
                    .is_err()
                );
                assert_eq!(out, b"withdraw reason=startup\nwithdraw reason=error\n");
            }
            Ok(())
        }

        #[test]
        fn elapsed_receive_reduces_the_reported_lease_duration() -> io::Result<()> {
            let mut f = Fake {
                events: VecDeque::from([Event::Lease(lease())]),
                ..Fake::default()
            };
            let mut out = Vec::new();
            let stop = AtomicBool::new(false);
            let mut times = VecDeque::from([0, 0, 7]);
            drive(
                &mut f,
                &mut out,
                &stop,
                || Ok(times.pop_front().expect("bounded clock samples")),
                || Ok([1; 4]),
                |_| stop.store(true, Ordering::Release),
            )?;
            let output = String::from_utf8(out).map_err(io::Error::other)?;
            assert!(output.contains("renew_in=13 rebind_in=23 expires_in=33\n"));
            Ok(())
        }

        // These tests connect real producer serialization to the real consumer,
        // but the transport events, delivery and continuous clock are synthetic.
        #[derive(Clone, Default)]
        struct RecordingExecutor(
            std::rc::Rc<std::cell::RefCell<Vec<Option<torii_dhcp::wan_reconcile::Configuration>>>>,
        );

        impl torii_dhcp::wan_reconcile::Executor for RecordingExecutor {
            fn replace(
                &mut self,
                _: &torii_dhcp::wan_reconcile::Scope,
                desired: Option<&torii_dhcp::wan_reconcile::Configuration>,
            ) -> io::Result<()> {
                self.0.borrow_mut().push(desired.cloned());
                Ok(())
            }
        }

        fn jump_records() -> io::Result<Vec<String>> {
            let mut renewed = lease();
            renewed.renew_at = 40;
            renewed.rebind_at = 60;
            renewed.expires_at = 80;
            let mut f = Fake {
                events: VecDeque::from([Event::Lease(lease()), Event::Lease(renewed)]),
                ..Fake::default()
            };
            let mut samples = VecDeque::from([0, 0, 7, 21, 27]);
            let mut out = Vec::new();
            let stop = AtomicBool::new(false);
            let waits = Cell::new(0);
            drive(
                &mut f,
                &mut out,
                &stop,
                || Ok(samples.pop_front().expect("bounded clock samples")),
                || Ok([1; 4]),
                |_| {
                    waits.set(waits.get() + 1);
                    if waits.get() == 2 {
                        stop.store(true, Ordering::Release);
                    }
                },
            )?;
            assert!(samples.is_empty());
            Ok(String::from_utf8(out)
                .map_err(io::Error::other)?
                .lines()
                .map(str::to_owned)
                .collect())
        }

        mod stream_composition {
            use super::jump_records;
            use torii_dhcp::wan_record_admission::{Evidence, Failure, Gate, Intent};
            use torii_dhcp::wan_record_envelope::{Provenance, Writer, decode};

            const EPOCH: u64 = 41;
            const DELIVERY_BUDGET: u64 = 4;
            const POLL_GAP: u64 = 30;
            type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

            struct Captured {
                line: String,
                // The fixture owns the producer, emission schedule and its
                // in-memory output. Bind those assertions before decoding.
                expected: Provenance,
            }

            impl Captured {
                fn admit(&self, gate: &mut Gate, now: u64) -> Result<Intent, Failure> {
                    let frame = decode(&self.line).expect("decode own producer's framed notice");
                    assert_eq!(frame.provenance, self.expected);
                    gate.record(
                        Evidence {
                            epoch: self.expected.epoch,
                            sequence: self.expected.sequence,
                            sampled_at: self.expected.sampled_at,
                            now,
                            // Synthetic liveness, not a property of the frame.
                            producer_alive: true,
                        },
                        frame.record,
                    )
                }
            }

            fn capture(epoch: u64, origin: u64) -> TestResult<[Captured; 4]> {
                let mut writer = Writer::new(epoch)?;
                let records = jump_records()?;
                assert_eq!(records.len(), 4);
                let mut frames = Vec::with_capacity(4);
                // Startup, lease, renewal and shutdown. Use the fake clock's
                // schedule shifted to this stream's origin, not decoded labels.
                for ((sequence, offset), record) in
                    [(1, 0), (2, 7), (3, 27), (4, 27)].into_iter().zip(records)
                {
                    let expected = Provenance {
                        epoch,
                        sequence,
                        sampled_at: origin + offset,
                    };
                    frames.push(Captured {
                        line: writer.frame(expected.sampled_at, &record)?.to_string(),
                        expected,
                    });
                }
                Ok(frames.try_into().ok().expect("four captured notices"))
            }

            fn gate(epoch: u64, now: u64) -> Gate {
                Gate::new(epoch, now, DELIVERY_BUDGET, POLL_GAP, &[]).expect("fixture bounds")
            }

            fn acquire(gate: &mut Gate, startup: &Captured, lease: &Captured) {
                assert_eq!(startup.admit(gate, 0), Ok(Intent::Withdraw));
                assert!(matches!(
                    lease.admit(gate, 7),
                    Ok(Intent::Lease { deadline: 36, .. })
                ));
            }

            #[test]
            fn producer_notices_keep_conservative_deadlines_through_the_envelope() -> TestResult {
                let [startup, lease, renewal, _] = capture(EPOCH, 0)?;
                let mut gate = gate(EPOCH, 0);
                acquire(&mut gate, &startup, &lease);
                // The real serializer reported 53 remaining at sample 27.
                // Delivery took one second, but the full budget is deducted.
                assert!(matches!(
                    renewal.admit(&mut gate, 28),
                    Ok(Intent::Lease { deadline: 77, .. })
                ));
                assert_eq!(gate.poll(55, true), Ok(Intent::Hold));
                assert_eq!(gate.poll(76, true), Ok(Intent::Hold));
                assert_eq!(gate.poll(77, true), Err(Failure::TimeUnsafe));
                assert_eq!(gate.poll(77, true), Err(Failure::Fenced));
                Ok(())
            }

            #[test]
            fn restart_fences_the_old_gate_and_requires_a_new_epoch() -> TestResult {
                let [startup, lease, renewal, _] = capture(EPOCH, 0)?;
                let [restarted, new_lease, _, _] = capture(EPOCH + 1, 9)?;
                let mut active = gate(EPOCH, 0);
                acquire(&mut active, &startup, &lease);
                assert_eq!(
                    restarted.admit(&mut active, 9),
                    Err(Failure::UntrustedRecord)
                );
                assert_eq!(renewal.admit(&mut active, 27), Err(Failure::Fenced));

                let mut new_gate = gate(EPOCH + 1, 9);
                assert_eq!(restarted.admit(&mut new_gate, 9), Ok(Intent::Withdraw));
                assert!(matches!(
                    new_lease.admit(&mut new_gate, 16),
                    Ok(Intent::Lease { deadline: 45, .. })
                ));

                // A queued startup arriving within budget at a new gate
                // has the right sequence and reason but the wrong epoch.
                let mut waiting = gate(EPOCH + 2, 1);
                assert_eq!(
                    startup.admit(&mut waiting, 1),
                    Err(Failure::UntrustedRecord)
                );
                assert_eq!(waiting.poll(1, true), Err(Failure::Fenced));
                Ok(())
            }

            #[test]
            fn a_missing_notice_fences_even_if_the_next_frame_is_timely() -> TestResult {
                let [startup, lease, renewal, shutdown] = capture(EPOCH, 0)?;
                let mut gate = gate(EPOCH, 0);
                acquire(&mut gate, &startup, &lease);
                assert_eq!(shutdown.admit(&mut gate, 27), Err(Failure::UntrustedRecord));
                assert_eq!(renewal.admit(&mut gate, 27), Err(Failure::Fenced));
                Ok(())
            }

            #[test]
            fn buffered_renewal_past_the_delivery_budget_fences_before_lease_expiry() -> TestResult
            {
                let [startup, lease, renewal, shutdown] = capture(EPOCH, 0)?;
                let mut gate = gate(EPOCH, 0);
                acquire(&mut gate, &startup, &lease);
                // Within the poll bound and before deadline 36, but 5 seconds
                // elapsed since sample 27: the renewal cannot be trusted.
                assert_eq!(renewal.admit(&mut gate, 32), Err(Failure::TimeUnsafe));
                assert_eq!(shutdown.admit(&mut gate, 32), Err(Failure::Fenced));
                Ok(())
            }
        }

        fn consumer() -> io::Result<(
            torii_dhcp::wan_reconcile::Reconciler<RecordingExecutor>,
            RecordingExecutor,
        )> {
            use torii_dhcp::wan_reconcile::{Reconciler, Scope};
            let executor = RecordingExecutor::default();
            let reconciler = Reconciler::new(
                executor.clone(),
                Scope {
                    interface_index: 2,
                    route_table: 100,
                    dns_slot: "wan".into(),
                },
                vec![],
                0,
                2,
                10,
                100,
            )?;
            Ok((reconciler, executor))
        }

        #[test]
        fn producer_jump_records_use_remaining_time_for_consumer_acquisition_and_renewal()
        -> io::Result<()> {
            let lines = jump_records()?;
            assert_eq!(lines.len(), 4);
            assert_eq!(lines[0], "withdraw reason=startup");
            assert!(lines[1].ends_with("renew_in=13 rebind_in=23 expires_in=33"));
            assert!(lines[2].ends_with("renew_in=13 rebind_in=33 expires_in=53"));
            assert_eq!(lines[3], "withdraw reason=shutdown");
            let (mut reconciler, executor) = consumer()?;
            reconciler.record(0, true, &lines[0])?;
            reconciler.record(7, true, &lines[1])?;
            for time in [12, 17, 22] {
                reconciler.tick(time, true)?;
            }
            reconciler.record(27, true, &lines[2])?;
            assert!(executor.0.borrow().last().is_some_and(Option::is_some));
            // Renewal expires no later than its producer deadline less delivery bound.
            for time in [37, 47, 57, 67, 77] {
                reconciler.tick(time, true)?;
            }
            assert!(reconciler.tick(78, true).is_err());
            assert!(executor.0.borrow().last().is_some_and(Option::is_none));
            Ok(())
        }

        #[test]
        fn consumer_suspend_jump_withdraws_and_fences_queued_renewal() -> io::Result<()> {
            let lines = jump_records()?;
            let (mut reconciler, executor) = consumer()?;
            reconciler.record(0, true, &lines[0])?;
            reconciler.record(7, true, &lines[1])?;
            // A jump beyond the polling bound is stale even while producer is alive.
            assert!(reconciler.tick(27, true).is_err());
            assert!(executor.0.borrow().last().is_some_and(Option::is_none));
            assert!(reconciler.record(28, true, &lines[2]).is_err());
            assert!(executor.0.borrow().last().is_some_and(Option::is_none));
            Ok(())
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn linux_boot_clock_is_available_and_nondecreasing() -> io::Result<()> {
            let first = super::boot_seconds()?;
            assert!(super::boot_seconds()? >= first);
            Ok(())
        }

        #[test]
        fn settings_reject_path_and_non_unicast_identity() {
            assert!(parse_interface("eth0").is_ok());
            for bad in ["", "..", "foo/bar", "bad name", "1234567890123456"] {
                assert!(parse_interface(bad).is_err());
            }
            assert_eq!(
                parse_mac("02:54:00:12:34:56").ok(),
                Some([2, 84, 0, 18, 52, 86])
            );
            for bad in [
                "00:00:00:00:00:00",
                "ff:ff:ff:ff:ff:ff",
                "2:54:00:12:34:56",
                "xx:54:00:12:34:56",
            ] {
                assert!(parse_mac(bad).is_err());
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    service::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Linux only",
    ))
}
