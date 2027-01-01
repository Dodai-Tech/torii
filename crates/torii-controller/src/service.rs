//! Explicitly bound, loopback-only bounded status listener.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::StatusEndpoint;

/// Maximum number of concurrent connections a caller may configure.
pub const MAX_WORKERS: usize = 32;

/// An explicitly configured loopback listener. No socket opens until `bind`.
#[derive(Debug)]
pub struct StatusService {
    listener: TcpListener,
    endpoint: Arc<StatusEndpoint>,
    max_workers: usize,
}

impl StatusService {
    /// Bind an IP loopback address and set a bounded connection limit.
    ///
    /// # Errors
    /// Rejects non-loopback addresses, zero or excessive limits, and socket errors.
    pub fn bind(
        address: SocketAddr,
        max_workers: usize,
        endpoint: StatusEndpoint,
    ) -> io::Result<Self> {
        if !address.ip().is_loopback() || !(1..=MAX_WORKERS).contains(&max_workers) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "loopback address and 1..=32 workers required",
            ));
        }
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            endpoint: Arc::new(endpoint),
            max_workers,
        })
    }

    /// Return the actual local address, including an OS-assigned port.
    ///
    /// # Errors
    /// Returns socket inspection errors.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept until `shutdown` is set, then stop admission and join every worker.
    /// Excess accepted connections are closed without a response. Existing workers
    /// have the endpoint's five-second socket I/O deadline. Peer failures do not
    /// stop the listener. The operating system controls the TCP backlog.
    ///
    /// # Errors
    /// Returns errors on accepting, thread creation, or worker panic, after joining
    /// existing workers. A peer's bad handshake or request is not a service error.
    pub fn run(self, shutdown: &AtomicBool) -> io::Result<()> {
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let mut panicked = false;
        let result = loop {
            let mut i = 0;
            while i < workers.len() {
                if workers[i].is_finished() {
                    if workers.swap_remove(i).join().is_err() {
                        panicked = true;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if panicked {
                break Err(io::Error::other("status worker panicked"));
            }
            if shutdown.load(Ordering::Acquire) {
                break Ok(());
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if workers.len() >= self.max_workers || shutdown.load(Ordering::Acquire) {
                        continue;
                    }
                    if let Err(error) = stream.set_nonblocking(false) {
                        break Err(error);
                    }
                    let endpoint = Arc::clone(&self.endpoint);
                    match thread::Builder::new()
                        .name("torii-status".into())
                        .spawn(move || {
                            let _ = endpoint.serve_connection(stream);
                        }) {
                        Ok(worker) => workers.push(worker),
                        Err(error) => break Err(error),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20))
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        };
        drop(self.listener);
        for worker in workers {
            panicked |= worker.join().is_err();
        }
        if panicked && result.is_ok() {
            Err(io::Error::other("status worker panicked"))
        } else {
            result
        }
    }
}
