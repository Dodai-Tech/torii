//! Injected lifecycle boundary for a pre-existing, explicitly trusted instance.
//!
//! No Incus transport, creation, DNS adoption or host networking is provided.

use std::path::{Component, Path, PathBuf};

use super::lifecycle::LifecyclePlan;

/// Validated absolute Unix socket path. This does not authenticate the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEndpoint(PathBuf);

impl LocalEndpoint {
    /// Reject relative paths, parent traversal and empty paths.
    ///
    /// # Errors
    /// Returns an error for paths with traversal or without a filename.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, &'static str> {
        let path = path.into();
        if !path.is_absolute()
            || path.file_name().is_none()
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err("expected absolute local socket path without parent traversal");
        }
        Ok(Self(path))
    }

    /// The local socket path; no connection has been made.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// Explicit operator authorization to manage this catalog-backed app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustDecision {
    /// The operator has not opted in.
    NotApproved,
    /// The operator explicitly trusts the app and selected host.
    Approved,
}

/// Instance state observed by the adapter, not app health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No instance exists.
    Absent,
    /// Instance is stopped.
    Stopped,
    /// Instance is running.
    Running,
    /// Transitional or unknown state; no action is safe.
    Other,
}

/// Complete effective instance attributes supplied by a trusted transport.
///
/// The adapter must reject incomplete responses, inherited devices/config, and
/// unrecognized keys rather than asserting `restricted` based on a partial view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// Reported instance name.
    pub instance: String,
    /// Reported Torii app ownership marker (not authentication).
    pub app_id: String,
    /// Selected immutable image fingerprint, independently resolved by adapter.
    pub image_fingerprint: String,
    /// Effective network reference, not a network-isolation assertion.
    pub network: String,
    /// True only after validating container type, unprivileged/nesting=false,
    /// empty profiles, no extra devices or WAN publishing, and expected root
    /// storage, network and resource limits against the plan.
    pub restricted: bool,
    /// True only when the adapter has established that no instance operation
    /// or previously submitted request can still change this instance.
    pub quiescent: bool,
    /// Current runtime state.
    pub state: State,
    /// Nonempty opaque revision suitable for a server-enforced conditional operation.
    pub revision: String,
}

/// Outcome of an authorized transition. It does not imply application health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The desired runtime state was already observed.
    Already,
    /// A request was accepted or remains unresolved; poll inspect before retrying.
    Pending,
}

/// Result of a conditional request by an injected transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submission {
    /// The daemon accepted an asynchronous operation, not necessarily completed.
    Accepted,
    /// The daemon rejected a stale precondition and did not apply the request.
    Conflict,
}

/// A future Incus adapter. This trait alone does not provide transport security.
///
/// `inspect` must obtain complete effective properties and `transition` must
/// atomically enforce the supplied revision; adapters must not emulate the
/// conditional check with a separate non-atomic read. Failure after submission
/// may be ambiguous and must be treated as potentially applied.
pub trait Transport {
    /// Transport-specific error.
    type Error;
    /// Inspect the named instance. `None` means absent, not a transport failure.
    fn inspect(
        &mut self,
        endpoint: &LocalEndpoint,
        instance: &str,
    ) -> Result<Option<Observed>, Self::Error>;
    /// Submit only a start/stop transition conditional on the observed revision.
    fn transition(
        &mut self,
        endpoint: &LocalEndpoint,
        instance: &str,
        desired: State,
        revision: &str,
    ) -> Result<Submission, Self::Error>;
}

/// Lifecycle boundary errors.
#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// The operator did not explicitly approve the app and host.
    NotApproved,
    /// The instance does not exist; this boundary never creates one.
    Absent,
    /// Observed identity, effective restrictions, state, or revision was unsafe.
    UnsafeObservation,
    /// A previously submitted request is not yet resolved; no new request was sent.
    Pending,
    /// A concurrent change invalidated the conditional request.
    Conflict,
    /// A transport failure; a submitted operation may have taken effect.
    Transport(E),
}

/// Controller for one explicitly approved plan and a local endpoint.
///
/// This object is not restart durable. A caller must reconcile outstanding
/// asynchronous operations before constructing a new controller after restart.
#[derive(Debug)]
pub struct Backend<T> {
    endpoint: LocalEndpoint,
    plan: LifecyclePlan,
    transport: T,
    pending: Option<State>,
}

impl<T: Transport> Backend<T> {
    /// Construct a backend without connecting to Incus.
    ///
    /// # Errors
    /// Rejects requests without explicit trust approval.
    pub fn new(
        endpoint: LocalEndpoint,
        plan: LifecyclePlan,
        decision: TrustDecision,
        transport: T,
    ) -> Result<Self, Error<T::Error>> {
        if decision != TrustDecision::Approved {
            return Err(Error::NotApproved);
        }
        Ok(Self {
            endpoint,
            plan,
            transport,
            pending: None,
        })
    }

    /// Inspect and validate effective instance properties; absence is reported explicitly.
    /// A pending request clears only after observing its requested state.
    ///
    /// # Errors
    /// Returns a transport error or rejects any unsafe or incomplete observation.
    pub fn inspect(&mut self) -> Result<State, Error<T::Error>> {
        let Some(observed) = self
            .transport
            .inspect(&self.endpoint, &self.plan.selection().instance)
            .map_err(Error::Transport)?
        else {
            return if self.pending.is_some() {
                Err(Error::Pending)
            } else {
                Ok(State::Absent)
            };
        };
        if observed.instance != self.plan.selection().instance
            || observed.app_id != self.plan.app().app().id()
            || observed.image_fingerprint != self.plan.selection().image_fingerprint
            || observed.network != self.plan.selection().network
            || !observed.restricted
            || !observed.quiescent
            || observed.revision.is_empty()
            || !matches!(observed.state, State::Stopped | State::Running)
        {
            return Err(Error::UnsafeObservation);
        }
        if self.pending == Some(observed.state) {
            self.pending = None;
        }
        Ok(observed.state)
    }

    /// Request start, or return an idempotent no-op if already running.
    ///
    /// # Errors
    /// Rejects absent, unsafe or unresolved instances, transport errors, and conflicts.
    pub fn start(&mut self) -> Result<Outcome, Error<T::Error>> {
        self.change(State::Running)
    }
    /// Request stop, or return an idempotent no-op if already stopped.
    ///
    /// # Errors
    /// Rejects absent, unsafe or unresolved instances, transport errors, and conflicts.
    pub fn stop(&mut self) -> Result<Outcome, Error<T::Error>> {
        self.change(State::Stopped)
    }

    fn change(&mut self, desired: State) -> Result<Outcome, Error<T::Error>> {
        // Validate once and retain the same revision for the conditional operation.
        let observed = self
            .transport
            .inspect(&self.endpoint, &self.plan.selection().instance)
            .map_err(Error::Transport)?
            .ok_or(Error::Absent)?;
        if observed.instance != self.plan.selection().instance
            || observed.app_id != self.plan.app().app().id()
            || observed.image_fingerprint != self.plan.selection().image_fingerprint
            || observed.network != self.plan.selection().network
            || !observed.restricted
            || !observed.quiescent
            || observed.revision.is_empty()
            || !matches!(observed.state, State::Stopped | State::Running)
        {
            return Err(Error::UnsafeObservation);
        }
        if let Some(pending) = self.pending {
            if observed.state == pending {
                self.pending = None;
            } else {
                return Err(Error::Pending);
            }
        }
        if observed.state == desired {
            return Ok(Outcome::Already);
        }
        // Mark before calling: even an error can represent an accepted request.
        self.pending = Some(desired);
        match self
            .transport
            .transition(
                &self.endpoint,
                &observed.instance,
                desired,
                &observed.revision,
            )
            .map_err(Error::Transport)?
        {
            Submission::Accepted => Ok(Outcome::Pending),
            Submission::Conflict => {
                self.pending = None;
                Err(Error::Conflict)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::{self, Architecture, InstallRequest};
    use crate::incus::lifecycle::{self, Selection};
    use std::{cell::RefCell, rc::Rc};

    const IMAGE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    #[derive(Debug)]
    struct Mock {
        state: Rc<RefCell<Fixture>>,
    }
    #[derive(Debug)]
    struct Fixture {
        observed: Option<Observed>,
        calls: Vec<(State, String)>,
        response: Result<Submission, &'static str>,
    }
    impl Transport for Mock {
        type Error = &'static str;
        fn inspect(&mut self, _: &LocalEndpoint, _: &str) -> Result<Option<Observed>, Self::Error> {
            Ok(self.state.borrow().observed.clone())
        }
        fn transition(
            &mut self,
            _: &LocalEndpoint,
            _: &str,
            state: State,
            revision: &str,
        ) -> Result<Submission, Self::Error> {
            let mut f = self.state.borrow_mut();
            f.calls.push((state, revision.to_owned()));
            f.response
        }
    }
    fn plan() -> LifecyclePlan {
        let catalog = apps::load_catalog(None, None).unwrap();
        let app = apps::plan_install(
            &catalog,
            &InstallRequest {
                app_id: "adguard-home".into(),
                host: "host-1".into(),
                architecture: Architecture::X86_64,
                network: "home-lan".into(),
            },
        )
        .unwrap();
        lifecycle::plan(
            &app,
            Selection {
                instance: "app-1".into(),
                image_fingerprint: IMAGE.into(),
                storage_pool: "pool-1".into(),
                network: "home-lan".into(),
                cpu_count: 2,
                memory_bytes: 4096,
                disk_bytes: 4096,
            },
        )
        .unwrap()
    }
    fn fixture() -> (Backend<Mock>, Rc<RefCell<Fixture>>) {
        let state = Rc::new(RefCell::new(Fixture {
            observed: Some(Observed {
                instance: "app-1".into(),
                app_id: "adguard-home".into(),
                image_fingerprint: IMAGE.into(),
                network: "home-lan".into(),
                restricted: true,
                quiescent: true,
                state: State::Stopped,
                revision: "etag-1".into(),
            }),
            calls: vec![],
            response: Ok(Submission::Accepted),
        }));
        let backend = Backend::new(
            LocalEndpoint::new(std::env::temp_dir().join("incus-unix.socket")).unwrap(),
            plan(),
            TrustDecision::Approved,
            Mock {
                state: state.clone(),
            },
        )
        .unwrap();
        (backend, state)
    }
    #[test]
    fn endpoint_and_opt_in_fail_closed() {
        for path in ["", "relative", "/"] {
            assert!(LocalEndpoint::new(path).is_err());
        }
        assert!(LocalEndpoint::new(std::env::temp_dir().join("run/../socket")).is_err());
        let (_, f) = fixture();
        assert!(matches!(
            Backend::new(
                LocalEndpoint::new(std::env::temp_dir().join("incus.sock")).unwrap(),
                plan(),
                TrustDecision::NotApproved,
                Mock { state: f }
            ),
            Err(Error::NotApproved)
        ));
    }
    #[test]
    fn idempotent_transitions_and_pending_reconciliation() {
        let (mut b, f) = fixture();
        assert_eq!(b.inspect(), Ok(State::Stopped));
        assert_eq!(b.stop(), Ok(Outcome::Already));
        assert_eq!(b.start(), Ok(Outcome::Pending));
        assert_eq!(b.start(), Err(Error::Pending));
        assert_eq!(b.stop(), Err(Error::Pending));
        assert_eq!(f.borrow().calls, [(State::Running, "etag-1".into())]);
        f.borrow_mut().observed.as_mut().unwrap().state = State::Running;
        assert_eq!(b.inspect(), Ok(State::Running));
        assert_eq!(b.start(), Ok(Outcome::Already));
        assert_eq!(b.stop(), Ok(Outcome::Pending));
    }
    #[test]
    fn rejected_untrusted_or_missing_observations_never_submit() {
        for i in 0..8 {
            let (mut b, f) = fixture();
            let mut data = f.borrow_mut();
            let obs = data.observed.as_mut().unwrap();
            match i {
                0 => obs.instance = "other".into(),
                1 => obs.app_id = "other".into(),
                2 => obs.image_fingerprint = "bad".into(),
                3 => obs.network = "wan".into(),
                4 => obs.restricted = false,
                5 => obs.revision.clear(),
                6 => obs.state = State::Other,
                _ => obs.quiescent = false,
            }
            drop(data);
            assert_eq!(b.inspect(), Err(Error::UnsafeObservation));
            assert_eq!(b.start(), Err(Error::UnsafeObservation));
            assert!(f.borrow().calls.is_empty());
        }
        let (mut b, f) = fixture();
        f.borrow_mut().observed = None;
        assert_eq!(b.inspect(), Ok(State::Absent));
        assert_eq!(b.start(), Err(Error::Absent));
        assert!(f.borrow().calls.is_empty());
    }
    #[test]
    fn conflict_can_retry_but_ambiguous_transport_error_cannot() {
        let (mut b, f) = fixture();
        f.borrow_mut().response = Ok(Submission::Conflict);
        assert_eq!(b.start(), Err(Error::Conflict));
        f.borrow_mut().response = Err("timeout");
        assert_eq!(b.start(), Err(Error::Transport("timeout")));
        assert_eq!(b.start(), Err(Error::Pending));
        assert_eq!(f.borrow().calls.len(), 2);
        f.borrow_mut().observed.as_mut().unwrap().state = State::Running;
        assert_eq!(b.start(), Ok(Outcome::Already));
    }
}
