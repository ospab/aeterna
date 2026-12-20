// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Privileged Wi-Fi request handling. There is deliberately no command or
//! syscall endpoint until the driver and transport can supply real results.

#[path = "../user/liboos/src/wifi.rs"]
mod state;

pub(crate) use state::{AttemptId, InterfaceState, NetworkId, Phase};

/// Scratch storage owned by the recipient of a private connection request.
/// The request and credential deliberately have no `Debug` implementation.
pub(crate) struct Credential<'a>(&'a mut [u8]);

impl<'a> Credential<'a> {
    pub(crate) fn new(bytes: &'a mut [u8]) -> Self { Self(bytes) }
}

impl Drop for Credential<'_> {
    fn drop(&mut self) {
        for byte in &mut *self.0 {
            // SAFETY: this exclusive borrow is valid for one byte. Volatile
            // writes keep the clearing from being removed as a dead store.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
    }
}

pub(crate) enum Request<'a> {
    Scan,
    Connect { network: NetworkId, credential: Option<Credential<'a>> },
    Disconnect { attempt: AttemptId },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Accepted {
    ScanQueued,
    Connecting(AttemptId),
    Disconnecting(AttemptId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Rejected {
    Denied,
    Unavailable,
    Busy,
    StaleSelection,
    StaleAttempt,
    InvalidCredential,
    BackendRejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BackendRejected;

/// Implemented by the trusted backend. Return success only if work was queued.
/// Implementations must not echo credentials and must clear any owned copy.
/// Firmware and association results arrive separately, with the supplied attempt ID.
pub(crate) trait Driver {
    fn scan(&mut self) -> Result<(), BackendRejected>;
    fn connect(&mut self, network: NetworkId, attempt: AttemptId, credential: Option<&[u8]>)
        -> Result<(), BackendRejected>;
    fn disconnect(&mut self, attempt: AttemptId) -> Result<(), BackendRejected>;
}

fn dispatch(
    state: &mut InterfaceState,
    backend: Option<&mut dyn Driver>,
    request: Request<'_>,
    authorize: impl FnOnce(&'static str) -> bool,
) -> Result<Accepted, Rejected> {
    let Some(backend) = backend else { return Err(Rejected::Unavailable); };
    if state.phase() == Phase::Unavailable { return Err(Rejected::Unavailable); }
    let label = match &request {
        Request::Scan => "scan for Wi-Fi networks",
        Request::Connect { .. } => "connect to Wi-Fi",
        Request::Disconnect { .. } => "disconnect Wi-Fi",
    };
    if !authorize(label) { return Err(Rejected::Denied); }

    match request {
        Request::Scan => {
            backend.scan().map_err(|_| Rejected::BackendRejected)?;
            Ok(Accepted::ScanQueued)
        }
        Request::Connect { network, credential } => {
            // The first service transport is bounded. The backend must still
            // validate the mode/credential against authoritative scan metadata.
            if credential.as_ref().is_some_and(|c| c.0.is_empty() || c.0.len() > 64) {
                return Err(Rejected::InvalidCredential);
            }
            let attempt = state.start(network).map_err(|reason| match reason {
                state::StartError::Unavailable => Rejected::Unavailable,
                state::StartError::Busy | state::StartError::IdExhausted => Rejected::Busy,
                state::StartError::StaleNetwork => Rejected::StaleSelection,
            })?;
            if backend.connect(network, attempt, credential.as_ref().map(|c| &*c.0)).is_err() {
                state.ended(attempt);
                return Err(Rejected::BackendRejected);
            }
            Ok(Accepted::Connecting(attempt))
        }
        Request::Disconnect { attempt } => {
            match state.phase() {
                Phase::Authenticating(id) | Phase::AcquiringAddress(id) | Phase::Ready(id)
                    if id == attempt => {}
                _ => return Err(Rejected::StaleAttempt),
            }
            backend.disconnect(attempt).map_err(|_| Rejected::BackendRejected)?;
            state.request_disconnect(attempt);
            Ok(Accepted::Disconnecting(attempt))
        }
    }
}

/// Call only on the kernel path of the original requester's task. Do not call
/// from an anonymous worker or after entering `rights::as_system`.
pub(crate) fn dispatch_current(
    state: &mut InterfaceState, backend: Option<&mut dyn Driver>, request: Request<'_>,
) -> Result<Accepted, Rejected> {
    use crate::core::{rights, scheduler::{self, Capability}};

    // In the existing rights layer, a task without a session user is implicitly
    // trusted. This user-facing path must instead reject that case outright.
    if rights::user().is_none() || !scheduler::has_capability(Capability::Net) {
        return Err(Rejected::Denied);
    }
    rights::command_scope(|| dispatch(state, backend, request, rights::elevate))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Mock {
        scans: u32,
        connects: u32,
        disconnects: u32,
        reject: bool,
    }

    impl Driver for Mock {
        fn scan(&mut self) -> Result<(), BackendRejected> {
            self.scans += 1;
            Ok(())
        }
        fn connect(&mut self, _: NetworkId, _: AttemptId, _: Option<&[u8]>)
            -> Result<(), BackendRejected> {
            self.connects += 1;
            if self.reject { Err(BackendRejected) } else { Ok(()) }
        }
        fn disconnect(&mut self, _: AttemptId) -> Result<(), BackendRejected> {
            self.disconnects += 1;
            if self.reject { Err(BackendRejected) } else { Ok(()) }
        }
    }

    fn active() -> (InterfaceState, NetworkId) {
        let mut state = InterfaceState::new();
        state.set_available(true);
        let generation = state.publish_scan(1).unwrap();
        (state, NetworkId { generation, index: 0 })
    }

    #[test]
    fn denied_and_unavailable_never_call_driver_and_clear_storage() {
        let (mut state, network) = active();
        let mut mock = Mock::default();
        let mut secret = *b"synthetic_secret";
        assert_eq!(dispatch(&mut state, Some(&mut mock),
            Request::Connect { network, credential: Some(Credential::new(&mut secret)) },
            |label| { assert_eq!(label, "connect to Wi-Fi"); false }), Err(Rejected::Denied));
        assert_eq!(secret, [0; 16]);
        assert_eq!(mock.connects, 0);
        let mut secret = *b"synthetic_secret";
        assert_eq!(dispatch(&mut state, None,
            Request::Connect { network, credential: Some(Credential::new(&mut secret)) },
            |_| panic!("unavailable backend must not prompt")), Err(Rejected::Unavailable));
        assert_eq!(secret, [0; 16]);
        assert_eq!(state.phase(), Phase::Disconnected);
    }

    #[test]
    fn authorized_requests_queue_and_only_real_events_complete_them() {
        let (mut state, network) = active();
        let mut mock = Mock::default();
        assert_eq!(dispatch(&mut state, Some(&mut mock), Request::Scan,
            |label| label == "scan for Wi-Fi networks"), Ok(Accepted::ScanQueued));
        let mut secret = [b'x'; 63];
        let Accepted::Connecting(attempt) = dispatch(&mut state, Some(&mut mock),
            Request::Connect { network, credential: Some(Credential::new(&mut secret)) },
            |_| true).unwrap() else { panic!("wrong reply"); };
        assert_eq!(secret, [0; 63]);
        assert_eq!(state.phase(), Phase::Authenticating(attempt));
        assert_eq!(dispatch(&mut state, Some(&mut mock), Request::Disconnect { attempt },
            |label| label == "disconnect Wi-Fi"), Ok(Accepted::Disconnecting(attempt)));
        assert!(!state.associated(attempt));
        assert!(state.ended(attempt));
        assert_eq!((mock.scans, mock.connects, mock.disconnects), (1, 1, 1));
    }

    #[test]
    fn rejected_submission_restores_state_and_oversize_never_reaches_backend() {
        let (mut state, network) = active();
        let mut mock = Mock { reject: true, ..Mock::default() };
        let mut oversized = [b'x'; 65];
        assert_eq!(dispatch(&mut state, Some(&mut mock),
            Request::Connect { network, credential: Some(Credential::new(&mut oversized)) },
            |_| true), Err(Rejected::InvalidCredential));
        assert_eq!(oversized, [0; 65]);
        assert_eq!(mock.connects, 0);
        let mut secret = [b'x'; 8];
        assert_eq!(dispatch(&mut state, Some(&mut mock),
            Request::Connect { network, credential: Some(Credential::new(&mut secret)) },
            |_| true), Err(Rejected::BackendRejected));
        assert_eq!(secret, [0; 8]);
        assert_eq!(state.phase(), Phase::Disconnected);
    }
}
