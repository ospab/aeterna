// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Transport-independent Wi-Fi control state for one interface.
//! The system service, not an individual frontend, owns this state. These types
//! neither authorize callers nor transport credentials or operate hardware.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanGeneration(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkId {
    pub generation: ScanGeneration,
    pub index: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttemptId(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Unavailable,
    Disconnected,
    Authenticating(AttemptId),
    AcquiringAddress(AttemptId),
    Ready(AttemptId),
    Disconnecting(AttemptId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartError {
    Unavailable,
    Busy,
    StaleNetwork,
    IdExhausted,
}

pub struct InterfaceState {
    phase: Phase,
    scan_generation: ScanGeneration,
    scan_count: u16,
    next_attempt: u64,
}

impl InterfaceState {
    pub const fn new() -> Self {
        Self { phase: Phase::Unavailable, scan_generation: ScanGeneration(0),
            scan_count: 0, next_attempt: 0 }
    }

    pub fn phase(&self) -> Phase { self.phase }

    /// The service calls this only from actual driver observations.
    pub fn set_available(&mut self, available: bool) {
        if available {
            if self.phase == Phase::Unavailable {
                self.phase = Phase::Disconnected;
            }
        } else {
            self.scan_count = 0;
            self.phase = Phase::Unavailable;
        }
    }

    /// Publish metadata and the bounded cached network list atomically in the service.
    pub fn publish_scan(&mut self, count: u16) -> Result<ScanGeneration, StartError> {
        if self.phase == Phase::Unavailable { return Err(StartError::Unavailable); }
        let next = self.scan_generation.0.checked_add(1).ok_or(StartError::IdExhausted)?;
        self.scan_generation = ScanGeneration(next);
        self.scan_count = count;
        Ok(self.scan_generation)
    }

    /// Record an accepted, authorized attempt. Acceptance is not association.
    pub fn start(&mut self, network: NetworkId) -> Result<AttemptId, StartError> {
        match self.phase {
            Phase::Unavailable => return Err(StartError::Unavailable),
            Phase::Disconnected => {}
            _ => return Err(StartError::Busy),
        }
        if network.generation != self.scan_generation || network.index >= self.scan_count {
            return Err(StartError::StaleNetwork);
        }
        self.next_attempt = self.next_attempt.checked_add(1).ok_or(StartError::IdExhausted)?;
        let id = AttemptId(self.next_attempt);
        self.phase = Phase::Authenticating(id);
        Ok(id)
    }

    pub fn associated(&mut self, id: AttemptId) -> bool {
        self.transition(Phase::Authenticating(id), Phase::AcquiringAddress(id))
    }

    /// A configured local address does not prove upstream Internet access.
    pub fn address_configured(&mut self, id: AttemptId) -> bool {
        self.transition(Phase::AcquiringAddress(id), Phase::Ready(id))
    }

    /// Cancel or disconnect. Keep waiting for backend confirmation; reject late success.
    pub fn request_disconnect(&mut self, id: AttemptId) -> bool {
        match self.phase {
            Phase::Authenticating(current) | Phase::AcquiringAddress(current) | Phase::Ready(current)
                if current == id => {
                    self.phase = Phase::Disconnecting(id);
                    true
                }
            _ => false,
        }
    }

    /// Confirmed failure, disconnect, or loss of association for this attempt.
    pub fn ended(&mut self, id: AttemptId) -> bool {
        match self.phase {
            Phase::Authenticating(current) | Phase::AcquiringAddress(current) | Phase::Ready(current)
                | Phase::Disconnecting(current) if current == id => {
                    self.phase = Phase::Disconnected;
                    true
                }
            _ => false,
        }
    }

    fn transition(&mut self, before: Phase, after: Phase) -> bool {
        if self.phase != before { return false; }
        self.phase = after;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_unavailable_and_rejects_stale_cached_selection() {
        let mut state = InterfaceState::new();
        assert_eq!(state.publish_scan(1), Err(StartError::Unavailable));
        state.set_available(true);
        let old = state.publish_scan(1).unwrap();
        let fresh = state.publish_scan(2).unwrap();
        assert_eq!(state.start(NetworkId { generation: old, index: 0 }), Err(StartError::StaleNetwork));
        assert_eq!(state.start(NetworkId { generation: fresh, index: 2 }), Err(StartError::StaleNetwork));
        assert_eq!(state.phase(), Phase::Disconnected);
    }

    #[test]
    fn acceptance_association_address_and_disconnect_are_distinct() {
        let mut state = InterfaceState::new();
        state.set_available(true);
        let generation = state.publish_scan(1).unwrap();
        let network = NetworkId { generation, index: 0 };
        let id = state.start(network).unwrap();
        assert_eq!(state.start(network), Err(StartError::Busy));
        assert!(!state.address_configured(id));
        assert!(state.associated(id));
        assert_eq!(state.phase(), Phase::AcquiringAddress(id));
        assert!(state.address_configured(id));
        assert_eq!(state.phase(), Phase::Ready(id));
        assert!(state.request_disconnect(id));
        assert_eq!(state.phase(), Phase::Disconnecting(id));
        assert!(state.ended(id));
        assert_eq!(state.phase(), Phase::Disconnected);
    }

    #[test]
    fn cancellation_and_device_loss_ignore_late_driver_success() {
        let mut state = InterfaceState::new();
        state.set_available(true);
        let generation = state.publish_scan(1).unwrap();
        let network = NetworkId { generation, index: 0 };
        let first = state.start(network).unwrap();
        assert!(state.request_disconnect(first));
        assert!(!state.associated(first));
        assert!(state.ended(first));
        let second = state.start(network).unwrap();
        assert_ne!(first, second);
        assert!(!state.ended(first));
        state.set_available(false);
        assert!(!state.associated(second));
        state.set_available(true);
        assert_eq!(state.start(network), Err(StartError::StaleNetwork));
    }
}
