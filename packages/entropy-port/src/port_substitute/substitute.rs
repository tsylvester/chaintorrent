//! Stateful [`EntropyPortSubstitute`] construction, runtime fault-schedule administration, secret-free `Debug` and `snapshot` observation, and secret-free `Display` and `std::error::Error` implementations for [`EntropySubstituteError`] and [`EntropySubstituteMemberError`].

use std::sync::Mutex;

use crate::declaration::{EntropyDeclaration, EntropyHandleScope};

use super::interface::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParams, EntropyPortSubstituteReturn,
    EntropySubstituteActiveMode, EntropySubstituteControlReturn, EntropySubstituteError,
    EntropySubstituteFaultDirective, EntropySubstituteFaultKind, EntropySubstituteInitialState,
    EntropySubstituteMemberError, EntropySubstituteMutableState, EntropySubstituteSnapshot,
    EntropySubstituteSnapshotReturn,
};

impl EntropySubstituteFaultKind {
    /// Complete ordered array of all three closed [`EntropySubstituteFaultKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::OsSourceUnavailable,
        Self::PreDrawDeadlineElapsed,
        Self::KernelReadInterrupted,
    ];

    /// Returns the total canonical snake-case spelling for this simulated outer-edge fault kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OsSourceUnavailable => "os_source_unavailable",
            Self::PreDrawDeadlineElapsed => "pre_draw_deadline_elapsed",
            Self::KernelReadInterrupted => "kernel_read_interrupted",
        }
    }
}

impl std::fmt::Display for EntropySubstituteFaultKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

pub(super) const fn normalize_healthy_draw_budget(
    healthy_draw_budget: usize,
    fault: EntropySubstituteFaultKind,
) -> EntropySubstituteActiveMode {
    if healthy_draw_budget == 0 {
        EntropySubstituteActiveMode::PersistentFault { fault }
    } else {
        EntropySubstituteActiveMode::HealthyDrawBudgetCountdown {
            remaining_healthy_draws: healthy_draw_budget,
            fault,
        }
    }
}

pub(super) const fn normalize_transient_fault_count(
    remaining_fault_count: usize,
    fault: EntropySubstituteFaultKind,
) -> EntropySubstituteActiveMode {
    if remaining_fault_count == 0 {
        EntropySubstituteActiveMode::Healthy
    } else {
        EntropySubstituteActiveMode::TransientFaultCountdown {
            remaining_fault_count,
            fault,
        }
    }
}

impl EntropyPortSubstitute {
    /// Constructs a holder-scoped [`EntropyPortSubstitute`] in an explicit initial service state with zero hidden defaults.
    ///
    /// # Errors
    ///
    /// Returns [`EntropySubstituteError::HandleScopeValidation`] when `params.handle_scope` widens beyond `params.declaration.draw_bounds()`.
    pub fn try_new(params: EntropyPortSubstituteConstructorParams) -> EntropyPortSubstituteReturn {
        let effective_declaration = params
            .declaration
            .try_with_handle_scope(params.handle_scope)
            .map_err(EntropySubstituteError::HandleScopeValidation)?;

        let initial_mutable = match params.initial_state {
            EntropySubstituteInitialState::SeededHealthy { seed } => {
                EntropySubstituteMutableState {
                    seed,
                    total_call_count: 0,
                    emitted_draw_count: 0,
                    next_draw_sequence: 0,
                    active_mode: EntropySubstituteActiveMode::Healthy,
                    recorded_calls: Vec::new(),
                }
            }
            EntropySubstituteInitialState::AlwaysUnavailable => EntropySubstituteMutableState {
                seed: 0,
                total_call_count: 0,
                emitted_draw_count: 0,
                next_draw_sequence: 0,
                active_mode: EntropySubstituteActiveMode::PersistentFault {
                    fault: EntropySubstituteFaultKind::OsSourceUnavailable,
                },
                recorded_calls: Vec::new(),
            },
            EntropySubstituteInitialState::DeadlineAlwaysElapsed => EntropySubstituteMutableState {
                seed: 0,
                total_call_count: 0,
                emitted_draw_count: 0,
                next_draw_sequence: 0,
                active_mode: EntropySubstituteActiveMode::PersistentFault {
                    fault: EntropySubstituteFaultKind::PreDrawDeadlineElapsed,
                },
                recorded_calls: Vec::new(),
            },
            EntropySubstituteInitialState::ReadAlwaysInterrupted => EntropySubstituteMutableState {
                seed: 0,
                total_call_count: 0,
                emitted_draw_count: 0,
                next_draw_sequence: 0,
                active_mode: EntropySubstituteActiveMode::PersistentFault {
                    fault: EntropySubstituteFaultKind::KernelReadInterrupted,
                },
                recorded_calls: Vec::new(),
            },
            EntropySubstituteInitialState::FailAfterHealthyDraws {
                seed,
                healthy_draw_budget,
                fault,
            } => EntropySubstituteMutableState {
                seed,
                total_call_count: 0,
                emitted_draw_count: 0,
                next_draw_sequence: 0,
                active_mode: normalize_healthy_draw_budget(healthy_draw_budget, fault),
                recorded_calls: Vec::new(),
            },
            EntropySubstituteInitialState::TransientFaultsThenHealthy {
                seed,
                remaining_fault_count,
                fault,
            } => EntropySubstituteMutableState {
                seed,
                total_call_count: 0,
                emitted_draw_count: 0,
                next_draw_sequence: 0,
                active_mode: normalize_transient_fault_count(remaining_fault_count, fault),
                recorded_calls: Vec::new(),
            },
        };

        Ok(Self {
            effective_declaration,
            handle_scope: params.handle_scope,
            state: Mutex::new(initial_mutable),
        })
    }

    /// Returns the holder-scoped [`EntropyDeclaration`] enforced on every receipt acceptance check.
    #[must_use]
    pub const fn effective_declaration(&self) -> EntropyDeclaration {
        self.effective_declaration
    }

    /// Returns the holder's least-authority [`EntropyHandleScope`].
    #[must_use]
    pub const fn handle_scope(&self) -> EntropyHandleScope {
        self.handle_scope
    }

    /// Updates the substitute's runtime fault-injection schedule while preserving stream seed, draw sequence, and call history.
    ///
    /// # Errors
    ///
    /// Returns [`EntropySubstituteError::ZeroInjectedFaultCount`] when `directive` specifies `FailNextDraws { count: 0, .. }` and [`EntropySubstituteError::StateLockPoisoned`] when the internal [`Mutex`] is poisoned.
    pub fn inject_fault(
        &self,
        directive: EntropySubstituteFaultDirective,
    ) -> EntropySubstituteControlReturn {
        if let EntropySubstituteFaultDirective::FailNextDraws { count: 0, fault: _ } = directive {
            return Err(EntropySubstituteError::ZeroInjectedFaultCount);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| EntropySubstituteError::StateLockPoisoned)?;
        let next_mode = match directive {
            EntropySubstituteFaultDirective::RestoreHealthy => EntropySubstituteActiveMode::Healthy,
            EntropySubstituteFaultDirective::FailNextDraws { count, fault } => {
                EntropySubstituteActiveMode::TransientFaultCountdown {
                    remaining_fault_count: count,
                    fault,
                }
            }
            EntropySubstituteFaultDirective::LatchPersistentFault { fault } => {
                EntropySubstituteActiveMode::PersistentFault { fault }
            }
            EntropySubstituteFaultDirective::FailAfterRemainingHealthyDraws {
                healthy_draw_budget,
                fault,
            } => normalize_healthy_draw_budget(healthy_draw_budget, fault),
        };
        guard.active_mode = next_mode;
        drop(guard);
        Ok(next_mode)
    }

    /// Captures a secret-free point-in-time snapshot of the substitute's active counters, fault schedule, and recorded call history.
    ///
    /// # Errors
    ///
    /// Returns [`EntropySubstituteError::StateLockPoisoned`] when the internal [`Mutex`] is poisoned.
    pub fn snapshot(&self) -> EntropySubstituteSnapshotReturn {
        let guard = self
            .state
            .lock()
            .map_err(|_| EntropySubstituteError::StateLockPoisoned)?;
        let snap = EntropySubstituteSnapshot {
            effective_declaration: self.effective_declaration,
            handle_scope: self.handle_scope,
            seed: guard.seed,
            total_call_count: guard.total_call_count,
            emitted_draw_count: guard.emitted_draw_count,
            next_draw_sequence: guard.next_draw_sequence,
            active_mode: guard.active_mode,
            recorded_calls: guard.recorded_calls.clone(),
        };
        drop(guard);
        Ok(snap)
    }
}

impl std::fmt::Debug for EntropyPortSubstitute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Ok(guard) = self.state.lock() {
            let total_call_count = guard.total_call_count;
            let emitted_draw_count = guard.emitted_draw_count;
            let next_draw_sequence = guard.next_draw_sequence;
            let active_mode = guard.active_mode;
            let recorded_call_count = guard.recorded_calls.len();
            drop(guard);
            f.debug_struct("EntropyPortSubstitute")
                .field("effective_declaration", &self.effective_declaration)
                .field("handle_scope", &self.handle_scope)
                .field("total_call_count", &total_call_count)
                .field("emitted_draw_count", &emitted_draw_count)
                .field("next_draw_sequence", &next_draw_sequence)
                .field("active_mode", &active_mode)
                .field("recorded_call_count", &recorded_call_count)
                .finish()
        } else {
            f.debug_struct("EntropyPortSubstitute")
                .field("effective_declaration", &self.effective_declaration)
                .field("handle_scope", &self.handle_scope)
                .field("lock_poisoned", &true)
                .finish()
        }
    }
}

impl std::fmt::Display for EntropySubstituteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HandleScopeValidation(inner) => {
                write!(
                    f,
                    "entropy port substitute handle scope validation failed: {inner}"
                )
            }
            Self::ZeroInjectedFaultCount => {
                f.write_str("entropy port substitute transient fault count must be nonzero")
            }
            Self::StateLockPoisoned => {
                f.write_str("entropy port substitute internal state mutex is poisoned")
            }
        }
    }
}

impl std::error::Error for EntropySubstituteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::HandleScopeValidation(inner) => Some(inner),
            Self::ZeroInjectedFaultCount | Self::StateLockPoisoned => None,
        }
    }
}

impl std::fmt::Display for EntropySubstituteMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedRequestReceipt(inner) => {
                write!(
                    f,
                    "entropy port substitute rejected malformed request receipt: {inner}"
                )
            }
            Self::InjectedFault { fault, call_index } => {
                write!(
                    f,
                    "entropy port substitute injected pre-effect fault '{}' at call index {call_index}",
                    fault.name()
                )
            }
            Self::CallHistoryCapacityReached { max_recorded_calls } => {
                write!(
                    f,
                    "entropy port substitute call history capacity {max_recorded_calls} reached"
                )
            }
            Self::SequenceCounterOverflow => {
                f.write_str("entropy port substitute sequence or call counter overflowed")
            }
            Self::StreamDerivation(inner) => {
                write!(
                    f,
                    "entropy port substitute deterministic stream derivation failed: {inner}"
                )
            }
            Self::DrawEncoding(inner) => {
                write!(f, "entropy port substitute draw encoding failed: {inner}")
            }
            Self::StateLockPoisoned => {
                f.write_str("entropy port substitute internal state mutex is poisoned")
            }
        }
    }
}

impl std::error::Error for EntropySubstituteMemberError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MalformedRequestReceipt(inner) | Self::DrawEncoding(inner) => Some(inner),
            Self::StreamDerivation(inner) => Some(inner),
            Self::InjectedFault { .. }
            | Self::CallHistoryCapacityReached { .. }
            | Self::SequenceCounterOverflow
            | Self::StateLockPoisoned => None,
        }
    }
}
