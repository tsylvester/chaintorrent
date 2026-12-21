//! Closed identifier constants, canonical spellings, `Display` formatting, `Error::source` delegation, and inner error extractors for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use idempotency_store_port::error::IdempotencyStoreError;

use crate::error::LifecycleError;

use super::interface::{
    LifecycleHostObservationKind, LifecycleReconcileError, LifecycleReconcileResolutionKind,
    LifecycleReconcileSuccessReturn, LifecycleReconcileValidationError,
    LifecycleUnresolvableReason,
};

impl LifecycleHostObservationKind {
    /// Complete closed member set in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Applied,
        Self::PendingExecution,
        Self::ConflictObserved,
        Self::UnresolvableState,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this host observation classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::PendingExecution => "pending_execution",
            Self::ConflictObserved => "conflict_observed",
            Self::UnresolvableState => "unresolvable_state",
        }
    }
}

impl Display for LifecycleHostObservationKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl LifecycleReconcileResolutionKind {
    /// Complete closed member set in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::AlreadySettledReplay,
        Self::SettledFromHostObservation,
        Self::SettledObservedConflict,
        Self::ResumedThroughPort,
        Self::OperatorEscalationRequired,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this reconciliation resolution.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlreadySettledReplay => "already_settled_replay",
            Self::SettledFromHostObservation => "settled_from_host_observation",
            Self::SettledObservedConflict => "settled_observed_conflict",
            Self::ResumedThroughPort => "resumed_through_port",
            Self::OperatorEscalationRequired => "operator_escalation_required",
        }
    }
}

impl Display for LifecycleReconcileResolutionKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Display for LifecycleUnresolvableReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FailedRuntimeState => f.write_str("failed_runtime_state"),
            Self::TransitionalRuntime { runtime_state } => {
                write!(f, "transitional_runtime({})", runtime_state.name())
            }
            Self::InspectionUnsupportedWithoutCrashRepetition { member, operation } => write!(
                f,
                "inspection_unsupported_without_crash_repetition(member={}, operation={})",
                member.name(),
                operation.name()
            ),
        }
    }
}

impl LifecycleReconcileSuccessReturn {
    /// Projects this success-arm outcome onto its closed [`LifecycleReconcileResolutionKind`].
    #[must_use]
    pub const fn resolution_kind(&self) -> LifecycleReconcileResolutionKind {
        match self {
            Self::AlreadySettled(_) => LifecycleReconcileResolutionKind::AlreadySettledReplay,
            Self::SettledFromHost(_) => {
                LifecycleReconcileResolutionKind::SettledFromHostObservation
            }
            Self::ObservedConflict(_) => LifecycleReconcileResolutionKind::SettledObservedConflict,
            Self::Resumed(_) => LifecycleReconcileResolutionKind::ResumedThroughPort,
            Self::EscalationRequired(_) => {
                LifecycleReconcileResolutionKind::OperatorEscalationRequired
            }
        }
    }
}

impl Display for LifecycleReconcileValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroObservationTimestamp => {
                f.write_str("lifecycle reconciliation observation timestamp must be nonzero")
            }
            Self::ScanBatchZero => {
                f.write_str("lifecycle reconciliation scan_batch_limit must be at least 1")
            }
            Self::UnselectedMember { identifier } => write!(
                f,
                "lifecycle member '{}' is not registered for reconciliation",
                identifier.name()
            ),
            Self::ReadOnlyInspection { operation } => write!(
                f,
                "read-only lifecycle inspection '{}' cannot be reconciled",
                operation.name()
            ),
            Self::ExecutionScopeMismatch {
                operation,
                actual_scope,
            } => write!(
                f,
                "execution scope '{}' is incompatible with lifecycle operation '{}'",
                actual_scope.name(),
                operation.name()
            ),
            Self::TargetCommand(err) => {
                write!(f, "target lifecycle command validation failed: {err}")
            }
            Self::CustodySlotMismatch {
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "lapsed stage custody slots mismatch: expected {expected_slots}, observed {actual_slots}"
            ),
            Self::RecordedFingerprintMismatch { .. } => {
                f.write_str("recorded stage input fingerprint disagreed with reconciliation input")
            }
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "unexpected idempotency store output: expected '{}', received '{}'",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::SettledOutcomeDecode(err) => {
                write!(f, "lifecycle outcome receipt decoding failed: {err}")
            }
            Self::OutcomeRecordAssembly(err) => {
                write!(
                    f,
                    "durable idempotency outcome record assembly failed: {err}"
                )
            }
            Self::IdempotencyPrimitive(err) => {
                write!(f, "idempotency primitive construction failed: {err}")
            }
            Self::UnexpectedInspectionTarget {
                expected_target,
                actual_target,
                expected_unit,
                actual_unit,
            } => write!(
                f,
                "inspection target mismatch: expected ({}, {}), observed ({}, {})",
                expected_target.name(),
                expected_unit,
                actual_target.name(),
                actual_unit
            ),
        }
    }
}

impl Error for LifecycleReconcileValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::TargetCommand(err) | Self::SettledOutcomeDecode(err) => Some(err),
            Self::OutcomeRecordAssembly(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::ZeroObservationTimestamp
            | Self::ScanBatchZero
            | Self::UnselectedMember { .. }
            | Self::ReadOnlyInspection { .. }
            | Self::ExecutionScopeMismatch { .. }
            | Self::CustodySlotMismatch { .. }
            | Self::RecordedFingerprintMismatch { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::UnexpectedInspectionTarget { .. } => None,
        }
    }
}

impl LifecycleReconcileError {
    /// Borrows the intact [`IdempotencyStoreError`] when `self` is [`Self::IdempotencyStore`].
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::Validation(_) | Self::Acceptance(_) | Self::LifecyclePort(_) => None,
        }
    }

    /// Borrows the intact [`LifecycleError`] when `self` is [`Self::LifecyclePort`].
    #[must_use]
    pub fn lifecycle_error(&self) -> Option<&LifecycleError> {
        match self {
            Self::LifecyclePort(err) => Some(err.as_ref()),
            Self::Validation(_) | Self::Acceptance(_) | Self::IdempotencyStore(_) => None,
        }
    }

    /// Consumes `self` and returns the intact [`IdempotencyStoreError`] when `self` is [`Self::IdempotencyStore`].
    #[must_use]
    pub fn into_idempotency_store_error(self) -> Option<IdempotencyStoreError> {
        match self {
            Self::IdempotencyStore(err) => Some(*err),
            Self::Validation(_) | Self::Acceptance(_) | Self::LifecyclePort(_) => None,
        }
    }

    /// Consumes `self` and returns the intact [`LifecycleError`] when `self` is [`Self::LifecyclePort`].
    #[must_use]
    pub fn into_lifecycle_error(self) -> Option<LifecycleError> {
        match self {
            Self::LifecyclePort(err) => Some(*err),
            Self::Validation(_) | Self::Acceptance(_) | Self::IdempotencyStore(_) => None,
        }
    }
}

impl Display for LifecycleReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(err) => write!(f, "lifecycle reconciliation validation failed: {err}"),
            Self::Acceptance(err) => {
                write!(f, "lifecycle reconciliation acceptance refused: {err}")
            }
            Self::IdempotencyStore(err) => {
                write!(f, "lifecycle reconciliation idempotency store error: {err}")
            }
            Self::LifecyclePort(err) => {
                write!(f, "lifecycle reconciliation port error: {err}")
            }
        }
    }
}

impl Error for LifecycleReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Validation(err) => Some(err.as_ref()),
            Self::Acceptance(err) => Some(err),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::LifecyclePort(err) => Some(err.as_ref()),
        }
    }
}
