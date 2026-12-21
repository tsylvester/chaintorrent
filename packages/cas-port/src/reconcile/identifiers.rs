//! Implementations for closed-set identifiers, `CasRootTargetedOperationKind`, and `CasReconcileAdmissionError` in [`super`].

use std::fmt::{Display, Formatter};

use crate::declaration::{CasOperationKind, CasPrimaryIrreversibleOperationKind};
use crate::error::CasIrreversibleOperationTarget;

use super::interface::{
    CasReconcileAdmissionError, CasReconcileDomain, CasReconcileDomainAdmissionReturn,
    CasReconcileExecutionPath, CasReconcileExecutionPathAdmissionReturn, CasReconcileFailureKind,
    CasReconcileFailureKindAdmissionReturn, CasReconcileOutcomeEncodingVersion,
    CasReconcileOutcomeEncodingVersionAdmissionReturn, CasReconcileRetryModeKind,
    CasReconcileRetryModeKindAdmissionReturn, CasReconcileSuccessKind,
    CasReconcileSuccessKindAdmissionReturn, CasRootTargetedOperationKind,
};
use super::interface_identifiers::InternalReconcileAdmissionReturn;

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: CasReconcileDomain,
    name: &str,
) -> InternalReconcileAdmissionReturn<T> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(CasReconcileAdmissionError::BoundarySpelling { domain })
}

fn admit_by_wire_code_slice<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: CasReconcileDomain,
    wire_code: u8,
) -> InternalReconcileAdmissionReturn<T> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(CasReconcileAdmissionError::WireCode { domain, wire_code })
}

impl CasReconcileDomain {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::OutcomeEncodingVersion,
        Self::RetryModeKind,
        Self::ExecutionPath,
        Self::SuccessKind,
        Self::FailureKind,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::OutcomeEncodingVersion => "outcome_encoding_version",
            Self::RetryModeKind => "retry_mode_kind",
            Self::ExecutionPath => "execution_path",
            Self::SuccessKind => "success_kind",
            Self::FailureKind => "failure_kind",
        }
    }

    /// Returns the distinct nonzero `u8` wire code in `1_u8..=6_u8`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::OutcomeEncodingVersion => 2,
            Self::RetryModeKind => 3,
            Self::ExecutionPath => 4,
            Self::SuccessKind => 5,
            Self::FailureKind => 6,
        }
    }

    /// Admits a canonical boundary text spelling into [`CasReconcileDomain`].
    pub fn try_from_name(name: &str) -> CasReconcileDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a nonzero boundary `u8` wire code into [`CasReconcileDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> CasReconcileDomainAdmissionReturn {
        admit_by_wire_code_slice(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for CasReconcileDomain {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: &str) -> CasReconcileDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CasReconcileDomain {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: u8) -> CasReconcileDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CasReconcileOutcomeEncodingVersion {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the total canonical lowercase snake-case spelling (`"v1"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1,
        }
    }

    /// Admits a canonical boundary text spelling into [`CasReconcileOutcomeEncodingVersion`].
    pub fn try_from_name(name: &str) -> CasReconcileOutcomeEncodingVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CasReconcileDomain::OutcomeEncodingVersion,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code into [`CasReconcileOutcomeEncodingVersion`].
    pub fn try_from_wire_code(wire_code: u8) -> CasReconcileOutcomeEncodingVersionAdmissionReturn {
        admit_by_wire_code_slice(
            &Self::ALL,
            Self::wire_code,
            CasReconcileDomain::OutcomeEncodingVersion,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CasReconcileOutcomeEncodingVersion {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: &str) -> CasReconcileOutcomeEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CasReconcileOutcomeEncodingVersion {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: u8) -> CasReconcileOutcomeEncodingVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CasReconcileRetryModeKind {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::KeyOnly, Self::RerunOnUnknownKey];

    /// Returns the total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyOnly => "key_only",
            Self::RerunOnUnknownKey => "rerun_on_unknown_key",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::KeyOnly => 1,
            Self::RerunOnUnknownKey => 2,
        }
    }

    /// Admits a canonical boundary text spelling into [`CasReconcileRetryModeKind`].
    pub fn try_from_name(name: &str) -> CasReconcileRetryModeKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CasReconcileDomain::RetryModeKind,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code into [`CasReconcileRetryModeKind`].
    pub fn try_from_wire_code(wire_code: u8) -> CasReconcileRetryModeKindAdmissionReturn {
        admit_by_wire_code_slice(
            &Self::ALL,
            Self::wire_code,
            CasReconcileDomain::RetryModeKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CasReconcileRetryModeKind {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: &str) -> CasReconcileRetryModeKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CasReconcileRetryModeKind {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: u8) -> CasReconcileRetryModeKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CasReconcileExecutionPath {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::DirectResume, Self::ReranAfterUnknownKey];

    /// Returns the total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DirectResume => "direct_resume",
            Self::ReranAfterUnknownKey => "reran_after_unknown_key",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DirectResume => 1,
            Self::ReranAfterUnknownKey => 2,
        }
    }

    /// Admits a canonical boundary text spelling into [`CasReconcileExecutionPath`].
    pub fn try_from_name(name: &str) -> CasReconcileExecutionPathAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CasReconcileDomain::ExecutionPath,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code into [`CasReconcileExecutionPath`].
    pub fn try_from_wire_code(wire_code: u8) -> CasReconcileExecutionPathAdmissionReturn {
        admit_by_wire_code_slice(
            &Self::ALL,
            Self::wire_code,
            CasReconcileDomain::ExecutionPath,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CasReconcileExecutionPath {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: &str) -> CasReconcileExecutionPathAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CasReconcileExecutionPath {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: u8) -> CasReconcileExecutionPathAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CasReconcileSuccessKind {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::ReconciledCommitted, Self::SettledOutputReplay];

    /// Returns the total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReconciledCommitted => "reconciled_committed",
            Self::SettledOutputReplay => "settled_output_replay",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReconciledCommitted => 1,
            Self::SettledOutputReplay => 2,
        }
    }

    /// Admits a canonical boundary text spelling into [`CasReconcileSuccessKind`].
    pub fn try_from_name(name: &str) -> CasReconcileSuccessKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CasReconcileDomain::SuccessKind,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code into [`CasReconcileSuccessKind`].
    pub fn try_from_wire_code(wire_code: u8) -> CasReconcileSuccessKindAdmissionReturn {
        admit_by_wire_code_slice(
            &Self::ALL,
            Self::wire_code,
            CasReconcileDomain::SuccessKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CasReconcileSuccessKind {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: &str) -> CasReconcileSuccessKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CasReconcileSuccessKind {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: u8) -> CasReconcileSuccessKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CasReconcileFailureKind {
    /// Complete closed member set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 14] = [
        Self::UnselectedCasMember,
        Self::UnselectedStoreMember,
        Self::ZeroObservationTimestamp,
        Self::SagaRunScopeRejected,
        Self::ReadOnlyOperationRejected,
        Self::CasAcceptance,
        Self::StoreHolderPermissionMissing,
        Self::UnsupportedStoreRecordVersion,
        Self::RetryInputMismatch,
        Self::IdempotencyStore,
        Self::UnexpectedStoreOutputArm,
        Self::ReclaimedRecordViolation,
        Self::SettledCasFailure,
        Self::UnresolvedInFlight,
    ];

    /// Returns the total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnselectedCasMember => "unselected_cas_member",
            Self::UnselectedStoreMember => "unselected_store_member",
            Self::ZeroObservationTimestamp => "zero_observation_timestamp",
            Self::SagaRunScopeRejected => "saga_run_scope_rejected",
            Self::ReadOnlyOperationRejected => "read_only_operation_rejected",
            Self::CasAcceptance => "cas_acceptance",
            Self::StoreHolderPermissionMissing => "store_holder_permission_missing",
            Self::UnsupportedStoreRecordVersion => "unsupported_store_record_version",
            Self::RetryInputMismatch => "retry_input_mismatch",
            Self::IdempotencyStore => "idempotency_store",
            Self::UnexpectedStoreOutputArm => "unexpected_store_output_arm",
            Self::ReclaimedRecordViolation => "reclaimed_record_violation",
            Self::SettledCasFailure => "settled_cas_failure",
            Self::UnresolvedInFlight => "unresolved_in_flight",
        }
    }

    /// Returns the distinct nonzero `u8` wire code in `1_u8..=14_u8`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnselectedCasMember => 1,
            Self::UnselectedStoreMember => 2,
            Self::ZeroObservationTimestamp => 3,
            Self::SagaRunScopeRejected => 4,
            Self::ReadOnlyOperationRejected => 5,
            Self::CasAcceptance => 6,
            Self::StoreHolderPermissionMissing => 7,
            Self::UnsupportedStoreRecordVersion => 8,
            Self::RetryInputMismatch => 9,
            Self::IdempotencyStore => 10,
            Self::UnexpectedStoreOutputArm => 11,
            Self::ReclaimedRecordViolation => 12,
            Self::SettledCasFailure => 13,
            Self::UnresolvedInFlight => 14,
        }
    }

    /// Admits a canonical boundary text spelling into [`CasReconcileFailureKind`].
    pub fn try_from_name(name: &str) -> CasReconcileFailureKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CasReconcileDomain::FailureKind,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code into [`CasReconcileFailureKind`].
    pub fn try_from_wire_code(wire_code: u8) -> CasReconcileFailureKindAdmissionReturn {
        admit_by_wire_code_slice(
            &Self::ALL,
            Self::wire_code,
            CasReconcileDomain::FailureKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CasReconcileFailureKind {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: &str) -> CasReconcileFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CasReconcileFailureKind {
    type Error = CasReconcileAdmissionError;

    fn try_from(value: u8) -> CasReconcileFailureKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CasRootTargetedOperationKind {
    /// Complete closed member set in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::CommitArtifact,
        Self::FinalizeCommit,
        Self::CompensateCommit,
        Self::PinProject,
        Self::UnpinProject,
    ];

    /// Returns the total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommitArtifact => "commit_artifact",
            Self::FinalizeCommit => "finalize_commit",
            Self::CompensateCommit => "compensate_commit",
            Self::PinProject => "pin_project",
            Self::UnpinProject => "unpin_project",
        }
    }

    /// Widens infallibly into [`CasIrreversibleOperationTarget`].
    #[must_use]
    pub const fn into_irreversible_target(self) -> CasIrreversibleOperationTarget {
        match self {
            Self::CommitArtifact => CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            ),
            Self::FinalizeCommit => CasIrreversibleOperationTarget::FinalizeCommit,
            Self::CompensateCommit => CasIrreversibleOperationTarget::CompensateCommit,
            Self::PinProject => CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::PinProject,
            ),
            Self::UnpinProject => CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::UnpinProject,
            ),
        }
    }

    /// Widens infallibly into [`CasOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CasOperationKind {
        self.into_irreversible_target().into_operation_kind()
    }
}

impl Display for CasReconcileAdmissionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::BoundarySpelling { domain } => {
                write!(
                    formatter,
                    "cas_reconcile refused unrecognized boundary spelling for domain {}",
                    domain.name()
                )
            }
            Self::WireCode { domain, wire_code } => {
                write!(
                    formatter,
                    "cas_reconcile refused wire code {wire_code} for domain {}",
                    domain.name()
                )
            }
        }
    }
}

impl std::error::Error for CasReconcileAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match *self {
            Self::BoundarySpelling { .. } | Self::WireCode { .. } => None,
        }
    }
}
