//! Implementations of closed-set `ALL` slices, canonical `name(self)` spellings, `StorageSubstituteServiceState::mode`,
//! and secret-free `Display` plus `std::error::Error` for [`StorageSubstituteMemberError`] and
//! [`StoragePortContractError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::error::{OptionalStdErrorSource, StorageFailedOperationForm};

use super::interface::{
    StorageOuterEdgePreCustodyFault, StoragePortContractCheck, StoragePortContractError,
    StoragePortContractSubject, StorageSubstituteMemberError, StorageSubstituteMode,
    StorageSubstituteServiceState,
};

impl StorageSubstituteMode {
    /// Complete ordered array of all nine closed [`StorageSubstituteMode`] variants in ascending `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::Operational,
        Self::OuterEdgePreCustodyFailure,
        Self::BudgetDomainQuotaExhausted,
        Self::CrashBeforeCommit,
        Self::AmbiguousCrashInFlight,
        Self::SettledFailureAfterCommit,
        Self::SeededLiveLeaseKey,
        Self::SeededReplayedFailureKey,
        Self::ClaimedSingleUseOutputKey,
    ];

    /// Total canonical lowercase snake-case spelling for this substitute operating or fault mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Operational => "operational",
            Self::OuterEdgePreCustodyFailure => "outer_edge_pre_custody_failure",
            Self::BudgetDomainQuotaExhausted => "budget_domain_quota_exhausted",
            Self::CrashBeforeCommit => "crash_before_commit",
            Self::AmbiguousCrashInFlight => "ambiguous_crash_in_flight",
            Self::SettledFailureAfterCommit => "settled_failure_after_commit",
            Self::SeededLiveLeaseKey => "seeded_live_lease_key",
            Self::SeededReplayedFailureKey => "seeded_replayed_failure_key",
            Self::ClaimedSingleUseOutputKey => "claimed_single_use_output_key",
        }
    }
}

impl StorageOuterEdgePreCustodyFault {
    /// Complete ordered array of all three closed [`StorageOuterEdgePreCustodyFault`] variants in ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::StoreUnavailable,
        Self::ReadOnlyBackingStore,
        Self::CorruptedStoreHeader,
    ];

    /// Total canonical lowercase snake-case spelling for this outer-edge pre-custody fault.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StoreUnavailable => "store_unavailable",
            Self::ReadOnlyBackingStore => "read_only_backing_store",
            Self::CorruptedStoreHeader => "corrupted_store_header",
        }
    }
}

impl StorageSubstituteServiceState {
    /// Projects this closed initial service state onto its corresponding [`StorageSubstituteMode`] identifier.
    #[must_use]
    pub const fn mode(self) -> StorageSubstituteMode {
        match self {
            Self::Operational { .. } => StorageSubstituteMode::Operational,
            Self::OuterEdgePreCustodyFailure { .. } => {
                StorageSubstituteMode::OuterEdgePreCustodyFailure
            }
            Self::BudgetDomainQuotaExhausted { .. } => {
                StorageSubstituteMode::BudgetDomainQuotaExhausted
            }
            Self::CrashBeforeCommit { .. } => StorageSubstituteMode::CrashBeforeCommit,
            Self::AmbiguousCrashInFlight { .. } => StorageSubstituteMode::AmbiguousCrashInFlight,
            Self::SettledFailureAfterCommit { .. } => {
                StorageSubstituteMode::SettledFailureAfterCommit
            }
            Self::SeededLiveLeaseKey { .. } => StorageSubstituteMode::SeededLiveLeaseKey,
            Self::SeededReplayedFailureKey { .. } => {
                StorageSubstituteMode::SeededReplayedFailureKey
            }
            Self::ClaimedSingleUseOutputKey { .. } => {
                StorageSubstituteMode::ClaimedSingleUseOutputKey
            }
        }
    }
}

impl StoragePortContractCheck {
    /// Complete ordered array of all five closed [`StoragePortContractCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::SnapshotReadWriteAndCanonicalOrdering,
        Self::AtomicBatchRollbackAndSnapshotIsolation,
        Self::FencingTokenMonotonicityAndIdempotentReplay,
        Self::CheckpointVerifyRestoreAndSchemaMigrationLifecycle,
        Self::ReceiptAcceptanceMalformedAndSingleUseCustodyRefusals,
    ];

    /// Total canonical lowercase snake-case spelling for this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SnapshotReadWriteAndCanonicalOrdering => {
                "snapshot_read_write_and_canonical_ordering"
            }
            Self::AtomicBatchRollbackAndSnapshotIsolation => {
                "atomic_batch_rollback_and_snapshot_isolation"
            }
            Self::FencingTokenMonotonicityAndIdempotentReplay => {
                "fencing_token_monotonicity_and_idempotent_replay"
            }
            Self::CheckpointVerifyRestoreAndSchemaMigrationLifecycle => {
                "checkpoint_verify_restore_and_schema_migration_lifecycle"
            }
            Self::ReceiptAcceptanceMalformedAndSingleUseCustodyRefusals => {
                "receipt_acceptance_malformed_and_single_use_custody_refusals"
            }
        }
    }
}

const fn failed_operation_name(operation_form: StorageFailedOperationForm) -> &'static str {
    match operation_form {
        StorageFailedOperationForm::Transaction(tx_form) => tx_form.name(),
        StorageFailedOperationForm::Checkpoint(cp_form) => cp_form.name(),
    }
}

impl StoragePortContractSubject {
    pub(super) const fn subject_name(self) -> &'static str {
        match self {
            Self::TableSchema(schema) => schema.name(),
            Self::Transaction(tx_form) => tx_form.name(),
            Self::Checkpoint(cp_form) => cp_form.name(),
        }
    }
}

impl Display for StorageSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(inner) => {
                write!(f, "storage substitute declaration error: {inner}")
            }
            Self::SingleUseWrapper(inner) => {
                write!(f, "storage substitute single-use wrapper error: {inner}")
            }
            Self::DeploymentIdentity(inner) => {
                write!(f, "storage substitute deployment-identity error: {inner}")
            }
            Self::IdempotencyPrimitive(inner) => {
                write!(f, "storage substitute idempotency-primitive error: {inner}")
            }
            Self::OuterEdgePreCustody { fault } => write!(
                f,
                "storage substitute outer-edge pre-custody fault `{}`",
                fault.name()
            ),
            Self::BudgetQuotaExhausted { budget_domain } => write!(
                f,
                "storage substitute budget domain `{}` quota exhausted",
                budget_domain.name()
            ),
            Self::PayloadMetadataDisagreesWithRequest { operation_form } => write!(
                f,
                "storage payload outer metadata disagrees with decoded `{}` request header",
                failed_operation_name(*operation_form)
            ),
            Self::BatchOperationsExceedPlanLimit {
                actual_count,
                max_batch_operations,
            } => write!(
                f,
                "transaction batch operation count {actual_count} exceeds admitted max_batch_operations {max_batch_operations}"
            ),
            Self::UnexpectedSingleUseOnReadSnapshot { attached_count } => write!(
                f,
                "non-mutating read snapshot refused {attached_count} attached single-use input(s)"
            ),
            Self::SecretBearingSingleUseAttachment {
                secret_form,
                custody_class,
            } => write!(
                f,
                "secret-bearing single-use attachment ({secret_form}, custody_class `{}`) refused under zero-raw-secret persistence",
                custody_class.name()
            ),
            Self::UnacceptedCheckpointTableSchema {
                checkpoint_form,
                table_schema,
            } => write!(
                f,
                "checkpoint `{}` refused unaccepted or out-of-root table schema `{}`",
                checkpoint_form.name(),
                table_schema.name()
            ),
            Self::SupersededFencingToken {
                presented,
                authoritative_floor,
            } => write!(
                f,
                "presented fencing token {presented} superseded by authoritative floor {authoritative_floor}"
            ),
            Self::UnknownResumeIdempotencyKey { operation_form } => write!(
                f,
                "key-only ResumeByKey on `{}` found zero custodied in-flight mutation",
                failed_operation_name(*operation_form)
            ),
            Self::CompareAndSwapConflict { table_schema } => write!(
                f,
                "compare-and-swap precondition conflict rolled back transaction on `{}`",
                table_schema.name()
            ),
            Self::DuplicateCheckpointIdentifier { store_root } => write!(
                f,
                "duplicate checkpoint identifier refused on store root `{}`",
                store_root.name()
            ),
            Self::CheckpointNotFound { store_root } => write!(
                f,
                "checkpoint snapshot not found on store root `{}`",
                store_root.name()
            ),
            Self::CheckpointVersionMismatch {
                store_root,
                expected_version,
                actual_version,
            } => write!(
                f,
                "checkpoint schema version mismatch on store root `{}` (expected `{}`, actual `{}`)",
                store_root.name(),
                expected_version.name(),
                actual_version.name()
            ),
            Self::MigrationTargetOrNonceConflict { checkpoint_form } => write!(
                f,
                "migration target commitment or presence-nonce conflict on `{}`",
                checkpoint_form.name()
            ),
            Self::SimulatedCrashBeforeCommit { operation_form } => write!(
                f,
                "simulated pre-commit crash rolled back staged `{}` mutation",
                failed_operation_name(*operation_form)
            ),
            Self::SimulatedAmbiguousInFlightCrash { operation_form } => write!(
                f,
                "simulated post-custody ambiguous in-flight crash left `{}` lease unsettled",
                failed_operation_name(*operation_form)
            ),
            Self::SimulatedPostCommitNotificationDrop { operation_form } => write!(
                f,
                "simulated post-commit notification drop after settling `{}`",
                failed_operation_name(*operation_form)
            ),
        }
    }
}

impl Error for StorageSubstituteMemberError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::OuterEdgePreCustody { .. }
            | Self::BudgetQuotaExhausted { .. }
            | Self::PayloadMetadataDisagreesWithRequest { .. }
            | Self::BatchOperationsExceedPlanLimit { .. }
            | Self::UnexpectedSingleUseOnReadSnapshot { .. }
            | Self::SecretBearingSingleUseAttachment { .. }
            | Self::UnacceptedCheckpointTableSchema { .. }
            | Self::SupersededFencingToken { .. }
            | Self::UnknownResumeIdempotencyKey { .. }
            | Self::CompareAndSwapConflict { .. }
            | Self::DuplicateCheckpointIdentifier { .. }
            | Self::CheckpointNotFound { .. }
            | Self::CheckpointVersionMismatch { .. }
            | Self::MigrationTargetOrNonceConflict { .. }
            | Self::SimulatedCrashBeforeCommit { .. }
            | Self::SimulatedAmbiguousInFlightCrash { .. }
            | Self::SimulatedPostCommitNotificationDrop { .. } => None,
        }
    }
}

impl Display for StoragePortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCasesPerForm {
                cases_per_form,
                max_cases_per_form,
            } => write!(
                f,
                "invalid port-contract cases_per_form={cases_per_form} (expected 1..={max_cases_per_form})"
            ),
            Self::UnselectedMember { identifier } => write!(
                f,
                "unselected storage-port member `{}` in run_storage_port_contract",
                identifier.name()
            ),
            Self::ContractViolation {
                check,
                subject,
                detail,
                minimized_regression_case,
            } => write!(
                f,
                "storage-port contract violation on check `{}` subject `{}` (seed={}, case_index={}): {detail}",
                check.name(),
                subject.subject_name(),
                minimized_regression_case.sample_seed,
                minimized_regression_case.case_index
            ),
        }
    }
}

impl Error for StoragePortContractError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match self {
            Self::InvalidCasesPerForm { .. }
            | Self::UnselectedMember { .. }
            | Self::ContractViolation { .. } => None,
        }
    }
}
