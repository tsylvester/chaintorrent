//! `ALL` ordered arrays and total canonical lowercase snake-case `name(self)` projections for closed reconciliation enums in [`super`].

use super::interface::{
    IdentityStageEscalationReason, IdentityStageReconcileEntryKind, IdentityStageReconcileErrorKind,
};

impl IdentityStageReconcileEntryKind {
    /// Complete ordered array of all five [`IdentityStageReconcileEntryKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::SettledOutput,
        Self::SettledObservedFailure,
        Self::SettledAlreadyClaimed,
        Self::DeferredLiveLeaseConflict,
        Self::EscalationRequired,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledOutput => "settled_output",
            Self::SettledObservedFailure => "settled_observed_failure",
            Self::SettledAlreadyClaimed => "settled_already_claimed",
            Self::DeferredLiveLeaseConflict => "deferred_live_lease_conflict",
            Self::EscalationRequired => "escalation_required",
        }
    }
}

impl IdentityStageEscalationReason {
    /// Complete ordered array of all ten [`IdentityStageEscalationReason`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::UnexpectedSagaRunRecord,
        Self::InvalidStageKeyScope,
        Self::MemoryOnlyCustodyViolation,
        Self::DeduplicationMetadataMismatch,
        Self::PqRotationAuthorityViolation,
        Self::OutputConformanceMismatch,
        Self::StageValueRefusal,
        Self::PreEffectMemberFailure,
        Self::SettledPostEffectMemberFailure,
        Self::AmbiguousInFlightMemberFailure,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnexpectedSagaRunRecord => "unexpected_saga_run_record",
            Self::InvalidStageKeyScope => "invalid_stage_key_scope",
            Self::MemoryOnlyCustodyViolation => "memory_only_custody_violation",
            Self::DeduplicationMetadataMismatch => "deduplication_metadata_mismatch",
            Self::PqRotationAuthorityViolation => "pq_rotation_authority_violation",
            Self::OutputConformanceMismatch => "output_conformance_mismatch",
            Self::StageValueRefusal => "stage_value_refusal",
            Self::PreEffectMemberFailure => "pre_effect_member_failure",
            Self::SettledPostEffectMemberFailure => "settled_post_effect_member_failure",
            Self::AmbiguousInFlightMemberFailure => "ambiguous_in_flight_member_failure",
        }
    }
}

impl IdentityStageReconcileErrorKind {
    /// Complete ordered array of all thirteen [`IdentityStageReconcileErrorKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 13] = [
        Self::UnselectedIdentityStageMember,
        Self::MemberDeclarationIdentifierMismatch,
        Self::StageCompositionRefused,
        Self::OperationNotIrreversible,
        Self::InvalidScanBatchLimit,
        Self::InvalidRecordFilter,
        Self::ResumeCursorScopeInvalid,
        Self::ExecutionTimestampZero,
        Self::StoreListFailed,
        Self::UnexpectedStoreOutputVariant,
        Self::StoreOutputTableMismatch,
        Self::StoreBatchLimitExceeded,
        Self::NonAscendingLapsedRecordOrder,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnselectedIdentityStageMember => "unselected_identity_stage_member",
            Self::MemberDeclarationIdentifierMismatch => "member_declaration_identifier_mismatch",
            Self::StageCompositionRefused => "stage_composition_refused",
            Self::OperationNotIrreversible => "operation_not_irreversible",
            Self::InvalidScanBatchLimit => "invalid_scan_batch_limit",
            Self::InvalidRecordFilter => "invalid_record_filter",
            Self::ResumeCursorScopeInvalid => "resume_cursor_scope_invalid",
            Self::ExecutionTimestampZero => "execution_timestamp_zero",
            Self::StoreListFailed => "store_list_failed",
            Self::UnexpectedStoreOutputVariant => "unexpected_store_output_variant",
            Self::StoreOutputTableMismatch => "store_output_table_mismatch",
            Self::StoreBatchLimitExceeded => "store_batch_limit_exceeded",
            Self::NonAscendingLapsedRecordOrder => "non_ascending_lapsed_record_order",
        }
    }
}
