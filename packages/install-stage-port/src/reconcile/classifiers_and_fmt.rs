//! Closed-set canonical `ALL` arrays, snake-case `name` projections, disposition predicates, target/entry projections, outcome counters, error accessors, and `std::error::Error` for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::error::IdempotencyStoreError;

use crate::acceptance::InstallStageCompositionRefusal;
use crate::error::InstallStageError;

use super::interface::{
    InstallStageEscalationKind, InstallStageEscalationReason, InstallStageOutputConformanceFailure,
    InstallStageReconcileDisposition, InstallStageReconcileEntryOutcome,
    InstallStageReconcileError, InstallStageReconcileMode, InstallStageReconcileOutcome,
    InstallStageReconcileTarget,
};

impl InstallStageReconcileMode {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::SingleKey, Self::LapsedBatch];

    /// Returns the total canonical lowercase snake-case spelling for this reconciliation mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SingleKey => "single_key",
            Self::LapsedBatch => "lapsed_batch",
        }
    }
}

impl InstallStageReconcileDisposition {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 9] = [
        Self::AlreadySettledOutput,
        Self::AlreadySettledFailure,
        Self::ReconciledOutput,
        Self::ReconciledFailure,
        Self::LiveLeaseSkipped,
        Self::FencingSuperseded,
        Self::RecordAbsent,
        Self::RetryableFailure,
        Self::EscalationNeeded,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this reconciliation disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlreadySettledOutput => "already_settled_output",
            Self::AlreadySettledFailure => "already_settled_failure",
            Self::ReconciledOutput => "reconciled_output",
            Self::ReconciledFailure => "reconciled_failure",
            Self::LiveLeaseSkipped => "live_lease_skipped",
            Self::FencingSuperseded => "fencing_superseded",
            Self::RecordAbsent => "record_absent",
            Self::RetryableFailure => "retryable_failure",
            Self::EscalationNeeded => "escalation_needed",
        }
    }

    /// Returns `true` solely when the record reached durable settlement.
    #[must_use]
    pub const fn is_settled(self) -> bool {
        match self {
            Self::AlreadySettledOutput
            | Self::AlreadySettledFailure
            | Self::ReconciledOutput
            | Self::ReconciledFailure => true,
            Self::LiveLeaseSkipped
            | Self::FencingSuperseded
            | Self::RecordAbsent
            | Self::RetryableFailure
            | Self::EscalationNeeded => false,
        }
    }

    /// Returns `true` solely when operator escalation is required (`EscalationNeeded`).
    #[must_use]
    pub const fn requires_operator_escalation(self) -> bool {
        match self {
            Self::EscalationNeeded => true,
            Self::AlreadySettledOutput
            | Self::AlreadySettledFailure
            | Self::ReconciledOutput
            | Self::ReconciledFailure
            | Self::LiveLeaseSkipped
            | Self::FencingSuperseded
            | Self::RecordAbsent
            | Self::RetryableFailure => false,
        }
    }
}

impl InstallStageOutputConformanceFailure {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 11] = [
        Self::MemberIdentifierMismatch,
        Self::OperationMismatch,
        Self::SurfaceOrModeMismatch,
        Self::FinalityOrScopeMismatch,
        Self::FencingTokenMismatch,
        Self::OutcomeVersionMismatch,
        Self::OutputSlotSetMismatch,
        Self::NonPublicMultiUseOutputSlot,
        Self::InvalidCheckpointLedger,
        Self::ServiceActionBoundExceeded,
        Self::SettlementPrecedesKeyIssue,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this conformance failure.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberIdentifierMismatch => "member_identifier_mismatch",
            Self::OperationMismatch => "operation_mismatch",
            Self::SurfaceOrModeMismatch => "surface_or_mode_mismatch",
            Self::FinalityOrScopeMismatch => "finality_or_scope_mismatch",
            Self::FencingTokenMismatch => "fencing_token_mismatch",
            Self::OutcomeVersionMismatch => "outcome_version_mismatch",
            Self::OutputSlotSetMismatch => "output_slot_set_mismatch",
            Self::NonPublicMultiUseOutputSlot => "non_public_multi_use_output_slot",
            Self::InvalidCheckpointLedger => "invalid_checkpoint_ledger",
            Self::ServiceActionBoundExceeded => "service_action_bound_exceeded",
            Self::SettlementPrecedesKeyIssue => "settlement_precedes_key_issue",
        }
    }
}

impl InstallStageEscalationKind {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::KeyPayloadMismatch,
        Self::UnexpectedSagaRunRecord,
        Self::ExecutionScopeDisallowed,
        Self::CustodyFormMismatch,
        Self::NonMonotonicFencingToken,
        Self::OutputConformanceRejected,
        Self::StageValueRefusal,
        Self::StagePostEffectFailure,
        Self::StageAmbiguousInFlightFailure,
        Self::StoreProtocolError,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this escalation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::UnexpectedSagaRunRecord => "unexpected_saga_run_record",
            Self::ExecutionScopeDisallowed => "execution_scope_disallowed",
            Self::CustodyFormMismatch => "custody_form_mismatch",
            Self::NonMonotonicFencingToken => "non_monotonic_fencing_token",
            Self::OutputConformanceRejected => "output_conformance_rejected",
            Self::StageValueRefusal => "stage_value_refusal",
            Self::StagePostEffectFailure => "stage_post_effect_failure",
            Self::StageAmbiguousInFlightFailure => "stage_ambiguous_in_flight_failure",
            Self::StoreProtocolError => "store_protocol_error",
        }
    }
}

impl InstallStageReconcileTarget {
    /// Projects the closed [`InstallStageReconcileMode`] selected by this target.
    #[must_use]
    pub const fn mode(&self) -> InstallStageReconcileMode {
        match self {
            Self::SingleKey { .. } => InstallStageReconcileMode::SingleKey,
            Self::LapsedBatch { .. } => InstallStageReconcileMode::LapsedBatch,
        }
    }
}

impl InstallStageEscalationReason {
    /// Projects the closed [`InstallStageEscalationKind`] classifying this escalation reason.
    #[must_use]
    pub const fn kind(&self) -> InstallStageEscalationKind {
        match self {
            Self::KeyPayloadMismatch { .. } => InstallStageEscalationKind::KeyPayloadMismatch,
            Self::UnexpectedSagaRunRecord { .. } => {
                InstallStageEscalationKind::UnexpectedSagaRunRecord
            }
            Self::ExecutionScopeDisallowed { .. } => {
                InstallStageEscalationKind::ExecutionScopeDisallowed
            }
            Self::CustodyFormMismatch { .. } => InstallStageEscalationKind::CustodyFormMismatch,
            Self::NonMonotonicFencingToken { .. } => {
                InstallStageEscalationKind::NonMonotonicFencingToken
            }
            Self::OutputConformanceRejected { .. } => {
                InstallStageEscalationKind::OutputConformanceRejected
            }
            Self::StageValueRefusal { .. } => InstallStageEscalationKind::StageValueRefusal,
            Self::StagePostEffectFailure { .. } => {
                InstallStageEscalationKind::StagePostEffectFailure
            }
            Self::StageAmbiguousInFlightFailure { .. } => {
                InstallStageEscalationKind::StageAmbiguousInFlightFailure
            }
            Self::StoreProtocolError { .. } => InstallStageEscalationKind::StoreProtocolError,
        }
    }

    /// Borrows the inner [`InstallStageError`] on `StageValueRefusal`, `StagePostEffectFailure`, and `StageAmbiguousInFlightFailure`, preserving opaque member-source downcasting.
    #[must_use]
    pub fn install_stage_error(&self) -> Option<&InstallStageError> {
        match self {
            Self::StageValueRefusal { source }
            | Self::StagePostEffectFailure { source }
            | Self::StageAmbiguousInFlightFailure { source } => Some(source.as_ref()),
            Self::KeyPayloadMismatch { .. }
            | Self::UnexpectedSagaRunRecord { .. }
            | Self::ExecutionScopeDisallowed { .. }
            | Self::CustodyFormMismatch { .. }
            | Self::NonMonotonicFencingToken { .. }
            | Self::OutputConformanceRejected { .. }
            | Self::StoreProtocolError { .. } => None,
        }
    }

    /// Borrows the inner [`IdempotencyStoreError`] on `StoreProtocolError`, preserving opaque store member-source downcasting.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::StoreProtocolError { source, .. } => Some(source.as_ref()),
            Self::KeyPayloadMismatch { .. }
            | Self::UnexpectedSagaRunRecord { .. }
            | Self::ExecutionScopeDisallowed { .. }
            | Self::CustodyFormMismatch { .. }
            | Self::NonMonotonicFencingToken { .. }
            | Self::OutputConformanceRejected { .. }
            | Self::StageValueRefusal { .. }
            | Self::StagePostEffectFailure { .. }
            | Self::StageAmbiguousInFlightFailure { .. } => None,
        }
    }
}

impl InstallStageReconcileEntryOutcome {
    /// Projects the closed [`InstallStageReconcileDisposition`] for this entry.
    #[must_use]
    pub const fn disposition(&self) -> InstallStageReconcileDisposition {
        match self {
            Self::AlreadySettledOutput(_) => InstallStageReconcileDisposition::AlreadySettledOutput,
            Self::AlreadySettledFailure(_) => {
                InstallStageReconcileDisposition::AlreadySettledFailure
            }
            Self::ReconciledOutput(_) => InstallStageReconcileDisposition::ReconciledOutput,
            Self::ReconciledFailure(_) => InstallStageReconcileDisposition::ReconciledFailure,
            Self::LiveLeaseSkipped(_) => InstallStageReconcileDisposition::LiveLeaseSkipped,
            Self::FencingSuperseded(_) => InstallStageReconcileDisposition::FencingSuperseded,
            Self::RecordAbsent(_) => InstallStageReconcileDisposition::RecordAbsent,
            Self::RetryableFailure(_) => InstallStageReconcileDisposition::RetryableFailure,
            Self::EscalationNeeded(_) => InstallStageReconcileDisposition::EscalationNeeded,
        }
    }

    /// Projects the [`StageIdempotencyKey`] associated with this entry.
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        match self {
            Self::AlreadySettledOutput(e) => e.stage_key.into_stage_idempotency_key(),
            Self::AlreadySettledFailure(e) => e.stage_key.into_stage_idempotency_key(),
            Self::ReconciledOutput(e) => e.stage_key.into_stage_idempotency_key(),
            Self::ReconciledFailure(e) => e.stage_key.into_stage_idempotency_key(),
            Self::LiveLeaseSkipped(e) => e.stage_key.into_stage_idempotency_key(),
            Self::FencingSuperseded(e) => e.stage_key.into_stage_idempotency_key(),
            Self::RecordAbsent(e) => e.stage_key.into_stage_idempotency_key(),
            Self::RetryableFailure(e) => e.stage_key.into_stage_idempotency_key(),
            Self::EscalationNeeded(e) => e.stage_key,
        }
    }
}

impl InstallStageReconcileOutcome {
    /// Counts entries whose disposition satisfies [`InstallStageReconcileDisposition::is_settled`].
    #[must_use]
    pub fn settled_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.disposition().is_settled())
            .count()
    }

    /// Counts entries whose disposition satisfies [`InstallStageReconcileDisposition::requires_operator_escalation`].
    #[must_use]
    pub fn escalation_needed_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.disposition().requires_operator_escalation())
            .count()
    }

    /// Counts entries carrying [`InstallStageReconcileDisposition::RetryableFailure`].
    #[must_use]
    pub fn retryable_failure_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| {
                entry.disposition() == InstallStageReconcileDisposition::RetryableFailure
            })
            .count()
    }

    /// Returns `true` iff at least one entry requires operator escalation.
    #[must_use]
    pub fn has_escalations(&self) -> bool {
        self.escalation_needed_count() > 0_usize
    }
}

impl InstallStageReconcileError {
    /// Returns the total canonical lowercase snake-case kind spelling for this error.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::UnselectedMember { .. } => "unselected_member",
            Self::DeclarationMemberMismatch { .. } => "declaration_member_mismatch",
            Self::CompositionRefused(_) => "composition_refused",
            Self::LeaseTtlMismatch { .. } => "lease_ttl_mismatch",
            Self::StoreCapabilitiesInsufficient { .. } => "store_capabilities_insufficient",
            Self::ZeroCallTimestamp => "zero_call_timestamp",
            Self::ScanBatchLimitOutOfBounds { .. } => "scan_batch_limit_out_of_bounds",
            Self::TargetScopeNotAdmitted { .. } => "target_scope_not_admitted",
            Self::LapsedBatchScanFailed { .. } => "lapsed_batch_scan_failed",
            Self::UnexpectedStoreResponse { .. } => "unexpected_store_response",
        }
    }

    /// Borrows the inner [`InstallStageCompositionRefusal`] on `CompositionRefused`.
    #[must_use]
    pub fn composition_refusal(&self) -> Option<&InstallStageCompositionRefusal> {
        match self {
            Self::CompositionRefused(refusal) => Some(refusal.as_ref()),
            Self::UnselectedMember { .. }
            | Self::DeclarationMemberMismatch { .. }
            | Self::LeaseTtlMismatch { .. }
            | Self::StoreCapabilitiesInsufficient { .. }
            | Self::ZeroCallTimestamp
            | Self::ScanBatchLimitOutOfBounds { .. }
            | Self::TargetScopeNotAdmitted { .. }
            | Self::LapsedBatchScanFailed { .. }
            | Self::UnexpectedStoreResponse { .. } => None,
        }
    }

    /// Borrows the inner [`IdempotencyStoreError`] on `LapsedBatchScanFailed`, preserving opaque store member-source downcasting.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match self {
            Self::LapsedBatchScanFailed { source } => Some(source.as_ref()),
            Self::UnselectedMember { .. }
            | Self::DeclarationMemberMismatch { .. }
            | Self::CompositionRefused(_)
            | Self::LeaseTtlMismatch { .. }
            | Self::StoreCapabilitiesInsufficient { .. }
            | Self::ZeroCallTimestamp
            | Self::ScanBatchLimitOutOfBounds { .. }
            | Self::TargetScopeNotAdmitted { .. }
            | Self::UnexpectedStoreResponse { .. } => None,
        }
    }
}

impl std::error::Error for InstallStageReconcileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CompositionRefused(refusal) => {
                let err: &(dyn std::error::Error + 'static) = refusal.as_ref();
                Some(err)
            }
            Self::LapsedBatchScanFailed { source } => {
                let err: &(dyn std::error::Error + 'static) = source.as_ref();
                Some(err)
            }
            Self::UnselectedMember { .. }
            | Self::DeclarationMemberMismatch { .. }
            | Self::LeaseTtlMismatch { .. }
            | Self::StoreCapabilitiesInsufficient { .. }
            | Self::ZeroCallTimestamp
            | Self::ScanBatchLimitOutOfBounds { .. }
            | Self::TargetScopeNotAdmitted { .. }
            | Self::UnexpectedStoreResponse { .. } => None,
        }
    }
}
