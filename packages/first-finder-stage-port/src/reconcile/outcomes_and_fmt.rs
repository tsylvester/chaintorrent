//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations plus outcome and report summary projections for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use idempotency_store_port::error::IdempotencyStoreError;

use crate::error::FirstFinderStageError;

use super::interface_errors::{
    FirstFinderStageReconcileSourceError, FirstFinderStageReconcileValidationError,
};
use super::interface_identifiers::FirstFinderReconcileOutcomeKind;
use super::interface_inputs::FirstFinderStageReconcileMember;
use super::interface_outcomes::{
    FirstFinderReconcileEscalationCause, FirstFinderReconcileRecordOutcome,
    FirstFinderStageReconcileReport, FirstFinderUnresolvableRecord, FirstFinderUnresolvableSummary,
};

impl Debug for FirstFinderStageReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFinderStageReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for FirstFinderReconcileEscalationCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::StageError(err) => f
                .debug_struct("StageError")
                .field("disposition", &err.disposition())
                .field("phase", &err.phase())
                .field("failed_capability", &err.failed_capability())
                .field("recovery_action", &err.recovery_action())
                .field("cause_kind", &err.cause_kind())
                .finish(),
            Self::StoreError(err) => f
                .debug_struct("StoreError")
                .field("summary", &err.instrumentation_summary())
                .finish(),
            Self::ProtocolInvariant(reason) => {
                f.debug_tuple("ProtocolInvariant").field(reason).finish()
            }
        }
    }
}

impl Display for FirstFinderReconcileEscalationCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::StageError(err) => write!(
                f,
                "stage_error(disposition={}, phase={}, capability={}, recovery={})",
                err.disposition().name(),
                err.phase().name(),
                err.failed_capability().name(),
                err.recovery_action().name()
            ),
            Self::StoreError(err) => {
                let summary = err.instrumentation_summary();
                match summary.refusal_kind {
                    Some(refusal_kind) => write!(
                        f,
                        "store_error(disposition={}, operation={}, refusal_kind={})",
                        summary.disposition.name(),
                        summary.operation_kind.name(),
                        refusal_kind.name()
                    ),
                    None => write!(
                        f,
                        "store_error(disposition={}, operation={}, cause_kind={})",
                        summary.disposition.name(),
                        summary.operation_kind.name(),
                        summary.cause_kind.name()
                    ),
                }
            }
            Self::ProtocolInvariant(reason) => {
                write!(f, "protocol_invariant(reason={})", reason.name())
            }
        }
    }
}

impl Display for FirstFinderStageReconcileValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown {} identifier name {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unknown {} wire code {}", domain.name(), wire_code)
            }
            Self::ForegroundPhaseNotDurable => write!(
                f,
                "foreground_cas_serve is synchronous and carries no durable lease to reconcile"
            ),
            Self::LifecycleActionDisallowedForPhase {
                phase,
                finality_mode,
                lifecycle_action,
            } => write!(
                f,
                "lifecycle action {} is disallowed for {} phase {} (finality={})",
                lifecycle_action.name(),
                finality_mode.name(),
                phase.name(),
                finality_mode.name()
            ),
            Self::MissingStageTableAdmission => write!(
                f,
                "store_call_params must admit stage_leases_and_outcomes table authority"
            ),
            Self::MissingResumeOperationAdmission => write!(
                f,
                "store_call_params must admit resume_stage_by_key operation authority"
            ),
            Self::ScanBatchLimitOutOfBounds {
                actual_records,
                max_records,
            } => write!(
                f,
                "max_records_per_pass {} lies outside 1..={}",
                actual_records, max_records
            ),
            Self::ZeroCallStartTimestamp => {
                write!(f, "call_started_at_unix_millis must be nonzero")
            }
            Self::CustodiedInputSlotsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "custodied_input_slots count {} exceeds maximum {}",
                actual_count, max_count
            ),
            Self::IneligibleCustodiedInputSlot {
                slot_index,
                slot_form,
                source,
            } => write!(
                f,
                "custodied_input_slots[{}] ({:?}) failed custody eligibility: {}",
                slot_index, slot_form, source
            ),
        }
    }
}

impl Error for FirstFinderStageReconcileValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IneligibleCustodiedInputSlot { source, .. } => Some(source.as_ref()),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::ForegroundPhaseNotDurable
            | Self::LifecycleActionDisallowedForPhase { .. }
            | Self::MissingStageTableAdmission
            | Self::MissingResumeOperationAdmission
            | Self::ScanBatchLimitOutOfBounds { .. }
            | Self::ZeroCallStartTimestamp
            | Self::CustodiedInputSlotsExceedMaximum { .. } => None,
        }
    }
}

impl Display for FirstFinderStageReconcileSourceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetKeyScopeDisallowed {
                stage_key,
                scope_kind,
                lifecycle_action,
            } => write!(
                f,
                "target key (issued_at={}) with scope {} is disallowed for lifecycle action {}",
                stage_key.issued_at_unix_millis(),
                scope_kind.name(),
                lifecycle_action.name()
            ),
            Self::UnexpectedStoreScanOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "unexpected store scan output arm: expected {}, observed {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::UnexpectedStoreScanTable { actual_table } => write!(
                f,
                "unexpected store scan table {}, expected stage_leases_and_outcomes",
                actual_table.name()
            ),
        }
    }
}

impl Error for FirstFinderStageReconcileSourceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl FirstFinderUnresolvableRecord {
    /// Returns a copy of the secret-free [`FirstFinderUnresolvableSummary`].
    #[must_use]
    pub const fn summary(&self) -> FirstFinderUnresolvableSummary {
        self.summary
    }

    /// Narrows `self.summary.stage_key` to [`ExecutionStageIdempotencyKey`], returning `None` when the corrupt key carries `IdempotencyScopeKind::SagaRun`.
    #[must_use]
    pub const fn execution_stage_key(&self) -> Option<ExecutionStageIdempotencyKey> {
        match self.summary.stage_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::Execution(exec_key) => Some(exec_key),
            StageIdempotencyKeyNarrowing::SagaRun(_) => None,
        }
    }

    /// Borrows the triggering [`FirstFinderStageError`] when `cause` is [`FirstFinderReconcileEscalationCause::StageError`].
    #[must_use]
    pub const fn stage_error(&self) -> Option<&FirstFinderStageError> {
        match &self.cause {
            FirstFinderReconcileEscalationCause::StageError(err) => Some(err),
            FirstFinderReconcileEscalationCause::StoreError(_)
            | FirstFinderReconcileEscalationCause::ProtocolInvariant(_) => None,
        }
    }

    /// Borrows the triggering [`IdempotencyStoreError`] when `cause` is [`FirstFinderReconcileEscalationCause::StoreError`].
    #[must_use]
    pub const fn store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.cause {
            FirstFinderReconcileEscalationCause::StoreError(err) => Some(err),
            FirstFinderReconcileEscalationCause::StageError(_)
            | FirstFinderReconcileEscalationCause::ProtocolInvariant(_) => None,
        }
    }

    /// Consumes `self` by move and returns its uniquely owned [`FirstFinderReconcileEscalationCause`].
    #[must_use]
    pub fn into_cause(self) -> FirstFinderReconcileEscalationCause {
        self.cause
    }
}

impl FirstFinderReconcileRecordOutcome {
    /// Projects the closed [`FirstFinderReconcileOutcomeKind`] of `self`.
    #[must_use]
    pub const fn kind(&self) -> FirstFinderReconcileOutcomeKind {
        match self {
            Self::Reconciled(_) => FirstFinderReconcileOutcomeKind::Reconciled,
            Self::AlreadySettledOutputs(_) => {
                FirstFinderReconcileOutcomeKind::AlreadySettledOutputs
            }
            Self::AlreadySettledObservedFailure(_) => {
                FirstFinderReconcileOutcomeKind::AlreadySettledObservedFailure
            }
            Self::SkippedLiveLeaseConflict { .. } => {
                FirstFinderReconcileOutcomeKind::SkippedLiveLeaseConflict
            }
            Self::SkippedRecordAbsent { .. } => {
                FirstFinderReconcileOutcomeKind::SkippedRecordAbsent
            }
            Self::SkippedScopeMismatch { .. } => {
                FirstFinderReconcileOutcomeKind::SkippedScopeMismatch
            }
            Self::UnresolvableForEscalation(_) => {
                FirstFinderReconcileOutcomeKind::UnresolvableForEscalation
            }
        }
    }

    /// Projects the [`StageIdempotencyKey`] associated with `self`.
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        match self {
            Self::Reconciled(record) => record.stage_key.into_stage_idempotency_key(),
            Self::AlreadySettledOutputs(summary) => summary.stage_key.into_stage_idempotency_key(),
            Self::AlreadySettledObservedFailure(summary) => {
                summary.stage_key.into_stage_idempotency_key()
            }
            Self::SkippedLiveLeaseConflict { stage_key, .. }
            | Self::SkippedRecordAbsent { stage_key }
            | Self::SkippedScopeMismatch { stage_key, .. } => {
                stage_key.into_stage_idempotency_key()
            }
            Self::UnresolvableForEscalation(record) => record.summary.stage_key,
        }
    }
}

impl FirstFinderStageReconcileReport {
    /// Counts `Reconciled` outcomes using `usize::saturating_add`.
    #[must_use]
    pub fn reconciled_count(&self) -> usize {
        let mut count = 0_usize;
        for record in &self.records {
            match record {
                FirstFinderReconcileRecordOutcome::Reconciled(_) => {
                    count = count.saturating_add(1_usize);
                }
                FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(_)
                | FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(_)
                | FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
                | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
                | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. }
                | FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(_) => {}
            }
        }
        count
    }

    /// Counts `AlreadySettledOutputs` and `AlreadySettledObservedFailure` outcomes using `usize::saturating_add`.
    #[must_use]
    pub fn already_settled_count(&self) -> usize {
        let mut count = 0_usize;
        for record in &self.records {
            match record {
                FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(_)
                | FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(_) => {
                    count = count.saturating_add(1_usize);
                }
                FirstFinderReconcileRecordOutcome::Reconciled(_)
                | FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
                | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
                | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. }
                | FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(_) => {}
            }
        }
        count
    }

    /// Counts `SkippedLiveLeaseConflict`, `SkippedRecordAbsent`, and `SkippedScopeMismatch` outcomes using `usize::saturating_add`.
    #[must_use]
    pub fn skipped_count(&self) -> usize {
        let mut count = 0_usize;
        for record in &self.records {
            match record {
                FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
                | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
                | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. } => {
                    count = count.saturating_add(1_usize);
                }
                FirstFinderReconcileRecordOutcome::Reconciled(_)
                | FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(_)
                | FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(_)
                | FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(_) => {}
            }
        }
        count
    }

    /// Counts `UnresolvableForEscalation` outcomes using `usize::saturating_add`.
    #[must_use]
    pub fn escalation_required_count(&self) -> usize {
        let mut count = 0_usize;
        for record in &self.records {
            match record {
                FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(_) => {
                    count = count.saturating_add(1_usize);
                }
                FirstFinderReconcileRecordOutcome::Reconciled(_)
                | FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(_)
                | FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(_)
                | FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
                | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
                | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. } => {}
            }
        }
        count
    }

    /// Returns `true` iff at least one record in `self.records` requires operator escalation.
    #[must_use]
    pub fn has_unresolvable_records(&self) -> bool {
        self.escalation_required_count() > 0_usize
    }

    /// Collects copyable secret-free [`FirstFinderUnresolvableSummary`] entries in encounter order.
    #[must_use]
    pub fn unresolvable_summaries(&self) -> Vec<FirstFinderUnresolvableSummary> {
        let mut summaries = Vec::new();
        for record in &self.records {
            match record {
                FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(unresolvable) => {
                    summaries.push(unresolvable.summary());
                }
                FirstFinderReconcileRecordOutcome::Reconciled(_)
                | FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(_)
                | FirstFinderReconcileRecordOutcome::AlreadySettledObservedFailure(_)
                | FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict { .. }
                | FirstFinderReconcileRecordOutcome::SkippedRecordAbsent { .. }
                | FirstFinderReconcileRecordOutcome::SkippedScopeMismatch { .. } => {}
            }
        }
        summaries
    }
}
