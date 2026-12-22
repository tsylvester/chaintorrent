//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for outcome, escalation, and report types in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParamsOverrides, StageIdempotencyKey,
    build_execution_stage_idempotency_key, build_fencing_token, build_observed_settlement_outcome,
};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreRefusalKind};
use idempotency_store_port::port::SettledOutputSlotClaimEntry;

use crate::declaration::FirstFinderStageIdentifier;
use crate::error::{
    FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderStageDisposition,
};
use crate::port::{
    FirstFinderStageLifecycleAction, FirstFinderStageOutput, build_bootstrap_completed_output,
};

use super::interface::{
    FirstFinderDurableBootstrapPhase, FirstFinderReconcileEscalationCause,
    FirstFinderReconcileEscalationReason, FirstFinderReconcileRecordOutcome,
    FirstFinderReconcileTargetKind, FirstFinderReconciledRecord, FirstFinderSettledFailureSummary,
    FirstFinderSettledOutputsSummary, FirstFinderStageReconcileReport,
    FirstFinderUnresolvableRecord, FirstFinderUnresolvableSummary,
};

const DEFAULT_GRANTED_AT_UNIX_MILLIS: u64 = 1_700_000_005_000_u64;
const DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_010_000_u64;
const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_002_000_u64;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_062_000_u64;

/// Optional field overrides for [`build_first_finder_reconciled_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderReconciledRecordOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement reclaimed [`FencingToken`].
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement `granted_at_unix_millis`.
    pub granted_at_unix_millis: Option<u64>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement conformant [`FirstFinderStageOutput`].
    pub stage_output: Option<FirstFinderStageOutput>,
}

/// Builds a valid [`FirstFinderReconciledRecord`].
#[must_use]
pub fn build_first_finder_reconciled_record(
    overrides: FirstFinderReconciledRecordOverrides,
) -> FirstFinderReconciledRecord {
    FirstFinderReconciledRecord {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        reclaimed_fencing_token: overrides.reclaimed_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(2_u64),
            })
        }),
        granted_at_unix_millis: overrides
            .granted_at_unix_millis
            .unwrap_or(DEFAULT_GRANTED_AT_UNIX_MILLIS),
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS),
        stage_output: overrides.stage_output.unwrap_or_else(|| {
            FirstFinderStageOutput::BootstrapCompleted(Box::new(build_bootstrap_completed_output(
                Default::default(),
            )))
        }),
    }
}

/// Optional field overrides for [`build_first_finder_settled_outputs_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderSettledOutputsSummaryOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `Vec<SettledOutputSlotClaimEntry>`.
    pub output_slot_statuses: Option<Vec<SettledOutputSlotClaimEntry>>,
}

/// Builds a valid [`FirstFinderSettledOutputsSummary`].
#[must_use]
pub fn build_first_finder_settled_outputs_summary(
    overrides: FirstFinderSettledOutputsSummaryOverrides,
) -> FirstFinderSettledOutputsSummary {
    FirstFinderSettledOutputsSummary {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(FencingToken::initial),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        output_slot_statuses: overrides.output_slot_statuses.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_first_finder_settled_failure_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderSettledFailureSummaryOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement data-only [`ObservedSettlementOutcome`].
    pub observed_outcome: Option<ObservedSettlementOutcome>,
}

/// Builds a valid [`FirstFinderSettledFailureSummary`].
#[must_use]
pub fn build_first_finder_settled_failure_summary(
    overrides: FirstFinderSettledFailureSummaryOverrides,
) -> FirstFinderSettledFailureSummary {
    FirstFinderSettledFailureSummary {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        observed_outcome: overrides.observed_outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_first_finder_unresolvable_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderUnresolvableSummaryOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `Option<FencingToken>` prior lapsed token.
    pub previous_lapsed_token: Option<Option<FencingToken>>,
    /// Optional replacement `Option<FencingToken>` reclaimed token.
    pub reclaimed_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement [`FirstFinderReconcileEscalationReason`].
    pub escalation_reason: Option<FirstFinderReconcileEscalationReason>,
    /// Optional replacement `Option<FirstFinderStageDisposition>`.
    pub observed_stage_disposition: Option<Option<FirstFinderStageDisposition>>,
    /// Optional replacement `Option<FirstFinderFailedCapability>`.
    pub observed_failed_capability: Option<Option<FirstFinderFailedCapability>>,
    /// Optional replacement [`FirstFinderRecoveryAction`].
    pub recommended_recovery_action: Option<FirstFinderRecoveryAction>,
    /// Optional replacement `Option<IdempotencyStoreDisposition>`.
    pub observed_store_disposition: Option<Option<IdempotencyStoreDisposition>>,
    /// Optional replacement `Option<IdempotencyStoreRefusalKind>`.
    pub observed_store_refusal_kind: Option<Option<IdempotencyStoreRefusalKind>>,
}

/// Builds a valid [`FirstFinderUnresolvableSummary`].
#[must_use]
pub fn build_first_finder_unresolvable_summary(
    overrides: FirstFinderUnresolvableSummaryOverrides,
) -> FirstFinderUnresolvableSummary {
    let default_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    )
    .into_stage_idempotency_key();
    FirstFinderUnresolvableSummary {
        stage_key: overrides.stage_key.unwrap_or(default_key),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or(Some(FencingToken::initial())),
        reclaimed_fencing_token: overrides.reclaimed_fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(2_u64),
                },
            ))
        }),
        escalation_reason: overrides
            .escalation_reason
            .unwrap_or(FirstFinderReconcileEscalationReason::PostInvokeOutputConformance),
        observed_stage_disposition: overrides.observed_stage_disposition.unwrap_or(None),
        observed_failed_capability: overrides
            .observed_failed_capability
            .unwrap_or(Some(FirstFinderFailedCapability::StageAdmission)),
        recommended_recovery_action: overrides
            .recommended_recovery_action
            .unwrap_or(FirstFinderRecoveryAction::ReconcileUnderExistingKey),
        observed_store_disposition: overrides.observed_store_disposition.unwrap_or(None),
        observed_store_refusal_kind: overrides.observed_store_refusal_kind.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_first_finder_unresolvable_record`].
#[derive(Default)]
pub struct FirstFinderUnresolvableRecordOverrides {
    /// Optional replacement [`FirstFinderUnresolvableSummary`].
    pub summary: Option<FirstFinderUnresolvableSummary>,
    /// Optional replacement uniquely owned [`FirstFinderReconcileEscalationCause`].
    pub cause: Option<FirstFinderReconcileEscalationCause>,
}

/// Builds a valid uniquely owned [`FirstFinderUnresolvableRecord`].
#[must_use]
pub fn build_first_finder_unresolvable_record(
    overrides: FirstFinderUnresolvableRecordOverrides,
) -> FirstFinderUnresolvableRecord {
    let summary = overrides
        .summary
        .unwrap_or_else(|| build_first_finder_unresolvable_summary(Default::default()));
    let cause = overrides
        .cause
        .unwrap_or(FirstFinderReconcileEscalationCause::ProtocolInvariant(
            summary.escalation_reason,
        ));
    FirstFinderUnresolvableRecord { summary, cause }
}

/// Optional field overrides for [`build_first_finder_stage_reconcile_report`].
#[derive(Default)]
pub struct FirstFinderStageReconcileReportOverrides {
    /// Optional replacement [`FirstFinderStageIdentifier`].
    pub member_identifier: Option<FirstFinderStageIdentifier>,
    /// Optional replacement [`FirstFinderDurableBootstrapPhase`].
    pub target_phase: Option<FirstFinderDurableBootstrapPhase>,
    /// Optional replacement [`FirstFinderStageLifecycleAction`].
    pub lifecycle_action: Option<FirstFinderStageLifecycleAction>,
    /// Optional replacement [`FirstFinderReconcileTargetKind`].
    pub target_kind: Option<FirstFinderReconcileTargetKind>,
    /// Optional replacement `Option<u64>` observation timestamp.
    pub observed_at_unix_millis: Option<Option<u64>>,
    /// Optional replacement `Vec<FirstFinderReconcileRecordOutcome>`.
    pub records: Option<Vec<FirstFinderReconcileRecordOutcome>>,
    /// Optional replacement `Option<StageIdempotencyKey>` cursor.
    pub next_cursor: Option<Option<StageIdempotencyKey>>,
}

/// Builds a valid uniquely owned [`FirstFinderStageReconcileReport`].
#[must_use]
pub fn build_first_finder_stage_reconcile_report(
    overrides: FirstFinderStageReconcileReportOverrides,
) -> FirstFinderStageReconcileReport {
    FirstFinderStageReconcileReport {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(FirstFinderStageIdentifier::Bootstrap),
        target_phase: overrides
            .target_phase
            .unwrap_or(FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation),
        lifecycle_action: overrides
            .lifecycle_action
            .unwrap_or(FirstFinderStageLifecycleAction::Execute),
        target_kind: overrides
            .target_kind
            .unwrap_or(FirstFinderReconcileTargetKind::ScanBatch),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(Some(DEFAULT_GRANTED_AT_UNIX_MILLIS)),
        records: overrides.records.unwrap_or_default(),
        next_cursor: overrides.next_cursor.unwrap_or(None),
    }
}
