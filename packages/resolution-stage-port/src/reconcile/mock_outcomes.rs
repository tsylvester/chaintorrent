//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for reconciliation outcome, entry, and pass-report structs (zero closed-enum builders, zero `panic!`, `unwrap`, `expect`, or `unsafe`).

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind,
    StageIdempotencyKey, build_execution_stage_idempotency_key, build_fencing_token,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, ObservedSettlementOutcomeRecordOverrides,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    LiveLeaseConflictContextOverrides, PreCustodyRefusalErrorParams, RecoveredSingleUseInputs,
    ReplayedFailureErrorParams, build_live_lease_conflict_context,
};
use idempotency_store_port::port::{
    SettledStageReplay, SettledStageReplayOverrides, build_settled_stage_replay,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::declaration::{
    EnqueuedGrantRequestBatchOutputConstructorParamsOverrides, ResolutionOperatingMode,
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageOperationKind,
    ResolutionStageOutput, ResolutionStageOutputForm, build_enqueued_grant_request_batch_output,
};
use crate::error::{
    ResolutionStageError, ResolutionStageRefusalErrorParamsOverrides,
    build_resolution_stage_refusal_error,
};

use super::interface::{
    ReconciledAlreadySettledFailure, ReconciledAlreadySettledOutput, ReconciledDeferredRetry,
    ReconciledLiveLeaseConflict, ReconciledObservedFailure, ReconciledSettledOutput,
    ReconciledUnresolvableRecord, ResolutionStageReconcileEntry, ResolutionStageReconcileOutcome,
    ResolutionStageReconcileReport, ResolutionStageUnresolvableCause,
};

const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000_u64;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_070_000_u64;
const DEFAULT_RECLAIMED_FENCING_SEQUENCE: u64 = 2_u64;

fn default_reclaimed_fencing_token() -> FencingToken {
    build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(DEFAULT_RECLAIMED_FENCING_SEQUENCE),
    })
}

/// Optional field overrides for [`build_reconciled_settled_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconciledSettledOutputOverrides {
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement [`ResolutionStageOutput`].
    pub stage_output: Option<ResolutionStageOutput>,
}

/// Builds a valid [`ReconciledSettledOutput`] reusing upstream declaration and primitive builders.
#[must_use]
pub fn build_reconciled_settled_output(
    overrides: ReconciledSettledOutputOverrides,
) -> ReconciledSettledOutput {
    ReconciledSettledOutput {
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(default_reclaimed_fencing_token),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        stage_output: overrides.stage_output.unwrap_or_else(|| {
            ResolutionStageOutput::EnqueuedGrantRequestBatch(
                build_enqueued_grant_request_batch_output(
                    EnqueuedGrantRequestBatchOutputConstructorParamsOverrides::default(),
                ),
            )
        }),
    }
}

/// Optional field overrides for [`build_reconciled_observed_failure`].
#[derive(Default)]
pub struct ReconciledObservedFailureOverrides {
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement [`ObservedSettlementFactKind`].
    pub observed_fact_kind: Option<ObservedSettlementFactKind>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement boxed [`ResolutionStageError`].
    pub stage_error: Option<Box<ResolutionStageError>>,
    /// Optional replacement move-only [`RecoveredSingleUseInputs`].
    pub released_unconsumed_inputs: Option<RecoveredSingleUseInputs>,
}

/// Builds a valid move-only [`ReconciledObservedFailure`] with zero `panic!`, `unwrap`, or `expect`.
#[must_use]
pub fn build_reconciled_observed_failure(
    overrides: ReconciledObservedFailureOverrides,
) -> ReconciledObservedFailure {
    ReconciledObservedFailure {
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(default_reclaimed_fencing_token),
        observed_fact_kind: overrides
            .observed_fact_kind
            .unwrap_or(ObservedSettlementFactKind::NoEffectObserved),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        stage_error: overrides.stage_error.unwrap_or_else(|| {
            Box::new(build_resolution_stage_refusal_error(
                ResolutionStageRefusalErrorParamsOverrides::default(),
            ))
        }),
        released_unconsumed_inputs: overrides
            .released_unconsumed_inputs
            .unwrap_or_else(|| RecoveredSingleUseInputs::from_custody_slots(Vec::new())),
    }
}

/// Optional field overrides for [`build_reconciled_already_settled_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconciledAlreadySettledOutputOverrides {
    /// Optional replacement [`SettledStageReplay`].
    pub settled_replay: Option<SettledStageReplay>,
}

/// Builds a valid [`ReconciledAlreadySettledOutput`].
#[must_use]
pub fn build_reconciled_already_settled_output(
    overrides: ReconciledAlreadySettledOutputOverrides,
) -> ReconciledAlreadySettledOutput {
    ReconciledAlreadySettledOutput {
        settled_replay: overrides
            .settled_replay
            .unwrap_or_else(|| build_settled_stage_replay(SettledStageReplayOverrides::default())),
    }
}

/// Optional field overrides for [`build_reconciled_already_settled_failure`].
#[derive(Default)]
pub struct ReconciledAlreadySettledFailureOverrides {
    /// Optional replacement boxed [`IdempotencyStoreError`] carrying `ReplayedFailure`.
    pub store_error: Option<Box<IdempotencyStoreError>>,
}

/// Builds a valid move-only [`ReconciledAlreadySettledFailure`] carrying a `ReplayedFailure` [`IdempotencyStoreError`].
#[must_use]
pub fn build_reconciled_already_settled_failure(
    overrides: ReconciledAlreadySettledFailureOverrides,
) -> ReconciledAlreadySettledFailure {
    ReconciledAlreadySettledFailure {
        store_error: overrides.store_error.unwrap_or_else(|| {
            Box::new(IdempotencyStoreError::from_replayed_failure(
                ReplayedFailureErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                    member_identifier: None,
                    observed_outcome: build_observed_settlement_outcome_record(
                        ObservedSettlementOutcomeRecordOverrides::default(),
                    ),
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_reconciled_live_lease_conflict`].
#[derive(Default)]
pub struct ReconciledLiveLeaseConflictOverrides {
    /// Optional replacement boxed [`IdempotencyStoreError`] carrying `LiveLeaseConflict`.
    pub store_error: Option<Box<IdempotencyStoreError>>,
}

/// Builds a valid move-only [`ReconciledLiveLeaseConflict`] carrying a `LiveLeaseConflict` [`IdempotencyStoreError`].
#[must_use]
pub fn build_reconciled_live_lease_conflict(
    overrides: ReconciledLiveLeaseConflictOverrides,
) -> ReconciledLiveLeaseConflict {
    ReconciledLiveLeaseConflict {
        store_error: overrides.store_error.unwrap_or_else(|| {
            Box::new(IdempotencyStoreError::from_pre_custody_refusal(
                PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                    member_identifier: None,
                    refusal:
                        idempotency_store_port::error::IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(
                            Box::new(build_live_lease_conflict_context(
                                LiveLeaseConflictContextOverrides::default(),
                            )),
                        ),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_reconciled_deferred_retry`].
#[derive(Default)]
pub struct ReconciledDeferredRetryOverrides {
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement reclaimed [`FencingToken`].
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement boxed [`ResolutionStageError`].
    pub stage_error: Option<Box<ResolutionStageError>>,
}

/// Builds a valid move-only [`ReconciledDeferredRetry`].
#[must_use]
pub fn build_reconciled_deferred_retry(
    overrides: ReconciledDeferredRetryOverrides,
) -> ReconciledDeferredRetry {
    ReconciledDeferredRetry {
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        reclaimed_fencing_token: overrides
            .reclaimed_fencing_token
            .unwrap_or_else(default_reclaimed_fencing_token),
        stage_error: overrides.stage_error.unwrap_or_else(|| {
            Box::new(build_resolution_stage_refusal_error(
                ResolutionStageRefusalErrorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_reconciled_unresolvable_record`].
#[derive(Default)]
pub struct ReconciledUnresolvableRecordOverrides {
    /// Optional replacement optional prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<Option<FencingToken>>,
    /// Optional replacement optional reclaimed [`FencingToken`].
    pub reclaimed_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement [`ResolutionStageUnresolvableCause`].
    pub cause: Option<ResolutionStageUnresolvableCause>,
}

/// Builds a valid move-only [`ReconciledUnresolvableRecord`].
#[must_use]
pub fn build_reconciled_unresolvable_record(
    overrides: ReconciledUnresolvableRecordOverrides,
) -> ReconciledUnresolvableRecord {
    ReconciledUnresolvableRecord {
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(|| Some(FencingToken::initial())),
        reclaimed_fencing_token: overrides
            .reclaimed_fencing_token
            .unwrap_or_else(|| Some(default_reclaimed_fencing_token())),
        cause: overrides
            .cause
            .unwrap_or(ResolutionStageUnresolvableCause::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }),
    }
}

/// Optional field overrides for [`build_resolution_stage_reconcile_entry`].
#[derive(Default)]
pub struct ResolutionStageReconcileEntryOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`ResolutionStageReconcileOutcome`].
    pub outcome: Option<ResolutionStageReconcileOutcome>,
}

/// Builds a valid move-only [`ResolutionStageReconcileEntry`].
#[must_use]
pub fn build_resolution_stage_reconcile_entry(
    overrides: ResolutionStageReconcileEntryOverrides,
) -> ResolutionStageReconcileEntry {
    ResolutionStageReconcileEntry {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        outcome: overrides.outcome.unwrap_or_else(|| {
            ResolutionStageReconcileOutcome::SettledOutput(Box::new(
                build_reconciled_settled_output(ReconciledSettledOutputOverrides::default()),
            ))
        }),
    }
}

/// Optional field overrides for [`build_resolution_stage_reconcile_report`].
#[derive(Default)]
pub struct ResolutionStageReconcileReportOverrides {
    /// Optional replacement [`ResolutionOperatingMode`].
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement [`ResolutionStageOperationKind`].
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Optional replacement [`ResolutionStageIdentifier`].
    pub member_id: Option<ResolutionStageIdentifier>,
    /// Optional replacement [`ResolutionStageOutputForm`].
    pub expected_output_form: Option<ResolutionStageOutputForm>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement `next_cursor`.
    pub next_cursor: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement ordered `entries`.
    pub entries: Option<Vec<ResolutionStageReconcileEntry>>,
}

/// Builds a valid move-only [`ResolutionStageReconcileReport`].
#[must_use]
pub fn build_resolution_stage_reconcile_report(
    overrides: ResolutionStageReconcileReportOverrides,
) -> ResolutionStageReconcileReport {
    ResolutionStageReconcileReport {
        operating_mode: overrides
            .operating_mode
            .unwrap_or(ResolutionOperatingMode::DefaultHedged),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
        member_id: overrides
            .member_id
            .unwrap_or(ResolutionStageIdentifier::HedgedResolution),
        expected_output_form: overrides.expected_output_form.unwrap_or(
            ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                caip2_namespace: Caip2ChainNamespace::Eip155,
                finality_mode: ResolutionStageFinalityMode::Compensable,
                open_request_authorizes_nothing: true,
            },
        ),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        next_cursor: overrides.next_cursor.unwrap_or(None),
        entries: overrides.entries.unwrap_or_default(),
    }
}
