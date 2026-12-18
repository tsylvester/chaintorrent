//! Reusable `test-support` builders for receipt-refusal, live-lease, superseded-fencing-token, and lapsed-lease contexts in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, FencingTokenConstructorParamsOverrides,
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};

use crate::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreOperationKind, InFlightRecordLease, LapsedRecordLease,
    NonCurrentFencingWitness, build_idempotency_namespace, build_in_flight_record_lease,
    build_lapsed_record_lease, build_non_current_fencing_witness,
};

use super::interface::{
    IdempotencyStoreSlotKind, IdempotencyStoreUniversalSlotKind, LeaseLapsedContext,
    LeaseLapsedContextConstructorParams, LeaseLapsedFromWitnessParams, LiveLeaseConflictContext,
    LiveLeaseConflictContextConstructorParams, LiveLeaseConflictFromLeaseParams,
    OperationScopedReceiptSlot, ReceiptFormRefusalContext,
    ReceiptFormRefusalContextConstructorParams, ScopedReceiptFormRefusalParams,
    SupersededFencingTokenContext, SupersededFencingTokenContextConstructorParams,
    SupersededTokenFromWitnessParams,
};

pub(super) struct AlignedTableStageKey {
    pub(super) table_kind: IdempotencyRecordTableKind,
    pub(super) stage_key: StageIdempotencyKey,
}

pub(super) fn align_table_and_stage_key(
    table_override: Option<IdempotencyRecordTableKind>,
    key_override: Option<StageIdempotencyKey>,
) -> AlignedTableStageKey {
    match (table_override, key_override) {
        (Some(table_kind), Some(stage_key)) => AlignedTableStageKey {
            table_kind,
            stage_key,
        },
        (Some(table_kind), None) => {
            let scope = match table_kind {
                IdempotencyRecordTableKind::StageLeasesAndOutcomes => {
                    IdempotencyScopeKind::StageExecution
                }
                IdempotencyRecordTableKind::SagaRuns => IdempotencyScopeKind::SagaRun,
            };
            let stage_key =
                build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(scope),
                    ..Default::default()
                });
            AlignedTableStageKey {
                table_kind,
                stage_key,
            }
        }
        (None, Some(stage_key)) => AlignedTableStageKey {
            table_kind: IdempotencyRecordTableKind::for_scope_kind(stage_key.scope_kind()),
            stage_key,
        },
        (None, None) => {
            let stage_key = build_stage_idempotency_key(Default::default());
            AlignedTableStageKey {
                table_kind: IdempotencyRecordTableKind::for_scope_kind(stage_key.scope_kind()),
                stage_key,
            }
        }
    }
}

/// Optional field overrides for [`build_operation_scoped_receipt_slot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperationScopedReceiptSlotOverrides {
    /// Optional explicit [`OperationScopedReceiptSlot`] target.
    pub target: Option<OperationScopedReceiptSlot>,
}

/// Builds a valid [`OperationScopedReceiptSlot`].
#[must_use]
pub fn build_operation_scoped_receipt_slot(
    overrides: OperationScopedReceiptSlotOverrides,
) -> OperationScopedReceiptSlot {
    overrides
        .target
        .unwrap_or(OperationScopedReceiptSlot::Universal {
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
        })
}

/// Optional field overrides for [`build_scoped_receipt_form_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopedReceiptFormRefusalParamsOverrides {
    /// Optional replacement [`OperationScopedReceiptSlot`].
    pub target: Option<OperationScopedReceiptSlot>,
    /// Optional explicit `Option<IdempotencyStoreDeclarationError>`.
    pub declaration_error: Option<Option<IdempotencyStoreDeclarationError>>,
}

/// Builds a valid [`ScopedReceiptFormRefusalParams`].
#[must_use]
pub fn build_scoped_receipt_form_refusal_params(
    overrides: ScopedReceiptFormRefusalParamsOverrides,
) -> ScopedReceiptFormRefusalParams {
    ScopedReceiptFormRefusalParams {
        target: overrides
            .target
            .unwrap_or_else(|| build_operation_scoped_receipt_slot(Default::default())),
        declaration_error: overrides.declaration_error.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_receipt_form_refusal_context_constructor_params`] and [`build_receipt_form_refusal_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiptFormRefusalContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional replacement [`IdempotencyStoreSlotKind`].
    pub rejected_slot: Option<IdempotencyStoreSlotKind>,
    /// Optional explicit `Option<IdempotencyStoreDeclarationError>`.
    pub declaration_error: Option<Option<IdempotencyStoreDeclarationError>>,
}

/// Alias for [`ReceiptFormRefusalContextConstructorParamsOverrides`].
pub type ReceiptFormRefusalContextOverrides = ReceiptFormRefusalContextConstructorParamsOverrides;

/// Builds [`ReceiptFormRefusalContextConstructorParams`], aligning unspecified `operation_kind` when a scoped `rejected_slot` is overridden.
#[must_use]
pub fn build_receipt_form_refusal_context_constructor_params(
    overrides: ReceiptFormRefusalContextConstructorParamsOverrides,
) -> ReceiptFormRefusalContextConstructorParams {
    let rejected_slot = overrides
        .rejected_slot
        .unwrap_or(IdempotencyStoreSlotKind::OperationInputForm);
    let default_operation = match rejected_slot {
        IdempotencyStoreSlotKind::SagaProgressCheckpoint => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreSlotKind::HolderNamespace
        | IdempotencyStoreSlotKind::TargetTable
        | IdempotencyStoreSlotKind::OperationInputForm
        | IdempotencyStoreSlotKind::TimingWindow
        | IdempotencyStoreSlotKind::InputFingerprintRecord
        | IdempotencyStoreSlotKind::SingleUseCustodyBatch
        | IdempotencyStoreSlotKind::ServiceDeduplicationSlot
        | IdempotencyStoreSlotKind::OutcomeRecordEnvelope
        | IdempotencyStoreSlotKind::EmittedOutputForm => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
    };
    ReceiptFormRefusalContextConstructorParams {
        operation_kind: overrides.operation_kind.unwrap_or(default_operation),
        rejected_slot,
        declaration_error: overrides.declaration_error.unwrap_or(None),
    }
}

/// Builds a valid [`ReceiptFormRefusalContext`].
#[must_use]
pub fn build_receipt_form_refusal_context(
    overrides: ReceiptFormRefusalContextOverrides,
) -> ReceiptFormRefusalContext {
    let params = build_receipt_form_refusal_context_constructor_params(overrides);
    if params.rejected_slot.admits_operation(params.operation_kind) {
        ReceiptFormRefusalContext {
            operation_kind: params.operation_kind,
            rejected_slot: params.rejected_slot,
            declaration_error: params.declaration_error,
        }
    } else {
        let scoped = build_operation_scoped_receipt_slot(Default::default());
        ReceiptFormRefusalContext {
            operation_kind: scoped.operation_kind(),
            rejected_slot: scoped.rejected_slot(),
            declaration_error: params.declaration_error,
        }
    }
}

/// Optional field overrides for [`build_live_lease_conflict_from_lease_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveLeaseConflictFromLeaseParamsOverrides {
    /// Optional replacement [`InFlightRecordLease`].
    pub lease: Option<InFlightRecordLease>,
}

/// Builds a valid [`LiveLeaseConflictFromLeaseParams`].
#[must_use]
pub fn build_live_lease_conflict_from_lease_params(
    overrides: LiveLeaseConflictFromLeaseParamsOverrides,
) -> LiveLeaseConflictFromLeaseParams {
    LiveLeaseConflictFromLeaseParams {
        lease: overrides
            .lease
            .unwrap_or_else(|| build_in_flight_record_lease(Default::default())),
    }
}

/// Optional field overrides for [`build_live_lease_conflict_context_constructor_params`] and [`build_live_lease_conflict_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveLeaseConflictContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement active [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Alias for [`LiveLeaseConflictContextConstructorParamsOverrides`].
pub type LiveLeaseConflictContextOverrides = LiveLeaseConflictContextConstructorParamsOverrides;

/// Builds [`LiveLeaseConflictContextConstructorParams`].
#[must_use]
pub fn build_live_lease_conflict_context_constructor_params(
    overrides: LiveLeaseConflictContextConstructorParamsOverrides,
) -> LiveLeaseConflictContextConstructorParams {
    let aligned = align_table_and_stage_key(overrides.table_kind, overrides.stage_key);
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            aligned
                .stage_key
                .issued_at_unix_millis()
                .saturating_add(5_000)
        });
    LiveLeaseConflictContextConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        table_kind: aligned.table_kind,
        stage_key: aligned.stage_key,
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or(FencingToken::initial()),
        lease_expires_at_unix_millis,
    }
}

/// Builds a valid [`LiveLeaseConflictContext`].
#[must_use]
pub fn build_live_lease_conflict_context(
    overrides: LiveLeaseConflictContextOverrides,
) -> LiveLeaseConflictContext {
    let params = build_live_lease_conflict_context_constructor_params(overrides);
    let table_kind = if params
        .table_kind
        .admits_scope_kind(params.stage_key.scope_kind())
    {
        params.table_kind
    } else {
        IdempotencyRecordTableKind::for_scope_kind(params.stage_key.scope_kind())
    };
    let min_expiry = params.stage_key.issued_at_unix_millis().saturating_add(1);
    LiveLeaseConflictContext {
        namespace: params.namespace,
        table_kind,
        stage_key: params.stage_key,
        active_fencing_token: params.active_fencing_token,
        lease_expires_at_unix_millis: params.lease_expires_at_unix_millis.max(min_expiry),
    }
}

/// Optional field overrides for [`build_superseded_token_from_witness_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SupersededTokenFromWitnessParamsOverrides {
    /// Optional replacement [`NonCurrentFencingWitness`].
    pub witness: Option<NonCurrentFencingWitness>,
}

/// Builds a valid [`SupersededTokenFromWitnessParams`].
#[must_use]
pub fn build_superseded_token_from_witness_params(
    overrides: SupersededTokenFromWitnessParamsOverrides,
) -> SupersededTokenFromWitnessParams {
    SupersededTokenFromWitnessParams {
        witness: overrides
            .witness
            .unwrap_or_else(|| build_non_current_fencing_witness(Default::default())),
    }
}

/// Optional field overrides for [`build_superseded_fencing_token_context_constructor_params`] and [`build_superseded_fencing_token_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupersededFencingTokenContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement presented [`FencingToken`].
    pub presented_token: Option<FencingToken>,
    /// Optional replacement active grant [`FencingToken`].
    pub current_grant: Option<FencingToken>,
}

/// Alias for [`SupersededFencingTokenContextConstructorParamsOverrides`].
pub type SupersededFencingTokenContextOverrides =
    SupersededFencingTokenContextConstructorParamsOverrides;

/// Builds [`SupersededFencingTokenContextConstructorParams`].
#[must_use]
pub fn build_superseded_fencing_token_context_constructor_params(
    overrides: SupersededFencingTokenContextConstructorParamsOverrides,
) -> SupersededFencingTokenContextConstructorParams {
    let aligned = align_table_and_stage_key(overrides.table_kind, overrides.stage_key);
    let presented_token = overrides.presented_token.unwrap_or(FencingToken::initial());
    let current_grant = overrides.current_grant.unwrap_or_else(|| {
        let next_seq = if presented_token.sequence() == u64::MAX {
            1_u64
        } else {
            presented_token.sequence().saturating_add(1)
        };
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(next_seq),
        })
    });
    SupersededFencingTokenContextConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        table_kind: aligned.table_kind,
        stage_key: aligned.stage_key,
        presented_token,
        current_grant,
    }
}

/// Builds a valid [`SupersededFencingTokenContext`].
#[must_use]
pub fn build_superseded_fencing_token_context(
    overrides: SupersededFencingTokenContextOverrides,
) -> SupersededFencingTokenContext {
    let params = build_superseded_fencing_token_context_constructor_params(overrides);
    let table_kind = if params
        .table_kind
        .admits_scope_kind(params.stage_key.scope_kind())
    {
        params.table_kind
    } else {
        IdempotencyRecordTableKind::for_scope_kind(params.stage_key.scope_kind())
    };
    let (presented_token, current_grant, comparison) = match params
        .presented_token
        .compare_to_grant(params.current_grant)
    {
        comparison
        @ (FencingTokenComparison::Superseded | FencingTokenComparison::AheadOfGrant) => {
            (params.presented_token, params.current_grant, comparison)
        }
        FencingTokenComparison::Current => {
            let fallback_grant = build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(if params.presented_token.sequence() == u64::MAX {
                    1_u64
                } else {
                    params.presented_token.sequence().saturating_add(1)
                }),
            });
            let cmp = params.presented_token.compare_to_grant(fallback_grant);
            (params.presented_token, fallback_grant, cmp)
        }
    };
    SupersededFencingTokenContext {
        namespace: params.namespace,
        table_kind,
        stage_key: params.stage_key,
        presented_token,
        current_grant,
        comparison,
    }
}

/// Optional field overrides for [`build_lease_lapsed_from_witness_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseLapsedFromWitnessParamsOverrides {
    /// Optional replacement [`LapsedRecordLease`].
    pub lapsed_lease: Option<LapsedRecordLease>,
}

/// Builds a valid [`LeaseLapsedFromWitnessParams`].
#[must_use]
pub fn build_lease_lapsed_from_witness_params(
    overrides: LeaseLapsedFromWitnessParamsOverrides,
) -> LeaseLapsedFromWitnessParams {
    LeaseLapsedFromWitnessParams {
        lapsed_lease: overrides
            .lapsed_lease
            .unwrap_or_else(|| build_lapsed_record_lease(Default::default())),
    }
}

/// Optional field overrides for [`build_lease_lapsed_context_constructor_params`] and [`build_lease_lapsed_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseLapsedContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement lapsed [`FencingToken`].
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
}

/// Alias for [`LeaseLapsedContextConstructorParamsOverrides`].
pub type LeaseLapsedContextOverrides = LeaseLapsedContextConstructorParamsOverrides;

/// Builds [`LeaseLapsedContextConstructorParams`].
#[must_use]
pub fn build_lease_lapsed_context_constructor_params(
    overrides: LeaseLapsedContextConstructorParamsOverrides,
) -> LeaseLapsedContextConstructorParams {
    let aligned = align_table_and_stage_key(overrides.table_kind, overrides.stage_key);
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            aligned
                .stage_key
                .issued_at_unix_millis()
                .saturating_add(5_000)
        });
    let observed_at_unix_millis = overrides
        .observed_at_unix_millis
        .unwrap_or_else(|| lease_expires_at_unix_millis.saturating_add(1_000));
    LeaseLapsedContextConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        table_kind: aligned.table_kind,
        stage_key: aligned.stage_key,
        lapsed_fencing_token: overrides
            .lapsed_fencing_token
            .unwrap_or(FencingToken::initial()),
        lease_expires_at_unix_millis,
        observed_at_unix_millis,
    }
}

/// Builds a valid [`LeaseLapsedContext`].
#[must_use]
pub fn build_lease_lapsed_context(overrides: LeaseLapsedContextOverrides) -> LeaseLapsedContext {
    let params = build_lease_lapsed_context_constructor_params(overrides);
    let table_kind = if params
        .table_kind
        .admits_scope_kind(params.stage_key.scope_kind())
    {
        params.table_kind
    } else {
        IdempotencyRecordTableKind::for_scope_kind(params.stage_key.scope_kind())
    };
    let lease_expires_at_unix_millis = params
        .lease_expires_at_unix_millis
        .max(params.stage_key.issued_at_unix_millis().saturating_add(1));
    let observed_at_unix_millis = params
        .observed_at_unix_millis
        .max(lease_expires_at_unix_millis);
    LeaseLapsedContext {
        namespace: params.namespace,
        table_kind,
        stage_key: params.stage_key,
        lapsed_fencing_token: params.lapsed_fencing_token,
        lease_expires_at_unix_millis,
        observed_at_unix_millis,
    }
}
