//! Reusable `test-support` builders for settled-record conflict, claim-once output refusal, `IdempotencyStorePreCustodyRefusal`, and `IdempotencyStoreRefusalDetail` in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, OutputSlotCustodyMode, SettlementOutcomeKind, StageIdempotencyKey,
};

use crate::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, NamespacedStageKey,
    build_idempotency_namespace, build_idempotency_outcome_record, build_namespaced_stage_key,
};

use super::interface::{
    AlreadyClaimedOutputContext, AlreadyClaimedOutputContextConstructorParams,
    AlreadyClaimedOutputFromSlotParams, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreRefusalDetail, RecordAlreadySettledContext,
    RecordAlreadySettledContextConstructorParams, RecordAlreadySettledFromRecordParams,
    SettledRecordConflictSource, SingleUseOutputCustodyMode,
};
use super::mock_lease_and_receipt::{align_table_and_stage_key, build_live_lease_conflict_context};
use super::mock_payload_and_lifecycle::build_stage_only_key;

/// Optional field overrides for [`build_settled_record_conflict_source`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettledRecordConflictSourceOverrides {
    /// Optional explicit [`SettledRecordConflictSource`].
    pub source: Option<SettledRecordConflictSource>,
}

/// Builds a valid [`SettledRecordConflictSource`].
#[must_use]
pub fn build_settled_record_conflict_source(
    overrides: SettledRecordConflictSourceOverrides,
) -> SettledRecordConflictSource {
    overrides.source.unwrap_or_else(|| {
        SettledRecordConflictSource::StageOutcome(Box::new(build_idempotency_outcome_record(
            Default::default(),
        )))
    })
}

/// Optional field overrides for [`build_record_already_settled_from_record_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordAlreadySettledFromRecordParamsOverrides {
    /// Optional replacement [`SettledRecordConflictSource`].
    pub source: Option<SettledRecordConflictSource>,
}

/// Builds a valid [`RecordAlreadySettledFromRecordParams`].
#[must_use]
pub fn build_record_already_settled_from_record_params(
    overrides: RecordAlreadySettledFromRecordParamsOverrides,
) -> RecordAlreadySettledFromRecordParams {
    RecordAlreadySettledFromRecordParams {
        source: overrides
            .source
            .unwrap_or_else(|| build_settled_record_conflict_source(Default::default())),
    }
}

/// Optional field overrides for [`build_record_already_settled_context_constructor_params`] and [`build_record_already_settled_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordAlreadySettledContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional explicit `Option<SettlementOutcomeKind>` (`None` aligns with `table_kind`).
    pub outcome_kind: Option<Option<SettlementOutcomeKind>>,
}

/// Alias for [`RecordAlreadySettledContextConstructorParamsOverrides`].
pub type RecordAlreadySettledContextOverrides =
    RecordAlreadySettledContextConstructorParamsOverrides;

/// Builds [`RecordAlreadySettledContextConstructorParams`].
#[must_use]
pub fn build_record_already_settled_context_constructor_params(
    overrides: RecordAlreadySettledContextConstructorParamsOverrides,
) -> RecordAlreadySettledContextConstructorParams {
    let aligned = align_table_and_stage_key(overrides.table_kind, overrides.stage_key);
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or_else(|| {
        aligned
            .stage_key
            .issued_at_unix_millis()
            .saturating_add(1_000)
    });
    let outcome_kind = overrides.outcome_kind.unwrap_or(match aligned.table_kind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => {
            Some(SettlementOutcomeKind::OutputProducts)
        }
        IdempotencyRecordTableKind::SagaRuns => None,
    });
    RecordAlreadySettledContextConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        table_kind: aligned.table_kind,
        stage_key: aligned.stage_key,
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or(FencingToken::initial()),
        settled_at_unix_millis,
        outcome_kind,
    }
}

/// Builds a valid [`RecordAlreadySettledContext`].
#[must_use]
pub fn build_record_already_settled_context(
    overrides: RecordAlreadySettledContextOverrides,
) -> RecordAlreadySettledContext {
    let params = build_record_already_settled_context_constructor_params(overrides);
    let table_kind = if params
        .table_kind
        .admits_scope_kind(params.stage_key.scope_kind())
    {
        params.table_kind
    } else {
        IdempotencyRecordTableKind::for_scope_kind(params.stage_key.scope_kind())
    };
    let outcome_kind = match table_kind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => Some(
            params
                .outcome_kind
                .unwrap_or(SettlementOutcomeKind::OutputProducts),
        ),
        IdempotencyRecordTableKind::SagaRuns => None,
    };
    RecordAlreadySettledContext {
        namespace: params.namespace,
        table_kind,
        stage_key: params.stage_key,
        settled_fencing_token: params.settled_fencing_token,
        settled_at_unix_millis: params
            .settled_at_unix_millis
            .max(params.stage_key.issued_at_unix_millis()),
        outcome_kind,
    }
}

/// Optional field overrides for [`build_already_claimed_output_from_slot_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlreadyClaimedOutputFromSlotParamsOverrides {
    /// Optional replacement [`NamespacedStageKey`].
    pub stage_key: Option<NamespacedStageKey>,
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`SingleUseOutputCustodyMode`].
    pub custody_mode: Option<SingleUseOutputCustodyMode>,
}

/// Builds a valid [`AlreadyClaimedOutputFromSlotParams`].
#[must_use]
pub fn build_already_claimed_output_from_slot_params(
    overrides: AlreadyClaimedOutputFromSlotParamsOverrides,
) -> AlreadyClaimedOutputFromSlotParams {
    AlreadyClaimedOutputFromSlotParams {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_namespaced_stage_key(Default::default())),
        slot_index: overrides.slot_index.unwrap_or(0_u16),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(SingleUseOutputCustodyMode::PublicClaimOnce),
    }
}

/// Optional field overrides for [`build_already_claimed_output_context_constructor_params`] and [`build_already_claimed_output_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlreadyClaimedOutputContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub custody_mode: Option<OutputSlotCustodyMode>,
}

/// Alias for [`AlreadyClaimedOutputContextConstructorParamsOverrides`].
pub type AlreadyClaimedOutputContextOverrides =
    AlreadyClaimedOutputContextConstructorParamsOverrides;

/// Builds [`AlreadyClaimedOutputContextConstructorParams`].
#[must_use]
pub fn build_already_claimed_output_context_constructor_params(
    overrides: AlreadyClaimedOutputContextConstructorParamsOverrides,
) -> AlreadyClaimedOutputContextConstructorParams {
    AlreadyClaimedOutputContextConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        stage_key: build_stage_only_key(overrides.stage_key),
        slot_index: overrides.slot_index.unwrap_or(0_u16),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
    }
}

/// Builds a valid [`AlreadyClaimedOutputContext`].
#[must_use]
pub fn build_already_claimed_output_context(
    overrides: AlreadyClaimedOutputContextOverrides,
) -> AlreadyClaimedOutputContext {
    let params = build_already_claimed_output_context_constructor_params(overrides);
    let stage_key = if IdempotencyRecordTableKind::StageLeasesAndOutcomes
        .admits_scope_kind(params.stage_key.scope_kind())
    {
        params.stage_key
    } else {
        build_stage_only_key(None)
    };
    let custody_mode = if params.custody_mode.is_single_use() {
        params.custody_mode
    } else {
        OutputSlotCustodyMode::PublicSingleUseClaimOnce
    };
    AlreadyClaimedOutputContext {
        namespace: params.namespace,
        stage_key,
        slot_index: params.slot_index,
        custody_mode,
    }
}

/// Optional field overrides for [`build_idempotency_store_pre_custody_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStorePreCustodyRefusalOverrides {
    /// Optional explicit [`IdempotencyStorePreCustodyRefusal`].
    pub refusal: Option<IdempotencyStorePreCustodyRefusal>,
}

/// Builds a valid [`IdempotencyStorePreCustodyRefusal`].
#[must_use]
pub fn build_idempotency_store_pre_custody_refusal(
    overrides: IdempotencyStorePreCustodyRefusalOverrides,
) -> IdempotencyStorePreCustodyRefusal {
    overrides.refusal.unwrap_or_else(|| {
        IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
            build_live_lease_conflict_context(Default::default()),
        ))
    })
}

/// Optional field overrides for [`build_idempotency_store_refusal_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreRefusalDetailOverrides {
    /// Optional explicit [`IdempotencyStoreRefusalDetail`].
    pub detail: Option<IdempotencyStoreRefusalDetail>,
}

/// Builds a valid [`IdempotencyStoreRefusalDetail`].
#[must_use]
pub fn build_idempotency_store_refusal_detail(
    overrides: IdempotencyStoreRefusalDetailOverrides,
) -> IdempotencyStoreRefusalDetail {
    overrides.detail.unwrap_or_else(|| {
        IdempotencyStoreRefusalDetail::LiveLeaseConflict(Box::new(
            build_live_lease_conflict_context(Default::default()),
        ))
    })
}
