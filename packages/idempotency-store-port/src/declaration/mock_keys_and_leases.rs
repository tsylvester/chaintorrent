//! Reusable `test-support` builders for table-partitioned namespaced keys in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
};

use super::interface::{
    IdempotencyNamespace, IdempotencyRecordTableKind, NamespacedExecutionStageKeyParams,
    NamespacedRecordKey, NamespacedRecordKeyConstructorParams, NamespacedRecordKeyParts,
    NamespacedRecordKeyPartsParams, NamespacedSagaRunKey, NamespacedSagaRunKeyConstructorParams,
    NamespacedStageKey, NamespacedStageKeyConstructorParams,
};
use super::mock::build_idempotency_namespace;

fn default_key_for_table(table_kind: IdempotencyRecordTableKind) -> StageIdempotencyKey {
    let scope_kind = match table_kind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => IdempotencyScopeKind::StageExecution,
        IdempotencyRecordTableKind::SagaRuns => IdempotencyScopeKind::SagaRun,
    };
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        ..Default::default()
    })
}

/// Optional field overrides for [`build_namespaced_record_key_parts_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespacedRecordKeyPartsParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`NamespacedRecordKeyPartsParams`].
#[must_use]
pub fn build_namespaced_record_key_parts_params(
    overrides: NamespacedRecordKeyPartsParamsOverrides,
) -> NamespacedRecordKeyPartsParams {
    NamespacedRecordKeyPartsParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        key: overrides
            .key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
    }
}

/// Optional field overrides for [`build_namespaced_record_key_parts`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespacedRecordKeyPartsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`NamespacedRecordKeyParts`].
#[must_use]
pub fn build_namespaced_record_key_parts(
    overrides: NamespacedRecordKeyPartsOverrides,
) -> NamespacedRecordKeyParts {
    let (table_kind, key) = match (overrides.table_kind, overrides.key) {
        (Some(table), Some(explicit_key)) => (table, explicit_key),
        (Some(table), None) => (table, default_key_for_table(table)),
        (None, Some(explicit_key)) => (
            IdempotencyRecordTableKind::for_scope_kind(explicit_key.scope_kind()),
            explicit_key,
        ),
        (None, None) => {
            let default_key =
                default_key_for_table(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
            (
                IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                default_key,
            )
        }
    };
    NamespacedRecordKeyParts {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        table_kind,
        key,
    }
}

/// Optional field overrides for [`build_namespaced_record_key_constructor_params`] and [`build_namespaced_record_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespacedRecordKeyConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub key: Option<StageIdempotencyKey>,
}

/// Alias for [`NamespacedRecordKeyConstructorParamsOverrides`].
pub type NamespacedRecordKeyOverrides = NamespacedRecordKeyConstructorParamsOverrides;

/// Builds [`NamespacedRecordKeyConstructorParams`], aligning unspecified `table_kind` or `key` when only one is overridden.
#[must_use]
pub fn build_namespaced_record_key_constructor_params(
    overrides: NamespacedRecordKeyConstructorParamsOverrides,
) -> NamespacedRecordKeyConstructorParams {
    let parts = build_namespaced_record_key_parts(NamespacedRecordKeyPartsOverrides {
        namespace: overrides.namespace,
        table_kind: overrides.table_kind,
        key: overrides.key,
    });
    NamespacedRecordKeyConstructorParams {
        namespace: parts.namespace,
        table_kind: parts.table_kind,
        key: parts.key,
    }
}

/// Builds a valid [`NamespacedRecordKey`] via [`NamespacedRecordKey::try_new`].
#[must_use]
pub fn build_namespaced_record_key(overrides: NamespacedRecordKeyOverrides) -> NamespacedRecordKey {
    NamespacedRecordKey::try_new(build_namespaced_record_key_constructor_params(overrides))
        .expect("built NamespacedRecordKeyConstructorParams align table_kind and key scope")
}

/// Optional field overrides for [`build_namespaced_execution_stage_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespacedExecutionStageKeyParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
}

/// Builds a valid [`NamespacedExecutionStageKeyParams`].
#[must_use]
pub fn build_namespaced_execution_stage_key_params(
    overrides: NamespacedExecutionStageKeyParamsOverrides,
) -> NamespacedExecutionStageKeyParams {
    NamespacedExecutionStageKeyParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                    ..Default::default()
                },
            )
        }),
    }
}

/// Optional field overrides for [`build_namespaced_stage_key_constructor_params`] and [`build_namespaced_stage_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespacedStageKeyConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
}

/// Alias for [`NamespacedStageKeyConstructorParamsOverrides`].
pub type NamespacedStageKeyOverrides = NamespacedStageKeyConstructorParamsOverrides;

/// Builds a valid [`NamespacedStageKeyConstructorParams`].
#[must_use]
pub fn build_namespaced_stage_key_constructor_params(
    overrides: NamespacedStageKeyConstructorParamsOverrides,
) -> NamespacedStageKeyConstructorParams {
    NamespacedStageKeyConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            default_key_for_table(IdempotencyRecordTableKind::StageLeasesAndOutcomes)
        }),
    }
}

/// Builds a valid [`NamespacedStageKey`] via [`NamespacedStageKey::try_new`].
#[must_use]
pub fn build_namespaced_stage_key(overrides: NamespacedStageKeyOverrides) -> NamespacedStageKey {
    NamespacedStageKey::try_new(build_namespaced_stage_key_constructor_params(overrides))
        .expect("built NamespacedStageKeyConstructorParams carry stage scope")
}

/// Optional field overrides for [`build_namespaced_saga_run_key_constructor_params`] and [`build_namespaced_saga_run_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespacedSagaRunKeyConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
}

/// Alias for [`NamespacedSagaRunKeyConstructorParamsOverrides`].
pub type NamespacedSagaRunKeyOverrides = NamespacedSagaRunKeyConstructorParamsOverrides;

/// Builds a valid [`NamespacedSagaRunKeyConstructorParams`].
#[must_use]
pub fn build_namespaced_saga_run_key_constructor_params(
    overrides: NamespacedSagaRunKeyConstructorParamsOverrides,
) -> NamespacedSagaRunKeyConstructorParams {
    NamespacedSagaRunKeyConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        run_key: overrides
            .run_key
            .unwrap_or_else(|| default_key_for_table(IdempotencyRecordTableKind::SagaRuns)),
    }
}

/// Builds a valid [`NamespacedSagaRunKey`] via [`NamespacedSagaRunKey::try_new`].
#[must_use]
pub fn build_namespaced_saga_run_key(
    overrides: NamespacedSagaRunKeyOverrides,
) -> NamespacedSagaRunKey {
    NamespacedSagaRunKey::try_new(build_namespaced_saga_run_key_constructor_params(overrides))
        .expect("built NamespacedSagaRunKeyConstructorParams carry SagaRun scope")
}
