//! Reusable `test-support` builders for lapsed-lease and fencing-comparison protocol witnesses in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, build_fencing_token,
};

use super::interface::{
    FencingCheckFromRecordKeyParams, IdempotencyNamespace, IdempotencyRecordTableKind,
    LapsedRecordLease, LapsedRecordLeaseConstructorParams, LapsedSagaLease,
    LapsedSagaLeaseConstructorParams, LapsedStageLease, LapsedStageLeaseConstructorParams,
    NamespacedFencingCheck, NamespacedFencingCheckConstructorParams, NamespacedRecordKey,
    NamespacedStageKey, NonCurrentFencingWitness, NonCurrentFencingWitnessConstructorParams,
    SagaEscalationState, SagaRunProgressRecord, ValidSagaLifecycleAndEscalation,
};
use super::mock::DEFAULT_LEASE_DURATION_MILLIS;
use super::mock_keys_and_leases::{
    NamespacedRecordKeyOverrides, build_namespaced_record_key, build_namespaced_stage_key,
};
use super::mock_saga_and_forms::build_saga_run_progress_record;

/// Optional field overrides for [`build_lapsed_stage_lease_constructor_params`] and [`build_lapsed_stage_lease`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedStageLeaseConstructorParamsOverrides {
    /// Optional replacement [`NamespacedStageKey`].
    pub stage_key: Option<NamespacedStageKey>,
    /// Optional replacement `lapsed_fencing_token`.
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
}

/// Alias for [`LapsedStageLeaseConstructorParamsOverrides`].
pub type LapsedStageLeaseOverrides = LapsedStageLeaseConstructorParamsOverrides;

/// Builds a valid [`LapsedStageLeaseConstructorParams`].
#[must_use]
pub fn build_lapsed_stage_lease_constructor_params(
    overrides: LapsedStageLeaseConstructorParamsOverrides,
) -> LapsedStageLeaseConstructorParams {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_namespaced_stage_key(Default::default()));
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            stage_key
                .stage_key()
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    let observed_at_unix_millis = overrides
        .observed_at_unix_millis
        .unwrap_or_else(|| lease_expires_at_unix_millis.saturating_add(1_000));
    LapsedStageLeaseConstructorParams {
        stage_key,
        lapsed_fencing_token: overrides
            .lapsed_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        lease_expires_at_unix_millis,
        observed_at_unix_millis,
    }
}

/// Builds a valid [`LapsedStageLease`] via [`LapsedStageLease::try_new`].
#[must_use]
pub fn build_lapsed_stage_lease(overrides: LapsedStageLeaseOverrides) -> LapsedStageLease {
    LapsedStageLease::try_new(build_lapsed_stage_lease_constructor_params(overrides))
        .expect("built LapsedStageLeaseConstructorParams carry causal lapsed observation")
}

/// Optional field overrides for [`build_lapsed_saga_lease_constructor_params`] and [`build_lapsed_saga_lease`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedSagaLeaseConstructorParamsOverrides {
    /// Optional replacement [`SagaRunProgressRecord`].
    pub progress_record: Option<SagaRunProgressRecord>,
    /// Optional replacement `lapsed_fencing_token`.
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
}

/// Alias for [`LapsedSagaLeaseConstructorParamsOverrides`].
pub type LapsedSagaLeaseOverrides = LapsedSagaLeaseConstructorParamsOverrides;

/// Builds a valid [`LapsedSagaLeaseConstructorParams`].
#[must_use]
pub fn build_lapsed_saga_lease_constructor_params(
    overrides: LapsedSagaLeaseConstructorParamsOverrides,
) -> LapsedSagaLeaseConstructorParams {
    let progress_record = overrides
        .progress_record
        .unwrap_or_else(|| build_saga_run_progress_record(Default::default()));
    let lapsed_fencing_token = overrides
        .lapsed_fencing_token
        .unwrap_or_else(|| progress_record.fencing_token());
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            progress_record
                .run_key()
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    let observed_at_unix_millis = overrides
        .observed_at_unix_millis
        .unwrap_or_else(|| lease_expires_at_unix_millis.saturating_add(1_000));
    LapsedSagaLeaseConstructorParams {
        progress_record,
        lapsed_fencing_token,
        lease_expires_at_unix_millis,
        observed_at_unix_millis,
    }
}

/// Builds a valid [`LapsedSagaLease`] via [`LapsedSagaLease::try_new`].
#[must_use]
pub fn build_lapsed_saga_lease(overrides: LapsedSagaLeaseOverrides) -> LapsedSagaLease {
    LapsedSagaLease::try_new(build_lapsed_saga_lease_constructor_params(overrides))
        .expect("built LapsedSagaLeaseConstructorParams carry causal lapsed observation")
}

/// Optional field overrides for [`build_lapsed_record_lease_constructor_params`] and [`build_lapsed_record_lease`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedRecordLeaseConstructorParamsOverrides {
    /// Optional replacement [`NamespacedRecordKey`].
    pub record_key: Option<NamespacedRecordKey>,
    /// Optional replacement `lapsed_fencing_token`.
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement `saga_record_version`.
    pub saga_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`ValidSagaLifecycleAndEscalation`].
    pub saga_lifecycle_and_escalation: Option<ValidSagaLifecycleAndEscalation>,
}

/// Alias for [`LapsedRecordLeaseConstructorParamsOverrides`].
pub type LapsedRecordLeaseOverrides = LapsedRecordLeaseConstructorParamsOverrides;

/// Builds a valid [`LapsedRecordLeaseConstructorParams`].
#[must_use]
pub fn build_lapsed_record_lease_constructor_params(
    overrides: LapsedRecordLeaseConstructorParamsOverrides,
) -> LapsedRecordLeaseConstructorParams {
    let record_key = overrides
        .record_key
        .unwrap_or_else(|| build_namespaced_record_key(Default::default()));
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            record_key
                .key()
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    let observed_at_unix_millis = overrides
        .observed_at_unix_millis
        .unwrap_or_else(|| lease_expires_at_unix_millis.saturating_add(1_000));
    LapsedRecordLeaseConstructorParams {
        record_key,
        lapsed_fencing_token: overrides
            .lapsed_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        lease_expires_at_unix_millis,
        observed_at_unix_millis,
        saga_record_version: overrides
            .saga_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        saga_lifecycle_and_escalation: overrides.saga_lifecycle_and_escalation.unwrap_or(
            ValidSagaLifecycleAndEscalation::ExecutingForward {
                escalation_state: SagaEscalationState::Clear,
            },
        ),
    }
}

/// Builds a valid [`LapsedRecordLease`] via [`LapsedRecordLease::try_new`].
#[must_use]
pub fn build_lapsed_record_lease(overrides: LapsedRecordLeaseOverrides) -> LapsedRecordLease {
    LapsedRecordLease::try_new(build_lapsed_record_lease_constructor_params(overrides))
        .expect("built LapsedRecordLeaseConstructorParams carry causal lapsed observation")
}

/// Optional field overrides for [`build_fencing_check_from_record_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FencingCheckFromRecordKeyParamsOverrides {
    /// Optional replacement [`NamespacedRecordKey`].
    pub record_key: Option<NamespacedRecordKey>,
    /// Optional replacement `presented_token`.
    pub presented_token: Option<FencingToken>,
    /// Optional replacement `current_grant`.
    pub current_grant: Option<FencingToken>,
}

/// Builds a valid [`FencingCheckFromRecordKeyParams`].
#[must_use]
pub fn build_fencing_check_from_record_key_params(
    overrides: FencingCheckFromRecordKeyParamsOverrides,
) -> FencingCheckFromRecordKeyParams {
    let current_grant = overrides
        .current_grant
        .unwrap_or_else(|| build_fencing_token(Default::default()));
    let presented_token = overrides.presented_token.unwrap_or(current_grant);
    FencingCheckFromRecordKeyParams {
        record_key: overrides
            .record_key
            .unwrap_or_else(|| build_namespaced_record_key(Default::default())),
        presented_token,
        current_grant,
    }
}

/// Optional field overrides for [`build_namespaced_fencing_check_constructor_params`] and [`build_namespaced_fencing_check`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespacedFencingCheckConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub key: Option<StageIdempotencyKey>,
    /// Optional replacement `presented_token`.
    pub presented_token: Option<FencingToken>,
    /// Optional replacement `current_grant`.
    pub current_grant: Option<FencingToken>,
}

/// Alias for [`NamespacedFencingCheckConstructorParamsOverrides`].
pub type NamespacedFencingCheckOverrides = NamespacedFencingCheckConstructorParamsOverrides;

/// Builds [`NamespacedFencingCheckConstructorParams`], aligning unspecified `table_kind` or `key` when only one is overridden.
#[must_use]
pub fn build_namespaced_fencing_check_constructor_params(
    overrides: NamespacedFencingCheckConstructorParamsOverrides,
) -> NamespacedFencingCheckConstructorParams {
    let aligned_key = build_namespaced_record_key(NamespacedRecordKeyOverrides {
        namespace: overrides.namespace.clone(),
        table_kind: overrides.table_kind.filter(|table| {
            overrides.key.is_none()
                || table.admits_scope_kind(
                    overrides
                        .key
                        .unwrap_or_else(|| build_namespaced_record_key(Default::default()).key())
                        .scope_kind(),
                )
        }),
        key: overrides.key,
    });
    let current_grant = overrides
        .current_grant
        .unwrap_or_else(|| build_fencing_token(Default::default()));
    let presented_token = overrides.presented_token.unwrap_or(current_grant);
    NamespacedFencingCheckConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| aligned_key.namespace().clone()),
        table_kind: overrides
            .table_kind
            .unwrap_or_else(|| aligned_key.table_kind()),
        key: overrides.key.unwrap_or_else(|| aligned_key.key()),
        presented_token,
        current_grant,
    }
}

/// Builds a valid [`NamespacedFencingCheck`] via [`NamespacedFencingCheck::try_new`].
#[must_use]
pub fn build_namespaced_fencing_check(
    overrides: NamespacedFencingCheckOverrides,
) -> NamespacedFencingCheck {
    NamespacedFencingCheck::try_new(build_namespaced_fencing_check_constructor_params(overrides))
        .expect("built NamespacedFencingCheckConstructorParams align table_kind and key")
}

/// Optional field overrides for [`build_non_current_fencing_witness_constructor_params`] and [`build_non_current_fencing_witness`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NonCurrentFencingWitnessConstructorParamsOverrides {
    /// Optional replacement [`NamespacedRecordKey`].
    pub record_key: Option<NamespacedRecordKey>,
    /// Optional replacement `presented_token`.
    pub presented_token: Option<FencingToken>,
    /// Optional replacement `current_grant`.
    pub current_grant: Option<FencingToken>,
}

/// Alias for [`NonCurrentFencingWitnessConstructorParamsOverrides`].
pub type NonCurrentFencingWitnessOverrides = NonCurrentFencingWitnessConstructorParamsOverrides;

/// Builds a valid [`NonCurrentFencingWitnessConstructorParams`] with `presented_token != current_grant` by default.
#[must_use]
pub fn build_non_current_fencing_witness_constructor_params(
    overrides: NonCurrentFencingWitnessConstructorParamsOverrides,
) -> NonCurrentFencingWitnessConstructorParams {
    let current_grant = overrides.current_grant.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(2_u64),
        })
    });
    let presented_token = overrides.presented_token.unwrap_or_else(|| {
        if current_grant.sequence() > 1_u64 {
            FencingToken::initial()
        } else {
            build_fencing_token(FencingTokenConstructorParamsOverrides {
                sequence: Some(2_u64),
            })
        }
    });
    NonCurrentFencingWitnessConstructorParams {
        record_key: overrides
            .record_key
            .unwrap_or_else(|| build_namespaced_record_key(Default::default())),
        presented_token,
        current_grant,
    }
}

/// Builds a valid [`NonCurrentFencingWitness`] via [`NonCurrentFencingWitness::try_new`].
#[must_use]
pub fn build_non_current_fencing_witness(
    overrides: NonCurrentFencingWitnessOverrides,
) -> NonCurrentFencingWitness {
    NonCurrentFencingWitness::try_new(build_non_current_fencing_witness_constructor_params(
        overrides,
    ))
    .expect("built NonCurrentFencingWitnessConstructorParams carry non-current token pair")
}
