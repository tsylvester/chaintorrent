//! Reusable `test-support` builders for infallible saga-progress and derived plan-parameter inputs in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, SettlementOutcomeRecordVersion, build_fencing_token,
};

use super::interface::{
    DerivedTablePlanParams, FencedSagaEscalationParams, IdempotencyNamespace,
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, InitialSagaRunProgressParams,
    LapsedSagaLease, NamespacedSagaRunKey, ReclaimedSagaRunParams, RetentionAndLeasePolicy,
    SagaEscalationState, SagaOperatorAlertState, SagaRunProgressRecord,
    ValidSagaLifecycleAndEscalation,
};
use super::mock::{build_idempotency_namespace, build_retention_and_lease_policy};
use super::mock_saga_and_forms::build_saga_run_progress_record;

pub use super::mock_keys_and_leases::{
    NamespacedExecutionStageKeyParamsOverrides, NamespacedRecordKeyConstructorParamsOverrides,
    NamespacedRecordKeyOverrides, NamespacedRecordKeyPartsOverrides,
    NamespacedRecordKeyPartsParamsOverrides, NamespacedSagaRunKeyConstructorParamsOverrides,
    NamespacedSagaRunKeyOverrides, NamespacedStageKeyConstructorParamsOverrides,
    NamespacedStageKeyOverrides, build_namespaced_execution_stage_key_params,
    build_namespaced_record_key, build_namespaced_record_key_constructor_params,
    build_namespaced_record_key_parts, build_namespaced_record_key_parts_params,
    build_namespaced_saga_run_key, build_namespaced_saga_run_key_constructor_params,
    build_namespaced_stage_key, build_namespaced_stage_key_constructor_params,
};
pub use super::mock_lapsed_and_fencing::{
    FencingCheckFromRecordKeyParamsOverrides, LapsedRecordLeaseConstructorParamsOverrides,
    LapsedRecordLeaseOverrides, LapsedSagaLeaseConstructorParamsOverrides,
    LapsedSagaLeaseOverrides, LapsedStageLeaseConstructorParamsOverrides,
    LapsedStageLeaseOverrides, NamespacedFencingCheckConstructorParamsOverrides,
    NamespacedFencingCheckOverrides, NonCurrentFencingWitnessConstructorParamsOverrides,
    NonCurrentFencingWitnessOverrides, build_fencing_check_from_record_key_params,
    build_lapsed_record_lease, build_lapsed_record_lease_constructor_params,
    build_lapsed_saga_lease, build_lapsed_saga_lease_constructor_params, build_lapsed_stage_lease,
    build_lapsed_stage_lease_constructor_params, build_namespaced_fencing_check,
    build_namespaced_fencing_check_constructor_params, build_non_current_fencing_witness,
    build_non_current_fencing_witness_constructor_params,
};
pub use super::mock_leases_and_fencing::{
    InFlightRecordLeaseConstructorParamsOverrides, InFlightRecordLeaseOverrides,
    InFlightSagaLeaseConstructorParamsOverrides, InFlightSagaLeaseOverrides,
    InFlightStageLeaseConstructorParamsOverrides, InFlightStageLeaseOverrides,
    ObserveSagaLeaseParamsOverrides, ObserveStageLeaseParamsOverrides,
    ObservedSagaLeaseConstructorParamsOverrides, ObservedSagaLeaseOverrides,
    ObservedStageLeaseConstructorParamsOverrides, ObservedStageLeaseOverrides,
    SagaLeaseGrantParamsOverrides, StageLeaseGrantParamsOverrides, build_in_flight_record_lease,
    build_in_flight_record_lease_constructor_params, build_in_flight_saga_lease,
    build_in_flight_saga_lease_constructor_params, build_in_flight_stage_lease,
    build_in_flight_stage_lease_constructor_params, build_observe_saga_lease_params,
    build_observe_stage_lease_params, build_observed_saga_lease,
    build_observed_saga_lease_constructor_params, build_observed_stage_lease,
    build_observed_stage_lease_constructor_params, build_saga_lease_grant_params,
    build_stage_lease_grant_params,
};
pub use super::mock_payload_and_custody::{
    CustodyEligibleProtocolProductOverrides, ProtocolProductCustodySlotParamsOverrides,
    SingleSlotInputFingerprintParamsOverrides, StagePayloadComparisonConstructorParamsOverrides,
    StagePayloadComparisonOverrides, StagePayloadFromStageKeyParamsOverrides,
    StagePayloadMismatchWitnessConstructorParamsOverrides, StagePayloadMismatchWitnessOverrides,
    build_custody_eligible_protocol_product, build_protocol_product_custody_slot_params,
    build_single_slot_input_fingerprint_params, build_stage_payload_comparison,
    build_stage_payload_comparison_constructor_params, build_stage_payload_from_stage_key_params,
    build_stage_payload_mismatch_witness, build_stage_payload_mismatch_witness_constructor_params,
};

/// Optional field overrides for [`build_initial_saga_run_progress_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitialSagaRunProgressParamsOverrides {
    /// Optional replacement `record_version`.
    pub record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`NamespacedSagaRunKey`].
    pub run_key: Option<NamespacedSagaRunKey>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement [`ValidSagaLifecycleAndEscalation`].
    pub lifecycle_and_escalation: Option<ValidSagaLifecycleAndEscalation>,
}

/// Builds a valid [`InitialSagaRunProgressParams`].
#[must_use]
pub fn build_initial_saga_run_progress_params(
    overrides: InitialSagaRunProgressParamsOverrides,
) -> InitialSagaRunProgressParams {
    InitialSagaRunProgressParams {
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        run_key: overrides
            .run_key
            .unwrap_or_else(|| build_namespaced_saga_run_key(Default::default())),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        lifecycle_and_escalation: overrides.lifecycle_and_escalation.unwrap_or(
            ValidSagaLifecycleAndEscalation::ExecutingForward {
                escalation_state: SagaEscalationState::Clear,
            },
        ),
    }
}

/// Optional field overrides for [`build_reclaimed_saga_run_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReclaimedSagaRunParamsOverrides {
    /// Optional replacement [`LapsedSagaLease`].
    pub lapsed_lease: Option<LapsedSagaLease>,
    /// Optional replacement `reclaimed_fencing_token`.
    pub reclaimed_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`ReclaimedSagaRunParams`].
#[must_use]
pub fn build_reclaimed_saga_run_params(
    overrides: ReclaimedSagaRunParamsOverrides,
) -> ReclaimedSagaRunParams {
    let lapsed_lease = overrides
        .lapsed_lease
        .unwrap_or_else(|| build_lapsed_saga_lease(Default::default()));
    let reclaimed_fencing_token = overrides.reclaimed_fencing_token.unwrap_or_else(|| {
        lapsed_lease
            .lapsed_fencing_token()
            .advance()
            .unwrap_or_else(|_| FencingToken::initial())
    });
    ReclaimedSagaRunParams {
        lapsed_lease,
        reclaimed_fencing_token,
    }
}

/// Optional field overrides for [`build_fenced_saga_escalation_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FencedSagaEscalationParamsOverrides {
    /// Optional replacement `previous_record`.
    pub previous_record: Option<SagaRunProgressRecord>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement [`SagaOperatorAlertState`].
    pub alert_state: Option<SagaOperatorAlertState>,
}

/// Builds a valid [`FencedSagaEscalationParams`].
#[must_use]
pub fn build_fenced_saga_escalation_params(
    overrides: FencedSagaEscalationParamsOverrides,
) -> FencedSagaEscalationParams {
    let previous_record = overrides
        .previous_record
        .unwrap_or_else(|| build_saga_run_progress_record(Default::default()));
    let fencing_token = overrides
        .fencing_token
        .unwrap_or_else(|| previous_record.fencing_token());
    FencedSagaEscalationParams {
        previous_record,
        fencing_token,
        alert_state: overrides
            .alert_state
            .unwrap_or(SagaOperatorAlertState::PendingOperatorAlert),
    }
}

/// Optional field overrides for [`build_derived_table_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerivedTablePlanParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`].
    pub timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional replacement `primary_table`.
    pub primary_table: Option<IdempotencyRecordTableKind>,
    /// Optional replacement `additional_tables`.
    pub additional_tables: Option<BTreeSet<IdempotencyRecordTableKind>>,
    /// Optional replacement `primary_operation`.
    pub primary_operation: Option<IdempotencyStoreOperationKind>,
    /// Optional replacement `additional_operations`.
    pub additional_operations: Option<BTreeSet<IdempotencyStoreOperationKind>>,
}

/// Builds a valid [`DerivedTablePlanParams`].
#[must_use]
pub fn build_derived_table_plan_params(
    overrides: DerivedTablePlanParamsOverrides,
) -> DerivedTablePlanParams {
    DerivedTablePlanParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        timing_policy: overrides
            .timing_policy
            .unwrap_or_else(|| build_retention_and_lease_policy(Default::default())),
        primary_table: overrides
            .primary_table
            .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        additional_tables: overrides.additional_tables.unwrap_or_default(),
        primary_operation: overrides
            .primary_operation
            .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease),
        additional_operations: overrides.additional_operations.unwrap_or_default(),
    }
}
