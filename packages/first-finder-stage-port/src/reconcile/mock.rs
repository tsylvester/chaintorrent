//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed function mock [`mock_reconcile_first_finder_stage`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    IdempotencyScopeKind, InputFingerprint, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, SingleUseCustodySlotForm,
    build_idempotency_namespace, build_idempotency_outcome_record_form,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port::LapsedRecordFilter;

use crate::acceptance::{
    FirstFinderStageCollaboratorSet, FirstFinderStageFinalityWiring,
    FirstFinderStageInputFormBundle, build_first_finder_stage_collaborator_set,
    build_first_finder_stage_finality_wiring, build_first_finder_stage_input_form_bundle,
};
use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderCheckpointKind, FirstFinderStageIdentifier,
    FirstFinderStageMemberDeclaration, FirstFinderStagePlanParameters,
    build_first_finder_stage_plan_parameters,
};
use crate::port::FirstFinderStageLifecycleAction;

use super::interface::{
    FirstFinderDurableBootstrapPhase, FirstFinderDurableCompensablePhase,
    FirstFinderDurablePhaseAction, FirstFinderDurablePhaseActionConstructorParams,
    FirstFinderReconcileScanBatchTarget, FirstFinderReconcileTarget, FirstFinderReconcileTargetKey,
    FirstFinderReconcileTargetKeyConstructorParams, FirstFinderReconcileTargetKind,
    FirstFinderStageReconcileDeps, FirstFinderStageReconcileFuture,
    FirstFinderStageReconcileMember, FirstFinderStageReconcileMemberMap,
    FirstFinderStageReconcileNonZeroPayloadParams, FirstFinderStageReconcileParams,
    FirstFinderStageReconcileParamsConstructorParams, FirstFinderStageReconcilePayload,
    FirstFinderStageReconcilePayloadConstructorParams, FirstFinderStageReconcileReport,
    ReconcileFirstFinderStageFn, SharedFirstFinderStagePort,
};

pub use super::mock_outcomes::{
    FirstFinderReconciledRecordOverrides, FirstFinderSettledFailureSummaryOverrides,
    FirstFinderSettledOutputsSummaryOverrides, FirstFinderStageReconcileReportOverrides,
    FirstFinderUnresolvableRecordOverrides, FirstFinderUnresolvableSummaryOverrides,
    build_first_finder_reconciled_record, build_first_finder_settled_failure_summary,
    build_first_finder_settled_outputs_summary, build_first_finder_stage_reconcile_report,
    build_first_finder_unresolvable_record, build_first_finder_unresolvable_summary,
};

const DEFAULT_MAX_RECORDS_PER_PASS: u16 = 32_u16;
const DEFAULT_CALL_STARTED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;

fn build_default_reconcile_store_call_params() -> IdempotencyStoreCallParams {
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::ListLapsedRecords]),
    });
    build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        identifier: None,
        plan_params: Some(plan_params),
    })
}

/// Optional field overrides for [`build_first_finder_stage_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageReconcileMemberOverrides {
    /// Optional replacement static [`FirstFinderStageMemberDeclaration`].
    pub declaration: Option<FirstFinderStageMemberDeclaration>,
}

/// Builds a valid [`FirstFinderStageReconcileMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_first_finder_stage_reconcile_member(
    port: SharedFirstFinderStagePort,
    overrides: FirstFinderStageReconcileMemberOverrides,
) -> FirstFinderStageReconcileMember {
    FirstFinderStageReconcileMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration),
        port,
    }
}

/// Optional field overrides for [`build_first_finder_stage_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct FirstFinderStageReconcileDepsOverrides {
    /// Optional replacement [`FirstFinderStageReconcileMemberMap`].
    pub stage_members: Option<FirstFinderStageReconcileMemberMap>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
}

/// Builds a valid [`FirstFinderStageReconcileDeps`] defaulting to empty member maps.
#[must_use]
pub fn build_first_finder_stage_reconcile_deps(
    overrides: FirstFinderStageReconcileDepsOverrides,
) -> FirstFinderStageReconcileDeps {
    FirstFinderStageReconcileDeps {
        stage_members: overrides.stage_members.unwrap_or_default(),
        idempotency_store: overrides.idempotency_store.unwrap_or_else(|| {
            build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_first_finder_durable_phase_action_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirstFinderDurablePhaseActionConstructorParamsOverrides {
    /// Optional replacement target [`FirstFinderBootstrapPhase`].
    pub target_phase: Option<FirstFinderBootstrapPhase>,
    /// Optional replacement [`FirstFinderStageLifecycleAction`].
    pub lifecycle_action: Option<FirstFinderStageLifecycleAction>,
}

/// Builds valid [`FirstFinderDurablePhaseActionConstructorParams`] targeting `RegistryDeploymentAllocation` with `Execute`.
#[must_use]
pub fn build_first_finder_durable_phase_action_constructor_params(
    overrides: FirstFinderDurablePhaseActionConstructorParamsOverrides,
) -> FirstFinderDurablePhaseActionConstructorParams {
    FirstFinderDurablePhaseActionConstructorParams {
        target_phase: overrides
            .target_phase
            .unwrap_or(FirstFinderBootstrapPhase::RegistryDeploymentAllocation),
        lifecycle_action: overrides
            .lifecycle_action
            .unwrap_or(FirstFinderStageLifecycleAction::Execute),
    }
}

/// Optional field overrides for [`build_first_finder_stage_reconcile_params_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageReconcileParamsConstructorParamsOverrides {
    /// Optional replacement selected [`FirstFinderStageIdentifier`].
    pub stage_member: Option<FirstFinderStageIdentifier>,
    /// Optional replacement [`FirstFinderStagePlanParameters`].
    pub stage_plan_parameters: Option<FirstFinderStagePlanParameters>,
    /// Optional replacement [`FirstFinderDurablePhaseAction`].
    pub phase_action: Option<FirstFinderDurablePhaseAction>,
    /// Optional replacement [`FirstFinderStageInputFormBundle`].
    pub input_forms: Option<FirstFinderStageInputFormBundle>,
    /// Optional replacement [`FirstFinderStageCollaboratorSet`].
    pub collaborators: Option<FirstFinderStageCollaboratorSet>,
    /// Optional replacement [`FirstFinderStageFinalityWiring`].
    pub finality_wiring: Option<FirstFinderStageFinalityWiring>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement expected [`IdempotencyOutcomeRecordForm`].
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
    /// Optional replacement `max_records_per_pass`.
    pub max_records_per_pass: Option<u16>,
}

/// Builds valid [`FirstFinderStageReconcileParamsConstructorParams`] aligned with canonical bootstrap defaults.
#[must_use]
pub fn build_first_finder_stage_reconcile_params_constructor_params(
    overrides: FirstFinderStageReconcileParamsConstructorParamsOverrides,
) -> FirstFinderStageReconcileParamsConstructorParams {
    FirstFinderStageReconcileParamsConstructorParams {
        stage_member: overrides
            .stage_member
            .unwrap_or(FirstFinderStageIdentifier::Bootstrap),
        stage_plan_parameters: overrides
            .stage_plan_parameters
            .unwrap_or_else(|| build_first_finder_stage_plan_parameters(Default::default())),
        phase_action: overrides
            .phase_action
            .unwrap_or(FirstFinderDurablePhaseAction::Execute {
                target_phase: FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation,
            }),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_first_finder_stage_input_form_bundle(Default::default())),
        collaborators: overrides
            .collaborators
            .unwrap_or_else(|| build_first_finder_stage_collaborator_set(Default::default())),
        finality_wiring: overrides
            .finality_wiring
            .unwrap_or_else(|| build_first_finder_stage_finality_wiring(Default::default())),
        store_call_params: overrides
            .store_call_params
            .unwrap_or_else(build_default_reconcile_store_call_params),
        expected_outcome_form: overrides
            .expected_outcome_form
            .unwrap_or_else(|| build_idempotency_outcome_record_form(Default::default())),
        max_records_per_pass: overrides
            .max_records_per_pass
            .unwrap_or(DEFAULT_MAX_RECORDS_PER_PASS),
    }
}

/// Optional field overrides for [`build_first_finder_stage_reconcile_params`].
pub type FirstFinderStageReconcileParamsOverrides =
    FirstFinderStageReconcileParamsConstructorParamsOverrides;

/// Builds a valid [`FirstFinderStageReconcileParams`] via [`FirstFinderStageReconcileParams::try_new`] aligned with canonical bootstrap defaults.
#[must_use]
pub fn build_first_finder_stage_reconcile_params(
    overrides: FirstFinderStageReconcileParamsOverrides,
) -> FirstFinderStageReconcileParams {
    let params = build_first_finder_stage_reconcile_params_constructor_params(overrides);
    FirstFinderStageReconcileParams::try_new(params).expect(
        "built FirstFinderStageReconcileParamsConstructorParams satisfy reconcile invariants",
    )
}

/// Optional field overrides for [`build_first_finder_reconcile_scan_batch_target`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderReconcileScanBatchTargetOverrides {
    /// Optional replacement `Option<ExecutionStageIdempotencyKey>` cursor.
    pub resume_after_key: Option<Option<ExecutionStageIdempotencyKey>>,
    /// Optional replacement `Option<LapsedRecordFilter>`.
    pub filter: Option<Option<LapsedRecordFilter>>,
    /// Optional replacement `Option<FirstFinderCheckpointKind>`.
    pub last_observed_checkpoint: Option<Option<FirstFinderCheckpointKind>>,
}

/// Builds a valid [`FirstFinderReconcileScanBatchTarget`].
#[must_use]
pub fn build_first_finder_reconcile_scan_batch_target(
    overrides: FirstFinderReconcileScanBatchTargetOverrides,
) -> FirstFinderReconcileScanBatchTarget {
    FirstFinderReconcileScanBatchTarget {
        resume_after_key: overrides.resume_after_key.unwrap_or(None),
        filter: overrides.filter.unwrap_or(None),
        last_observed_checkpoint: overrides.last_observed_checkpoint.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_first_finder_reconcile_target_key_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderReconcileTargetKeyConstructorParamsOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `Option<InputFingerprint>`.
    pub expected_input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement `Option<FirstFinderCheckpointKind>`.
    pub last_observed_checkpoint: Option<Option<FirstFinderCheckpointKind>>,
    /// Optional replacement positional `Vec<SingleUseCustodySlotForm>`.
    pub custodied_input_slots: Option<Vec<SingleUseCustodySlotForm>>,
}

/// Builds valid [`FirstFinderReconcileTargetKeyConstructorParams`].
#[must_use]
pub fn build_first_finder_reconcile_target_key_constructor_params(
    overrides: FirstFinderReconcileTargetKeyConstructorParamsOverrides,
) -> FirstFinderReconcileTargetKeyConstructorParams {
    FirstFinderReconcileTargetKeyConstructorParams {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        expected_input_fingerprint: overrides.expected_input_fingerprint.unwrap_or(None),
        last_observed_checkpoint: overrides.last_observed_checkpoint.unwrap_or(None),
        custodied_input_slots: overrides.custodied_input_slots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_first_finder_reconcile_target_key`].
pub type FirstFinderReconcileTargetKeyOverrides =
    FirstFinderReconcileTargetKeyConstructorParamsOverrides;

/// Builds a valid [`FirstFinderReconcileTargetKey`] via [`FirstFinderReconcileTargetKey::try_new`].
#[must_use]
pub fn build_first_finder_reconcile_target_key(
    overrides: FirstFinderReconcileTargetKeyOverrides,
) -> FirstFinderReconcileTargetKey {
    let params = build_first_finder_reconcile_target_key_constructor_params(overrides);
    FirstFinderReconcileTargetKey::try_new(params).expect(
        "built FirstFinderReconcileTargetKeyConstructorParams satisfy custody slot invariants",
    )
}

/// Optional field overrides for [`build_first_finder_stage_reconcile_payload_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageReconcilePayloadConstructorParamsOverrides {
    /// Optional replacement enclosing [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement `call_started_at_unix_millis`.
    pub call_started_at_unix_millis: Option<u64>,
    /// Optional replacement [`FirstFinderReconcileTarget`].
    pub target: Option<FirstFinderReconcileTarget>,
}

/// Builds valid [`FirstFinderStageReconcilePayloadConstructorParams`].
#[must_use]
pub fn build_first_finder_stage_reconcile_payload_constructor_params(
    overrides: FirstFinderStageReconcilePayloadConstructorParamsOverrides,
) -> FirstFinderStageReconcilePayloadConstructorParams {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        })
    });
    let call_started_at_unix_millis = overrides
        .call_started_at_unix_millis
        .unwrap_or(DEFAULT_CALL_STARTED_AT_UNIX_MILLIS);
    let target = overrides.target.unwrap_or_else(|| {
        FirstFinderReconcileTarget::ScanBatch(Box::new(
            build_first_finder_reconcile_scan_batch_target(Default::default()),
        ))
    });
    FirstFinderStageReconcilePayloadConstructorParams {
        run_key,
        call_started_at_unix_millis,
        target,
    }
}

/// Optional field overrides for [`build_first_finder_stage_reconcile_payload`].
pub type FirstFinderStageReconcilePayloadOverrides =
    FirstFinderStageReconcilePayloadConstructorParamsOverrides;

/// Builds a valid [`FirstFinderStageReconcilePayload`] via [`FirstFinderStageReconcilePayload::try_new`].
#[must_use]
pub fn build_first_finder_stage_reconcile_payload(
    overrides: FirstFinderStageReconcilePayloadOverrides,
) -> FirstFinderStageReconcilePayload {
    let params = build_first_finder_stage_reconcile_payload_constructor_params(overrides);
    FirstFinderStageReconcilePayload::try_new(params)
        .expect("built FirstFinderStageReconcilePayloadConstructorParams satisfy start timestamp invariants")
}

/// Optional field overrides for [`build_first_finder_stage_reconcile_non_zero_payload_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageReconcileNonZeroPayloadParamsOverrides {
    /// Optional replacement enclosing [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement nonzero `call_started_at_unix_millis`.
    pub call_started_at_unix_millis: Option<NonZeroU64>,
    /// Optional replacement [`FirstFinderReconcileTarget`].
    pub target: Option<FirstFinderReconcileTarget>,
}

/// Builds valid [`FirstFinderStageReconcileNonZeroPayloadParams`].
#[must_use]
pub fn build_first_finder_stage_reconcile_non_zero_payload_params(
    overrides: FirstFinderStageReconcileNonZeroPayloadParamsOverrides,
) -> FirstFinderStageReconcileNonZeroPayloadParams {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        })
    });
    let call_started_at_unix_millis = overrides.call_started_at_unix_millis.unwrap_or_else(|| {
        NonZeroU64::new(DEFAULT_CALL_STARTED_AT_UNIX_MILLIS).unwrap_or(NonZeroU64::MIN)
    });
    let target = overrides.target.unwrap_or_else(|| {
        FirstFinderReconcileTarget::ScanBatch(Box::new(
            build_first_finder_reconcile_scan_batch_target(Default::default()),
        ))
    });
    FirstFinderStageReconcileNonZeroPayloadParams {
        run_key,
        call_started_at_unix_millis,
        target,
    }
}

const fn compensable_to_durable(
    phase: FirstFinderDurableCompensablePhase,
) -> FirstFinderDurableBootstrapPhase {
    match phase {
        FirstFinderDurableCompensablePhase::RegistryDeploymentAllocation => {
            FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation
        }
        FirstFinderDurableCompensablePhase::KemSetupAndEncryption => {
            FirstFinderDurableBootstrapPhase::KemSetupAndEncryption
        }
    }
}

/// Production-typed function mock implementing [`ReconcileFirstFinderStageFn`] with zero extra parameters and zero call-recording state.
#[must_use]
pub fn mock_reconcile_first_finder_stage<'a>(
    _deps: &'a FirstFinderStageReconcileDeps,
    params: FirstFinderStageReconcileParams,
    payload: FirstFinderStageReconcilePayload,
) -> FirstFinderStageReconcileFuture<'a> {
    let _typed_check: ReconcileFirstFinderStageFn = mock_reconcile_first_finder_stage;
    let (target_phase, lifecycle_action) = match params.phase_action {
        FirstFinderDurablePhaseAction::Execute { target_phase } => {
            (target_phase, FirstFinderStageLifecycleAction::Execute)
        }
        FirstFinderDurablePhaseAction::FinalizeProvisional { target_phase } => (
            compensable_to_durable(target_phase),
            FirstFinderStageLifecycleAction::FinalizeProvisional,
        ),
        FirstFinderDurablePhaseAction::CompensateProvisional { target_phase } => (
            compensable_to_durable(target_phase),
            FirstFinderStageLifecycleAction::CompensateProvisional,
        ),
    };
    let target_kind = match payload.target {
        FirstFinderReconcileTarget::ScanBatch(_) => FirstFinderReconcileTargetKind::ScanBatch,
        FirstFinderReconcileTarget::TargetKey(_) => FirstFinderReconcileTargetKind::TargetKey,
    };
    let observed_at_unix_millis = match target_kind {
        FirstFinderReconcileTargetKind::ScanBatch => Some(payload.call_started_at_unix_millis),
        FirstFinderReconcileTargetKind::TargetKey => None,
    };
    let report = FirstFinderStageReconcileReport {
        member_identifier: params.stage_member,
        target_phase,
        lifecycle_action,
        target_kind,
        observed_at_unix_millis,
        records: Vec::new(),
        next_cursor: None,
    };
    Box::pin(std::future::ready(Ok(report)))
}
