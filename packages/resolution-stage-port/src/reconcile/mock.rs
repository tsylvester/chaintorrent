//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and production-typed `mock_reconcile_resolution_stage` for [`super`] (zero closed-enum builders, zero `panic!`, `unwrap`, `expect`, or `unsafe`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, RetentionAndLeasePolicyOverrides,
    SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_namespace, build_retention_and_lease_policy,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageInputForm,
    ResolutionStageMemberDeclaration, ResolutionStageOperationKind, ResolutionStageOutputForm,
    ResolutionStagePlanParameters, ResolutionStagePlanParametersConstructorParamsOverrides,
    build_resolution_stage_plan_parameters,
};

use super::interface::{
    ResolutionStageReconcileDeps, ResolutionStageReconcileFuture, ResolutionStageReconcileMember,
    ResolutionStageReconcileMemberMap, ResolutionStageReconcileParams,
    ResolutionStageReconcilePayload, ResolutionStageReconcileReport,
    ResolutionStageReconcileTarget, SharedResolutionStagePort,
};

pub use super::mock_outcomes::{
    ReconciledAlreadySettledFailureOverrides, ReconciledAlreadySettledOutputOverrides,
    ReconciledDeferredRetryOverrides, ReconciledLiveLeaseConflictOverrides,
    ReconciledObservedFailureOverrides, ReconciledSettledOutputOverrides,
    ReconciledUnresolvableRecordOverrides, ResolutionStageReconcileEntryOverrides,
    ResolutionStageReconcileReportOverrides, build_reconciled_already_settled_failure,
    build_reconciled_already_settled_output, build_reconciled_deferred_retry,
    build_reconciled_live_lease_conflict, build_reconciled_observed_failure,
    build_reconciled_settled_output, build_reconciled_unresolvable_record,
    build_resolution_stage_reconcile_entry, build_resolution_stage_reconcile_report,
};

const DEFAULT_SCAN_BATCH_LIMIT: u16 = 16_u16;
const DEFAULT_RECONCILED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000_u64;

/// Builds the canonical single-slot (`slot_index == 0`, `PublicMultiUse`) `OutputProducts` expected outcome form.
fn default_canonical_outcome_form() -> IdempotencyOutcomeRecordForm {
    let slot_zero = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: slot_zero,
    })
}

/// Builds default `IdempotencyStoreCallParams` admitting `ListLapsedRecords`, `ResumeStageByKey`, and `SettleStageOutcome` on `StageLeasesAndOutcomes`.
fn default_reconcile_store_params() -> IdempotencyStoreCallParams {
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some("stage.resolution.reconcile".to_owned()),
        }),
        timing_policy: build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    });
    build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    })
}

/// Optional field overrides for [`build_resolution_stage_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionStageReconcileMemberOverrides {
    /// Optional replacement static [`ResolutionStageMemberDeclaration`].
    pub declaration: Option<ResolutionStageMemberDeclaration>,
}

/// Builds a valid [`ResolutionStageReconcileMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_resolution_stage_reconcile_member(
    port: SharedResolutionStagePort,
    overrides: ResolutionStageReconcileMemberOverrides,
) -> ResolutionStageReconcileMember {
    ResolutionStageReconcileMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            ResolutionStageMemberDeclaration::for_member(
                ResolutionStageIdentifier::HedgedResolution,
            )
        }),
        port,
    }
}

/// Optional field overrides for [`build_resolution_stage_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct ResolutionStageReconcileDepsOverrides {
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store_deps: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`ResolutionStageReconcileMemberMap`].
    pub resolution_stage_members: Option<ResolutionStageReconcileMemberMap>,
}

/// Builds a valid [`ResolutionStageReconcileDeps`] defaulting to empty collaborator maps.
#[must_use]
pub fn build_resolution_stage_reconcile_deps(
    overrides: ResolutionStageReconcileDepsOverrides,
) -> ResolutionStageReconcileDeps {
    ResolutionStageReconcileDeps {
        idempotency_store_deps: overrides.idempotency_store_deps.unwrap_or_else(|| {
            build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides::default())
        }),
        resolution_stage_members: overrides.resolution_stage_members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_resolution_stage_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionStageReconcileParamsOverrides {
    /// Optional replacement [`ResolutionStageIdentifier`].
    pub member_id: Option<ResolutionStageIdentifier>,
    /// Optional replacement [`ResolutionStagePlanParameters`].
    pub plan_parameters: Option<ResolutionStagePlanParameters>,
    /// Optional replacement [`ResolutionStageInputForm`].
    pub accepted_input_form: Option<ResolutionStageInputForm>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`IdempotencyOutcomeRecordForm`].
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement `scan_batch_limit`.
    pub scan_batch_limit: Option<u16>,
}

/// Builds valid [`ResolutionStageReconcileParams`] defaulting to `DefaultHedged` `EnqueueGrantRequestBatch` with canonical slot-`0` `PublicMultiUse` outcome schema.
#[must_use]
pub fn build_resolution_stage_reconcile_params(
    overrides: ResolutionStageReconcileParamsOverrides,
) -> ResolutionStageReconcileParams {
    let plan_parameters = overrides.plan_parameters.unwrap_or_else(|| {
        build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                ..Default::default()
            },
        )
    });
    let accepted_input_form = overrides.accepted_input_form.unwrap_or(
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            caip2_namespace: Caip2ChainNamespace::Eip155,
            finality_mode: plan_parameters.finality_mode(),
        },
    );
    ResolutionStageReconcileParams {
        member_id: overrides
            .member_id
            .unwrap_or(ResolutionStageIdentifier::HedgedResolution),
        plan_parameters,
        accepted_input_form,
        idempotency_store_params: overrides
            .idempotency_store_params
            .unwrap_or_else(default_reconcile_store_params),
        expected_outcome_form: overrides
            .expected_outcome_form
            .unwrap_or_else(default_canonical_outcome_form),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        scan_batch_limit: overrides
            .scan_batch_limit
            .unwrap_or(DEFAULT_SCAN_BATCH_LIMIT),
    }
}

/// Optional field overrides for [`build_resolution_stage_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionStageReconcilePayloadOverrides {
    /// Optional replacement enclosing run [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement `reconciled_at_unix_millis`.
    pub reconciled_at_unix_millis: Option<u64>,
    /// Optional replacement [`ResolutionStageReconcileTarget`].
    pub target: Option<ResolutionStageReconcileTarget>,
}

/// Builds a valid [`ResolutionStageReconcilePayload`] defaulting to `ScanLapsedBatch` with zero cursor and zero filter.
#[must_use]
pub fn build_resolution_stage_reconcile_payload(
    overrides: ResolutionStageReconcilePayloadOverrides,
) -> ResolutionStageReconcilePayload {
    ResolutionStageReconcilePayload {
        run_key: overrides.run_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            })
        }),
        reconciled_at_unix_millis: overrides
            .reconciled_at_unix_millis
            .unwrap_or(DEFAULT_RECONCILED_AT_UNIX_MILLIS),
        target: overrides
            .target
            .unwrap_or(ResolutionStageReconcileTarget::ScanLapsedBatch {
                resume_after_key: None,
                filter: None,
            }),
    }
}

const fn derive_mock_output_form(
    input_form: ResolutionStageInputForm,
    plan_parameters: &ResolutionStagePlanParameters,
) -> ResolutionStageOutputForm {
    match input_form {
        ResolutionStageInputForm::ResolvePackageCacheOnly {
            plaintext_root_form,
        } => ResolutionStageOutputForm::ResolvedPackageCacheOnly {
            plaintext_root_form,
        },
        ResolutionStageInputForm::ResolvePackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            ..
        } => ResolutionStageOutputForm::ResolvedPackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            non_blocking_upstream_serve: true,
        },
        ResolutionStageInputForm::SynthesizeOutagePackument {
            commitment_scheme, ..
        } => ResolutionStageOutputForm::SynthesizedOutagePackument {
            commitment_scheme,
            dist_tags_best_effort: true,
        },
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form,
            caip2_namespace,
            finality_mode,
            ..
        } => ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
            principal_form,
            caip2_namespace,
            finality_mode,
            open_request_authorizes_nothing: true,
        },
        ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        } => ResolutionStageOutputForm::PrefetchedSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        },
        ResolutionStageInputForm::EvaluateIndependenceHealth { .. } => {
            ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode: plan_parameters.operating_mode(),
                active_probe_verified: true,
            }
        }
    }
}

/// Standalone production-typed function mock matching [`super::ReconcileResolutionStageFn`] with identical signature, identical return type, zero extra parameters, and zero call-recording state (`XA-03`).
pub fn mock_reconcile_resolution_stage<'a>(
    _deps: &'a ResolutionStageReconcileDeps,
    params: ResolutionStageReconcileParams,
    payload: ResolutionStageReconcilePayload,
) -> ResolutionStageReconcileFuture<'a> {
    let expected_output_form =
        derive_mock_output_form(params.accepted_input_form, &params.plan_parameters);
    Box::pin(std::future::ready(Ok(ResolutionStageReconcileReport {
        operating_mode: params.plan_parameters.operating_mode(),
        operation_kind: params.plan_parameters.operation_kind(),
        member_id: params.member_id,
        expected_output_form,
        observed_at_unix_millis: payload.reconciled_at_unix_millis,
        next_cursor: None,
        entries: Vec::new(),
    })))
}
