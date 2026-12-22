//! Reusable `test-support` `<Type>Overrides`, `build_<type>` owned-object builders, and production-typed function mock [`mock_reconcile_delivery_stage`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, build_idempotency_call_execution_context,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, build_idempotency_namespace,
    build_retention_and_lease_policy,
};
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, IntervalIndex, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, ParameterSetDigest, build_deployment_id, build_entitlement_id,
    build_interval_index, build_parameter_set_digest,
};

use crate::acceptance::{DeliveryStageOutputForms, build_delivery_stage_output_forms};
use crate::declaration::DeliveryStageIdentifier;
use crate::port::IDeliveryStagePort;

use super::interface::{
    DeliveryStageReconcileDeps, DeliveryStageReconcileFuture, DeliveryStageReconcileOutcome,
    DeliveryStageReconcileParams, DeliveryStageReconcilePayload,
};
use super::mock_outcomes::default_stage_key;

pub use super::mock_outcomes::{
    DeliveryStageReconcileEscalationOverrides, ReconciledAbsentRecordOverrides,
    ReconciledExternalSettlementOverrides, ReconciledLiveLeaseOverrides,
    ReconciledObservedRefusalReplayOverrides, ReconciledObservedRefusalSettlementOverrides,
    ReconciledPendingSettlementOverrides, ReconciledRerunSettlementOverrides,
    ReconciledSettledReplayOverrides, build_delivery_stage_reconcile_escalation,
    build_reconciled_absent_record, build_reconciled_external_settlement,
    build_reconciled_live_lease, build_reconciled_observed_refusal_replay,
    build_reconciled_observed_refusal_settlement, build_reconciled_pending_settlement,
    build_reconciled_rerun_settlement, build_reconciled_settled_replay,
};

/// Optional field overrides for [`build_delivery_stage_reconcile_deps`].
#[derive(Default)]
pub struct DeliveryStageReconcileDepsOverrides {
    /// Optional replacement ordered delivery-stage port map.
    pub delivery_members: Option<BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>>>,
    /// Optional replacement idempotency-store collaborator map.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
}

impl Debug for DeliveryStageReconcileDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Option<Vec<&'static str>> = self
            .delivery_members
            .as_ref()
            .map(|map| map.keys().map(|id| id.name()).collect());
        f.debug_struct("DeliveryStageReconcileDepsOverrides")
            .field("delivery_members", &member_names)
            .field("idempotency_store", &self.idempotency_store)
            .finish()
    }
}

/// Builds a valid [`DeliveryStageReconcileDeps`] defaulting both collaborator maps to empty [`BTreeMap`]s.
#[must_use]
pub fn build_delivery_stage_reconcile_deps(
    overrides: DeliveryStageReconcileDepsOverrides,
) -> DeliveryStageReconcileDeps {
    DeliveryStageReconcileDeps {
        delivery_members: overrides.delivery_members.unwrap_or_default(),
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or_else(|| build_idempotency_store_call_deps(Default::default())),
    }
}

fn default_reconcile_store_call_params() -> IdempotencyStoreCallParams {
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    });
    build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        identifier: None,
        plan_params: Some(plan_params),
    })
}

/// Optional field overrides for [`build_delivery_stage_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageReconcileParamsOverrides {
    /// Optional replacement fold-admitted delivery-stage output forms.
    pub admitted_output_forms: Option<DeliveryStageOutputForms>,
    /// Optional replacement `LC-11` delivery-only ownership guard flag.
    pub enforces_delivery_only_ownership_guard: Option<bool>,
    /// Optional replacement idempotency-store call parameters.
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement crash-repetition key-only rerun admission flag.
    pub admit_crash_repetition_rerun: Option<bool>,
}

/// Builds a valid [`DeliveryStageReconcileParams`] aligned with default `Mint` output forms and reconciliation store operations.
#[must_use]
pub fn build_delivery_stage_reconcile_params(
    overrides: DeliveryStageReconcileParamsOverrides,
) -> DeliveryStageReconcileParams {
    DeliveryStageReconcileParams {
        admitted_output_forms: overrides
            .admitted_output_forms
            .unwrap_or_else(|| build_delivery_stage_output_forms(Default::default())),
        enforces_delivery_only_ownership_guard: overrides
            .enforces_delivery_only_ownership_guard
            .unwrap_or(true),
        store_call_params: overrides
            .store_call_params
            .unwrap_or_else(default_reconcile_store_call_params),
        admit_crash_repetition_rerun: overrides.admit_crash_repetition_rerun.unwrap_or(false),
    }
}

fn default_expected_outcome_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        }),
    })
}

/// Optional field overrides for [`build_delivery_stage_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStageReconcilePayloadOverrides {
    /// Optional replacement execution context carrying run key and caller clock start timestamp.
    pub execution_context: Option<IdempotencyCallExecutionContext>,
    /// Optional replacement execution stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional explicit composite input fingerprint (`Some(None)` clears default).
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement positional custodied single-use input slot forms.
    pub custodied_input_slots: Option<Vec<SingleUseCustodySlotForm>>,
    /// Optional replacement expected `OutputProducts` outcome record form.
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
    /// Optional replacement deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional explicit entitlement identifier (`Some(None)` clears default).
    pub entitlement_id: Option<Option<EntitlementId>>,
    /// Optional explicit target interval index (`Some(None)` clears default).
    pub target_interval: Option<Option<IntervalIndex>>,
    /// Optional explicit parameter-set digest (`Some(None)` clears default).
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
}

/// Builds a valid [`DeliveryStageReconcilePayload`] aligned with default `Mint` reconciliation defaults.
#[must_use]
pub fn build_delivery_stage_reconcile_payload(
    overrides: DeliveryStageReconcilePayloadOverrides,
) -> DeliveryStageReconcilePayload {
    DeliveryStageReconcilePayload {
        execution_context: overrides
            .execution_context
            .unwrap_or_else(|| build_idempotency_call_execution_context(Default::default())),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(default_stage_key),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        custodied_input_slots: overrides.custodied_input_slots.unwrap_or_default(),
        expected_outcome_form: overrides
            .expected_outcome_form
            .unwrap_or_else(default_expected_outcome_form),
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| build_deployment_id(Default::default())),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            Some(build_entitlement_id(
                EntitlementIdConstructorParamsOverrides {
                    form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                    view: None,
                },
            ))
        }),
        target_interval: overrides.target_interval.unwrap_or_else(|| {
            Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                    view: None,
                },
            ))
        }),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or_else(|| Some(build_parameter_set_digest(Default::default()))),
    }
}

/// Production-typed function mock implementing [`super::DeliveryStageReconcileFn`] with zero extra arguments or call-recording state.
#[must_use]
pub fn mock_reconcile_delivery_stage<'a>(
    _deps: &'a DeliveryStageReconcileDeps,
    _params: DeliveryStageReconcileParams,
    _payload: DeliveryStageReconcilePayload,
) -> DeliveryStageReconcileFuture<'a> {
    Box::pin(std::future::ready(Ok(
        DeliveryStageReconcileOutcome::RecordAbsentInStore(build_reconciled_absent_record(
            Default::default(),
        )),
    )))
}
