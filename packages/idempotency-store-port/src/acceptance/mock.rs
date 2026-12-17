//! Reusable `test-support` builders and production-typed function mock for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputFormOverrides, IdempotencyStorePlanParams,
    InputFingerprintSlotForm, SingleUseCustodySlotForm, build_idempotency_outcome_record_form,
    build_idempotency_store_declaration, build_idempotency_store_output_form,
    build_idempotency_store_plan_params,
};

use super::interface::{
    AcceptIdempotencyStoreFormsFn, IdempotencyStoreAcceptanceDeps,
    IdempotencyStoreAcceptanceParams, IdempotencyStoreAcceptancePayload,
    IdempotencyStoreAcceptanceReturn, IdempotencyStoreOperationSlotForms,
};

/// Optional field overrides for [`build_idempotency_store_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreAcceptanceDepsOverrides;

/// Builds a valid [`IdempotencyStoreAcceptanceDeps`] holding zero collaborator handles.
#[must_use]
pub const fn build_idempotency_store_acceptance_deps(
    _overrides: IdempotencyStoreAcceptanceDepsOverrides,
) -> IdempotencyStoreAcceptanceDeps {
    IdempotencyStoreAcceptanceDeps
}

/// Optional field overrides for [`build_idempotency_store_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreAcceptanceParamsOverrides {
    /// Optional replacement [`IdempotencyStoreDeclaration`].
    pub declaration: Option<IdempotencyStoreDeclaration>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub plan_params: Option<IdempotencyStorePlanParams>,
}

/// Builds a valid [`IdempotencyStoreAcceptanceParams`] pairing compatible member declaration and holder plan parameters.
#[must_use]
pub fn build_idempotency_store_acceptance_params(
    overrides: IdempotencyStoreAcceptanceParamsOverrides,
) -> IdempotencyStoreAcceptanceParams {
    IdempotencyStoreAcceptanceParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_idempotency_store_declaration(Default::default())),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_idempotency_store_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_idempotency_store_operation_slot_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreOperationSlotFormsOverrides {
    /// Optional target [`IdempotencyStoreOperationKind`] selecting a matching default operation-slot variant.
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional target [`IdempotencyRecordTableKind`] for table-parameterized scan and purge operations.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional explicit [`IdempotencyStoreOperationSlotForms`] instance.
    pub slot_forms: Option<IdempotencyStoreOperationSlotForms>,
}

/// Builds a valid [`IdempotencyStoreOperationSlotForms`] instance for the selected operation kind.
#[must_use]
pub fn build_idempotency_store_operation_slot_forms(
    overrides: IdempotencyStoreOperationSlotFormsOverrides,
) -> IdempotencyStoreOperationSlotForms {
    if let Some(explicit) = overrides.slot_forms {
        return explicit;
    }
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease);
    let table_kind = overrides
        .table_kind
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    match operation_kind {
        IdempotencyStoreOperationKind::AcquireStageLease => {
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                    declared_max_encoded_bytes: 1_024,
                }],
                custody_slots: Vec::new(),
                deduplication_form: None,
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            }
        }
        IdempotencyStoreOperationKind::ResumeStageByKey => {
            IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }
        }
        IdempotencyStoreOperationKind::RenewStageLease => {
            IdempotencyStoreOperationSlotForms::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            }
        }
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: build_idempotency_outcome_record_form(Default::default()),
                observed_fact_kind: None,
            }
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: vec![SingleUseCustodySlotForm::IssuanceSecret(
                    IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                )],
            }
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun => {
            IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 1_u16,
            }
        }
        IdempotencyStoreOperationKind::ListLapsedRecords => {
            IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind,
                max_records: 64_u16,
            }
        }
        IdempotencyStoreOperationKind::PurgeExpiredRecords => {
            IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                table_kind,
                max_records: 64_u16,
            }
        }
    }
}

fn operation_slots_from_input_form(
    input_form: &IdempotencyStoreInputForm,
) -> IdempotencyStoreOperationSlotForms {
    match input_form {
        IdempotencyStoreInputForm::AcquireStageLease {
            scope_kind,
            fingerprint_slots,
            custody_slots,
            deduplication_form,
            expected_outcome_form,
        } => IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: *scope_kind,
            fingerprint_slots: fingerprint_slots.clone(),
            custody_slots: custody_slots.clone(),
            deduplication_form: *deduplication_form,
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreInputForm::ResumeStageByKey {
            scope_kind,
            custodied_input_slots,
            expected_outcome_form,
        } => IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: *scope_kind,
            custodied_input_slots: custodied_input_slots.clone(),
            expected_outcome_form: expected_outcome_form.clone(),
        },
        IdempotencyStoreInputForm::RenewStageLease { scope_kind } => {
            IdempotencyStoreOperationSlotForms::RenewStageLease {
                scope_kind: *scope_kind,
            }
        }
        IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind,
            record_version,
            outcome_form,
            observed_fact_kind,
        } => IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: *scope_kind,
            record_version: *record_version,
            outcome_form: outcome_form.clone(),
            observed_fact_kind: *observed_fact_kind,
        },
        IdempotencyStoreInputForm::ClaimSingleUseOutputs {
            scope_kind,
            claimed_output_slots,
        } => IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
            scope_kind: *scope_kind,
            claimed_output_slots: claimed_output_slots.clone(),
        },
        IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind,
            record_version,
            compensable_stage_count,
        } => IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
            scope_kind: *scope_kind,
            record_version: *record_version,
            compensable_stage_count: *compensable_stage_count,
        },
        IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind,
            max_records,
        } => IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind: *table_kind,
            max_records: *max_records,
        },
        IdempotencyStoreInputForm::PurgeExpiredRecords {
            table_kind,
            max_records,
        } => IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
            table_kind: *table_kind,
            max_records: *max_records,
        },
    }
}

/// Optional field overrides for [`build_idempotency_store_acceptance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreAcceptancePayloadOverrides {
    /// Optional replacement [`IdempotencyStoreInputForm`] (`None` projects automatically from `operation_slots`).
    pub input_form: Option<IdempotencyStoreInputForm>,
    /// Optional replacement [`IdempotencyStoreOperationSlotForms`] (`None` aligns automatically with `input_form` when provided).
    pub operation_slots: Option<IdempotencyStoreOperationSlotForms>,
}

/// Builds an [`IdempotencyStoreAcceptancePayload`], aligning unspecified `input_form` or `operation_slots` when only one is overridden.
#[must_use]
pub fn build_idempotency_store_acceptance_payload(
    overrides: IdempotencyStoreAcceptancePayloadOverrides,
) -> IdempotencyStoreAcceptancePayload {
    match (overrides.input_form, overrides.operation_slots) {
        (Some(input_form), Some(operation_slots)) => IdempotencyStoreAcceptancePayload {
            input_form,
            operation_slots,
        },
        (None, Some(operation_slots)) => {
            let input_form = operation_slots.to_input_form();
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            }
        }
        (Some(input_form), None) => {
            let operation_slots = operation_slots_from_input_form(&input_form);
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            }
        }
        (None, None) => {
            let operation_slots = build_idempotency_store_operation_slot_forms(Default::default());
            let input_form = operation_slots.to_input_form();
            IdempotencyStoreAcceptancePayload {
                input_form,
                operation_slots,
            }
        }
    }
}

/// Production-typed function mock implementing [`AcceptIdempotencyStoreFormsFn`] with zero extra parameters and zero call-recording state.
pub fn mock_accept_idempotency_store_forms(
    _deps: &IdempotencyStoreAcceptanceDeps,
    params: IdempotencyStoreAcceptanceParams,
    payload: IdempotencyStoreAcceptancePayload,
) -> IdempotencyStoreAcceptanceReturn {
    Ok(build_idempotency_store_output_form(
        IdempotencyStoreOutputFormOverrides {
            namespace: Some(params.plan_params.namespace().clone()),
            operation_kind: Some(payload.operation_slots.operation_kind()),
            table_kind: Some(payload.operation_slots.target_table_kind()),
            form: None,
        },
    ))
}

const _: AcceptIdempotencyStoreFormsFn = mock_accept_idempotency_store_forms;
