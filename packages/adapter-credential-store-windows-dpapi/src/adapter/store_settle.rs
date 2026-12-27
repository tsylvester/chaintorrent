//! Backing `idempotency-store-port` error mapping and data-only `NoEffectObserved` / `OutputProducts` settlement helpers for [`super::store_bridge`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use credential_store_port::declaration::{
    CredentialStoreOperationKind, CredentialStoreStagePlanParams,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectRefusalErrorParams, ReplayedFailureErrorParams, SettledCredentialStoreDisposition,
};
use credential_store_port::port::{CredentialStoreOutput, CredentialStoreSlotObservation};
use credential_store_port::reconcile::CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreRefusalDetail, RecoveredSingleUseInputs,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest,
};

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;
use crate::error::{
    FromIdempotencyStoreErrorParams, IdempotencyStoreErrorParams, PostCustodyBackendErrorParams,
    PreEffectBackendErrorParams, WindowsDpapiBackendDetail, WindowsDpapiBackendFailureKind,
    WindowsDpapiError,
};

use super::interface::WindowsDpapiCredentialStoreAdapter;
use super::slot_encoding::{encode_observed_slot_fact, encode_settled_slot_receipt_witness};
use super::slot_ops::build_irreversible_output;

pub(super) fn expected_public_outcome_form(
    record_version: SettlementOutcomeRecordVersion,
) -> (OutcomeOutputSlotDeclaration, IdempotencyOutcomeRecordForm) {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: record_version,
            output_slot: slot_declaration,
        });
    (slot_declaration, outcome_form)
}

pub(super) fn extract_recovered_wrapping_key(
    mut recovered: RecoveredSingleUseInputs,
) -> CredentialStoreUnconsumedInputs {
    let single_use_wrapping_key = recovered.raw_wrappers.pop().map(|slot| slot.wrapper);
    drop(recovered);
    CredentialStoreUnconsumedInputs {
        single_use_wrapping_key,
        secret_material: None,
    }
}

pub(super) fn map_store_error(
    operation_kind: CredentialStoreOperationKind,
    store_error: IdempotencyStoreError,
) -> CredentialStoreError {
    let split = store_error.split_unconsumed_single_use_inputs();
    let unconsumed_inputs = extract_recovered_wrapping_key(split.recovered_inputs);
    let err = split.error_without_inputs;

    if let Some(refusal) = err.refusal_detail() {
        match refusal {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                    unconsumed_inputs,
                });
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs,
                });
            }
            IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {
                return CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
                    unconsumed_inputs,
                });
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(record) => {
                let envelope = record.as_ref().clone().into_record().envelope().clone();
                if let SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome) =
                    envelope.into_narrowing()
                {
                    drop(unconsumed_inputs);
                    return CredentialStoreError::new_replayed_failure(
                        ReplayedFailureErrorParams {
                            disposition: SettledCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            outcome: observed_outcome,
                        },
                    );
                }
            }
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_) => {}
        }
    }

    if err.disposition().permits_single_use_recovery() {
        match WindowsDpapiError::from_idempotency_store_error(FromIdempotencyStoreErrorParams {
            operation_kind,
            source: err,
            unconsumed_inputs,
        }) {
            Ok(dpapi_err) => dpapi_err.into_credential_store_error(),
            Err(_) => WindowsDpapiError::new_post_custody_backend(PostCustodyBackendErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                detail: WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::BackendUnavailable,
                    slot_id: None,
                    expected_width: None,
                    fencing_token: None,
                    win32_error_code: None,
                },
            })
            .into_credential_store_error(),
        }
    } else {
        drop(unconsumed_inputs);
        WindowsDpapiError::new_idempotency_store(IdempotencyStoreErrorParams {
            operation_kind,
            source: err,
        })
        .into_credential_store_error()
    }
}

pub(super) fn post_custody_backend_err(
    disposition: PostCustodyCredentialStoreDisposition,
    operation_kind: CredentialStoreOperationKind,
    failure_kind: WindowsDpapiBackendFailureKind,
    plan_params: &CredentialStoreStagePlanParams,
    fencing_token: Option<FencingToken>,
) -> CredentialStoreError {
    WindowsDpapiError::new_post_custody_backend(PostCustodyBackendErrorParams {
        disposition,
        operation_kind,
        detail: WindowsDpapiBackendDetail {
            failure_kind,
            slot_id: Some(plan_params.primary_target_slot_id()),
            expected_width: Some(plan_params.expected_width()),
            fencing_token,
            win32_error_code: None,
        },
    })
    .into_credential_store_error()
}

pub(super) const fn pre_effect_disposition_for_backend(
    failure_kind: WindowsDpapiBackendFailureKind,
) -> PreEffectCredentialStoreDisposition {
    match failure_kind {
        WindowsDpapiBackendFailureKind::SlotNotFound
        | WindowsDpapiBackendFailureKind::SlotAlreadyExists
        | WindowsDpapiBackendFailureKind::SlotStateConflict
        | WindowsDpapiBackendFailureKind::HolderPrincipalUnauthorized => {
            PreEffectCredentialStoreDisposition::ValueRefusal
        }
        WindowsDpapiBackendFailureKind::ProtectDataFailed
        | WindowsDpapiBackendFailureKind::UnprotectDataFailed
        | WindowsDpapiBackendFailureKind::SlotRecordCorrupted
        | WindowsDpapiBackendFailureKind::DeadlineExceeded
        | WindowsDpapiBackendFailureKind::BackendUnavailable
        | WindowsDpapiBackendFailureKind::StorageIoFailed
        | WindowsDpapiBackendFailureKind::PostEffectVerificationFailed => {
            PreEffectCredentialStoreDisposition::PreEffectFailure
        }
    }
}

pub(super) struct NoEffectSettlementContext<'a> {
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) granted_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: &'a InputFingerprintRecord,
    pub(super) slot_detail: WindowsDpapiBackendDetail,
    pub(super) observation: CredentialStoreSlotObservation,
}

pub(super) async fn settle_no_effect_and_release(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    ctx: NoEffectSettlementContext<'_>,
) -> Box<CredentialStoreError> {
    let operation_kind = ctx.stage_plan_params.operation_kind();
    let settled_at_unix_millis = ctx
        .call_started_at_unix_millis
        .max(ctx.granted_at_unix_millis);
    let fact_bytes = encode_observed_slot_fact(
        adapter.outcome_record_version,
        WINDOWS_DPAPI_IDENTIFIER,
        operation_kind,
        ctx.stage_plan_params.primary_target_slot_id(),
        ctx.observation,
    );
    let Ok(observed) =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: settled_at_unix_millis,
            observed_fact_bytes: fact_bytes,
        })
    else {
        return Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
            ctx.stage_plan_params,
            Some(ctx.active_fencing_token),
        ));
    };
    let Ok(envelope) =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: adapter.outcome_record_version,
            fencing_token: ctx.active_fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(observed),
        })
    else {
        return Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
            ctx.stage_plan_params,
            Some(ctx.active_fencing_token),
        ));
    };
    let Ok(outcome_record) =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: adapter
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: ctx.stage_key,
            input_fingerprint: ctx.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: None,
            envelope,
            output_slot_declarations: Vec::new(),
        })
    else {
        return Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
            ctx.stage_plan_params,
            Some(ctx.active_fencing_token),
        ));
    };
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: adapter.outcome_record_version,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.stage_key.scope_kind(),
        record_version: adapter.outcome_record_version,
        outcome_form: observed_form,
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
    };
    let input_form = operation_slots.to_input_form();
    let settled = match call_idempotency_store(
        &adapter.idempotency_store_deps,
        adapter.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: ctx.stage_key,
                call_started_at_unix_millis: ctx.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: ctx.active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(resp)) => resp,
        Ok(_) => {
            return Box::new(post_custody_backend_err(
                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
                ctx.stage_plan_params,
                Some(ctx.active_fencing_token),
            ));
        }
        Err(store_err) => return Box::new(map_store_error(operation_kind, store_err)),
    };
    let released = extract_recovered_wrapping_key(settled.released_unconsumed_inputs);
    let disposition = pre_effect_disposition_for_backend(ctx.slot_detail.failure_kind);
    Box::new(
        WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
            disposition,
            operation_kind,
            detail: ctx.slot_detail,
            unconsumed_inputs: released,
        })
        .into_credential_store_error(),
    )
}

pub(super) struct OutputProductsSettlementContext<'a> {
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) granted_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: &'a InputFingerprintRecord,
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) async fn settle_output_products_and_emit(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    ctx: OutputProductsSettlementContext<'_>,
) -> Result<CredentialStoreOutput, Box<CredentialStoreError>> {
    let operation_kind = ctx.stage_plan_params.operation_kind();
    let output = build_irreversible_output(ctx.stage_plan_params, ctx.active_fencing_token);
    let witness_bytes = encode_settled_slot_receipt_witness(
        adapter.outcome_record_version,
        output.slot_receipt(),
        ctx.active_fencing_token,
    );
    let settled_at_unix_millis = ctx
        .call_started_at_unix_millis
        .max(ctx.granted_at_unix_millis);
    let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: witness_bytes,
    })
    .map_err(|_| {
        Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
            ctx.stage_plan_params,
            Some(ctx.active_fencing_token),
        ))
    })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: adapter.outcome_record_version,
        fencing_token: ctx.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(|_| {
        Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
            ctx.stage_plan_params,
            Some(ctx.active_fencing_token),
        ))
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: adapter
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: ctx.stage_key,
            input_fingerprint: ctx.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![ctx.slot_declaration],
        })
        .map_err(|_| {
            Box::new(post_custody_backend_err(
                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
                ctx.stage_plan_params,
                Some(ctx.active_fencing_token),
            ))
        })?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.stage_key.scope_kind(),
        record_version: adapter.outcome_record_version,
        outcome_form: ctx.expected_outcome_form,
        observed_fact_kind: None,
    };
    let input_form = operation_slots.to_input_form();
    let _settled = call_idempotency_store(
        &adapter.idempotency_store_deps,
        adapter.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: ctx.stage_key,
                call_started_at_unix_millis: ctx.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: ctx.active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|store_err| Box::new(map_store_error(operation_kind, store_err)))?;

    Ok(output)
}
