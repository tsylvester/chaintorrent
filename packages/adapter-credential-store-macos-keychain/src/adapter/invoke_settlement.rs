//! `idempotency-store-port/call` settlement and reclaimed-custody validation helpers for [`super::invoke_adapter_managed`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseWrapper};
use credential_store_port::declaration::CredentialStoreStagePlanParams;
use credential_store_port::error::{
    CredentialStoreError, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition,
};
use credential_store_port::port::CredentialStoreSlotObservation;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclaration, SingleUseCustodySlot, SingleUseCustodyValue,
};

use crate::error::{
    MacosKeychainCause, MacosKeychainError, MacosKeychainOsFailureKind,
    PostCustodyMacosKeychainCause, PostCustodyMacosKeychainErrorParams,
    PreEffectMacosKeychainErrorParams,
};
use crate::settings::MACOS_KEYCHAIN_MEMBER_IDENTIFIER;

use super::interface::{
    InternalInvokeReturn, MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX, MacosKeychainAdapter,
};
use super::invoke_store::{
    SettleStageSubmitParams, build_irreversible_output, extract_recovered_wrapping_key,
    post_custody_syscall_error, submit_settle_stage_outcome,
};
use super::sealing::{encode_observed_slot_fact, encode_settled_slot_receipt_witness};

pub(super) struct NoEffectSettlementParams<'a> {
    pub(super) adapter: &'a MacosKeychainAdapter,
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) settled_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: &'a InputFingerprintRecord,
    pub(super) disposition: PreEffectCredentialStoreDisposition,
    pub(super) cause: MacosKeychainCause,
    pub(super) observation: CredentialStoreSlotObservation,
}

pub(super) async fn settle_no_effect_and_release_inputs(
    input: NoEffectSettlementParams<'_>,
) -> Box<CredentialStoreError> {
    let operation_kind = input.stage_plan_params.operation_kind();
    let target_slot_id = Some(input.stage_plan_params.primary_target_slot_id());
    let fact_bytes = encode_observed_slot_fact(
        input.adapter.outcome_record_version,
        MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
        operation_kind,
        input.stage_plan_params.primary_target_slot_id(),
        input.observation,
    );
    let observed =
        match ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: input.settled_at_unix_millis,
            observed_fact_bytes: fact_bytes,
        }) {
            Ok(obs) => obs,
            Err(_) => {
                return post_custody_syscall_error(
                    PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                    operation_kind,
                    target_slot_id,
                );
            }
        };
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: input.adapter.outcome_record_version,
            fencing_token: input.active_fencing_token,
            settled_at_unix_millis: input.settled_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(observed),
        }) {
            Ok(env) => env,
            Err(_) => {
                return post_custody_syscall_error(
                    PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                    operation_kind,
                    target_slot_id,
                );
            }
        };
    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: input
                .adapter
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: input.stage_key,
            input_fingerprint: input.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: None,
            envelope,
            output_slot_declarations: Vec::new(),
        }) {
            Ok(rec) => rec,
            Err(_) => {
                return post_custody_syscall_error(
                    PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                    operation_kind,
                    target_slot_id,
                );
            }
        };
    let observed_outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: input.adapter.outcome_record_version,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: input.stage_key.scope_kind(),
        record_version: input.adapter.outcome_record_version,
        outcome_form: observed_outcome_form,
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
    };
    let settled_resp = match submit_settle_stage_outcome(SettleStageSubmitParams {
        adapter: input.adapter,
        stage_key: input.stage_key,
        settled_at_unix_millis: input.settled_at_unix_millis,
        operation_kind,
        active_fencing_token: input.active_fencing_token,
        operation_slots,
        outcome_record,
        post_effect_disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => return err,
    };
    let released = extract_recovered_wrapping_key(settled_resp.released_unconsumed_inputs);
    Box::new(
        MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
            disposition: input.disposition,
            operation_kind,
            cause: input.cause,
            unconsumed_inputs: released,
        })
        .into_credential_store_error(),
    )
}

pub(super) struct OutputProductsSettlementParams<'a> {
    pub(super) adapter: &'a MacosKeychainAdapter,
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) settled_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: &'a InputFingerprintRecord,
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) async fn settle_output_products_and_emit(
    input: OutputProductsSettlementParams<'_>,
) -> InternalInvokeReturn {
    let operation_kind = input.stage_plan_params.operation_kind();
    let target_slot_id = Some(input.stage_plan_params.primary_target_slot_id());
    let output = build_irreversible_output(input.stage_plan_params, input.active_fencing_token);
    let witness_bytes = encode_settled_slot_receipt_witness(
        input.adapter.outcome_record_version,
        output.slot_receipt(),
        input.active_fencing_token,
    );
    let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: witness_bytes,
    })
    .map_err(|_| {
        post_custody_syscall_error(
            PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            operation_kind,
            target_slot_id,
        )
    })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: input.adapter.outcome_record_version,
        fencing_token: input.active_fencing_token,
        settled_at_unix_millis: input.settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(|_| {
        post_custody_syscall_error(
            PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            operation_kind,
            target_slot_id,
        )
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: input
                .adapter
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: input.stage_key,
            input_fingerprint: input.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![input.slot_declaration],
        })
        .map_err(|_| {
            post_custody_syscall_error(
                PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                operation_kind,
                target_slot_id,
            )
        })?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: input.stage_key.scope_kind(),
        record_version: input.adapter.outcome_record_version,
        outcome_form: input.expected_outcome_form,
        observed_fact_kind: None,
    };
    let _settled = submit_settle_stage_outcome(SettleStageSubmitParams {
        adapter: input.adapter,
        stage_key: input.stage_key,
        settled_at_unix_millis: input.settled_at_unix_millis,
        operation_kind,
        active_fencing_token: input.active_fencing_token,
        operation_slots,
        outcome_record,
        post_effect_disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
    })
    .await?;

    Ok(output)
}

pub(super) fn validate_reclaimed_custody(
    stage_plan_params: &CredentialStoreStagePlanParams,
    mut custody_slots: Vec<SingleUseCustodySlot>,
) -> Result<Option<SingleUseWrapper>, Box<CredentialStoreError>> {
    let operation_kind = stage_plan_params.operation_kind();
    let expected_slots = usize::from(operation_kind.consumes_single_use_wrapping_key());
    let corrupt_err = || {
        Box::new(
            MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                operation_kind,
                cause: PostCustodyMacosKeychainCause::OsKeychain {
                    kind: MacosKeychainOsFailureKind::CorruptItem,
                    os_status_code: None,
                    target_slot_id: Some(stage_plan_params.primary_target_slot_id()),
                },
            })
            .into_credential_store_error(),
        )
    };
    if custody_slots.len() != expected_slots {
        drop(custody_slots);
        return Err(corrupt_err());
    }
    let Some(slot) = custody_slots.pop() else {
        return Ok(None);
    };
    if slot.slot_index() != MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX {
        drop(slot);
        return Err(corrupt_err());
    }
    let wrapper = match slot.into_value() {
        SingleUseCustodyValue::RawWrapper(w) => w,
        other @ (SingleUseCustodyValue::DeploymentAllocation(_)
        | SingleUseCustodyValue::IssuanceSecret(_)
        | SingleUseCustodyValue::SignedIntent(_)
        | SingleUseCustodyValue::ClaimVoucher(_)) => {
            drop(other);
            return Err(corrupt_err());
        }
    };
    if wrapper
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: stage_plan_params
                .expected_width()
                .single_use_form_descriptor(),
        })
        .is_err()
        || wrapper.expose_for_custody().is_err()
    {
        drop(wrapper);
        return Err(corrupt_err());
    }
    Ok(Some(wrapper))
}
