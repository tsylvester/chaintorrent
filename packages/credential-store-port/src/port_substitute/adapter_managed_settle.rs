//! Data-only `NoEffectObserved` and `OutputProducts` settlement helpers for [`super::adapter_managed`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclaration,
};

use crate::declaration::{CredentialStoreIdentifier, CredentialStoreStagePlanParams};
use crate::error::{
    CredentialStoreError, PostCustodyCredentialStoreDisposition, PostCustodyMemberErrorParams,
    PreEffectCredentialStoreDisposition, PreEffectMemberErrorParams,
};
use crate::port::CredentialStoreSlotObservation;
use crate::reconcile::CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;

use super::adapter_managed_store::{
    SettlementCommitInput, extract_recovered_wrapping_key, submit_settle_stage_outcome,
};
use super::interface::{
    CredentialStorePortSubstitute, CredentialStoreSubstituteMemberError,
    CredentialStoreSubstituteState,
};
use super::interface_contract::InternalPortInvokeReturn;
use super::sealing::{encode_observed_slot_fact, encode_settled_slot_receipt_witness};
use super::slot_mutations::build_irreversible_output;

pub(super) struct NoEffectSettlementInput<'a> {
    pub(super) substitute: &'a CredentialStorePortSubstitute,
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) member_identifier: CredentialStoreIdentifier,
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) granted_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: &'a InputFingerprintRecord,
    pub(super) slot_err: CredentialStoreSubstituteMemberError,
    pub(super) observation: CredentialStoreSlotObservation,
}

pub(super) async fn settle_no_effect_and_release_inputs(
    input: NoEffectSettlementInput<'_>,
) -> Box<CredentialStoreError> {
    let operation_kind = input.stage_plan_params.operation_kind();
    let settled_at_unix_millis = input
        .call_started_at_unix_millis
        .max(input.granted_at_unix_millis);
    let fact_bytes = encode_observed_slot_fact(
        input.substitute.outcome_record_version,
        input.member_identifier,
        operation_kind,
        input.stage_plan_params.primary_target_slot_id(),
        input.observation,
    );
    let observed =
        match ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: settled_at_unix_millis,
            observed_fact_bytes: fact_bytes,
        }) {
            Ok(obs) => obs,
            Err(err) => {
                return Box::new(CredentialStoreError::new_post_custody_member_source(
                    PostCustodyMemberErrorParams {
                        disposition:
                            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                        operation_kind,
                        member_identifier: input.member_identifier,
                        source: Box::new(
                            CredentialStoreSubstituteMemberError::IdempotencyPrimitive(err),
                        ),
                    },
                ));
            }
        };
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: input.substitute.outcome_record_version,
            fencing_token: input.active_fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(observed),
        }) {
            Ok(env) => env,
            Err(err) => {
                return Box::new(CredentialStoreError::new_post_custody_member_source(
                    PostCustodyMemberErrorParams {
                        disposition:
                            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                        operation_kind,
                        member_identifier: input.member_identifier,
                        source: Box::new(
                            CredentialStoreSubstituteMemberError::IdempotencyPrimitive(err),
                        ),
                    },
                ));
            }
        };
    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: input
                .substitute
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
            Err(err) => {
                return Box::new(CredentialStoreError::new_post_custody_member_source(
                    PostCustodyMemberErrorParams {
                        disposition:
                            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                        operation_kind,
                        member_identifier: input.member_identifier,
                        source: Box::new(
                            CredentialStoreSubstituteMemberError::OutcomeRecordAssembly(Box::new(
                                err,
                            )),
                        ),
                    },
                ));
            }
        };
    let observed_outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: input.substitute.outcome_record_version,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: input.stage_key.scope_kind(),
        record_version: input.substitute.outcome_record_version,
        outcome_form: observed_outcome_form,
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
    };
    let settled_resp = match submit_settle_stage_outcome(SettlementCommitInput {
        substitute: input.substitute,
        store_deps: input.store_deps,
        stage_key: input.stage_key,
        call_started_at_unix_millis: input.call_started_at_unix_millis,
        operation_kind,
        active_fencing_token: input.active_fencing_token,
        operation_slots,
        outcome_record,
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => return err,
    };
    let released = extract_recovered_wrapping_key(settled_resp.released_unconsumed_inputs);
    Box::new(CredentialStoreError::new_pre_effect_member_source(
        PreEffectMemberErrorParams {
            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier: input.member_identifier,
            source: Box::new(input.slot_err),
            unconsumed_inputs: released,
        },
    ))
}

pub(super) struct OutputProductsSettlementInput<'a> {
    pub(super) substitute: &'a CredentialStorePortSubstitute,
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) member_identifier: CredentialStoreIdentifier,
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) granted_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: &'a InputFingerprintRecord,
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) current_state: CredentialStoreSubstituteState,
}

pub(super) async fn settle_output_products_and_emit(
    input: OutputProductsSettlementInput<'_>,
) -> InternalPortInvokeReturn {
    let operation_kind = input.stage_plan_params.operation_kind();
    let output = build_irreversible_output(
        input.member_identifier,
        input.stage_plan_params,
        input.active_fencing_token,
    );
    let witness_bytes = encode_settled_slot_receipt_witness(
        input.substitute.outcome_record_version,
        output.slot_receipt(),
        input.active_fencing_token,
    );
    let settled_at_unix_millis = input
        .call_started_at_unix_millis
        .max(input.granted_at_unix_millis);
    let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: witness_bytes,
    })
    .map_err(|err| {
        Box::new(CredentialStoreError::new_post_custody_member_source(
            PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                member_identifier: input.member_identifier,
                source: Box::new(CredentialStoreSubstituteMemberError::IdempotencyPrimitive(
                    err,
                )),
            },
        ))
    })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: input.substitute.outcome_record_version,
        fencing_token: input.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(|err| {
        Box::new(CredentialStoreError::new_post_custody_member_source(
            PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                member_identifier: input.member_identifier,
                source: Box::new(CredentialStoreSubstituteMemberError::IdempotencyPrimitive(
                    err,
                )),
            },
        ))
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: input
                .substitute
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
        .map_err(|err| {
            Box::new(CredentialStoreError::new_post_custody_member_source(
                PostCustodyMemberErrorParams {
                    disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                    operation_kind,
                    member_identifier: input.member_identifier,
                    source: Box::new(CredentialStoreSubstituteMemberError::OutcomeRecordAssembly(
                        Box::new(err),
                    )),
                },
            ))
        })?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: input.stage_key.scope_kind(),
        record_version: input.substitute.outcome_record_version,
        outcome_form: input.expected_outcome_form,
        observed_fact_kind: None,
    };
    let _settled = submit_settle_stage_outcome(SettlementCommitInput {
        substitute: input.substitute,
        store_deps: input.store_deps,
        stage_key: input.stage_key,
        call_started_at_unix_millis: input.call_started_at_unix_millis,
        operation_kind,
        active_fencing_token: input.active_fencing_token,
        operation_slots,
        outcome_record,
    })
    .await?;

    if input.current_state == CredentialStoreSubstituteState::PostSettlementFailure {
        return Err(Box::new(
            CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                operation_kind,
                member_identifier: input.member_identifier,
                source: Box::new(
                    CredentialStoreSubstituteMemberError::PostCommitResponseDropped {
                        operation_kind,
                    },
                ),
            }),
        ));
    }

    Ok(output)
}
