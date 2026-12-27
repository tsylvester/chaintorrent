//! Durable `idempotency-store-port` lease custody, replay decoding (`SettledReceipt` and `ReplayedFailure`), settlement, and move-preserving error lifting for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementOutcome, OutputSlotCustodyMode,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, IdempotencyStoreInputForm,
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, ProtocolProductCustodySlotParams,
    SingleUseCustodySlot, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreRefusalDetail, IdempotencyStoreRefusalKind,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};
use submission_port::declaration::{
    ReceiptOutputSlotParams, SubmissionDeduplicationKey, SubmissionFingerprintParams,
    SubmissionIdentifier, SubmissionOperationKind, SubmissionOutcomeFromEnvelopeParams,
    SubmissionOutcomePayload, SubmissionOutcomeRecord, SubmissionReceipt,
    SubmissionReceiptFormDescriptor,
};
use submission_port::error::{
    SubmissionDisposition, SubmissionError, SubmissionRecoveryAction, TypedSubmissionRefusal,
    TypedSubmissionRefusalErrorParams,
};
use tracing::Instrument;

use crate::error::{
    PaymasterFailureCategory, PaymasterFromIdempotencyStoreErrorParams, PaymasterSubmissionError,
};

use super::interface::PaymasterSubmissionAdapter;
use super::telemetry::{emit_error_event, emit_lapsed_lease_event, make_pre_effect_err};

const PAYMASTER_FINGERPRINT_KEY: &[u8] = b"adapter-submission-paymaster.input-fingerprint.v1";

pub(super) enum DecodedReplayOutcome {
    Receipt(SubmissionReceipt),
    ReplayedFailure(ObservedSettlementOutcome),
}

pub(super) fn build_expected_outcome_form() -> Option<IdempotencyOutcomeRecordForm> {
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .ok()?;
    IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        arm_form: IdempotencyOutcomeArmForm::OutputProducts {
            output_slots: vec![slot_decl],
        },
    })
    .ok()
}

pub(super) fn build_input_fingerprint_record(
    dedup_key: &SubmissionDeduplicationKey,
    provided: Option<InputFingerprint>,
) -> Option<(InputFingerprintRecord, InputFingerprintSlotForm)> {
    let canonical = dedup_key.encode_canonical().ok()?;
    let composite = match provided {
        Some(fp) => fp,
        None => dedup_key
            .input_fingerprint(SubmissionFingerprintParams {
                digest_key: PAYMASTER_FINGERPRINT_KEY,
            })
            .ok()?,
    };
    let slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: canonical.len().max(1),
    };
    let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form,
        slot_digest: composite.keyed_digest(),
    })
    .ok()?;
    let record = InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint: composite,
        slots: vec![slot],
    })
    .ok()?;
    Some((record, slot_form))
}

pub(super) async fn acquire_custody_lease(
    adapter: &PaymasterSubmissionAdapter,
    operation: SubmissionOperationKind,
    stage_key: StageIdempotencyKey,
    now_unix_millis: u64,
    dedup_key: &SubmissionDeduplicationKey,
    provided_fingerprint: Option<InputFingerprint>,
    signed_intent: SignedIntentProduct,
) -> Result<(IdempotencyStoreOutput, InputFingerprint), SubmissionError> {
    let Some(expected_outcome_form) = build_expected_outcome_form() else {
        return Err(make_pre_effect_err(
            operation,
            Some(signed_intent),
            "outcome_form_build_failed",
        ));
    };
    let Some((fp_record, fp_slot_form)) =
        build_input_fingerprint_record(dedup_key, provided_fingerprint)
    else {
        return Err(make_pre_effect_err(
            operation,
            Some(signed_intent),
            "fingerprint_build_failed",
        ));
    };
    let composite_fp = fp_record.composite_fingerprint();
    let intent_form = signed_intent.form_descriptor();
    let custody_form = SingleUseCustodySlotForm::SignedIntent(intent_form);
    let custody_slot =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::SignedIntent(signed_intent),
        });

    let store_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_idempotency_store",
        inner_family = "idempotency_store"
    );
    let call_params = IdempotencyStoreCallParams {
        identifier: adapter.idempotency_store_identifier,
        plan_params: adapter.idempotency_store_plan_params.clone(),
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: stage_key,
            call_started_at_unix_millis: now_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: vec![fp_slot_form],
            custody_slots: vec![custody_form],
            deduplication_form: None,
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::AcquireStageLease {
                scope_kind: stage_key.scope_kind(),
                fingerprint_slots: vec![fp_slot_form],
                custody_slots: vec![custody_form],
                deduplication_form: None,
                expected_outcome_form: expected_outcome_form.clone(),
            },
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_record,
                single_use_custody_inputs: vec![custody_slot],
                deduplication_identity: None,
                expected_outcome_form,
            })),
        },
    };
    let out = call_idempotency_store(&adapter.deps.idempotency_store, call_params, call_payload)
        .instrument(store_span)
        .await
        .map_err(|store_err| lift_store_error(operation, store_err))?;
    Ok((out, composite_fp))
}

pub(super) async fn resume_custody_by_key(
    adapter: &PaymasterSubmissionAdapter,
    operation: SubmissionOperationKind,
    stage_key: StageIdempotencyKey,
    now_unix_millis: u64,
    signed_intent_form: SignedIntentFormDescriptor,
    provided_fingerprint: Option<InputFingerprint>,
) -> Result<Option<IdempotencyStoreOutput>, SubmissionError> {
    let Some(expected_outcome_form) = build_expected_outcome_form() else {
        return Err(make_pre_effect_err(
            operation,
            None,
            "outcome_form_build_failed",
        ));
    };
    let custodied_slots = vec![SingleUseCustodySlotForm::SignedIntent(signed_intent_form)];
    let store_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_idempotency_store",
        inner_family = "idempotency_store"
    );
    let call_params = IdempotencyStoreCallParams {
        identifier: adapter.idempotency_store_identifier,
        plan_params: adapter.idempotency_store_plan_params.clone(),
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: stage_key,
            call_started_at_unix_millis: now_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: stage_key.scope_kind(),
            custodied_input_slots: custodied_slots.clone(),
            expected_outcome_form: expected_outcome_form.clone(),
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: stage_key.scope_kind(),
                custodied_input_slots: custodied_slots,
                expected_outcome_form: expected_outcome_form.clone(),
            },
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint: provided_fingerprint,
                expected_outcome_form: Some(expected_outcome_form),
            })),
        },
    };
    match call_idempotency_store(&adapter.deps.idempotency_store, call_params, call_payload)
        .instrument(store_span)
        .await
    {
        Ok(out) => Ok(Some(out)),
        Err(store_err) => {
            if store_err.refusal_kind() == Some(IdempotencyStoreRefusalKind::RecordNotFound) {
                return Ok(None);
            }
            Err(lift_store_error(operation, store_err))
        }
    }
}

pub(super) async fn settle_receipt_in_store(
    adapter: &PaymasterSubmissionAdapter,
    operation: SubmissionOperationKind,
    stage_key: StageIdempotencyKey,
    now_unix_millis: u64,
    fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
    receipt: &SubmissionReceipt,
) -> Result<(), SubmissionError> {
    let Ok(output_slot) = receipt.to_settled_output_slot(ReceiptOutputSlotParams { slot_index: 0 })
    else {
        return Err(make_pre_effect_err(
            operation,
            None,
            "settlement_output_slot_failed",
        ));
    };
    let Ok(envelope) =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token,
            settled_at_unix_millis: now_unix_millis.max(1),
            payload: SettlementOutcomePayload::OutputProducts {
                slots: vec![output_slot],
            },
        })
    else {
        return Err(make_pre_effect_err(
            operation,
            None,
            "settlement_envelope_failed",
        ));
    };
    let Ok(slot_decl) =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
    else {
        return Err(make_pre_effect_err(
            operation,
            None,
            "settlement_slot_decl_failed",
        ));
    };
    let Ok(outcome_form) =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            },
        })
    else {
        return Err(make_pre_effect_err(
            operation,
            None,
            "settlement_outcome_form_failed",
        ));
    };
    let Ok(outcome_record) =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: adapter.idempotency_store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
    else {
        return Err(make_pre_effect_err(
            operation,
            None,
            "settlement_outcome_record_failed",
        ));
    };
    let store_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_idempotency_store_settle",
        inner_family = "idempotency_store"
    );
    call_idempotency_store(
        &adapter.deps.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: adapter.idempotency_store_identifier,
            plan_params: adapter.idempotency_store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: now_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_form.clone(),
                observed_fact_kind: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form,
                    observed_fact_kind: None,
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .instrument(store_span)
    .await
    .map(|_| ())
    .map_err(|store_err| lift_store_error(operation, store_err))
}

pub(super) fn make_replayed_failure_error(outcome: ObservedSettlementOutcome) -> SubmissionError {
    emit_error_event(
        SubmissionDisposition::SettledPostEffectFailure,
        SubmissionRecoveryAction::InspectObservedSettlement,
        PaymasterFailureCategory::InnerFamily,
        "replayed_failure",
    );
    SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::ReplayedFailure {
            identifier: Some(SubmissionIdentifier::Paymaster),
            outcome: Box::new(outcome),
        },
    })
}

pub(super) fn decode_replayed_outcome(
    record: &IdempotencyOutcomeRecord,
    deduplication_key: SubmissionDeduplicationKey,
    expected_form: SubmissionReceiptFormDescriptor,
) -> Option<DecodedReplayOutcome> {
    match record.envelope().clone().into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome) => {
            Some(DecodedReplayOutcome::ReplayedFailure(observed_outcome))
        }
        SettlementOutcomeNarrowing::OutputProducts(envelope) => {
            let outcome = SubmissionOutcomeRecord::from_outcome_envelope(
                SubmissionOutcomeFromEnvelopeParams {
                    identifier: SubmissionIdentifier::Paymaster,
                    deduplication_key,
                    receipt_form: expected_form,
                    envelope,
                },
            )
            .ok()?;
            match outcome.payload() {
                SubmissionOutcomePayload::SettledReceipt(receipt) => {
                    Some(DecodedReplayOutcome::Receipt(receipt.clone()))
                }
                SubmissionOutcomePayload::ObservedSettlement(observed) => {
                    Some(DecodedReplayOutcome::ReplayedFailure(observed.clone()))
                }
            }
        }
    }
}

pub(super) fn lift_store_error(
    operation: SubmissionOperationKind,
    source: IdempotencyStoreError,
) -> SubmissionError {
    if let Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record)) =
        source.refusal_detail()
        && let SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome) =
            observed_record.record().envelope().clone().into_narrowing()
    {
        return make_replayed_failure_error(observed_outcome);
    }

    if source.refusal_kind() == Some(IdempotencyStoreRefusalKind::LeaseLapsed) {
        emit_lapsed_lease_event();
    }

    let mut split = source.split_unconsumed_single_use_inputs();
    let recovered_intent = split
        .recovered_inputs
        .signed_intents
        .pop()
        .map(|slot| slot.product);

    match PaymasterSubmissionError::from_idempotency_store_error(
        PaymasterFromIdempotencyStoreErrorParams {
            operation,
            source: split.error_without_inputs,
            unconsumed_signed_intent: recovered_intent,
        },
    ) {
        Ok(err) => {
            emit_error_event(
                err.disposition(),
                err.recovery_action(),
                err.category(),
                "inner_idempotency_store_error",
            );
            err.into_submission_error()
        }
        Err(build_err) => {
            let recovered = build_err.into_unconsumed_signed_intent();
            make_pre_effect_err(operation, recovered, "store_error_lift_failed")
        }
    }
}
