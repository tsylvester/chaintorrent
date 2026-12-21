//! Fenced `SettleStageOutcome` helpers for data-only `OutputProducts` and `ObservedServiceSettlement` records in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeFormParams, SingleUseCustodySlot,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, ResumedInFlightStage,
    SettleStageOutcomeRequest,
};

use crate::error::CredentialStoreDisposition;
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStorePortValidationError, CredentialStoreSlotInspection,
};

use super::framing_and_telemetry::{
    encode_observed_slot_fact, encode_settled_slot_receipt_witness, store_output_operation_kind,
};
use super::interface::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreEmittedOutputViolation,
    CredentialStoreReconcileDeps, CredentialStoreReconcileError, CredentialStoreReconcileOutcome,
    CredentialStoreReconcileOutcomeValidationError, CredentialStoreReconcileParams,
    CredentialStoreReconcilePayload, CredentialStoreReconcileResolution,
    EmittedOutputVerificationContext, ExpectedPublicOutputSlotAndForm, FencedCredentialStoreError,
    FencedCredentialStoreErrorParams, InternalSettledObservedFactReturn,
    InternalSettledStageResponseReturn, PreflightContext, SettledObservedFactPair,
    TimedReconcileExecution, VerifiedOutputReconcileOutcomeParams,
};
use super::validation_and_settlement::{
    expected_public_output_slot_and_form, extract_validated_custodied_key, verify_emitted_output,
};

pub(super) fn extract_settled_response(
    store_output: IdempotencyStoreOutput,
) -> InternalSettledStageResponseReturn {
    match store_output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(
            CredentialStoreReconcileError::UnexpectedIdempotencyStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                received_operation: store_output_operation_kind(&other),
            },
        ),
    }
}

async fn submit_settlement_request(
    deps: &CredentialStoreReconcileDeps,
    params: &CredentialStoreReconcileParams,
    payload: &CredentialStoreReconcilePayload,
    resumed: &ResumedInFlightStage,
    operation_slots: IdempotencyStoreOperationSlotForms,
    outcome_record: IdempotencyOutcomeRecord,
) -> InternalSettledStageResponseReturn {
    let input_form = operation_slots.to_input_form();
    let store_output = call_idempotency_store(
        &deps.idempotency_store_deps,
        params.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: resumed.stage_key,
                call_started_at_unix_millis: payload.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: resumed.active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| CredentialStoreReconcileError::IdempotencyStore(Box::new(err)))?;

    extract_settled_response(store_output)
}

pub(super) async fn settle_output_products(
    deps: &CredentialStoreReconcileDeps,
    params: &CredentialStoreReconcileParams,
    payload: &CredentialStoreReconcilePayload,
    resumed: &ResumedInFlightStage,
    witness_bytes: Vec<u8>,
) -> InternalSettledStageResponseReturn {
    let settled_at_unix_millis = payload
        .call_started_at_unix_millis
        .max(resumed.granted_at_unix_millis);
    let ExpectedPublicOutputSlotAndForm {
        slot_declaration: slot_decl,
        outcome_form,
    } = expected_public_output_slot_and_form(params.outcome_record_version);
    let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: witness_bytes,
    })
    .map_err(|err| {
        CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(
            IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
        ))
    })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: params.outcome_record_version,
        fencing_token: resumed.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(|err| {
        CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(
            IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
        ))
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: resumed.stage_key,
            input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: resumed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .map_err(|err| CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(err)))?;

    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: resumed.stage_key.scope_kind(),
        record_version: params.outcome_record_version,
        outcome_form,
        observed_fact_kind: None,
    };
    submit_settlement_request(
        deps,
        params,
        payload,
        resumed,
        operation_slots,
        outcome_record,
    )
    .await
}

pub(super) async fn settle_observed_fact(
    deps: &CredentialStoreReconcileDeps,
    params: &CredentialStoreReconcileParams,
    payload: &CredentialStoreReconcilePayload,
    resumed: &ResumedInFlightStage,
    fact_kind: ObservedSettlementFactKind,
    observed_fact_bytes: Vec<u8>,
) -> InternalSettledObservedFactReturn {
    let settled_at_unix_millis = payload
        .call_started_at_unix_millis
        .max(resumed.granted_at_unix_millis);
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind,
            observed_at_unix_millis: settled_at_unix_millis,
            observed_fact_bytes,
        })
        .map_err(|err| {
            CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(
                IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
            ))
        })?;
    let observed_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: params.outcome_record_version,
            fencing_token: resumed.active_fencing_token,
            settled_at_unix_millis,
            observation: observation.clone(),
        })
        .map_err(|err| {
            CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(
                IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
            ))
        })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: params.outcome_record_version,
        fencing_token: resumed.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observation),
    })
    .map_err(|err| {
        CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(
            IdempotencyStoreDeclarationError::IdempotencyPrimitive(err),
        ))
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: resumed.stage_key,
            input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: resumed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|err| CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(err)))?;

    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: params.outcome_record_version,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: resumed.stage_key.scope_kind(),
        record_version: params.outcome_record_version,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    let settled_response = submit_settlement_request(
        deps,
        params,
        payload,
        resumed,
        operation_slots,
        outcome_record,
    )
    .await?;
    Ok(SettledObservedFactPair {
        settled_response,
        observed_outcome,
    })
}

pub(super) struct ReexecutePreEffectContext<'a> {
    pub(super) deps: &'a CredentialStoreReconcileDeps,
    pub(super) params: CredentialStoreReconcileParams,
    pub(super) payload: CredentialStoreReconcilePayload,
    pub(super) preflight: PreflightContext<'a>,
    pub(super) resumed: Box<ResumedInFlightStage>,
    pub(super) inspection: CredentialStoreSlotInspection,
    pub(super) custody_slots: Vec<SingleUseCustodySlot>,
    pub(super) grant_duration: u64,
}

pub(super) async fn reexecute_pre_effect(
    ctx: ReexecutePreEffectContext<'_>,
) -> TimedReconcileExecution {
    let ReexecutePreEffectContext {
        deps,
        params,
        payload,
        preflight,
        resumed,
        inspection,
        custody_slots,
        grant_duration,
    } = ctx;
    let operation_kind = params.stage_plan_params.operation_kind();
    let expected_width = params.stage_plan_params.expected_width();

    let single_use_wrapping_key =
        match extract_validated_custodied_key(operation_kind, expected_width, custody_slots) {
            Ok(key) => key,
            Err(err) => {
                return TimedReconcileExecution {
                    result: Err(err),
                    duration_millis: grant_duration,
                };
            }
        };
    let invoke_result = preflight
        .member
        .port
        .invoke(
            CredentialStorePortParams {
                stage_plan_params: params.stage_plan_params.clone(),
            },
            CredentialStorePortPayload {
                idempotency_key: payload.stage_key,
                lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease {
                    fencing_token: resumed.active_fencing_token,
                },
                envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                    CredentialStoreInputParams {
                        holder_principal: params.stage_plan_params.holder_principal().clone(),
                        single_use_wrapping_key,
                    },
                )),
            },
        )
        .await;

    let output = match invoke_result {
        Ok(output) => output,
        Err(port_error) => {
            if port_error.disposition() == CredentialStoreDisposition::ValueRefusal {
                let fact_bytes = encode_observed_slot_fact(
                    params.outcome_record_version,
                    params.credential_store_identifier,
                    operation_kind,
                    params.stage_plan_params.primary_target_slot_id(),
                    inspection.observation(),
                );
                match settle_observed_fact(
                    deps,
                    &params,
                    &payload,
                    &resumed,
                    ObservedSettlementFactKind::NoEffectObserved,
                    fact_bytes,
                )
                .await
                {
                    Ok(SettledObservedFactPair {
                        settled_response, ..
                    }) => {
                        let settled_duration = settled_response
                            .settled_at_unix_millis
                            .saturating_sub(payload.call_started_at_unix_millis);
                        drop(settled_response);
                        return TimedReconcileExecution {
                            result: Err(CredentialStoreReconcileError::CredentialStore(Box::new(
                                FencedCredentialStoreError::new(FencedCredentialStoreErrorParams {
                                    error: port_error,
                                    unconsumed_inputs_releasable: true,
                                }),
                            ))),
                            duration_millis: settled_duration,
                        };
                    }
                    Err(settle_err) => {
                        drop(port_error);
                        return TimedReconcileExecution {
                            result: Err(settle_err),
                            duration_millis: grant_duration,
                        };
                    }
                }
            }
            return TimedReconcileExecution {
                result: Err(CredentialStoreReconcileError::CredentialStore(Box::new(
                    FencedCredentialStoreError::new(FencedCredentialStoreErrorParams {
                        error: port_error,
                        unconsumed_inputs_releasable: false,
                    }),
                ))),
                duration_millis: grant_duration,
            };
        }
    };

    if let Err(err) = verify_emitted_output(
        &params,
        preflight.expected_output_forms,
        resumed.active_fencing_token,
        &output,
    ) {
        drop(output);
        return TimedReconcileExecution {
            result: Err(err),
            duration_millis: grant_duration,
        };
    }

    let witness_bytes = encode_settled_slot_receipt_witness(
        params.outcome_record_version,
        output.slot_receipt(),
        resumed.active_fencing_token,
    );
    let settled =
        match settle_output_products(deps, &params, &payload, &resumed, witness_bytes).await {
            Ok(settled) => settled,
            Err(err) => {
                drop(output);
                return TimedReconcileExecution {
                    result: Err(err),
                    duration_millis: grant_duration,
                };
            }
        };
    let settled_duration = settled
        .settled_at_unix_millis
        .saturating_sub(payload.call_started_at_unix_millis);
    let outcome = match CredentialStoreReconcileOutcome::try_from_verified_output(
        VerifiedOutputReconcileOutcomeParams {
            resolution: CredentialStoreReconcileResolution::ReexecutedOnKeystore,
            output,
            settled_fencing_token: resumed.active_fencing_token,
            retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
            observed_slot: inspection.observation().observed_slot().copied(),
        },
    ) {
        Ok(outcome) => outcome,
        Err(validation_err) => {
            let violation = match validation_err {
                CredentialStoreReconcileOutcomeValidationError::UnexpectedLoadedWrappingKey {
                    received_form,
                } => CredentialStoreEmittedOutputViolation::SlotFormConformance(
                    CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                        expected_form: None,
                        received_form: Some(received_form),
                    },
                ),
                CredentialStoreReconcileOutcomeValidationError::NonIrreversibleReceiptOperation {
                    operation_kind: actual_operation,
                } => CredentialStoreEmittedOutputViolation::OperationKindDisagreement {
                    expected_operation: operation_kind,
                    actual_operation,
                },
                CredentialStoreReconcileOutcomeValidationError::SettledFencingTokenMismatch {
                    expected_fencing_token,
                    receipt_fencing_token,
                } => CredentialStoreEmittedOutputViolation::SettledFencingTokenDisagreement {
                    expected_fencing_token,
                    actual_fencing_token: receipt_fencing_token,
                },
            };
            return TimedReconcileExecution {
                result: Err(CredentialStoreReconcileError::EmittedOutputVerification(
                    Box::new(EmittedOutputVerificationContext {
                        operation_kind,
                        active_fencing_token: resumed.active_fencing_token,
                        violation,
                    }),
                )),
                duration_millis: settled_duration,
            };
        }
    };
    TimedReconcileExecution {
        result: Ok(outcome),
        duration_millis: settled_duration,
    }
}
