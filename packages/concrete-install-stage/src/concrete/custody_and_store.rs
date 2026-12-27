//! Lease acquisition/replay, key-only resumption, and fenced `SettleStageOutcome` coordination via `idempotency-store-port`.

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclaration,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, ResumedInFlightStage,
    SettleStageOutcomeRequest, StageLeaseAcquisitionDecision, StageResumeDecision,
};
use install_stage_port::declaration::{InstallCheckpointKind, InstallOperationKind};
use install_stage_port::error::{
    InstallStageContextParams, InstallStageDisposition, InstallStageError,
    InstallStagePreEffectRefusalParams, UnconsumedInstallStageInputs,
};

use crate::error::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
};

use super::custody_seal::{
    checkpoint_violation, derive_stage_input_fingerprint, expected_public_outcome_record_form,
    observed_record_to_stage_error, single_onboarding_unconsumed,
};
use super::interface::{InstallCoordinatorDeps, InstallCoordinatorRuntimeConfig};

pub(super) enum AcquireStageOutcome {
    LeaseGranted {
        active_fencing_token: FencingToken,
        input_fingerprint: InputFingerprint,
    },
    SettledReplay(Box<IdempotencyOutcomeRecord>),
}

pub(super) enum ResumeStageOutcome {
    Reclaimed(Box<ResumedInFlightStage>),
    SettledReplay(Box<IdempotencyOutcomeRecord>),
}

pub(super) async fn acquire_stage_lease(
    deps: &InstallCoordinatorDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    operation: InstallOperationKind,
    record_version: SettlementOutcomeRecordVersion,
    execution_key: ExecutionStageIdempotencyKey,
    onboarding_wrapper: Option<SingleUseWrapper>,
) -> Result<AcquireStageOutcome, InstallStageError> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let (fp_record, fp_slot_form) = match derive_stage_input_fingerprint(operation, stage_key) {
        Ok(pair) => pair,
        Err(err) => {
            let unconsumed = onboarding_wrapper
                .map(single_onboarding_unconsumed)
                .unwrap_or_else(UnconsumedInstallStageInputs::empty);
            return Err(err.into_install_stage_error(unconsumed));
        }
    };
    let composite_fp = fp_record.composite_fingerprint();
    let expected_outcome_form = expected_public_outcome_record_form(record_version);

    let mut custody_slots_vec = Vec::new();
    let mut custody_slot_forms = Vec::new();
    if let Some(wrapper) = onboarding_wrapper {
        let slot_form = SingleUseCustodySlotForm::RawWrapper(wrapper.form_descriptor());
        match SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
            slot_index: 0,
            slot_form,
            value: SingleUseCustodyValue::RawWrapper(wrapper),
        }) {
            Ok(slot) => {
                custody_slot_forms.push(slot_form);
                custody_slots_vec.push(slot);
            }
            Err(rejected) => {
                let unconsumed = match rejected.into_unconsumed() {
                    SingleUseCustodyValue::RawWrapper(w) => single_onboarding_unconsumed(w),
                    SingleUseCustodyValue::DeploymentAllocation(_)
                    | SingleUseCustodyValue::IssuanceSecret(_)
                    | SingleUseCustodyValue::SignedIntent(_)
                    | SingleUseCustodyValue::ClaimVoucher(_) => {
                        UnconsumedInstallStageInputs::empty()
                    }
                };
                return Err(checkpoint_violation(
                    operation,
                    InstallCheckpointKind::PlatformDetected,
                )
                .into_install_stage_error(unconsumed));
            }
        }
    }

    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: vec![fp_slot_form],
        custody_slots: custody_slot_forms,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: runtime_config.run_key,
            call_started_at_unix_millis: runtime_config.call_started_at_unix_millis,
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_record,
                single_use_custody_inputs: custody_slots_vec,
                deduplication_identity: None,
                expected_outcome_form,
            })),
        },
    };

    match call_idempotency_store(
        &deps.idempotency_store,
        runtime_config.idempotency_store_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageLeaseOrReplay(resp)) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                Ok(AcquireStageOutcome::LeaseGranted {
                    active_fencing_token: grant.active_fencing_token,
                    input_fingerprint: composite_fp,
                })
            }
            StageLeaseAcquisitionDecision::SettledReplay(settled) => {
                match ObservedSettlementOutcomeRecord::classify(settled.outcome_record) {
                    ClassifiedOutcomeRecord::OutputProducts(record) => {
                        Ok(AcquireStageOutcome::SettledReplay(record))
                    }
                    ClassifiedOutcomeRecord::ObservedSettlement(obs) => {
                        Err(observed_record_to_stage_error(&obs, operation))
                    }
                }
            }
        },
        Ok(
            IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(
            checkpoint_violation(operation, InstallCheckpointKind::PlatformDetected)
                .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
        ),
        Err(store_err) => {
            let disposition = store_err.disposition();
            let split = store_err.split_unconsumed_single_use_inputs();
            let recovered = match disposition {
                IdempotencyStoreDisposition::ValueRefusal
                | IdempotencyStoreDisposition::PreEffectFailure => {
                    match split.recovered_inputs.raw_wrappers.into_iter().next() {
                        Some(slot) => single_onboarding_unconsumed(slot.wrapper),
                        None => UnconsumedInstallStageInputs::empty(),
                    }
                }
                IdempotencyStoreDisposition::SettledPostEffectFailure
                | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                    UnconsumedInstallStageInputs::empty()
                }
            };
            match split.error_without_inputs.refusal_detail() {
                Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => Err(
                    InstallStageError::key_payload_mismatch(InstallStagePreEffectRefusalParams {
                        operation: Some(operation),
                        checkpoint: None,
                        unconsumed_inputs: recovered,
                    }),
                ),
                Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
                    Err(InstallStageError::live_lease_conflict_pre_effect(
                        InstallStagePreEffectRefusalParams {
                            operation: Some(operation),
                            checkpoint: None,
                            unconsumed_inputs: recovered,
                        },
                    ))
                }
                Some(IdempotencyStoreRefusalDetail::ReplayedFailure(obs)) => {
                    Err(observed_record_to_stage_error(obs, operation))
                }
                Some(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                    | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                    | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                    | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                    | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                    | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                    | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                    | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
                )
                | None => Err(InstallCoordinatorError::from_inner_error(
                    InstallCoordinatorInnerErrorParams {
                        inner: InstallCoordinatorInnerError::from(split.error_without_inputs),
                        disposition_override: None,
                        operation: Some(operation),
                        checkpoint: Some(InstallCheckpointKind::PlatformDetected),
                    },
                )
                .into_install_stage_error(recovered)),
            }
        }
    }
}

pub(super) async fn resume_stage_by_key(
    deps: &InstallCoordinatorDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    operation: InstallOperationKind,
    record_version: SettlementOutcomeRecordVersion,
    execution_key: ExecutionStageIdempotencyKey,
) -> Result<ResumeStageOutcome, InstallStageError> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let expected_outcome_form = expected_public_outcome_record_form(record_version);
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: runtime_config.run_key,
            call_started_at_unix_millis: runtime_config.call_started_at_unix_millis,
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint: None,
                expected_outcome_form: Some(expected_outcome_form),
            })),
        },
    };
    match call_idempotency_store(
        &deps.idempotency_store,
        runtime_config.idempotency_store_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => match resp.decision {
            StageResumeDecision::ReclaimedInFlight(reclaimed) => {
                Ok(ResumeStageOutcome::Reclaimed(reclaimed))
            }
            StageResumeDecision::SettledReplay(settled) => {
                match ObservedSettlementOutcomeRecord::classify(settled.outcome_record) {
                    ClassifiedOutcomeRecord::OutputProducts(record) => {
                        Ok(ResumeStageOutcome::SettledReplay(record))
                    }
                    ClassifiedOutcomeRecord::ObservedSettlement(obs) => {
                        Err(observed_record_to_stage_error(&obs, operation))
                    }
                }
            }
        },
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(
            checkpoint_violation(operation, InstallCheckpointKind::PlatformDetected)
                .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
        ),
        Err(store_err) => match store_err.refusal_detail() {
            Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => Err(
                InstallStageError::live_lease_conflict_in_flight(InstallStageContextParams {
                    operation: Some(operation),
                    checkpoint: None,
                }),
            ),
            Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => Err(
                InstallStageError::key_payload_mismatch(InstallStagePreEffectRefusalParams {
                    operation: Some(operation),
                    checkpoint: None,
                    unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
                }),
            ),
            Some(IdempotencyStoreRefusalDetail::ReplayedFailure(obs)) => {
                Err(observed_record_to_stage_error(obs, operation))
            }
            Some(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
            )
            | None => Err(InstallCoordinatorError::from_inner_error(
                InstallCoordinatorInnerErrorParams {
                    inner: InstallCoordinatorInnerError::from(store_err),
                    disposition_override: None,
                    operation: Some(operation),
                    checkpoint: Some(InstallCheckpointKind::PlatformDetected),
                },
            )
            .into_install_stage_error(UnconsumedInstallStageInputs::empty())),
        },
    }
}

pub(super) async fn settle_stage_outcome(
    deps: &InstallCoordinatorDeps,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    operation: InstallOperationKind,
    record_version: SettlementOutcomeRecordVersion,
    execution_key: ExecutionStageIdempotencyKey,
    active_fencing_token: FencingToken,
    input_fingerprint: InputFingerprint,
) -> Result<SettlementOutcomeEnvelope, InstallStageError> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let settled_at_unix_millis = runtime_config
        .call_started_at_unix_millis
        .max(stage_key.issued_at_unix_millis());
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let Ok(settled_slot) = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: vec![0x01_u8],
    }) else {
        return Err(
            checkpoint_violation(operation, InstallCheckpointKind::HealthVerified)
                .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
        );
    };
    let Ok(envelope) =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version,
            fencing_token: active_fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts {
                slots: vec![settled_slot],
            },
        })
    else {
        return Err(
            checkpoint_violation(operation, InstallCheckpointKind::HealthVerified)
                .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
        );
    };
    let Ok(outcome_record) =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: runtime_config
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope: envelope.clone(),
            output_slot_declarations: vec![slot_decl],
        })
    else {
        return Err(
            checkpoint_violation(operation, InstallCheckpointKind::HealthVerified)
                .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
        );
    };
    let outcome_form = expected_public_outcome_record_form(record_version);
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version,
        outcome_form,
        observed_fact_kind: None,
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: runtime_config.run_key,
            call_started_at_unix_millis: runtime_config.call_started_at_unix_millis,
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    match call_idempotency_store(
        &deps.idempotency_store,
        runtime_config.idempotency_store_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(_)) => Ok(envelope),
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(
            checkpoint_violation(operation, InstallCheckpointKind::HealthVerified)
                .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
        ),
        Err(store_err) => {
            if let Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(ctx)) =
                store_err.refusal_detail()
                && ctx.settled_fencing_token() == active_fencing_token
            {
                return Ok(envelope);
            }
            let ambiguous = matches!(
                store_err.refusal_detail(),
                Some(IdempotencyStoreRefusalDetail::SupersededFencingToken(_))
            ) || store_err.disposition()
                != IdempotencyStoreDisposition::ValueRefusal;
            Err(
                InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                    inner: InstallCoordinatorInnerError::from(store_err),
                    disposition_override: if ambiguous {
                        Some(InstallStageDisposition::AmbiguousInFlightFailure)
                    } else {
                        None
                    },
                    operation: Some(operation),
                    checkpoint: Some(InstallCheckpointKind::HealthVerified),
                })
                .into_install_stage_error(UnconsumedInstallStageInputs::empty()),
            )
        }
    }
}
