//! Synchronous `clock-port` wall-clock sampling, `idempotency-store-port` stage lease acquisition and settlement helpers, and deterministic settled-output replay construction for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint, ObservedSettlementOutcome,
    OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use clock_port::call::{CallClockDeps, CallClockParams, CallClockPayload, read_clock};
use clock_port::declaration::{
    ClockRequestForm, ClockRequestProduct, ClockRequestView, ClockTimestampForm,
    ClockTimestampView, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, IdempotencyStoreInputForm,
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use identity_stage_port::declaration::{IdentityStageOperationKind, IdentityStageUnconsumedInputs};
use identity_stage_port::error::{
    IdentityStageError, IdentityStageFailedCapability, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageSettledOrInFlightRefusalDetail,
    IdentityStageSettledOrInFlightRefusalParams,
};

use crate::error::{
    IdentityLifecycleError, IdentityLifecycleProjectionParams, LifecycleStageRefusal,
};

use super::interface::AccountLifecycleStage;
pub(super) use super::replay_output::build_replayed_output;

const STAGE_FINGERPRINT_KEY: &[u8] = b"ct.account_lifecycle.stage.v1";
const STAGE_FINGERPRINT_CUSTOMIZATION: &[u8] = b"CT-ACCOUNT-LIFECYCLE-STAGE-FP-V1";

pub(super) enum StageLeaseAcquireResult {
    Granted {
        active_fencing_token: FencingToken,
        call_started_at_unix_millis: u64,
        input_fingerprint: InputFingerprint,
    },
    SettledOutputReplay,
}

pub(super) fn read_wall_clock_unix_millis(
    clock_deps: &CallClockDeps,
    clock_params: CallClockParams,
    stage_key: StageIdempotencyKey,
) -> Result<u64, IdentityLifecycleError> {
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    })?;
    let timestamp = read_clock(
        clock_deps,
        clock_params,
        CallClockPayload {
            idempotency_key: stage_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .map_err(|err| IdentityLifecycleError::Clock(Box::new(err)))?;
    let decoded = timestamp
        .decode_receipt(ClockTimestampForm::WallClock)
        .map_err(|_| {
            IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
        })?;
    match decoded {
        ClockTimestampView::WallClock { unix_millis } => Ok(unix_millis),
        ClockTimestampView::Monotonic { .. }
        | ClockTimestampView::FreshnessEvaluated { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => {
            Err(IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            ))
        }
    }
}

pub(super) fn build_stage_expected_outcome_form()
-> Result<IdempotencyOutcomeRecordForm, IdentityLifecycleError> {
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .map_err(|_| {
            IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
        })?;
    IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        arm_form: IdempotencyOutcomeArmForm::OutputProducts {
            output_slots: vec![slot_decl],
        },
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    })
}

pub(super) fn build_stage_input_fingerprint(
    operation: IdentityStageOperationKind,
    stage_key: StageIdempotencyKey,
) -> Result<(InputFingerprintRecord, InputFingerprintSlotForm), IdentityLifecycleError> {
    let name_bytes = operation.name().as_bytes();
    let mut public_bytes = Vec::with_capacity(name_bytes.len().saturating_add(64_usize));
    public_bytes.extend_from_slice(name_bytes);
    public_bytes.extend_from_slice(stage_key.stage_identity_digest());
    let composite = InputFingerprint::from_components(CompositeInputFingerprintParams {
        digest_key: STAGE_FINGERPRINT_KEY,
        customization: STAGE_FINGERPRINT_CUSTOMIZATION,
        public_input_bytes: &public_bytes,
        secret_digests: &[],
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    })?;
    let slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 128_usize,
    };
    let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form,
        slot_digest: composite.keyed_digest(),
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    })?;
    let record = InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint: composite,
        slots: vec![slot],
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
    })?;
    Ok((record, slot_form))
}

pub(super) fn extract_observed_outcome(
    observed: ObservedSettlementOutcomeRecord,
) -> Option<ObservedSettlementOutcome> {
    let envelope = observed.into_record().envelope().clone();
    match envelope.into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(outcome) => Some(outcome),
        SettlementOutcomeNarrowing::OutputProducts(_) => None,
    }
}

pub(super) fn map_store_error_for_acquire(
    operation: IdentityStageOperationKind,
    store_err: IdempotencyStoreError,
    unconsumed_inputs: IdentityStageUnconsumedInputs,
) -> IdentityStageError {
    if let Some(detail) = store_err.refusal_detail() {
        match detail {
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return IdentityStageError::pre_effect_refusal(
                    IdentityStagePreEffectRefusalParams {
                        detail: IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch,
                        unconsumed_inputs,
                    },
                );
            }
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return IdentityStageError::pre_effect_refusal(
                    IdentityStagePreEffectRefusalParams {
                        detail: IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody,
                        unconsumed_inputs,
                    },
                );
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(observed) => {
                let cloned = (**observed).clone();
                if let Some(outcome) = extract_observed_outcome(cloned) {
                    return IdentityStageError::settled_or_in_flight_refusal(
                        IdentityStageSettledOrInFlightRefusalParams {
                            detail: IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                                outcome,
                            },
                            failed_capability: IdentityStageFailedCapability::from_operation_kind(
                                operation,
                            ),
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
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {}
        }
    }
    let split = store_err.split_unconsumed_single_use_inputs();
    drop(split.recovered_inputs);
    IdentityLifecycleError::IdempotencyStore(Box::new(split.error_without_inputs))
        .into_identity_stage_error(IdentityLifecycleProjectionParams {
            operation,
            unconsumed_inputs,
        })
}

pub(super) struct SettleStageOutputParams {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) operation: IdentityStageOperationKind,
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) fallback_timestamp_millis: u64,
}

pub(super) async fn acquire_stage_lease(
    stage: &AccountLifecycleStage,
    stage_key: StageIdempotencyKey,
    operation: IdentityStageOperationKind,
    unconsumed_inputs_on_err: impl FnOnce() -> IdentityStageUnconsumedInputs,
) -> Result<StageLeaseAcquireResult, IdentityStageError> {
    let clock_deps = &stage.deps.clock;
    let clock_params = stage.runtime_config.clock_read_params;
    let store_deps = &stage.deps.idempotency_store;
    let store_params = &stage.runtime_config.idempotency_store_params;
    let run_key = stage.runtime_config.run_key;
    let call_started_at_unix_millis =
        match read_wall_clock_unix_millis(clock_deps, clock_params, stage_key) {
            Ok(ts) => ts,
            Err(err) => {
                return Err(
                    err.into_identity_stage_error(IdentityLifecycleProjectionParams {
                        operation,
                        unconsumed_inputs: unconsumed_inputs_on_err(),
                    }),
                );
            }
        };
    let expected_outcome_form = match build_stage_expected_outcome_form() {
        Ok(f) => f,
        Err(err) => {
            return Err(
                err.into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation,
                    unconsumed_inputs: unconsumed_inputs_on_err(),
                }),
            );
        }
    };
    let (input_fingerprint, fp_slot_form) =
        match build_stage_input_fingerprint(operation, stage_key) {
            Ok(pair) => pair,
            Err(err) => {
                return Err(
                    err.into_identity_stage_error(IdentityLifecycleProjectionParams {
                        operation,
                        unconsumed_inputs: unconsumed_inputs_on_err(),
                    }),
                );
            }
        };
    let composite_fp = input_fingerprint.composite_fingerprint();

    let acquire_out = match call_idempotency_store(
        store_deps,
        store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: stage_key.scope_kind(),
                fingerprint_slots: vec![fp_slot_form],
                custody_slots: Vec::new(),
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
                    custody_slots: Vec::new(),
                    deduplication_form: None,
                    expected_outcome_form: expected_outcome_form.clone(),
                },
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint,
                        single_use_custody_inputs: Vec::new(),
                        deduplication_identity: None,
                        expected_outcome_form,
                    },
                )),
            },
        },
    )
    .await
    {
        Ok(out) => out,
        Err(store_err) => {
            return Err(map_store_error_for_acquire(
                operation,
                store_err,
                unconsumed_inputs_on_err(),
            ));
        }
    };

    match acquire_out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                Ok(StageLeaseAcquireResult::Granted {
                    active_fencing_token: grant.active_fencing_token,
                    call_started_at_unix_millis,
                    input_fingerprint: composite_fp,
                })
            }
            StageLeaseAcquisitionDecision::SettledReplay(settled) => {
                match ObservedSettlementOutcomeRecord::classify(settled.outcome_record) {
                    ClassifiedOutcomeRecord::OutputProducts(_) => {
                        Ok(StageLeaseAcquireResult::SettledOutputReplay)
                    }
                    ClassifiedOutcomeRecord::ObservedSettlement(observed) => {
                        match extract_observed_outcome(*observed) {
                            Some(outcome) => {
                                Err(IdentityStageError::settled_or_in_flight_refusal(
                                    IdentityStageSettledOrInFlightRefusalParams {
                                        detail:
                                            IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                                                outcome,
                                            },
                                        failed_capability:
                                            IdentityStageFailedCapability::from_operation_kind(
                                                operation,
                                            ),
                                    },
                                ))
                            }
                            None => Err(IdentityLifecycleError::LifecycleStage(
                                LifecycleStageRefusal::MissingInFlightCheckpoint,
                            )
                            .into_identity_stage_error(IdentityLifecycleProjectionParams {
                                operation,
                                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                            })),
                        }
                    }
                }
            }
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err(IdentityLifecycleError::LifecycleStage(
                LifecycleStageRefusal::MissingInFlightCheckpoint,
            )
            .into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation,
                unconsumed_inputs: unconsumed_inputs_on_err(),
            }))
        }
    }
}

pub(super) async fn settle_stage_output(
    stage: &AccountLifecycleStage,
    params: SettleStageOutputParams,
) -> Result<(), IdentityStageError> {
    let clock_deps = &stage.deps.clock;
    let clock_params = stage.runtime_config.clock_read_params;
    let store_deps = &stage.deps.idempotency_store;
    let store_params = &stage.runtime_config.idempotency_store_params;
    let run_key = stage.runtime_config.run_key;
    let SettleStageOutputParams {
        stage_key,
        operation,
        active_fencing_token,
        input_fingerprint,
        fallback_timestamp_millis,
    } = params;
    let settled_at_unix_millis = read_wall_clock_unix_millis(clock_deps, clock_params, stage_key)
        .unwrap_or(fallback_timestamp_millis)
        .max(fallback_timestamp_millis);
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .map_err(|_| {
            IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                })
        })?;
    let expected_outcome_form = build_stage_expected_outcome_form().map_err(|err| {
        err.into_identity_stage_error(IdentityLifecycleProjectionParams {
            operation,
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        })
    })?;
    let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0_u16,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: operation.name().as_bytes().to_vec(),
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
            .into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            })
    })?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
    })
    .map_err(|_| {
        IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
            .into_identity_stage_error(IdentityLifecycleProjectionParams {
                operation,
                unconsumed_inputs: IdentityStageUnconsumedInputs::None,
            })
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: store_params.plan_params.namespace().clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .map_err(|_| {
            IdentityLifecycleError::LifecycleStage(LifecycleStageRefusal::MissingInFlightCheckpoint)
                .into_identity_stage_error(IdentityLifecycleProjectionParams {
                    operation,
                    unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                })
        })?;

    match call_idempotency_store(
        store_deps,
        store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: settled_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: expected_outcome_form.clone(),
                observed_fact_kind: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: expected_outcome_form,
                    observed_fact_kind: None,
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(store_err) => {
            if let Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(ctx)) =
                store_err.refusal_detail()
                && ctx.settled_fencing_token() == active_fencing_token
            {
                return Ok(());
            }
            let split = store_err.split_unconsumed_single_use_inputs();
            drop(split.recovered_inputs);
            Err(
                IdentityLifecycleError::IdempotencyStore(Box::new(split.error_without_inputs))
                    .into_identity_stage_error(IdentityLifecycleProjectionParams {
                        operation,
                        unconsumed_inputs: IdentityStageUnconsumedInputs::None,
                    }),
            )
        }
    }
}
