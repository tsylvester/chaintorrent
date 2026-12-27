//! `clock-port`, `idempotency-store-port`, and child-key derivation helpers for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomePayload, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use clock_port::call::{CallClockDeps, CallClockParams, CallClockPayload, read_clock};
use clock_port::declaration::{
    ClockRequestForm, ClockRequestProduct, ClockRequestView, ClockStagePlanParams,
    ClockTimestampForm, ClockTimestampView, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::IdempotencyStoreInputForm;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
};
use idempotency_store_port::port::{
    CheckpointSagaRunRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SagaCheckpointTransition, SagaRunCheckpointedResponse,
};

use crate::error::{
    OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, SlotName,
    SlotNameConstructorParams, StageId, StageIdConstructorParams,
};

pub(super) use super::custody_sealing::{
    BuildOrchestratorErrorInput, SealedInFlightCiphertext, build_orchestrator_error,
    classify_at_rest_cipher_error, drain_queued_inputs_for_failure, erase_sealed_in_flight_inputs,
    seal_in_flight_single_use_input,
};
use super::interface::{
    SagaClockConfig, SagaCustodyConfig, SagaDrainDeadline, SagaExecutionPhase,
    SagaInternalFailureKind, SagaRunnerInternalError,
};

pub(super) type BoxedOpaqueError = Box<dyn Error + Send + Sync + 'static>;

pub(super) struct ClassifiedStoreFailure {
    pub(super) disposition: OrchestratorFailureDisposition,
    pub(super) observed_settlement: Option<ObservedSettlementOutcome>,
    pub(super) error: BoxedOpaqueError,
    pub(super) recovered_wrappers: Vec<SingleUseWrapper>,
}

pub(super) fn fallback_stage_id() -> StageId {
    StageId::try_new(StageIdConstructorParams {
        raw: "saga_runner".to_owned(),
    })
    .unwrap_or_else(|_| unreachable!("static literal saga_runner is a valid StageId"))
}

pub(super) fn fallback_slot_name() -> SlotName {
    SlotName::try_new(SlotNameConstructorParams {
        raw: "single_use_input".to_owned(),
    })
    .unwrap_or_else(|_| unreachable!("static literal single_use_input is a valid SlotName"))
}

pub(super) fn envelope_to_observed_settlement(
    envelope: &SettlementOutcomeEnvelope,
) -> Option<ObservedSettlementOutcome> {
    match envelope.payload() {
        SettlementOutcomePayload::ObservedSettlement(observation) => {
            ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
                record_version: envelope.record_version(),
                fencing_token: envelope.fencing_token(),
                settled_at_unix_millis: envelope.settled_at_unix_millis(),
                observation: observation.clone(),
            })
            .ok()
        }
        SettlementOutcomePayload::OutputProducts { .. } => None,
    }
}

pub(super) fn derive_stage_child_key(
    run_key: StageIdempotencyKey,
    scope_kind: IdempotencyScopeKind,
    stage_id: &StageId,
    tag_byte: u8,
) -> Option<StageIdempotencyKey> {
    let mut label = Vec::with_capacity(stage_id.as_str().len().saturating_add(1));
    label.push(tag_byte);
    label.extend_from_slice(stage_id.as_str().as_bytes());
    run_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: scope_kind,
            child_identity_label: &label,
            issued_at_unix_millis: run_key.issued_at_unix_millis(),
        })
        .ok()
}

pub(super) fn box_opaque_error<E: Error + Send + Sync + 'static>(err: E) -> BoxedOpaqueError {
    Box::new(err)
}

pub(super) fn read_wall_clock_millis(
    clock_deps: &CallClockDeps,
    clock_config: SagaClockConfig,
    run_key: StageIdempotencyKey,
    phase: SagaExecutionPhase,
    stage_id: Option<StageId>,
) -> Result<u64, BoxedOpaqueError> {
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    })
    .map_err(|_| {
        box_opaque_error(SagaRunnerInternalError {
            kind: SagaInternalFailureKind::ClockTimestampDecode,
            phase,
            stage_id: stage_id.clone(),
            family: Some(OrchestratorFamilyIdentifier::Clock),
        })
    })?;
    let call_key = derive_stage_child_key(
        run_key,
        IdempotencyScopeKind::InnerFamilyCall,
        &stage_id.clone().unwrap_or_else(fallback_stage_id),
        0xC1_u8,
    )
    .unwrap_or(run_key);
    let product = read_clock(
        clock_deps,
        CallClockParams {
            identifier: clock_config.identifier,
            plan_params: ClockStagePlanParams {
                required_authority_scope: clock_config.wall_clock_scope,
                requested_form: ClockRequestForm::WallClockSample,
            },
        },
        CallClockPayload {
            idempotency_key: call_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .map_err(box_opaque_error)?;

    match product.decode_receipt(ClockTimestampForm::WallClock) {
        Ok(ClockTimestampView::WallClock { unix_millis }) => Ok(unix_millis),
        Ok(
            ClockTimestampView::Monotonic { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. },
        )
        | Err(_) => Err(Box::new(SagaRunnerInternalError {
            kind: SagaInternalFailureKind::ClockTimestampDecode,
            phase,
            stage_id,
            family: Some(OrchestratorFamilyIdentifier::Clock),
        })),
    }
}

pub(super) fn read_monotonic_millis(
    clock_deps: &CallClockDeps,
    clock_config: SagaClockConfig,
    run_key: StageIdempotencyKey,
    phase: SagaExecutionPhase,
    stage_id: Option<StageId>,
) -> Result<u64, BoxedOpaqueError> {
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::MonotonicSample,
        view: ClockRequestView::MonotonicSample,
    })
    .map_err(|_| {
        box_opaque_error(SagaRunnerInternalError {
            kind: SagaInternalFailureKind::ClockTimestampDecode,
            phase,
            stage_id: stage_id.clone(),
            family: Some(OrchestratorFamilyIdentifier::Clock),
        })
    })?;
    let call_key = derive_stage_child_key(
        run_key,
        IdempotencyScopeKind::InnerFamilyCall,
        &stage_id.clone().unwrap_or_else(fallback_stage_id),
        0xC2_u8,
    )
    .unwrap_or(run_key);
    let product = read_clock(
        clock_deps,
        CallClockParams {
            identifier: clock_config.identifier,
            plan_params: ClockStagePlanParams {
                required_authority_scope: clock_config.monotonic_scope,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        },
        CallClockPayload {
            idempotency_key: call_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .map_err(box_opaque_error)?;

    match product.decode_receipt(ClockTimestampForm::Monotonic) {
        Ok(ClockTimestampView::Monotonic { monotonic_millis }) => Ok(monotonic_millis),
        Ok(
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. },
        )
        | Err(_) => Err(Box::new(SagaRunnerInternalError {
            kind: SagaInternalFailureKind::ClockTimestampDecode,
            phase,
            stage_id,
            family: Some(OrchestratorFamilyIdentifier::Clock),
        })),
    }
}

pub(super) fn check_drain_deadline(
    clock_deps: &CallClockDeps,
    clock_config: SagaClockConfig,
    run_key: StageIdempotencyKey,
    drain_deadline: Option<SagaDrainDeadline>,
    phase: SagaExecutionPhase,
    stage_id: Option<StageId>,
) -> Result<bool, BoxedOpaqueError> {
    let Some(deadline) = drain_deadline else {
        return Ok(false);
    };
    let now_monotonic = read_monotonic_millis(clock_deps, clock_config, run_key, phase, stage_id)?;
    Ok(now_monotonic >= deadline.deadline_monotonic_millis)
}

pub(super) fn classify_idempotency_store_error(
    store_err: IdempotencyStoreError,
) -> ClassifiedStoreFailure {
    let observed_settlement = match store_err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::ReplayedFailure(outcome)) => {
            envelope_to_observed_settlement(outcome.record().envelope())
        }
        Some(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
        )
        | None => None,
    };

    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match store_err.disposition() {
            IdempotencyStoreDisposition::ValueRefusal => {
                OrchestratorFailureDisposition::ValueRefusal
            }
            IdempotencyStoreDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };

    let split = store_err.split_unconsumed_single_use_inputs();
    let recovered_wrappers = if disposition.admits_triggering_stage_single_use_recovery() {
        split
            .recovered_inputs
            .raw_wrappers
            .into_iter()
            .map(|slot| slot.wrapper)
            .collect()
    } else {
        Vec::new()
    };

    ClassifiedStoreFailure {
        disposition,
        observed_settlement,
        error: Box::new(split.error_without_inputs),
        recovered_wrappers,
    }
}

pub(super) async fn checkpoint_saga_run(
    store_deps: &IdempotencyStoreCallDeps,
    custody_config: &SagaCustodyConfig,
    run_key: StageIdempotencyKey,
    now_unix_millis: u64,
    compensable_stage_count: u16,
    transition: SagaCheckpointTransition,
) -> Result<SagaRunCheckpointedResponse, ClassifiedStoreFailure> {
    let effective_stage_count = match &transition {
        SagaCheckpointTransition::InitialGrant(record)
        | SagaCheckpointTransition::FencedUpdate(record) => {
            u16::try_from(record.compensable_stages().len()).unwrap_or(u16::MAX)
        }
        SagaCheckpointTransition::ReclaimLapsed { .. } => compensable_stage_count,
    };
    let input_form = IdempotencyStoreInputForm::CheckpointSagaRun {
        scope_kind: IdempotencyScopeKind::SagaRun,
        record_version: custody_config.record_version,
        compensable_stage_count: effective_stage_count,
    };
    let operation_slots = IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
        scope_kind: IdempotencyScopeKind::SagaRun,
        record_version: custody_config.record_version,
        compensable_stage_count: effective_stage_count,
    };
    let payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: now_unix_millis,
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition,
            })),
        },
    };
    let output = call_idempotency_store(
        store_deps,
        IdempotencyStoreCallParams {
            identifier: custody_config.store_identifier,
            plan_params: custody_config.store_plan_params.clone(),
        },
        payload,
    )
    .await
    .map_err(classify_idempotency_store_error)?;

    match output {
        IdempotencyStoreOutput::SagaRunCheckpointed(response) => Ok(*response),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(ClassifiedStoreFailure {
            disposition: OrchestratorFailureDisposition::AmbiguousInFlightFailure,
            observed_settlement: None,
            error: Box::new(SagaRunnerInternalError {
                kind: SagaInternalFailureKind::SagaProgressRecordBuild,
                phase: SagaExecutionPhase::Forward,
                stage_id: None,
                family: Some(OrchestratorFamilyIdentifier::IdempotencyStore),
            }),
            recovered_wrappers: Vec::new(),
        }),
    }
}
