//! Preflight validation, `clock-port` sampling, `ListLapsedRecords` scanning, and `OrchestratorError` construction helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprint, InputFingerprintConstructorParams,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use clock_port::call::{CallClockDeps, CallClockParams, CallClockPayload, read_clock};
use clock_port::declaration::{
    ClockRequestForm, ClockRequestProduct, ClockRequestView, ClockStagePlanParams,
    ClockTimestampForm, ClockTimestampView, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{IdempotencyRecordTableKind, IdempotencyStoreInputForm};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, LapsedRecordEntry,
    LapsedRecordFilter, LapsedRecordsListedResponse, ListLapsedRecordsRequest,
};
use operator_escalation_port::declaration::{
    EscalationProtocolProfile, MAX_ESCALATION_ATTEMPT_COUNT, MIN_ESCALATION_ATTEMPT_COUNT,
};

use crate::error::{
    OrchestratorError, OrchestratorErrorConstructorParams, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, StageFailureContext, StageId, StageIdConstructorParams,
};
use crate::saga_runner::SagaClockConfig;

use super::escalation::fingerprint_from_key;
use super::interface::{
    CompleterDeps, CompleterInternalError, CompleterInternalFailureKind,
    CompleterIrreversibleFamilyIdentifier, CompleterParams, CompleterPassTargetKind,
    CompleterRecordEntry, CompleterRecordOutcome, MAX_COMPLETER_SCAN_BATCH_RECORDS,
    MIN_COMPLETER_SCAN_BATCH_RECORDS,
};

fn completer_stage_id() -> StageId {
    StageId::try_new(StageIdConstructorParams {
        raw: "completer".to_owned(),
    })
    .unwrap_or_else(|_| unreachable!("static literal completer is a valid StageId"))
}

pub(super) fn build_orchestrator_error(
    family: OrchestratorFamilyIdentifier,
    run_key: Option<StageIdempotencyKey>,
    stage_key: Option<StageIdempotencyKey>,
    disposition: OrchestratorFailureDisposition,
    observed_settlement: Option<ObservedSettlementOutcome>,
    source: Box<dyn std::error::Error + Send + Sync + 'static>,
) -> OrchestratorError {
    let params = OrchestratorErrorConstructorParams {
        trigger_stage: StageFailureContext {
            stage_id: completer_stage_id(),
            family,
            stage_idempotency_key: stage_key,
        },
        run_idempotency_key: run_key,
        disposition,
        observed_settlement,
        trigger_source: source,
        compensation_failures: Vec::new(),
        recovered_single_use_inputs: Vec::new(),
    };
    OrchestratorError::try_new(params).unwrap_or_else(|build_err| {
        OrchestratorError::try_new(OrchestratorErrorConstructorParams {
            trigger_stage: StageFailureContext {
                stage_id: completer_stage_id(),
                family: OrchestratorFamilyIdentifier::IdempotencyStore,
                stage_idempotency_key: None,
            },
            run_idempotency_key: None,
            disposition: OrchestratorFailureDisposition::PreEffectFailure,
            observed_settlement: None,
            trigger_source: Box::new(build_err),
            compensation_failures: Vec::new(),
            recovered_single_use_inputs: Vec::new(),
        })
        .unwrap_or_else(|_| unreachable!("PreEffectFailure OrchestratorError is always valid"))
    })
}

pub(super) fn internal_orchestrator_error(
    kind: CompleterInternalFailureKind,
    target_kind: CompleterPassTargetKind,
    run_key: Option<StageIdempotencyKey>,
    family: Option<CompleterIrreversibleFamilyIdentifier>,
    record_key: Option<StageIdempotencyKey>,
    disposition: OrchestratorFailureDisposition,
) -> OrchestratorError {
    let err = CompleterInternalError {
        kind,
        target_kind,
        family,
        record_key,
    };
    build_orchestrator_error(
        family
            .map(CompleterIrreversibleFamilyIdentifier::orchestrator_family)
            .unwrap_or(OrchestratorFamilyIdentifier::IdempotencyStore),
        run_key,
        record_key,
        disposition,
        None,
        Box::new(err),
    )
}

pub(super) fn read_wall_clock_millis(
    clock_deps: &CallClockDeps,
    clock_config: SagaClockConfig,
    run_key: StageIdempotencyKey,
    target_kind: CompleterPassTargetKind,
    disposition: OrchestratorFailureDisposition,
) -> Result<u64, OrchestratorError> {
    let req_product = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    })
    .map_err(|err| {
        build_orchestrator_error(
            OrchestratorFamilyIdentifier::Clock,
            Some(run_key),
            None,
            disposition,
            None,
            Box::new(err),
        )
    })?;
    let call_params = CallClockParams {
        identifier: clock_config.identifier,
        plan_params: ClockStagePlanParams {
            required_authority_scope: clock_config.wall_clock_scope,
            requested_form: ClockRequestForm::WallClockSample,
        },
    };
    let call_payload = CallClockPayload {
        idempotency_key: run_key,
        envelope: ClockInvocationEnvelope::Fresh(req_product),
    };
    let product = read_clock(clock_deps, call_params, call_payload).map_err(|clock_err| {
        build_orchestrator_error(
            OrchestratorFamilyIdentifier::Clock,
            Some(run_key),
            None,
            disposition,
            None,
            Box::new(clock_err),
        )
    })?;
    let decoded = product
        .decode_receipt(ClockTimestampForm::WallClock)
        .map_err(|_| {
            internal_orchestrator_error(
                CompleterInternalFailureKind::ClockTimestampDecode,
                target_kind,
                Some(run_key),
                None,
                None,
                disposition,
            )
        })?;
    match decoded {
        ClockTimestampView::WallClock { unix_millis } => Ok(unix_millis),
        ClockTimestampView::Monotonic { .. }
        | ClockTimestampView::FreshnessEvaluated { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => Err(internal_orchestrator_error(
            CompleterInternalFailureKind::ClockTimestampDecode,
            target_kind,
            Some(run_key),
            None,
            None,
            disposition,
        )),
    }
}

fn read_monotonic_millis(
    clock_deps: &CallClockDeps,
    clock_config: SagaClockConfig,
    run_key: StageIdempotencyKey,
    target_kind: CompleterPassTargetKind,
    disposition: OrchestratorFailureDisposition,
) -> Result<u64, OrchestratorError> {
    let req_product = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::MonotonicSample,
        view: ClockRequestView::MonotonicSample,
    })
    .map_err(|err| {
        build_orchestrator_error(
            OrchestratorFamilyIdentifier::Clock,
            Some(run_key),
            None,
            disposition,
            None,
            Box::new(err),
        )
    })?;
    let call_params = CallClockParams {
        identifier: clock_config.identifier,
        plan_params: ClockStagePlanParams {
            required_authority_scope: clock_config.monotonic_scope,
            requested_form: ClockRequestForm::MonotonicSample,
        },
    };
    let call_payload = CallClockPayload {
        idempotency_key: run_key,
        envelope: ClockInvocationEnvelope::Fresh(req_product),
    };
    let product = read_clock(clock_deps, call_params, call_payload).map_err(|clock_err| {
        build_orchestrator_error(
            OrchestratorFamilyIdentifier::Clock,
            Some(run_key),
            None,
            disposition,
            None,
            Box::new(clock_err),
        )
    })?;
    let decoded = product
        .decode_receipt(ClockTimestampForm::Monotonic)
        .map_err(|_| {
            internal_orchestrator_error(
                CompleterInternalFailureKind::ClockTimestampDecode,
                target_kind,
                Some(run_key),
                None,
                None,
                disposition,
            )
        })?;
    match decoded {
        ClockTimestampView::Monotonic { monotonic_millis } => Ok(monotonic_millis),
        ClockTimestampView::WallClock { .. }
        | ClockTimestampView::FreshnessEvaluated { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => Err(internal_orchestrator_error(
            CompleterInternalFailureKind::ClockTimestampDecode,
            target_kind,
            Some(run_key),
            None,
            None,
            disposition,
        )),
    }
}

pub(super) fn check_drain_deadline(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    target_kind: CompleterPassTargetKind,
    disposition: OrchestratorFailureDisposition,
) -> Result<bool, OrchestratorError> {
    let Some(deadline) = params.drain_deadline else {
        return Ok(false);
    };
    let now_mono = read_monotonic_millis(
        deps.clock,
        params.clock_config,
        params.completer_run_key,
        target_kind,
        disposition,
    )?;
    Ok(now_mono >= deadline.deadline_monotonic_millis)
}

fn map_store_scan_error(
    store_err: IdempotencyStoreError,
    run_key: StageIdempotencyKey,
) -> OrchestratorError {
    let observed_settlement = match store_err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::ReplayedFailure(replayed)) => {
            ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
                record_version: replayed.record().record_version(),
                fencing_token: replayed.record().fencing_token(),
                settled_at_unix_millis: replayed.record().settled_at_unix_millis(),
                observation: replayed.observed_settlement().clone(),
            })
            .ok()
        }
        _ => None,
    };
    let (final_disp, final_obs) = if let Some(obs) = observed_settlement {
        (OrchestratorFailureDisposition::ReplayedFailure, Some(obs))
    } else {
        let disp = match store_err.disposition() {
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
        };
        (disp, None)
    };
    build_orchestrator_error(
        OrchestratorFamilyIdentifier::IdempotencyStore,
        Some(run_key),
        None,
        final_disp,
        final_obs,
        Box::new(store_err),
    )
}

pub(super) async fn scan_lapsed_page(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    table_kind: IdempotencyRecordTableKind,
    target_kind: CompleterPassTargetKind,
    resume_after_key: Option<StageIdempotencyKey>,
    filter: Option<LapsedRecordFilter>,
    started_at_unix_millis: u64,
) -> Result<Box<LapsedRecordsListedResponse>, OrchestratorError> {
    let call_params = IdempotencyStoreCallParams {
        identifier: params.store_identifier,
        plan_params: params.store_plan_params.clone(),
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: params.completer_run_key,
            call_started_at_unix_millis: started_at_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind,
            max_records: params.scan_batch_limit,
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind,
                max_records: params.scan_batch_limit,
            },
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind,
                batch_limit: params.scan_batch_limit,
                resume_after_key,
                filter,
            })),
        },
    };
    let listed =
        match call_idempotency_store(deps.idempotency_store, call_params, call_payload).await {
            Ok(IdempotencyStoreOutput::LapsedRecordsListed(resp)) => resp,
            Ok(_) => {
                return Err(internal_orchestrator_error(
                    CompleterInternalFailureKind::UnexpectedStoreOutput,
                    target_kind,
                    Some(params.completer_run_key),
                    None,
                    None,
                    OrchestratorFailureDisposition::PreEffectFailure,
                ));
            }
            Err(store_err) => {
                return Err(map_store_scan_error(store_err, params.completer_run_key));
            }
        };
    if listed.table_kind != table_kind {
        return Err(internal_orchestrator_error(
            CompleterInternalFailureKind::StoreTableMismatch,
            target_kind,
            Some(params.completer_run_key),
            None,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
        ));
    }
    if listed.entries.len() > usize::from(params.scan_batch_limit) {
        return Err(internal_orchestrator_error(
            CompleterInternalFailureKind::StoreBatchLimitExceeded,
            target_kind,
            Some(params.completer_run_key),
            None,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
        ));
    }
    Ok(listed)
}

pub(super) fn validate_preflight(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    target_kind: CompleterPassTargetKind,
) -> Result<(), OrchestratorError> {
    if params.completer_run_key.scope_kind() != IdempotencyScopeKind::SagaRun {
        return Err(internal_orchestrator_error(
            CompleterInternalFailureKind::InvalidRunKeyScope,
            target_kind,
            None,
            None,
            Some(params.completer_run_key),
            OrchestratorFailureDisposition::PreEffectFailure,
        ));
    }
    if params.scan_batch_limit < MIN_COMPLETER_SCAN_BATCH_RECORDS
        || params.scan_batch_limit > MAX_COMPLETER_SCAN_BATCH_RECORDS
    {
        return Err(internal_orchestrator_error(
            CompleterInternalFailureKind::ScanBatchLimitOutOfBounds,
            target_kind,
            Some(params.completer_run_key),
            None,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
        ));
    }
    let cfg = &params.escalation_config;
    let anchor_valid = match cfg.protocol_profile {
        EscalationProtocolProfile::HostOnly => cfg.protocol_anchor.is_none(),
        EscalationProtocolProfile::BaseEvm | EscalationProtocolProfile::ChainPq => {
            cfg.protocol_anchor.is_some()
        }
    };
    if cfg.attempt_count < MIN_ESCALATION_ATTEMPT_COUNT
        || cfg.attempt_count > MAX_ESCALATION_ATTEMPT_COUNT
        || !anchor_valid
    {
        return Err(internal_orchestrator_error(
            CompleterInternalFailureKind::InvalidEscalationConfig,
            target_kind,
            Some(params.completer_run_key),
            None,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
        ));
    }
    if target_kind == CompleterPassTargetKind::SagaRunsBatch && deps.saga_runner.is_none() {
        return Err(internal_orchestrator_error(
            CompleterInternalFailureKind::MissingSagaRunnerDeps,
            target_kind,
            Some(params.completer_run_key),
            None,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
        ));
    }
    Ok(())
}

pub(super) fn fallback_input_fingerprint(key: StageIdempotencyKey) -> InputFingerprint {
    fingerprint_from_key(key).unwrap_or_else(|_| {
        InputFingerprint::try_new(InputFingerprintConstructorParams {
            digest: KeyedDigest {
                bytes: [0x5A_u8; 64],
            },
        })
        .unwrap_or_else(|_| {
            unreachable!("non-zero 64-byte KeyedDigest is a valid InputFingerprint")
        })
    })
}

pub(super) fn append_deferred_drain_entry(
    entries: &mut Vec<CompleterRecordEntry>,
    entry: LapsedRecordEntry,
    table_kind: IdempotencyRecordTableKind,
) {
    let (record_key, tok) = match entry {
        LapsedRecordEntry::SagaRun(summary) => (
            summary.progress_record.run_key(),
            summary.lapsed_fencing_token,
        ),
        LapsedRecordEntry::StageLease(summary) => (summary.stage_key, summary.lapsed_fencing_token),
    };
    entries.push(CompleterRecordEntry {
        record_key,
        table_kind,
        family: None,
        lapsed_fencing_token: Some(tok),
        outcome: CompleterRecordOutcome::DeferredDrainDeadline,
    });
}
