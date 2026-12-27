//! Secret-free operator escalation alert construction, idempotent `call_operator_escalation` dispatch, and `SagaRuns` `AlertDispatched` checkpointing for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, FencingToken, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, ObservedSettlementFactKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretCustodyClass};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    FencedSagaEscalationParams, IdempotencyStoreInputForm, SagaOperatorAlertState,
    SagaRunProgressRecord, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{IdempotencyStoreRefusalDetail, RecoveredSingleUseSlotSummary};
use idempotency_store_port::port::{
    CheckpointSagaRunRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, LapsedSagaRunSummary, SagaCheckpointTransition,
};
use operator_escalation_port::call::{
    OperatorEscalationCallParams, OperatorEscalationCallPayload, call_operator_escalation,
};
use operator_escalation_port::declaration::{
    CompensationStepSummary, CustodiedMaterialSummary, DegradedDependencyKind,
    EscalatedCapabilityKind, EscalatedDurableJobState, EscalationDiagnosticContext,
    EscalationProtocolProfile, HostCompensationAlertView, HostUnresolvableLeaseAlertView,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParams, OperatorEscalationAlertView,
    OperatorEscalationIncidentKind, OperatorEscalationPlanParams, OperatorRecoveryAction,
    ProtocolCompensationAlertView, ProtocolUnresolvableLeaseAlertView,
};
use operator_escalation_port::port::{
    OperatorEscalationInput, OperatorEscalationInvocationEnvelope,
};

use super::interface::{
    COMPLETER_ESCALATION_CHILD_LABEL_PREFIX, CompleterDeps, CompleterEscalationFailureRecord,
    CompleterEscalationFailureStage, CompleterEscalationRecord, CompleterInternalError,
    CompleterInternalFailureKind, CompleterParams, CompleterPassTargetKind, CompleterRecordOutcome,
    CompleterUnresolvableCause, MAX_COMPLETER_COMPENSATION_STEPS, StageBatchEscalationDispatch,
};

pub(super) struct SagaAlertCheckpointContext {
    pub(super) summary: LapsedSagaRunSummary,
    pub(super) run_saga_ran: bool,
}

pub(super) struct EscalationDispatchRequest {
    pub(super) record_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) incident_kind: OperatorEscalationIncidentKind,
    pub(super) failed_capability: EscalatedCapabilityKind,
    pub(super) degraded_dependency: DegradedDependencyKind,
    pub(super) durable_job_state: EscalatedDurableJobState,
    pub(super) recovery_action: OperatorRecoveryAction,
    pub(super) observed_settlement_fact: Option<ObservedSettlementFactKind>,
    pub(super) custodied_material: CustodiedMaterialSummary,
    pub(super) compensation_steps: Vec<CompensationStepSummary>,
    pub(super) unresolvable_cause: CompleterUnresolvableCause,
    pub(super) saga_checkpoint: Option<SagaAlertCheckpointContext>,
}

pub(super) fn fingerprint_from_key(
    key: StageIdempotencyKey,
) -> Result<InputFingerprint, boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError>
{
    let digest = KeyedDigest {
        bytes: *key.stage_identity_digest(),
    };
    InputFingerprint::try_new(InputFingerprintConstructorParams { digest })
}

pub(super) fn project_custodied_material(
    slots: &[RecoveredSingleUseSlotSummary],
) -> CustodiedMaterialSummary {
    let mut custodied_single_use_form = None;
    for slot in slots {
        if let SingleUseCustodySlotForm::RawWrapper(form_descriptor) = slot.slot_form
            && form_descriptor.custody_class() != Some(SecretCustodyClass::MemoryOnly)
        {
            custodied_single_use_form = Some(form_descriptor);
            break;
        }
    }
    CustodiedMaterialSummary {
        custodied_secret_form: None,
        custodied_single_use_form,
        content_commitment: None,
    }
}

pub(super) fn build_alert_product(
    params: &CompleterParams,
    req: &EscalationDispatchRequest,
    now_unix_millis: u64,
) -> Result<OperatorEscalationAlertProduct, Box<dyn std::error::Error + Send + Sync + 'static>> {
    let escalated_at_unix_millis = now_unix_millis.max(req.record_key.issued_at_unix_millis());
    let diagnostic = EscalationDiagnosticContext {
        idempotency_key: req.record_key,
        fencing_token: req.fencing_token,
        input_fingerprint: req.input_fingerprint,
        escalated_at_unix_millis,
        attempt_count: params.escalation_config.attempt_count,
        observed_settlement_fact: req.observed_settlement_fact,
        failed_capability: req.failed_capability,
        degraded_dependency: req.degraded_dependency,
        compatibility_status: params.escalation_config.compatibility_status,
        durable_job_state: req.durable_job_state,
        recovery_action: req.recovery_action,
        custodied_material: req.custodied_material,
    };
    let form_descriptor = OperatorEscalationAlertFormDescriptor::resolve(
        req.incident_kind,
        params.escalation_config.protocol_profile,
    );
    let mut steps = req.compensation_steps.clone();
    steps.truncate(MAX_COMPLETER_COMPENSATION_STEPS);
    let view = match (req.incident_kind, params.escalation_config.protocol_profile) {
        (
            OperatorEscalationIncidentKind::UnresolvableLease,
            EscalationProtocolProfile::HostOnly,
        ) => OperatorEscalationAlertView::HostProcessUnresolvableLease(
            HostUnresolvableLeaseAlertView { diagnostic },
        ),
        (OperatorEscalationIncidentKind::UnresolvableLease, EscalationProtocolProfile::BaseEvm) => {
            let Some(anchor) = params.escalation_config.protocol_anchor.clone() else {
                return Err(Box::new(CompleterInternalError {
                    kind: CompleterInternalFailureKind::InvalidEscalationConfig,
                    target_kind: CompleterPassTargetKind::DirectStageReconcile,
                    family: None,
                    record_key: Some(req.record_key),
                }));
            };
            OperatorEscalationAlertView::EvmProtocolUnresolvableLease(
                ProtocolUnresolvableLeaseAlertView {
                    diagnostic,
                    protocol_anchor: anchor,
                },
            )
        }
        (OperatorEscalationIncidentKind::UnresolvableLease, EscalationProtocolProfile::ChainPq) => {
            let Some(anchor) = params.escalation_config.protocol_anchor.clone() else {
                return Err(Box::new(CompleterInternalError {
                    kind: CompleterInternalFailureKind::InvalidEscalationConfig,
                    target_kind: CompleterPassTargetKind::DirectStageReconcile,
                    family: None,
                    record_key: Some(req.record_key),
                }));
            };
            OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(
                ProtocolUnresolvableLeaseAlertView {
                    diagnostic,
                    protocol_anchor: anchor,
                },
            )
        }
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::HostOnly,
        ) => OperatorEscalationAlertView::HostProcessCompensationAlert(HostCompensationAlertView {
            diagnostic,
            compensation_steps: steps,
        }),
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::BaseEvm,
        ) => {
            let Some(anchor) = params.escalation_config.protocol_anchor.clone() else {
                return Err(Box::new(CompleterInternalError {
                    kind: CompleterInternalFailureKind::InvalidEscalationConfig,
                    target_kind: CompleterPassTargetKind::DirectStageReconcile,
                    family: None,
                    record_key: Some(req.record_key),
                }));
            };
            OperatorEscalationAlertView::EvmProtocolCompensationAlert(
                ProtocolCompensationAlertView {
                    diagnostic,
                    protocol_anchor: anchor,
                    compensation_steps: steps,
                },
            )
        }
        (
            OperatorEscalationIncidentKind::CompensationFailure,
            EscalationProtocolProfile::ChainPq,
        ) => {
            let Some(anchor) = params.escalation_config.protocol_anchor.clone() else {
                return Err(Box::new(CompleterInternalError {
                    kind: CompleterInternalFailureKind::InvalidEscalationConfig,
                    target_kind: CompleterPassTargetKind::DirectStageReconcile,
                    family: None,
                    record_key: Some(req.record_key),
                }));
            };
            OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(
                ProtocolCompensationAlertView {
                    diagnostic,
                    protocol_anchor: anchor,
                    compensation_steps: steps,
                },
            )
        }
    };
    OperatorEscalationAlertProduct::try_new(OperatorEscalationAlertProductConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(|err| {
        let boxed: Box<dyn std::error::Error + Send + Sync + 'static> = Box::new(err);
        boxed
    })
}

async fn checkpoint_saga_alert_dispatched(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    ctx: SagaAlertCheckpointContext,
    now_unix_millis: u64,
) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    let run_key = ctx.summary.progress_record.run_key();
    let stage_count =
        u16::try_from(ctx.summary.progress_record.compensable_stages().len()).unwrap_or(u16::MAX);
    let record_version = ctx.summary.progress_record.record_version();
    let store_call_params = IdempotencyStoreCallParams {
        identifier: params.store_identifier,
        plan_params: params.store_plan_params.clone(),
    };
    let reclaim_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: params.completer_run_key,
            call_started_at_unix_millis: now_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
            scope_kind: IdempotencyScopeKind::SagaRun,
            record_version,
            compensable_stage_count: stage_count,
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version,
                compensable_stage_count: stage_count,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::ReclaimLapsed { run_key },
            })),
        },
    };
    let (previous_record, active_token) = match call_idempotency_store(
        deps.idempotency_store,
        store_call_params.clone(),
        reclaim_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::SagaRunCheckpointed(resp)) => {
            (resp.progress_record, resp.active_fencing_token)
        }
        Ok(_) => {
            return Err(Box::new(CompleterInternalError {
                kind: CompleterInternalFailureKind::UnexpectedStoreOutput,
                target_kind: CompleterPassTargetKind::SagaRunsBatch,
                family: None,
                record_key: Some(run_key),
            }));
        }
        Err(store_err) => {
            let expected_advanced = ctx.summary.lapsed_fencing_token.advance().ok();
            let matching_active = match store_err.refusal_detail() {
                Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(conflict))
                    if ctx.run_saga_ran
                        && expected_advanced == Some(conflict.active_fencing_token()) =>
                {
                    Some(conflict.active_fencing_token())
                }
                _ => None,
            };
            match matching_active {
                Some(token) => (ctx.summary.progress_record, token),
                None => return Err(Box::new(store_err)),
            }
        }
    };

    let updated = SagaRunProgressRecord::from_fenced_escalation(FencedSagaEscalationParams {
        previous_record,
        fencing_token: active_token,
        alert_state: SagaOperatorAlertState::AlertDispatched,
    });
    let updated_stage_count = u16::try_from(updated.compensable_stages().len()).unwrap_or(u16::MAX);
    let updated_version = updated.record_version();
    let update_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: params.completer_run_key,
            call_started_at_unix_millis: now_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
            scope_kind: IdempotencyScopeKind::SagaRun,
            record_version: updated_version,
            compensable_stage_count: updated_stage_count,
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: updated_version,
                compensable_stage_count: updated_stage_count,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::FencedUpdate(Box::new(updated)),
            })),
        },
    };
    match call_idempotency_store(deps.idempotency_store, store_call_params, update_payload).await {
        Ok(IdempotencyStoreOutput::SagaRunCheckpointed(_)) => Ok(()),
        Ok(_) => Err(Box::new(CompleterInternalError {
            kind: CompleterInternalFailureKind::UnexpectedStoreOutput,
            target_kind: CompleterPassTargetKind::SagaRunsBatch,
            family: None,
            record_key: Some(run_key),
        })),
        Err(err) => Err(Box::new(err)),
    }
}

pub(super) async fn dispatch_escalation_raw(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    req: EscalationDispatchRequest,
    now_unix_millis: u64,
) -> Result<CompleterEscalationRecord, CompleterEscalationFailureRecord> {
    let label = format!(
        "{}.{}.{}",
        COMPLETER_ESCALATION_CHILD_LABEL_PREFIX,
        req.failed_capability.name(),
        req.fencing_token.sequence()
    );
    let issued_at_unix_millis = now_unix_millis.max(req.record_key.issued_at_unix_millis());
    let escalation_key = match req.record_key.derive_child(ChildIdempotencyKeyParams {
        child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
        child_identity_label: label.as_bytes(),
        issued_at_unix_millis,
    }) {
        Ok(key) => key,
        Err(err) => {
            return Err(CompleterEscalationFailureRecord {
                failure_stage: CompleterEscalationFailureStage::KeyDerivation,
                incident_kind: req.incident_kind,
                failed_capability: req.failed_capability,
                degraded_dependency: req.degraded_dependency,
                durable_job_state: req.durable_job_state,
                recovery_action: req.recovery_action,
                escalation_receipt: None,
                dispatch_error: Box::new(err),
                unresolvable_cause: req.unresolvable_cause,
            });
        }
    };

    let alert_product = match build_alert_product(params, &req, now_unix_millis) {
        Ok(product) => product,
        Err(err) => {
            return Err(CompleterEscalationFailureRecord {
                failure_stage: CompleterEscalationFailureStage::AlertConstruction,
                incident_kind: req.incident_kind,
                failed_capability: req.failed_capability,
                degraded_dependency: req.degraded_dependency,
                durable_job_state: req.durable_job_state,
                recovery_action: req.recovery_action,
                escalation_receipt: None,
                dispatch_error: err,
                unresolvable_cause: req.unresolvable_cause,
            });
        }
    };

    let esc_params = OperatorEscalationCallParams {
        identifier: params.escalation_config.identifier,
        plan_params: OperatorEscalationPlanParams {
            expected_incident_kind: req.incident_kind,
            expected_protocol_profile: params.escalation_config.protocol_profile,
        },
    };
    let esc_payload = OperatorEscalationCallPayload {
        idempotency_key: escalation_key,
        envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
            incident_alert: alert_product,
        }),
    };
    let escalation_receipt =
        match call_operator_escalation(deps.operator_escalation, esc_params, esc_payload).await {
            Ok(receipt) => receipt,
            Err(err) => {
                return Err(CompleterEscalationFailureRecord {
                    failure_stage: CompleterEscalationFailureStage::OperatorEscalationCall,
                    incident_kind: req.incident_kind,
                    failed_capability: req.failed_capability,
                    degraded_dependency: req.degraded_dependency,
                    durable_job_state: req.durable_job_state,
                    recovery_action: req.recovery_action,
                    escalation_receipt: None,
                    dispatch_error: Box::new(err),
                    unresolvable_cause: req.unresolvable_cause,
                });
            }
        };

    let saga_alert_checkpointed = if let Some(checkpoint_ctx) = req.saga_checkpoint {
        if let Err(err) =
            checkpoint_saga_alert_dispatched(deps, params, checkpoint_ctx, now_unix_millis).await
        {
            return Err(CompleterEscalationFailureRecord {
                failure_stage: CompleterEscalationFailureStage::SagaAlertCheckpoint,
                incident_kind: req.incident_kind,
                failed_capability: req.failed_capability,
                degraded_dependency: req.degraded_dependency,
                durable_job_state: req.durable_job_state,
                recovery_action: req.recovery_action,
                escalation_receipt: Some(escalation_receipt),
                dispatch_error: err,
                unresolvable_cause: req.unresolvable_cause,
            });
        }
        true
    } else {
        false
    };

    Ok(CompleterEscalationRecord {
        incident_kind: req.incident_kind,
        failed_capability: req.failed_capability,
        degraded_dependency: req.degraded_dependency,
        compatibility_status: params.escalation_config.compatibility_status,
        durable_job_state: req.durable_job_state,
        recovery_action: req.recovery_action,
        escalation_key,
        escalation_receipt,
        saga_alert_checkpointed,
        unresolvable_cause: req.unresolvable_cause,
    })
}

pub(super) async fn dispatch_escalation_outcome(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    req: EscalationDispatchRequest,
    now_unix_millis: u64,
) -> CompleterRecordOutcome {
    match dispatch_escalation_raw(deps, params, req, now_unix_millis).await {
        Ok(record) => CompleterRecordOutcome::EscalatedToOperator(Box::new(record)),
        Err(failure) => CompleterRecordOutcome::EscalationDispatchFailed(Box::new(failure)),
    }
}

pub(super) async fn dispatch_batch_escalation(
    deps: &CompleterDeps<'_>,
    params: &CompleterParams,
    req: EscalationDispatchRequest,
    now_unix_millis: u64,
) -> StageBatchEscalationDispatch {
    match dispatch_escalation_raw(deps, params, req, now_unix_millis).await {
        Ok(record) => StageBatchEscalationDispatch::Dispatched(Box::new(record)),
        Err(failure) => StageBatchEscalationDispatch::DispatchFailed(Box::new(failure)),
    }
}
