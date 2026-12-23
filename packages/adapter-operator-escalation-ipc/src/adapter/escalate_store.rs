//! Durable `idempotency-store-port/call` lease acquisition, resumption, and data-only outcome settlement helpers for [`super::escalate`] (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    SingleSlotInputFingerprintParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, ResumedInFlightStage,
    SettleStageOutcomeRequest, SettledStageReplay, StageLeaseAcquisitionDecision, StageLeaseGrant,
    StageResumeDecision,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    OperatorEscalationIdentifier, OperatorEscalationReceiptFormDescriptor,
    OperatorEscalationReceiptView, OperatorRecoveryAction,
};
use operator_escalation_port::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};

use crate::declaration::ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX;
use crate::error::{IpcEscalationCallPhase, IpcOperatorEscalationErrorCause};

use super::interface::{
    InternalEscalationReturn, InternalUnitEscalationReturn, IpcOperatorEscalationAdapter,
};
use super::receipt_slot::encode_receipt_slot_v1_bytes;
use super::telemetry::{ClockSampleContext, sample_wall_clock_millis, wrap_adapter_error};

#[derive(Clone, Copy)]
pub(super) struct StoreDiagnosticContext {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) escalated_capability: Option<EscalatedCapabilityKind>,
    pub(super) durable_job_state: Option<EscalatedDurableJobState>,
}

pub(super) enum AcquireOutcome {
    LeaseGranted(Box<StageLeaseGrant>),
    SettledReplay(Box<SettledStageReplay>),
}

pub(super) enum ResumeOutcome {
    SettledReplay(Box<SettledStageReplay>),
    ReclaimedInFlight(Box<ResumedInFlightStage>),
    LiveLeaseConflict {
        active_fencing_token: FencingToken,
        conflict_error: Box<OperatorEscalationError>,
    },
}

pub(super) fn map_pre_dispatch_store_error(
    store_error: IdempotencyStoreError,
    ctx: &StoreDiagnosticContext,
) -> Box<OperatorEscalationError> {
    if let Some(detail) = store_error.refusal_detail() {
        match detail {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return Box::new(OperatorEscalationError::new(
                    OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::LiveLeaseConflict {
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::DurableStore,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: Some(ctx.idempotency_key),
                        escalated_capability: ctx.escalated_capability,
                    },
                ));
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return Box::new(OperatorEscalationError::new(
                    OperatorEscalationErrorParams {
                        failure: OperatorEscalationTypedFailure::KeyPayloadMismatch {
                            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                        },
                        degraded_dependency: DegradedDependencyKind::DurableStore,
                        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                        idempotency_key: Some(ctx.idempotency_key),
                        escalated_capability: ctx.escalated_capability,
                    },
                ));
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record) => {
                let envelope = observed_record.record().envelope().clone();
                if let SettlementOutcomeNarrowing::ObservedSettlement(outcome) =
                    envelope.into_narrowing()
                {
                    return Box::new(OperatorEscalationError::new(
                        OperatorEscalationErrorParams {
                            failure: OperatorEscalationTypedFailure::ReplayedFailure {
                                disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                                outcome,
                                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
                            },
                            degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
                            recovery_action: OperatorRecoveryAction::RunGuidedRepair,
                            idempotency_key: Some(ctx.idempotency_key),
                            escalated_capability: ctx.escalated_capability,
                        },
                    ));
                }
            }
            IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {}
        }
    }
    wrap_adapter_error(
        IpcOperatorEscalationErrorCause::IdempotencyStore {
            phase: IpcEscalationCallPhase::PreDispatch,
            source: Box::new(store_error),
        },
        ctx.idempotency_key,
        ctx.escalated_capability,
        ctx.durable_job_state,
    )
}

pub(super) struct AcquireLeaseParams {
    pub(super) store_stage_key: StageIdempotencyKey,
    pub(super) alert_digest: KeyedDigest,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) started_wall_unix_millis: u64,
    pub(super) diag: StoreDiagnosticContext,
}

pub(super) async fn acquire_stage_lease(
    adapter: &IpcOperatorEscalationAdapter,
    params: AcquireLeaseParams,
) -> InternalEscalationReturn<AcquireOutcome> {
    let selection = adapter.declaration.idempotency_store_selection();
    let slot_form = selection.input_fingerprint_slot_form();
    let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form,
        slot_digest: params.alert_digest,
    })
    .map_err(|_| {
        wrap_adapter_error(
            IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::PreDispatch,
                source: Box::new(
                    operator_escalation_port::declaration::OperatorEscalationDeclarationError::EmptyProductEncoding,
                ),
            },
            params.diag.idempotency_key,
            params.diag.escalated_capability,
            params.diag.durable_job_state,
        )
    })?;
    let fingerprint_record =
        InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
            composite_fingerprint: params.alert_fingerprint,
            slot,
        });
    let expected_outcome_form = selection.outcome_record_form().clone();
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: params.store_stage_key.scope_kind(),
        fingerprint_slots: vec![slot_form],
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: selection.identifier(),
            plan_params: selection.plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: params.diag.idempotency_key,
                call_started_at_unix_millis: params.started_wall_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: params.store_stage_key,
                        input_fingerprint: fingerprint_record,
                        single_use_custody_inputs: Vec::new(),
                        deduplication_identity: None,
                        expected_outcome_form,
                    },
                )),
            },
        },
    )
    .await
    .map_err(|store_err| map_pre_dispatch_store_error(store_err, &params.diag))?;

    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                Ok(AcquireOutcome::LeaseGranted(grant))
            }
            StageLeaseAcquisitionDecision::SettledReplay(settled) => {
                Ok(AcquireOutcome::SettledReplay(settled))
            }
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(wrap_adapter_error(
            IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                fault_kind: crate::error::IpcSettledOutcomeFaultKind::MissingReceiptSlot,
            },
            params.diag.idempotency_key,
            params.diag.escalated_capability,
            params.diag.durable_job_state,
        )),
    }
}

pub(super) async fn resume_stage_by_key(
    adapter: &IpcOperatorEscalationAdapter,
    store_stage_key: StageIdempotencyKey,
    started_wall_unix_millis: u64,
    diag: &StoreDiagnosticContext,
) -> InternalEscalationReturn<ResumeOutcome> {
    let selection = adapter.declaration.idempotency_store_selection();
    let expected_outcome_form = selection.outcome_record_form().clone();
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: store_stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let input_form = operation_slots.to_input_form();
    let res = call_idempotency_store(
        &adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: selection.identifier(),
            plan_params: selection.plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: diag.idempotency_key,
                call_started_at_unix_millis: started_wall_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: store_stage_key,
                    expected_fingerprint: None,
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    )
    .await;

    match res {
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => match resp.decision {
            StageResumeDecision::SettledReplay(settled) => {
                Ok(ResumeOutcome::SettledReplay(settled))
            }
            StageResumeDecision::ReclaimedInFlight(resumed) => {
                Ok(ResumeOutcome::ReclaimedInFlight(resumed))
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
        ) => Err(wrap_adapter_error(
            IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                fault_kind: crate::error::IpcSettledOutcomeFaultKind::MissingReceiptSlot,
            },
            diag.idempotency_key,
            diag.escalated_capability,
            diag.durable_job_state,
        )),
        Err(store_err) => {
            if let Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(live_ctx)) =
                store_err.refusal_detail()
            {
                let active_fencing_token = live_ctx.active_fencing_token();
                let conflict_error = map_pre_dispatch_store_error(store_err, diag);
                return Ok(ResumeOutcome::LiveLeaseConflict {
                    active_fencing_token,
                    conflict_error,
                });
            }
            Err(map_pre_dispatch_store_error(store_err, diag))
        }
    }
}

fn wrap_settlement_primitive_error(
    err: boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError,
    diag: &StoreDiagnosticContext,
) -> Box<OperatorEscalationError> {
    wrap_adapter_error(
        IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::OutcomeSettlement,
            source: Box::new(
                operator_escalation_port::declaration::OperatorEscalationDeclarationError::IdempotencyPrimitive(err),
            ),
        },
        diag.idempotency_key,
        diag.escalated_capability,
        diag.durable_job_state,
    )
}

struct CommitOutcomeRecordParams {
    store_stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    alert_fingerprint: InputFingerprint,
    settle_wall_millis: u64,
    envelope: SettlementOutcomeEnvelope,
    output_slot_declarations: Vec<OutcomeOutputSlotDeclaration>,
    outcome_form: IdempotencyOutcomeRecordForm,
    observed_fact_kind: Option<ObservedSettlementFactKind>,
    diag: StoreDiagnosticContext,
}

async fn commit_settled_outcome_record(
    adapter: &IpcOperatorEscalationAdapter,
    params: CommitOutcomeRecordParams,
) -> InternalUnitEscalationReturn {
    let selection = adapter.declaration.idempotency_store_selection();
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: selection.plan_params().namespace().clone(),
            stage_key: params.store_stage_key,
            input_fingerprint: params.alert_fingerprint,
            deduplication_identity: None,
            envelope: params.envelope,
            output_slot_declarations: params.output_slot_declarations,
        })
        .map_err(|_| {
            wrap_adapter_error(
                IpcOperatorEscalationErrorCause::SettledOutcomeCorrupt {
                    fault_kind: crate::error::IpcSettledOutcomeFaultKind::MissingReceiptSlot,
                },
                params.diag.idempotency_key,
                params.diag.escalated_capability,
                params.diag.durable_job_state,
            )
        })?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: params.store_stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: params.outcome_form,
        observed_fact_kind: params.observed_fact_kind,
    };
    let input_form = operation_slots.to_input_form();
    let _ = call_idempotency_store(
        &adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: selection.identifier(),
            plan_params: selection.plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: params.diag.idempotency_key,
                call_started_at_unix_millis: params.settle_wall_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: params.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|store_err| {
        wrap_adapter_error(
            IpcOperatorEscalationErrorCause::IdempotencyStore {
                phase: IpcEscalationCallPhase::OutcomeSettlement,
                source: Box::new(store_err),
            },
            params.diag.idempotency_key,
            params.diag.escalated_capability,
            params.diag.durable_job_state,
        )
    })?;
    Ok(())
}

pub(super) struct SettleReceiptOutcomeParams<'a> {
    pub(super) store_stage_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) receipt_form: OperatorEscalationReceiptFormDescriptor,
    pub(super) receipt_view: &'a OperatorEscalationReceiptView,
    pub(super) diag: StoreDiagnosticContext,
}

pub(super) async fn settle_receipt_outcome(
    adapter: &IpcOperatorEscalationAdapter,
    params: SettleReceiptOutcomeParams<'_>,
) -> InternalUnitEscalationReturn {
    let settle_wall_millis = sample_wall_clock_millis(
        &adapter.clock,
        &ClockSampleContext {
            idempotency_key: params.diag.idempotency_key,
            phase: IpcEscalationCallPhase::OutcomeSettlement,
            escalated_capability: params.diag.escalated_capability,
            durable_job_state: params.diag.durable_job_state,
        },
    )
    .await?;

    let encoded_bytes = encode_receipt_slot_v1_bytes(params.receipt_form, params.receipt_view);
    let slot0 = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes,
    })
    .map_err(|err| wrap_settlement_primitive_error(err, &params.diag))?;

    let settled_at_unix_millis =
        settle_wall_millis.max(params.store_stage_key.issued_at_unix_millis());
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: params.fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot0] },
    })
    .map_err(|err| wrap_settlement_primitive_error(err, &params.diag))?;

    let selection = adapter.declaration.idempotency_store_selection();
    let slot0_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    commit_settled_outcome_record(
        adapter,
        CommitOutcomeRecordParams {
            store_stage_key: params.store_stage_key,
            fencing_token: params.fencing_token,
            alert_fingerprint: params.alert_fingerprint,
            settle_wall_millis,
            envelope,
            output_slot_declarations: vec![slot0_decl],
            outcome_form: selection.outcome_record_form().clone(),
            observed_fact_kind: None,
            diag: params.diag,
        },
    )
    .await
}

pub(super) struct SettleObservedRejectionParams {
    pub(super) store_stage_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
    pub(super) diag: StoreDiagnosticContext,
}

pub(super) async fn settle_observed_rejection(
    adapter: &IpcOperatorEscalationAdapter,
    params: SettleObservedRejectionParams,
) -> InternalUnitEscalationReturn {
    let settle_wall_millis = sample_wall_clock_millis(
        &adapter.clock,
        &ClockSampleContext {
            idempotency_key: params.diag.idempotency_key,
            phase: IpcEscalationCallPhase::OutcomeSettlement,
            escalated_capability: params.diag.escalated_capability,
            durable_job_state: params.diag.durable_job_state,
        },
    )
    .await?;

    let observed_ts = settle_wall_millis
        .max(params.observed_at_unix_millis)
        .max(params.store_stage_key.issued_at_unix_millis());
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: params.fact_kind,
        observed_at_unix_millis: observed_ts,
        observed_fact_bytes: Vec::new(),
    })
    .map_err(|err| wrap_settlement_primitive_error(err, &params.diag))?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: params.fencing_token,
        settled_at_unix_millis: observed_ts,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .map_err(|err| wrap_settlement_primitive_error(err, &params.diag))?;

    let observed_outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(params.fact_kind),
        },
    );
    commit_settled_outcome_record(
        adapter,
        CommitOutcomeRecordParams {
            store_stage_key: params.store_stage_key,
            fencing_token: params.fencing_token,
            alert_fingerprint: params.alert_fingerprint,
            settle_wall_millis,
            envelope,
            output_slot_declarations: Vec::new(),
            outcome_form: observed_outcome_form,
            observed_fact_kind: Some(params.fact_kind),
            diag: params.diag,
        },
    )
    .await
}
