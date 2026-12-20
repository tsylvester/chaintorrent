//! Settled-replay handling, reclaimed-lease port dispatch, receipt conformance checks, and durable outcome settlement helpers for [`super::reconcile_operator_escalation`].

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumedInFlightStage,
    SettleStageOutcomeRequest, SettledStageReplay,
};

use crate::declaration::{
    EscalationCrashRepetition, EscalationRecordDisposition, OperatorEscalationAlertProduct,
    OperatorEscalationReceiptProduct, OperatorEscalationReceiptProductReceiptParams,
};
use crate::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};
use crate::port::{ReconcileIncidentParams, ReconcileIncidentPayload};

use super::descriptor_projection::expect_stage_outcome_settled;
use super::engine::ReconcileRunContext;
use super::interface::{
    CommittedEscalationReceiptRecord, EscalationRecordReconcileOutcome,
    NoEffectEscalationSettledRecord, OperatorEscalationAbsentSinkPolicy,
    OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcileProtocolError,
    PendingEscalationRetryRecord, ReconciledReceiptViolationKind, SettledEscalationReplayRecord,
};
use super::interface_outcomes::{
    DecodedReplayReceipt, InternalReconcileError, InternalRecordReconcileReturn,
};
use super::receipt_frame::{
    decode_and_normalize_settled_receipt_slot, encode_receipt_slot_v1_bytes,
};
use super::telemetry::{emit_lease_duration_setting_event, emit_repetition_policy_setting_event};

fn protocol_err(err: OperatorEscalationReconcileProtocolError) -> InternalReconcileError {
    Box::new(OperatorEscalationReconcileErrorReturn::Protocol(err))
}

pub(super) fn slot0_public_canonical_declaration() -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    })
}

pub(super) fn handle_settled_replay(
    ctx: &ReconcileRunContext<'_>,
    stage_key: StageIdempotencyKey,
    settled_replay: SettledStageReplay,
) -> InternalRecordReconcileReturn {
    match ObservedSettlementOutcomeRecord::classify(settled_replay.outcome_record) {
        ClassifiedOutcomeRecord::ObservedSettlement(observed_record) => {
            let envelope = observed_record.into_record().envelope().clone();
            let observed_outcome = match envelope.into_narrowing() {
                SettlementOutcomeNarrowing::ObservedSettlement(outcome) => outcome,
                SettlementOutcomeNarrowing::OutputProducts(_) => {
                    return Err(protocol_err(
                        OperatorEscalationReconcileProtocolError::SettledReplaySlotInvalid {
                            stage_key,
                            slot_count: 0,
                        },
                    ));
                }
            };
            let error = OperatorEscalationError::new(OperatorEscalationErrorParams {
                failure: OperatorEscalationTypedFailure::ReplayedFailure {
                    disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                    outcome: observed_outcome,
                    member_identifier: Some(ctx.params.escalation_identifier),
                },
                degraded_dependency: ctx.params.degraded_dependency,
                recovery_action: ctx.params.recovery_action,
                idempotency_key: Some(stage_key),
                escalated_capability: None,
            });
            Err(Box::new(
                OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(error)),
            ))
        }
        ClassifiedOutcomeRecord::OutputProducts(outcome_record) => {
            let slots = match outcome_record.envelope().payload() {
                SettlementOutcomePayload::OutputProducts { slots } => slots,
                SettlementOutcomePayload::ObservedSettlement(_) => {
                    return Err(protocol_err(
                        OperatorEscalationReconcileProtocolError::SettledReplaySlotInvalid {
                            stage_key,
                            slot_count: 0,
                        },
                    ));
                }
            };
            let Some(slot0) = slots.first() else {
                return Err(protocol_err(
                    OperatorEscalationReconcileProtocolError::SettledReplaySlotInvalid {
                        stage_key,
                        slot_count: 0,
                    },
                ));
            };
            if slots.len() != 1
                || slot0.slot_index() != 0_u16
                || slot0.custody_mode() != OutputSlotCustodyMode::PublicMultiUse
            {
                return Err(protocol_err(
                    OperatorEscalationReconcileProtocolError::SettledReplaySlotInvalid {
                        stage_key,
                        slot_count: slots.len(),
                    },
                ));
            }

            let DecodedReplayReceipt {
                acknowledgement_receipt,
                receipt_view,
            } = decode_and_normalize_settled_receipt_slot(
                stage_key,
                outcome_record.input_fingerprint(),
                ctx.accepted_forms.emitted_receipt_form,
                slot0.encoded_bytes(),
            )?;

            Ok(EscalationRecordReconcileOutcome::SettledReplay(
                SettledEscalationReplayRecord {
                    stage_key,
                    settled_fencing_token: outcome_record.fencing_token(),
                    settled_at_unix_millis: outcome_record.settled_at_unix_millis(),
                    retention_expires_at_unix_millis: settled_replay
                        .retention_expires_at_unix_millis,
                    acknowledgement_receipt,
                    receipt_view,
                },
            ))
        }
    }
}

pub(super) async fn handle_reclaimed_in_flight(
    ctx: &ReconcileRunContext<'_>,
    stage_key: StageIdempotencyKey,
    resumed_stage: ResumedInFlightStage,
    retry_alert: Option<OperatorEscalationAlertProduct>,
) -> InternalRecordReconcileReturn {
    emit_lease_duration_setting_event(
        ctx.params
            .store_plan_params
            .timing_policy()
            .lease_duration_millis(),
        1,
    );

    if !resumed_stage.in_flight_custody_slots.is_empty() {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody {
                stage_key,
                slot_count: resumed_stage.in_flight_custody_slots.len(),
            },
        ));
    }

    let had_retry_alert = retry_alert.is_some();
    if had_retry_alert {
        emit_repetition_policy_setting_event(
            ctx.params.repetition_policy,
            ctx.member.declaration.crash_repetition(),
        );
    }

    let expected_alert_fingerprint = resumed_stage.recorded_fingerprint.composite_fingerprint();
    let reconcile_output = ctx
        .member
        .port
        .reconcile_incident(
            ReconcileIncidentParams {
                plan_params: ctx.params.escalation_plan_params,
            },
            ReconcileIncidentPayload {
                idempotency_key: stage_key,
                fencing_token: resumed_stage.active_fencing_token,
                expected_alert_fingerprint,
                retry_alert,
            },
        )
        .await
        .map_err(|err| {
            Box::new(OperatorEscalationReconcileErrorReturn::OperatorEscalation(
                Box::new(err),
            ))
        })?;

    match reconcile_output.recorded_receipt {
        Some(receipt_product) => {
            commit_reconciled_receipt(
                ctx,
                stage_key,
                resumed_stage,
                had_retry_alert,
                receipt_product,
            )
            .await
        }
        None => handle_absent_sink_receipt(ctx, stage_key, resumed_stage, had_retry_alert).await,
    }
}

async fn commit_reconciled_receipt(
    ctx: &ReconcileRunContext<'_>,
    stage_key: StageIdempotencyKey,
    resumed_stage: ResumedInFlightStage,
    had_retry_alert: bool,
    receipt_product: OperatorEscalationReceiptProduct,
) -> InternalRecordReconcileReturn {
    if receipt_product.form_descriptor() != ctx.accepted_forms.emitted_receipt_form {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::FormDescriptorMismatch,
            },
        ));
    }
    let receipt_view = receipt_product
        .decode_receipt(OperatorEscalationReceiptProductReceiptParams {
            accepted_form: ctx.accepted_forms.emitted_receipt_form,
        })
        .map_err(|err| {
            protocol_err(OperatorEscalationReconcileProtocolError::SettledReceiptDecode(err))
        })?;

    let expected_fingerprint = resumed_stage.recorded_fingerprint.composite_fingerprint();
    if receipt_view.idempotency_key != stage_key {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::IdempotencyKeyMismatch,
            },
        ));
    }
    if receipt_view.alert_fingerprint != expected_fingerprint {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::AlertFingerprintMismatch,
            },
        ));
    }
    if !had_retry_alert
        && receipt_view.record_disposition == EscalationRecordDisposition::NewlyRecorded
    {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::UnexpectedNewRecordWithoutRetryAlert,
            },
        ));
    }
    if receipt_view.record_disposition == EscalationRecordDisposition::NewlyRecorded
        && receipt_view.fencing_token != resumed_stage.active_fencing_token
    {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key,
                reason: ReconciledReceiptViolationKind::FencingTokenMismatchOnNewRecord,
            },
        ));
    }

    let encoded_bytes =
        encode_receipt_slot_v1_bytes(ctx.accepted_forms.emitted_receipt_form, &receipt_view);
    let slot0 = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0_u16,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes,
    })
    .map_err(|err| {
        protocol_err(OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err))
    })?;
    let settled_at_unix_millis = resumed_stage
        .granted_at_unix_millis
        .max(receipt_view.recorded_at_unix_millis)
        .max(stage_key.issued_at_unix_millis());
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: resumed_stage.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot0] },
    })
    .map_err(|err| {
        protocol_err(OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err))
    })?;
    let slot0_decl = slot0_public_canonical_declaration();
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: expected_fingerprint,
            deduplication_identity: resumed_stage.recorded_deduplication,
            envelope,
            output_slot_declarations: vec![slot0_decl],
        })
        .map_err(|err| {
            protocol_err(OperatorEscalationReconcileProtocolError::StoreDeclaration(
                err,
            ))
        })?;
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot0_decl,
        });
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: None,
    };
    let settle_input_form = settle_slots.to_input_form();
    let settle_output = call_idempotency_store(
        ctx.store_deps,
        IdempotencyStoreCallParams {
            identifier: ctx.params.store_identifier,
            plan_params: ctx.params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: ctx.execution_context.run_key,
                call_started_at_unix_millis: ctx.execution_context.reconcile_started_at_unix_millis,
            },
            operation_slots: settle_slots,
            store_payload: IdempotencyStorePayload {
                input_form: settle_input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: resumed_stage.active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| {
        Box::new(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(err),
        ))
    })?;

    let settled_response = expect_stage_outcome_settled(settle_output)?;
    Ok(EscalationRecordReconcileOutcome::ReceiptCommitted(
        CommittedEscalationReceiptRecord {
            stage_key,
            active_fencing_token: resumed_stage.active_fencing_token,
            previous_lapsed_token: resumed_stage.previous_lapsed_token,
            settled_at_unix_millis: settled_response.settled_at_unix_millis,
            retention_expires_at_unix_millis: settled_response.retention_expires_at_unix_millis,
            acknowledgement_receipt: receipt_product,
            receipt_view,
        },
    ))
}

async fn handle_absent_sink_receipt(
    ctx: &ReconcileRunContext<'_>,
    stage_key: StageIdempotencyKey,
    resumed_stage: ResumedInFlightStage,
    had_retry_alert: bool,
) -> InternalRecordReconcileReturn {
    if had_retry_alert {
        return Err(protocol_err(
            OperatorEscalationReconcileProtocolError::MissingReceiptAfterRetry {
                identifier: ctx.params.escalation_identifier,
                stage_key,
                fencing_token: resumed_stage.active_fencing_token,
            },
        ));
    }

    match ctx.params.absent_sink_policy {
        OperatorEscalationAbsentSinkPolicy::AwaitRetry => Ok(
            EscalationRecordReconcileOutcome::RetryPending(PendingEscalationRetryRecord {
                stage_key,
                active_fencing_token: resumed_stage.active_fencing_token,
                previous_lapsed_token: resumed_stage.previous_lapsed_token,
                lease_expires_at_unix_millis: resumed_stage.lease_expires_at_unix_millis,
                expected_alert_fingerprint: resumed_stage
                    .recorded_fingerprint
                    .composite_fingerprint(),
                crash_repetition: ctx.member.declaration.crash_repetition(),
            }),
        ),
        OperatorEscalationAbsentSinkPolicy::SettleNoEffect => {
            match ctx.member.declaration.crash_repetition() {
                EscalationCrashRepetition::MayRepeatAfterCrash => Err(protocol_err(
                    OperatorEscalationReconcileProtocolError::CrashRepeatingNoEffectUnprovable {
                        identifier: ctx.params.escalation_identifier,
                        stage_key,
                        fencing_token: resumed_stage.active_fencing_token,
                    },
                )),
                EscalationCrashRepetition::KeyDeduplicated => {
                    let observed_ts = resumed_stage
                        .granted_at_unix_millis
                        .max(stage_key.issued_at_unix_millis());
                    let observed = ObservedServiceSettlement::try_new(
                        ObservedServiceSettlementConstructorParams {
                            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                            observed_at_unix_millis: observed_ts,
                            observed_fact_bytes: Vec::new(),
                        },
                    )
                    .map_err(|err| {
                        protocol_err(
                            OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err),
                        )
                    })?;
                    let envelope = SettlementOutcomeEnvelope::try_new(
                        SettlementOutcomeEnvelopeConstructorParams {
                            record_version: SettlementOutcomeRecordVersion::V1,
                            fencing_token: resumed_stage.active_fencing_token,
                            settled_at_unix_millis: observed_ts,
                            payload: SettlementOutcomePayload::ObservedSettlement(observed),
                        },
                    )
                    .map_err(|err| {
                        protocol_err(
                            OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(err),
                        )
                    })?;
                    let outcome_record = IdempotencyOutcomeRecord::try_new(
                        IdempotencyOutcomeRecordConstructorParams {
                            namespace: ctx.params.store_plan_params.namespace().clone(),
                            stage_key,
                            input_fingerprint: resumed_stage
                                .recorded_fingerprint
                                .composite_fingerprint(),
                            deduplication_identity: resumed_stage.recorded_deduplication,
                            envelope,
                            output_slot_declarations: Vec::new(),
                        },
                    )
                    .map_err(|err| {
                        protocol_err(OperatorEscalationReconcileProtocolError::StoreDeclaration(
                            err,
                        ))
                    })?;
                    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
                        ObservedSettlementOutcomeFormParams {
                            minimum_record_version: SettlementOutcomeRecordVersion::V1,
                            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                        },
                    );
                    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                        scope_kind: stage_key.scope_kind(),
                        record_version: SettlementOutcomeRecordVersion::V1,
                        outcome_form,
                        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                    };
                    let settle_input_form = settle_slots.to_input_form();
                    let settle_output = call_idempotency_store(
                        ctx.store_deps,
                        IdempotencyStoreCallParams {
                            identifier: ctx.params.store_identifier,
                            plan_params: ctx.params.store_plan_params.clone(),
                        },
                        IdempotencyStoreCallPayload {
                            execution_context: IdempotencyCallExecutionContext {
                                run_key: ctx.execution_context.run_key,
                                call_started_at_unix_millis: ctx
                                    .execution_context
                                    .reconcile_started_at_unix_millis,
                            },
                            operation_slots: settle_slots,
                            store_payload: IdempotencyStorePayload {
                                input_form: settle_input_form,
                                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                                    SettleStageOutcomeRequest {
                                        fencing_token: resumed_stage.active_fencing_token,
                                        outcome_record,
                                        single_use_output_custody: Vec::new(),
                                    },
                                )),
                            },
                        },
                    )
                    .await
                    .map_err(|err| {
                        Box::new(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
                            Box::new(err),
                        ))
                    })?;

                    let settled_response = expect_stage_outcome_settled(settle_output)?;
                    Ok(EscalationRecordReconcileOutcome::NoEffectSettled(
                        NoEffectEscalationSettledRecord {
                            stage_key,
                            active_fencing_token: resumed_stage.active_fencing_token,
                            previous_lapsed_token: resumed_stage.previous_lapsed_token,
                            observed_fact: ObservedSettlementFactKind::NoEffectObserved,
                            settled_at_unix_millis: settled_response.settled_at_unix_millis,
                            retention_expires_at_unix_millis: settled_response
                                .retention_expires_at_unix_millis,
                        },
                    ))
                }
            }
        }
    }
}
