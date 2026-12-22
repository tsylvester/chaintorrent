//! End-to-end lapsed-lease reconciliation orchestration coordinating `idempotency-store-port/call`, `submission-port/acceptance`, and `ISubmissionPort::invoke` for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind,
};
use idempotency_store_port::call::call_idempotency_store;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreRefusalDetail;
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStage, StageResumeDecision,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use crate::declaration::SubmissionOperationKind;
use crate::port::{
    SubmissionAbsentStatus, SubmissionFreshInput, SubmissionInvocationEnvelope,
    SubmissionKeyedRequest, SubmissionObservedRefusal, SubmissionOutput, SubmissionPendingStatus,
    SubmissionPortParams, SubmissionPortPayload,
};

use super::interface::{
    SubmissionReconcileAbsencePolicy, SubmissionReconcileDeps, SubmissionReconcileError,
    SubmissionReconcileOutcome, SubmissionReconcileParams, SubmissionReconcilePayload,
    SubmissionReconcilePending, SubmissionReconcileReturn,
};
use super::settlement::{
    SettleObservedContext, SettleReceiptContext, build_resume_store_payload,
    handle_replayed_observed_refusal, handle_settled_receipt_replay,
    settle_observed_refusal_outcome, settle_receipt_outcome, store_output_operation_kind,
};
use super::telemetry::{
    emit_err_outcome_event, emit_lease_reclaimed_setting_event, emit_ok_outcome_event,
    emit_pending_deadline_setting_event, error_duration_millis, outcome_duration_millis,
};
use super::validation::{validate_pre_dispatch, validate_reclaimed_dedup_and_custody};

fn validate_pending_status(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
    reclaimed: &ResumedInFlightStage,
    pending_status: SubmissionPendingStatus,
) -> Result<SubmissionReconcileOutcome, SubmissionReconcileError> {
    if pending_status.identifier != params.identifier {
        return Err(SubmissionReconcileError::PortResponseIdentityMismatch {
            expected_identifier: params.identifier,
            actual_identifier: pending_status.identifier,
        });
    }
    if pending_status.deduplication_key != payload.deduplication_key {
        return Err(SubmissionReconcileError::PortResponseDeduplicationMismatch);
    }
    emit_pending_deadline_setting_event(
        params.submission_plan_params.deadline_millis(),
        pending_status.observed_at_unix_millis.get(),
    );
    Ok(SubmissionReconcileOutcome::StillPendingOnChain(Box::new(
        SubmissionReconcilePending {
            stage_key: payload.stage_key,
            active_fencing_token: reclaimed.active_fencing_token,
            previous_lapsed_token: reclaimed.previous_lapsed_token,
            lease_expires_at_unix_millis: reclaimed.lease_expires_at_unix_millis,
            pending_status,
        },
    )))
}

fn validate_observed_refusal(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
    refusal: SubmissionObservedRefusal,
) -> Result<ObservedServiceSettlement, SubmissionReconcileError> {
    if refusal.identifier != params.identifier {
        return Err(SubmissionReconcileError::PortResponseIdentityMismatch {
            expected_identifier: params.identifier,
            actual_identifier: refusal.identifier,
        });
    }
    if refusal.deduplication_key != payload.deduplication_key {
        return Err(SubmissionReconcileError::PortResponseDeduplicationMismatch);
    }
    let issued_at = payload.stage_key.issued_at_unix_millis();
    let observed_at = refusal.observation.observed_at_unix_millis();
    if observed_at < issued_at {
        return Err(SubmissionReconcileError::PortTimestampPrecedesKeyIssue {
            issued_at_unix_millis: issued_at,
            observed_at_unix_millis: observed_at,
        });
    }
    Ok(refusal.observation)
}

fn validate_absent_status(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
    absent: &SubmissionAbsentStatus,
) -> Result<u64, SubmissionReconcileError> {
    if absent.identifier != params.identifier {
        return Err(SubmissionReconcileError::PortResponseIdentityMismatch {
            expected_identifier: params.identifier,
            actual_identifier: absent.identifier,
        });
    }
    if absent.deduplication_key != payload.deduplication_key {
        return Err(SubmissionReconcileError::PortResponseDeduplicationMismatch);
    }
    let issued_at = payload.stage_key.issued_at_unix_millis();
    let observed_at = absent.observed_at_unix_millis.get();
    if observed_at < issued_at {
        return Err(SubmissionReconcileError::PortTimestampPrecedesKeyIssue {
            issued_at_unix_millis: issued_at,
            observed_at_unix_millis: observed_at,
        });
    }
    Ok(observed_at)
}

fn build_rerun_envelope(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
    reconstructed_signed_intent: Option<SignedIntentProduct>,
) -> Result<SubmissionInvocationEnvelope, SubmissionReconcileError> {
    match params.submission_plan_params.operation_kind() {
        SubmissionOperationKind::SubmitIntent => {
            let Some(signed_intent) = reconstructed_signed_intent else {
                return Err(SubmissionReconcileError::CustodySlotContractInvalid {
                    expected_slot_count: 1,
                    actual_slot_count: 0,
                });
            };
            Ok(SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
                signed_intent,
                tls_profile: payload.tls_profile.clone(),
                sponsorship_envelope: payload.sponsorship_envelope.clone(),
                quota_allowance: payload.quota_allowance.clone(),
            }))
        }
        SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => Ok(
            SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                deduplication_key: payload.deduplication_key.clone(),
                tls_profile: payload.tls_profile.clone(),
            }),
        ),
        SubmissionOperationKind::QueryReceipt => Err(
            SubmissionReconcileError::NonIrreversibleOperationDisallowed {
                operation_kind: SubmissionOperationKind::QueryReceipt,
            },
        ),
    }
}

async fn run_reconcile_inner(
    deps: &SubmissionReconcileDeps,
    params: SubmissionReconcileParams,
    payload: SubmissionReconcilePayload,
    last_observed_unix_millis: &mut Option<u64>,
) -> SubmissionReconcileReturn {
    let validated = validate_pre_dispatch(deps, &params, &payload)?;
    let resume_payload = build_resume_store_payload(&params, &payload);
    let resume_output = match call_idempotency_store(
        &deps.idempotency_store_deps,
        params.store_call_params.clone(),
        resume_payload,
    )
    .await
    {
        Ok(output) => output,
        Err(store_err) => {
            if let Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record)) =
                store_err.refusal_detail()
            {
                return handle_replayed_observed_refusal(&params, &payload, observed_record);
            }
            return Err(SubmissionReconcileError::IdempotencyStore(Box::new(
                store_err,
            )));
        }
    };

    let resume_response = match resume_output {
        IdempotencyStoreOutput::StageResumedOrReplay(response) => *response,
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            return Err(SubmissionReconcileError::StoreOutputOperationMismatch {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation_kind(&other),
            });
        }
    };

    let mut reclaimed = match resume_response.decision {
        StageResumeDecision::SettledReplay(replay) => {
            return handle_settled_receipt_replay(
                &params,
                &payload,
                &validated.accepted_submission_forms,
                *replay,
            );
        }
        StageResumeDecision::ReclaimedInFlight(reclaimed) => *reclaimed,
    };

    *last_observed_unix_millis = Some(reclaimed.granted_at_unix_millis);
    emit_lease_reclaimed_setting_event(
        params
            .store_call_params
            .plan_params
            .timing_policy()
            .lease_duration_millis(),
        reclaimed.lease_expires_at_unix_millis,
    );

    let custody_slots = std::mem::take(&mut reclaimed.in_flight_custody_slots);
    let reconstructed_signed_intent = validate_reclaimed_dedup_and_custody(
        &params.submission_plan_params,
        &payload.deduplication_key,
        reclaimed.recorded_deduplication.as_ref(),
        custody_slots,
    )?
    .signed_intent;

    let query_output = validated
        .member
        .port
        .invoke(
            SubmissionPortParams {
                plan_params: validated.query_plan_params,
            },
            SubmissionPortPayload {
                idempotency_key: payload.stage_key,
                fencing_token: None,
                input_fingerprint: None,
                envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                    deduplication_key: payload.deduplication_key.clone(),
                    tls_profile: payload.tls_profile.clone(),
                }),
            },
        )
        .await
        .map_err(|err| SubmissionReconcileError::Submission(Box::new(err)))?;

    match query_output {
        SubmissionOutput::Receipt(receipt) => {
            settle_receipt_outcome(
                SettleReceiptContext {
                    deps,
                    params: &params,
                    payload: &payload,
                    accepted_submission_forms: &validated.accepted_submission_forms,
                    reclaimed: &reclaimed,
                    from_rerun: false,
                },
                receipt,
            )
            .await
        }
        SubmissionOutput::Pending(pending_status) => {
            *last_observed_unix_millis = Some(pending_status.observed_at_unix_millis.get());
            validate_pending_status(&params, &payload, &reclaimed, pending_status)
        }
        SubmissionOutput::ObservedRefusal(observed_refusal) => {
            *last_observed_unix_millis =
                Some(observed_refusal.observation.observed_at_unix_millis());
            let observation = validate_observed_refusal(&params, &payload, observed_refusal)?;
            settle_observed_refusal_outcome(
                SettleObservedContext {
                    deps,
                    params: &params,
                    payload: &payload,
                    reclaimed: &reclaimed,
                },
                observation,
            )
            .await
        }
        SubmissionOutput::Absent(absent_status) => {
            let observed_at = validate_absent_status(&params, &payload, &absent_status)?;
            *last_observed_unix_millis = Some(observed_at);
            match params.absence_policy {
                SubmissionReconcileAbsencePolicy::SettleNoEffectObserved => {
                    let canonical_fact_bytes = payload
                        .deduplication_key
                        .encode_canonical()
                        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
                    let observation = ObservedServiceSettlement::try_new(
                        ObservedServiceSettlementConstructorParams {
                            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                            observed_at_unix_millis: observed_at,
                            observed_fact_bytes: canonical_fact_bytes,
                        },
                    )
                    .map_err(SubmissionReconcileError::IdempotencyPrimitive)?;
                    settle_observed_refusal_outcome(
                        SettleObservedContext {
                            deps,
                            params: &params,
                            payload: &payload,
                            reclaimed: &reclaimed,
                        },
                        observation,
                    )
                    .await
                }
                SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey => {
                    let rerun_envelope =
                        build_rerun_envelope(&params, &payload, reconstructed_signed_intent)?;
                    let rerun_output = validated
                        .member
                        .port
                        .invoke(
                            SubmissionPortParams {
                                plan_params: params.submission_plan_params.clone(),
                            },
                            SubmissionPortPayload {
                                idempotency_key: payload.stage_key,
                                fencing_token: Some(reclaimed.active_fencing_token),
                                input_fingerprint: Some(
                                    reclaimed.recorded_fingerprint.composite_fingerprint(),
                                ),
                                envelope: rerun_envelope,
                            },
                        )
                        .await
                        .map_err(|err| {
                            let split = err.into_recovery_split();
                            SubmissionReconcileError::Submission(Box::new(
                                split.error_without_input,
                            ))
                        })?;
                    match rerun_output {
                        SubmissionOutput::Receipt(receipt) => {
                            settle_receipt_outcome(
                                SettleReceiptContext {
                                    deps,
                                    params: &params,
                                    payload: &payload,
                                    accepted_submission_forms: &validated.accepted_submission_forms,
                                    reclaimed: &reclaimed,
                                    from_rerun: true,
                                },
                                receipt,
                            )
                            .await
                        }
                        SubmissionOutput::Pending(pending_status) => {
                            *last_observed_unix_millis =
                                Some(pending_status.observed_at_unix_millis.get());
                            validate_pending_status(&params, &payload, &reclaimed, pending_status)
                        }
                        SubmissionOutput::ObservedRefusal(observed_refusal) => {
                            *last_observed_unix_millis =
                                Some(observed_refusal.observation.observed_at_unix_millis());
                            let observation =
                                validate_observed_refusal(&params, &payload, observed_refusal)?;
                            settle_observed_refusal_outcome(
                                SettleObservedContext {
                                    deps,
                                    params: &params,
                                    payload: &payload,
                                    reclaimed: &reclaimed,
                                },
                                observation,
                            )
                            .await
                        }
                        SubmissionOutput::Absent(_) => {
                            Err(SubmissionReconcileError::RerunReturnedAbsent)
                        }
                    }
                }
            }
        }
    }
}

pub(super) async fn execute_reconcile_submission_lapsed_lease(
    deps: &SubmissionReconcileDeps,
    params: SubmissionReconcileParams,
    payload: SubmissionReconcilePayload,
) -> SubmissionReconcileReturn {
    let call_started_at_unix_millis = payload.execution_context.call_started_at_unix_millis;
    let mut last_observed_unix_millis = None;
    let result = run_reconcile_inner(deps, params, payload, &mut last_observed_unix_millis).await;
    match &result {
        Ok(outcome) => {
            let duration = outcome_duration_millis(outcome, call_started_at_unix_millis);
            emit_ok_outcome_event(outcome, duration);
        }
        Err(error) => {
            let duration = error_duration_millis(
                error,
                last_observed_unix_millis,
                call_started_at_unix_millis,
            );
            emit_err_outcome_event(error, duration);
        }
    }
    result
}
