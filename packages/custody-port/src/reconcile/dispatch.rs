//! Async lapsed-lease reconciliation state machine over [`idempotency_store_port::call`] and [`crate::port::ICustodyPort`] for [`super::reconcile_custody`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, ObservedSettlementOutcomeFormParams,
    ServiceDeduplicationIdentity,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest,
    SettleStageOutcomeRequest, StageOutcomeSettledResponse, StageResumeDecision,
};

use crate::declaration::CustodyStagePlanParams;
use crate::error::{CustodyDisposition, CustodyError, CustodyRefusalDetail};
use crate::port::{CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload};

use super::conformance::{
    build_public_settled_output_slots, verify_output_conformance_and_expectations,
};
use super::dispatch_validation::{
    ValidatedPreDispatch, expect_stage_outcome_settled, expect_stage_resumed_or_replay,
    validate_pre_dispatch,
};
use super::interface::{
    CustodyDefinitiveRefusalError, CustodyReconcileDeps, CustodyReconcileError,
    CustodyReconcileFuture, CustodyReconcileParams, CustodyReconcilePayload,
    CustodyReconcileReturn, CustodyReconcileSuccessReturn, CustodyReconciledCommitOutcome,
    CustodySettledPostEffectError, CustodySettledReplayOutcome, CustodySettlementStoreFailure,
    CustodyUnresolvableCause, CustodyUnresolvableReconcileError,
};

struct ObservedFailureSettlementParams<'a> {
    store_deps: &'a IdempotencyStoreCallDeps,
    store_params: IdempotencyStoreCallParams,
    plan_params: CustodyStagePlanParams,
    run_key: StageIdempotencyKey,
    stage_key: StageIdempotencyKey,
    reconcile_started_at_unix_millis: u64,
    settlement_timestamp: u64,
    record_version: SettlementOutcomeRecordVersion,
    active_fencing_token: FencingToken,
    recorded_fingerprint: InputFingerprint,
    recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    fact_kind: ObservedSettlementFactKind,
}

async fn settle_observed_custody_failure(
    ctx: ObservedFailureSettlementParams<'_>,
    custody_error: CustodyError,
) -> Result<(Box<StageOutcomeSettledResponse>, CustodyError), CustodyReconcileError> {
    let observed_fact_bytes = vec![
        ctx.plan_params.operation_kind().wire_code(),
        ctx.plan_params.device_role().wire_code(),
    ];
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ctx.fact_kind,
            observed_at_unix_millis: ctx.settlement_timestamp,
            observed_fact_bytes,
        })
        .map_err(CustodyReconcileError::IdempotencyPrimitive)?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: ctx.record_version,
        fencing_token: ctx.active_fencing_token,
        settled_at_unix_millis: ctx.settlement_timestamp,
        payload: SettlementOutcomePayload::ObservedSettlement(observation),
    })
    .map_err(CustodyReconcileError::IdempotencyPrimitive)?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.store_params.plan_params.namespace().clone(),
            stage_key: ctx.stage_key,
            input_fingerprint: ctx.recorded_fingerprint,
            deduplication_identity: ctx.recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|err| CustodyReconcileError::IdempotencyDeclaration(Box::new(err)))?;
    let settle_outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: ctx.record_version,
            allowed_fact_kind: Some(ctx.fact_kind),
        },
    );
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.stage_key.scope_kind(),
        record_version: ctx.record_version,
        outcome_form: settle_outcome_form,
        observed_fact_kind: Some(ctx.fact_kind),
    };
    let settle_input_form = settle_slots.to_input_form();
    let settle_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: ctx.run_key,
            call_started_at_unix_millis: ctx.reconcile_started_at_unix_millis,
        },
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form: settle_input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: ctx.active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    match call_idempotency_store(ctx.store_deps, ctx.store_params, settle_payload).await {
        Ok(output) => expect_stage_outcome_settled(output).map(|settled| (settled, custody_error)),
        Err(store_error) => Err(CustodyReconcileError::SettlementStoreAfterCustodyFailure(
            Box::new(CustodySettlementStoreFailure {
                stage_key: ctx.stage_key,
                reclaimed_fencing_token: ctx.active_fencing_token,
                attempted_fact_kind: ctx.fact_kind,
                custody_error,
                store_error,
            }),
        )),
    }
}

async fn execute_reconcile_custody(
    deps: &CustodyReconcileDeps,
    params: CustodyReconcileParams,
    payload: CustodyReconcilePayload,
) -> CustodyReconcileReturn {
    let started_at = payload.reconcile_started_at_unix_millis;
    let ValidatedPreDispatch {
        member,
        expected_custody_output_form,
        record_version,
        expected_output_slot_declarations,
    } = validate_pre_dispatch(deps, &params, &payload)?;

    let actual_scope = payload.stage_key.scope_kind();
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: actual_scope,
        custodied_input_slots: payload.custodied_input_slots.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
    };
    let resume_input_form = resume_slots.to_input_form();
    let resume_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: payload.run_key,
            call_started_at_unix_millis: started_at,
        },
        operation_slots: resume_slots,
        store_payload: IdempotencyStorePayload {
            input_form: resume_input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: payload.stage_key,
                expected_fingerprint: payload.expected_fingerprint,
                expected_outcome_form: Some(payload.expected_outcome_form.clone()),
            })),
        },
    };

    let resume_output = call_idempotency_store(
        &deps.idempotency_store,
        params.store_params.clone(),
        resume_payload,
    )
    .await
    .map_err(|store_error| CustodyReconcileError::IdempotencyStore(Box::new(store_error)))?;

    let resumed_resp = expect_stage_resumed_or_replay(resume_output)?;

    let resumed_stage = match resumed_resp.decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let retained_version = settled_replay.outcome_record.record_version();
            if !member
                .declaration
                .outcome_record_versions()
                .contains(&retained_version)
            {
                return Err(CustodyReconcileError::UnsupportedOutcomeRecordVersion {
                    record_version: retained_version,
                    identifier: params.custody_identifier,
                });
            }
            return Ok(CustodyReconcileSuccessReturn::AlreadySettledReplay(
                Box::new(CustodySettledReplayOutcome {
                    stage_key: payload.stage_key,
                    outcome_record: settled_replay.outcome_record,
                    retention_expires_at_unix_millis: settled_replay
                        .retention_expires_at_unix_millis,
                    output_slot_statuses: settled_replay.output_slot_statuses,
                }),
            ));
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => resumed,
    };

    let active_fencing_token = resumed_stage.active_fencing_token;
    let previous_lapsed_token = resumed_stage.previous_lapsed_token;
    let granted_at_unix_millis = resumed_stage.granted_at_unix_millis;
    let lease_expires_at_unix_millis = resumed_stage.lease_expires_at_unix_millis;
    let recorded_fingerprint = resumed_stage.recorded_fingerprint.composite_fingerprint();
    let recorded_deduplication = resumed_stage.recorded_deduplication;
    drop(resumed_stage.in_flight_custody_slots);

    let dedup_mismatch = payload
        .expected_deduplication
        .as_ref()
        .is_some_and(|expected| recorded_deduplication.as_ref() != Some(expected));
    let weak_rotation_scheme = matches!(
        recorded_deduplication,
        Some(ServiceDeduplicationIdentity::KeyRotation { signer_scheme, .. })
            if !signer_scheme.has_pq_rotation_and_migration_authority()
    );
    if dedup_mismatch || weak_rotation_scheme {
        return Err(CustodyReconcileError::DeduplicationIdentityMismatch {
            stage_key: Box::new(payload.stage_key),
        });
    }

    let custody_outcome = member
        .port
        .invoke(
            CustodyPortParams {
                plan_params: params.custody_plan_params,
            },
            CustodyPortPayload {
                idempotency_key: payload.stage_key,
                envelope: CustodyInvocationEnvelope::ResumeByKey,
            },
        )
        .await;

    let settlement_timestamp = granted_at_unix_millis
        .max(started_at)
        .max(payload.stage_key.issued_at_unix_millis());

    let custody_output = match custody_outcome {
        Ok(output) => output,
        Err(custody_error) => {
            if matches!(
                custody_error.refusal_detail(),
                Some(CustodyRefusalDetail::LiveLeaseConflict { .. })
            ) {
                return Err(CustodyReconcileError::CustodyLiveLeaseConflict(
                    custody_error,
                ));
            }
            let fact_kind = match custody_error.disposition() {
                CustodyDisposition::ValueRefusal | CustodyDisposition::PreEffectFailure => {
                    ObservedSettlementFactKind::NoEffectObserved
                }
                CustodyDisposition::SettledPostEffectFailure => {
                    ObservedSettlementFactKind::RevertedOnServiceState
                }
                CustodyDisposition::AmbiguousInFlightFailure => {
                    return Err(CustodyReconcileError::UnresolvableInFlight(Box::new(
                        CustodyUnresolvableReconcileError {
                            stage_key: payload.stage_key,
                            reclaimed_fencing_token: active_fencing_token,
                            previous_lapsed_token,
                            lease_expires_at_unix_millis,
                            cause: CustodyUnresolvableCause::PortAmbiguous(custody_error),
                        },
                    )));
                }
            };
            let (settled, custody_err) = settle_observed_custody_failure(
                ObservedFailureSettlementParams {
                    store_deps: &deps.idempotency_store,
                    store_params: params.store_params,
                    plan_params: params.custody_plan_params,
                    run_key: payload.run_key,
                    stage_key: payload.stage_key,
                    reconcile_started_at_unix_millis: started_at,
                    settlement_timestamp,
                    record_version,
                    active_fencing_token,
                    recorded_fingerprint,
                    recorded_deduplication,
                    fact_kind,
                },
                custody_error,
            )
            .await?;
            return Err(match fact_kind {
                ObservedSettlementFactKind::NoEffectObserved => {
                    CustodyReconcileError::DefinitiveNoEffectSettled(Box::new(
                        CustodyDefinitiveRefusalError {
                            stage_key: payload.stage_key,
                            settled_fencing_token: settled.settled_fencing_token,
                            previous_lapsed_token,
                            settled_at_unix_millis: settled.settled_at_unix_millis,
                            retention_expires_at_unix_millis: settled
                                .retention_expires_at_unix_millis,
                            released_single_use_inputs: settled.released_unconsumed_inputs,
                            custody_error: custody_err,
                        },
                    ))
                }
                ObservedSettlementFactKind::RevertedOnServiceState
                | ObservedSettlementFactKind::CounterpartyStateOccupied
                | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled => {
                    CustodyReconcileError::SettledPostEffectObserved(Box::new(
                        CustodySettledPostEffectError {
                            stage_key: payload.stage_key,
                            settled_fencing_token: settled.settled_fencing_token,
                            previous_lapsed_token,
                            settled_at_unix_millis: settled.settled_at_unix_millis,
                            retention_expires_at_unix_millis: settled
                                .retention_expires_at_unix_millis,
                            custody_error: custody_err,
                        },
                    ))
                }
            });
        }
    };

    if let Err(violation) = verify_output_conformance_and_expectations(
        &custody_output,
        params.custody_plan_params,
        expected_custody_output_form,
        &payload.verification_expectation,
    ) {
        return Err(CustodyReconcileError::UnresolvableInFlight(Box::new(
            CustodyUnresolvableReconcileError {
                stage_key: payload.stage_key,
                reclaimed_fencing_token: active_fencing_token,
                previous_lapsed_token,
                lease_expires_at_unix_millis,
                cause: CustodyUnresolvableCause::OutputConformance(Box::new(violation)),
            },
        )));
    }

    let settled_slots = build_public_settled_output_slots(
        &custody_output,
        params.custody_plan_params,
        &expected_output_slot_declarations,
    )
    .map_err(CustodyReconcileError::IdempotencyPrimitive)?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version,
        fencing_token: active_fencing_token,
        settled_at_unix_millis: settlement_timestamp,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: settled_slots,
        },
    })
    .map_err(CustodyReconcileError::IdempotencyPrimitive)?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.store_params.plan_params.namespace().clone(),
            stage_key: payload.stage_key,
            input_fingerprint: recorded_fingerprint,
            deduplication_identity: recorded_deduplication,
            envelope,
            output_slot_declarations: expected_output_slot_declarations,
        })
        .map_err(|decl_err| CustodyReconcileError::IdempotencyDeclaration(Box::new(decl_err)))?;
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: actual_scope,
        record_version,
        outcome_form: payload.expected_outcome_form,
        observed_fact_kind: None,
    };
    let settle_input_form = settle_slots.to_input_form();
    let settle_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: payload.run_key,
            call_started_at_unix_millis: started_at,
        },
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form: settle_input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let settle_output =
        call_idempotency_store(&deps.idempotency_store, params.store_params, settle_payload)
            .await
            .map_err(|store_error| {
                CustodyReconcileError::IdempotencyStore(Box::new(store_error))
            })?;
    let settled = expect_stage_outcome_settled(settle_output)?;

    Ok(CustodyReconcileSuccessReturn::ReconciledCommit(Box::new(
        CustodyReconciledCommitOutcome {
            stage_key: payload.stage_key,
            custody_output,
            settled_fencing_token: settled.settled_fencing_token,
            previous_lapsed_token,
            settled_at_unix_millis: settled.settled_at_unix_millis,
            retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
        },
    )))
}

pub(super) fn reconcile_custody_impl<'a>(
    deps: &'a CustodyReconcileDeps,
    params: CustodyReconcileParams,
    payload: CustodyReconcilePayload,
) -> CustodyReconcileFuture<'a> {
    Box::pin(execute_reconcile_custody(deps, params, payload))
}
