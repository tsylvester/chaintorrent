//! Async lapsed-lease reconciliation workflow executing member selection, pre-reconcile acceptance, `idempotency-store-port` reclamation, external observation, and delegation to [`super::settlement`] for [`super`].

use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{IdempotencyStoreCallPayload, call_idempotency_store};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest, ResumedInFlightStage,
    StageResumeDecision,
};

use crate::acceptance::admit_publish_stage_composition;
use crate::declaration::{PublishStageCrashRepetitionBehavior, PublishStageOperationKind};
use crate::error::{
    PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction,
};
use crate::port::{
    PublishStagePortParams, PublishStageSettlementObservation, PublishStageSettlementQueryPayload,
};

use super::interface::{
    ExpectedOutputSlotAndForm, PublishStageAlreadySettledReplay, PublishStageReconcileDeps,
    PublishStageReconcileOutcome, PublishStageReconcileParams, PublishStageReconcilePayload,
    PublishStageReconcileReturn, PublishStageReexecutionTrigger, ReconcileStepOutcome,
};
use super::settlement::{
    ReclaimedMetadata, ReconcileContext, build_operator_escalation, reexecute_and_settle,
    settle_observed_definitive_refusal, settle_observed_output,
};
use super::telemetry::{emit_err_outcome_event, emit_lease_policy_event, emit_ok_outcome_event};
use super::validation::{
    build_expected_output_slot_and_form, expect_resumed_output, map_composition_refusal_slot,
    map_resume_store_error,
};

fn finish_with_telemetry(
    result: PublishStageReconcileReturn,
    timestamp_unix_millis: Option<u64>,
    call_started_at_unix_millis: u64,
) -> PublishStageReconcileReturn {
    let duration_millis =
        timestamp_unix_millis.map_or(0_u64, |ts| ts.saturating_sub(call_started_at_unix_millis));
    match &result {
        Ok(outcome) => emit_ok_outcome_event(outcome, duration_millis),
        Err(err) => emit_err_outcome_event(err, duration_millis),
    }
    result
}

pub(super) async fn reconcile_publish_stage_inner(
    deps: &PublishStageReconcileDeps,
    params: PublishStageReconcileParams,
    payload: PublishStageReconcilePayload,
) -> PublishStageReconcileReturn {
    let call_started = payload.execution_context.call_started_at_unix_millis;
    let operation: PublishStageOperationKind = params.plan_params.operation();

    let Some(member) = deps
        .members
        .get(&params.identifier)
        .filter(|entry| entry.declaration.member_id() == params.identifier)
    else {
        return finish_with_telemetry(
            Err(PublishStageError::from_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: PublishStagePreEffectDisposition::ValueRefusal,
                    operation,
                    failed_capability: PublishStageFailedCapability::FamilyDispatch,
                    recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                    detail: PublishStagePreEffectRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_single_use_inputs: Vec::new(),
                },
            )),
            None,
            call_started,
        );
    };

    let output_forms = match admit_publish_stage_composition(
        &member.declaration,
        &params.plan_params,
        &params.input_forms,
    ) {
        Ok(forms) => forms,
        Err(refusal) => {
            let expected_slot = map_composition_refusal_slot(&refusal);
            return finish_with_telemetry(
                Err(PublishStageError::from_pre_effect_refusal(
                    PreEffectRefusalErrorParams {
                        disposition: PublishStagePreEffectDisposition::ValueRefusal,
                        operation,
                        failed_capability: PublishStageFailedCapability::ReceiptValidation,
                        recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                            expected_slot,
                        },
                        unconsumed_single_use_inputs: Vec::new(),
                    },
                )),
                None,
                call_started,
            );
        }
    };

    let ExpectedOutputSlotAndForm {
        slot: expected_output_slot,
        outcome_form: expected_output_outcome_form,
    } = build_expected_output_slot_and_form(&output_forms, &params.input_forms);
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: params.custodied_input_slots.clone(),
        expected_outcome_form: expected_output_outcome_form.clone(),
    };
    let resume_input_form = resume_slots.to_input_form();
    let resume_payload = IdempotencyStoreCallPayload {
        execution_context: payload.execution_context,
        operation_slots: resume_slots,
        store_payload: IdempotencyStorePayload {
            input_form: resume_input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint: payload.expected_fingerprint,
                expected_outcome_form: Some(expected_output_outcome_form.clone()),
            })),
        },
    };
    let lease_duration_millis = params
        .store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();

    let store_output = match call_idempotency_store(
        &deps.store_deps,
        params.store_params.clone(),
        resume_payload,
    )
    .await
    {
        Ok(output) => output,
        Err(store_err) => {
            return finish_with_telemetry(
                Err(map_resume_store_error(
                    store_err,
                    operation,
                    lease_duration_millis,
                )),
                None,
                call_started,
            );
        }
    };

    let resumed_decision = match expect_resumed_output(store_output, operation) {
        Ok(decision) => decision,
        Err(err) => return finish_with_telemetry(Err(err), None, call_started),
    };

    let resumed: ResumedInFlightStage = match resumed_decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            return finish_with_telemetry(
                Ok(PublishStageReconcileOutcome::AlreadySettledReplay(
                    Box::new(PublishStageAlreadySettledReplay {
                        stage_key: payload.idempotency_key,
                        settled_replay: *settled_replay,
                    }),
                )),
                None,
                call_started,
            );
        }
        StageResumeDecision::ReclaimedInFlight(reclaimed) => *reclaimed,
    };

    emit_lease_policy_event(lease_duration_millis, "lapsed_lease_reclaimed");
    let ResumedInFlightStage {
        stage_key: reclaimed_stage_key,
        active_fencing_token,
        previous_lapsed_token,
        granted_at_unix_millis,
        lease_expires_at_unix_millis: _,
        recorded_fingerprint,
        recorded_deduplication,
        in_flight_custody_slots,
    } = resumed;
    drop(in_flight_custody_slots);

    let composite_fingerprint = recorded_fingerprint.composite_fingerprint();
    let query_payload = PublishStageSettlementQueryPayload {
        idempotency_key: payload.idempotency_key,
        fencing_token: active_fencing_token,
        recorded_input_fingerprint: composite_fingerprint,
        target_deployment_id: payload.target_deployment_id.clone(),
    };
    let observation = match member
        .port
        .observe_settlement(
            PublishStagePortParams {
                plan_params: params.plan_params,
            },
            query_payload,
        )
        .await
    {
        Ok(obs) => obs,
        Err(port_err) => {
            return finish_with_telemetry(
                Err(port_err),
                Some(granted_at_unix_millis),
                call_started,
            );
        }
    };

    let ctx = ReconcileContext {
        deps,
        member,
        params,
        payload,
        expected_output_slot,
        expected_output_outcome_form,
        reclaimed: ReclaimedMetadata {
            stage_key: reclaimed_stage_key,
            active_fencing_token,
            previous_lapsed_token,
            granted_at_unix_millis,
            recorded_fingerprint: composite_fingerprint,
            recorded_deduplication,
        },
    };

    let ReconcileStepOutcome {
        result,
        exit_timestamp_unix_millis,
    } = match observation {
        PublishStageSettlementObservation::Settled(output) => {
            settle_observed_output(ctx, output).await
        }
        PublishStageSettlementObservation::DefinitiveRefusal(observed_outcome) => {
            settle_observed_definitive_refusal(ctx, observed_outcome).await
        }
        PublishStageSettlementObservation::NoEffectRecorded => {
            reexecute_and_settle(ctx, PublishStageReexecutionTrigger::NoEffectRecorded).await
        }
        PublishStageSettlementObservation::IndeterminateUnqueryable => {
            let crash_repetition_admitted = ctx
                .member
                .declaration
                .finality_declaration_for(ctx.params.plan_params.finality_mode())
                .is_some_and(|finality_decl| match finality_decl.crash_repetition() {
                    PublishStageCrashRepetitionBehavior::MayRepeatAfterCrashRequiresPlanAdmission => {
                        ctx.params.plan_params.admit_crash_repetition()
                    }
                    PublishStageCrashRepetitionBehavior::DeduplicatedByIdempotencyKey => false,
                });
            if crash_repetition_admitted {
                reexecute_and_settle(ctx, PublishStageReexecutionTrigger::AdmittedCrashRepetition)
                    .await
            } else {
                build_operator_escalation(ctx)
            }
        }
    };

    finish_with_telemetry(result, exit_timestamp_unix_millis, call_started)
}
