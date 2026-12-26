//! Per-record resumption, bounded lapsed-batch execution, and top-level dispatch state machine for [`super::reconcile_operator_escalation`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, SingleOutputOutcomeFormParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, LapsedRecordEntry, ListLapsedRecordsRequest,
    ResumeStageByKeyRequest, StageResumeDecision,
};

use crate::acceptance::{
    EscalationUpstreamDescriptorBindings, OperatorEscalationAcceptanceDeps,
    OperatorEscalationAcceptanceParams, OperatorEscalationAcceptancePayload,
    OperatorEscalationAcceptedForms, accept_operator_escalation,
};
use crate::declaration::{OperatorEscalationAlertProduct, OperatorEscalationFinalityMode};
use crate::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
};

use super::descriptor_projection::{
    expect_lapsed_records_listed, expect_stage_resumed_or_replay, merge_upstream_bindings,
    project_bindings_from_lapsed_summary,
};
use super::intake_validation::{
    RetryAlertValidationInput, run_stage_acceptance, validate_retry_alert,
};
use super::interface::{
    EscalationReconcileExecutionContext, LapsedEscalationBatchReconcileReport,
    LapsedEscalationBatchReconcileRequest, OperatorEscalationReconcileDeps,
    OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcileMember,
    OperatorEscalationReconcileParams, OperatorEscalationReconcilePayload,
    OperatorEscalationReconcileProtocolError, OperatorEscalationReconcileRequest,
    OperatorEscalationReconcileSuccessReturn,
};
use super::interface_outcomes::{
    InternalBatchReconcileReturn, InternalExecuteReconcileReturn, InternalRecordReconcileReturn,
    ValidatedRetryAlertMap,
};
use super::settlement::{
    handle_reclaimed_in_flight, handle_settled_replay, slot0_public_canonical_declaration,
};

pub(super) struct ReconcileRunContext<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) member: &'a OperatorEscalationReconcileMember,
    pub(super) params: &'a OperatorEscalationReconcileParams,
    pub(super) execution_context: EscalationReconcileExecutionContext,
    pub(super) accepted_forms: OperatorEscalationAcceptedForms,
}

pub(super) async fn execute_reconcile(
    deps: &OperatorEscalationReconcileDeps,
    params: OperatorEscalationReconcileParams,
    payload: OperatorEscalationReconcilePayload,
) -> InternalExecuteReconcileReturn {
    let started_at = payload.execution_context.reconcile_started_at_unix_millis;

    let member = match deps.escalation_members.get(&params.escalation_identifier) {
        Some(found) if found.declaration.identifier() == params.escalation_identifier => {
            found.clone()
        }
        Some(_) | None => {
            let error = OperatorEscalationError::new(OperatorEscalationErrorParams {
                failure: OperatorEscalationTypedFailure::UnselectedIdentifier {
                    identifier: params.escalation_identifier,
                },
                degraded_dependency: params.degraded_dependency,
                recovery_action: params.recovery_action,
                idempotency_key: Some(payload.execution_context.run_key),
                escalated_capability: None,
            });
            return Err(Box::new(
                OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(error)),
            ));
        }
    };

    if started_at < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ZeroStartTimestamp,
        )));
    }

    let single_stage_key = match &payload.request {
        OperatorEscalationReconcileRequest::SingleKey(single_req) => Some(single_req.stage_key),
        OperatorEscalationReconcileRequest::LapsedBatch(_) => None,
    };

    let accepted_forms = run_stage_acceptance(
        &member,
        &params,
        payload.upstream_descriptors,
        single_stage_key,
    )?;

    let run_ctx = ReconcileRunContext {
        store_deps: &deps.idempotency_store,
        member: &member,
        params: &params,
        execution_context: payload.execution_context,
        accepted_forms,
    };

    match payload.request {
        OperatorEscalationReconcileRequest::SingleKey(single_req) => {
            let validated_retry = match single_req.retry_alert {
                Some(alert_product) => Some(validate_retry_alert(
                    &member,
                    &params,
                    accepted_forms,
                    RetryAlertValidationInput {
                        target_stage_key: single_req.stage_key,
                        expected_fingerprint: single_req.expected_fingerprint,
                        alert_product,
                        caller_upstream_descriptors: payload.upstream_descriptors,
                        digest_witness: payload.digest_witness.as_ref(),
                    },
                )?),
                None => None,
            };
            let effective_expected_fingerprint = single_req.expected_fingerprint.or_else(|| {
                validated_retry
                    .as_ref()
                    .and_then(|v| v.computed_fingerprint)
            });
            let retry_alert = validated_retry.map(|v| v.alert_product);
            let outcome = reconcile_single_record(
                &run_ctx,
                single_req.stage_key,
                effective_expected_fingerprint,
                retry_alert,
            )
            .await?;
            Ok(OperatorEscalationReconcileSuccessReturn::SingleKey(
                Box::new(outcome),
            ))
        }
        OperatorEscalationReconcileRequest::LapsedBatch(mut batch_req) => {
            let raw_retry_alerts = std::mem::take(&mut batch_req.retry_alerts_by_key);
            let mut validated_retry_alerts = BTreeMap::new();
            for (alert_key, alert_product) in raw_retry_alerts {
                let validated = validate_retry_alert(
                    &member,
                    &params,
                    accepted_forms,
                    RetryAlertValidationInput {
                        target_stage_key: alert_key,
                        expected_fingerprint: None,
                        alert_product,
                        caller_upstream_descriptors: payload.upstream_descriptors,
                        digest_witness: payload.digest_witness.as_ref(),
                    },
                )?;
                let _ = validated_retry_alerts.insert(alert_key, validated);
            }

            let report = reconcile_lapsed_batch(
                &run_ctx,
                batch_req,
                payload.upstream_descriptors,
                validated_retry_alerts,
            )
            .await?;
            Ok(OperatorEscalationReconcileSuccessReturn::LapsedBatch(
                report,
            ))
        }
    }
}

pub(super) async fn reconcile_single_record(
    ctx: &ReconcileRunContext<'_>,
    stage_key: StageIdempotencyKey,
    effective_expected_fingerprint: Option<InputFingerprint>,
    retry_alert: Option<OperatorEscalationAlertProduct>,
) -> InternalRecordReconcileReturn {
    let slot0_decl = slot0_public_canonical_declaration();
    let resume_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot0_decl,
        });
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: resume_outcome_form,
    };
    let resume_input_form = resume_slots.to_input_form();
    let resume_output = call_idempotency_store(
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
            operation_slots: resume_slots,
            store_payload: IdempotencyStorePayload {
                input_form: resume_input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key,
                    expected_fingerprint: effective_expected_fingerprint,
                    expected_outcome_form: None,
                })),
            },
        },
    )
    .await
    .map_err(|err| {
        Box::new(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(err),
        ))
    })?;

    let resumed_or_replay = expect_stage_resumed_or_replay(resume_output)?;

    match resumed_or_replay.decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            handle_settled_replay(ctx, stage_key, *settled_replay)
        }
        StageResumeDecision::ReclaimedInFlight(resumed_stage) => {
            handle_reclaimed_in_flight(ctx, stage_key, *resumed_stage, retry_alert).await
        }
    }
}

pub(super) async fn reconcile_lapsed_batch(
    ctx: &ReconcileRunContext<'_>,
    batch_req: LapsedEscalationBatchReconcileRequest,
    caller_upstream_descriptors: Option<EscalationUpstreamDescriptorBindings>,
    mut validated_retry_alerts: ValidatedRetryAlertMap,
) -> InternalBatchReconcileReturn {
    let list_slots = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: batch_req.batch_limit,
    };
    let list_input_form = list_slots.to_input_form();
    let list_output = call_idempotency_store(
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
            operation_slots: list_slots,
            store_payload: IdempotencyStorePayload {
                input_form: list_input_form,
                input: IdempotencyStoreInput::ListLapsedRecords(Box::new(
                    ListLapsedRecordsRequest {
                        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        batch_limit: batch_req.batch_limit,
                        resume_after_key: batch_req.resume_after_key,
                        filter: batch_req.filter,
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

    let listed = expect_lapsed_records_listed(list_output)?;

    let profile = ctx.accepted_forms.accepted_alert_form.protocol_profile();
    let mut reconciled_records = Vec::with_capacity(listed.entries.len());

    for entry in listed.entries {
        let stage_summary = match entry {
            LapsedRecordEntry::SagaRun(saga_summary) => {
                return Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                    OperatorEscalationReconcileProtocolError::UnexpectedSagaEntryInStageScan {
                        run_key: saga_summary.progress_record.run_key(),
                    },
                )));
            }
            LapsedRecordEntry::StageLease(stage_summary) => stage_summary,
        };

        if !stage_summary.custodied_slot_summaries.is_empty() {
            return Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody {
                    stage_key: stage_summary.stage_key,
                    slot_count: stage_summary.custodied_slot_summaries.len(),
                },
            )));
        }

        let validated_retry = validated_retry_alerts.remove(&stage_summary.stage_key);
        if let Some(ref retry) = validated_retry
            && let Some(computed_fp) = retry.computed_fingerprint
            && computed_fp != stage_summary.input_fingerprint
        {
            return Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                OperatorEscalationReconcileProtocolError::AlertDigestFingerprintMismatch {
                    expected_fingerprint: stage_summary.input_fingerprint,
                    computed_fingerprint: computed_fp,
                },
            )));
        }

        let projected = project_bindings_from_lapsed_summary(profile, &stage_summary);
        let merged = merge_upstream_bindings(caller_upstream_descriptors, projected).map_err(
            |field_name| {
                Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                    OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
                        field_name,
                    },
                ))
            },
        )?;
        let _ = accept_operator_escalation(
            &OperatorEscalationAcceptanceDeps,
            OperatorEscalationAcceptanceParams {
                declaration: ctx.member.declaration.clone(),
                plan_params: ctx.params.escalation_plan_params,
                stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
                finality_order_context: ctx.params.finality_order_context,
                repetition_policy: ctx.params.repetition_policy,
            },
            OperatorEscalationAcceptancePayload {
                incident_alert_form: ctx.accepted_forms.accepted_alert_form,
                upstream_descriptors: Some(merged),
            },
        )
        .map_err(|err| Box::new(OperatorEscalationReconcileErrorReturn::Composition(err)))?;

        let outcome = reconcile_single_record(
            ctx,
            stage_summary.stage_key,
            Some(stage_summary.input_fingerprint),
            validated_retry.map(|entry| entry.alert_product),
        )
        .await?;
        reconciled_records.push(outcome);
    }

    Ok(LapsedEscalationBatchReconcileReport {
        observed_at_unix_millis: listed.observed_at_unix_millis,
        reconciled_records,
        next_cursor: listed.next_cursor,
    })
}
