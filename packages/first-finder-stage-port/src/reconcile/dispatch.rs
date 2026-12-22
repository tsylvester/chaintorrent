//! Inner async reconciliation state machine for [`super::reconcile_first_finder_stage`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, StageIdempotencyKey,
    StageIdempotencyKeyNarrowing,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, LapsedRecordEntry, ListLapsedRecordsRequest,
    ResumeStageByKeyRequest, ResumedInFlightStage, StageResumeDecision,
};

use crate::acceptance::{
    FirstFinderStageAcceptanceParams, FirstFinderStageAcceptedOutputForms,
    admit_first_finder_stage_composition,
};
use crate::declaration::FirstFinderCheckpointKind;
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderRecoveryAction,
    FirstFinderStageError, FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
    FirstFinderValueRefusalDetail,
};
use crate::port::{
    FirstFinderStageInvocationEnvelope, FirstFinderStagePortParams, FirstFinderStagePortPayload,
    FirstFinderStagePortPayloadParams, FirstFinderStageResumeByKeyInput,
    FirstFinderStageResumeByKeyInputParams, FirstFinderValidatedPortParams,
};

use super::dispatch_classify::{
    classify_resume_output, classify_resume_store_error, classify_scan_output,
    classify_stage_error, map_scan_store_error, unexpected_saga_key_outcome,
    verify_post_invoke_output_conformance,
};
use super::instrumentation::{
    emit_error_outcome_event, emit_lapsed_lease_setting_event, emit_max_records_bound_event,
    emit_success_outcome_event,
};
use super::interface::{
    FirstFinderStageReconcileReturn, ResumeOutputClassification, ScanOutputClassification,
    SingleKeyReconcileOutcome,
};
use super::interface_errors::FirstFinderStageReconcileSourceError;
use super::interface_identifiers::{
    FirstFinderReconcileEscalationReason, FirstFinderReconcileTargetKind,
};
use super::interface_inputs::{
    FirstFinderReconcileTarget, FirstFinderStageReconcileDeps, FirstFinderStageReconcileMember,
    FirstFinderStageReconcileParams, FirstFinderStageReconcilePayload,
};
use super::interface_outcomes::{
    FirstFinderReconcileEscalationCause, FirstFinderReconcileRecordOutcome,
    FirstFinderReconciledRecord, FirstFinderSettledOutputsSummary, FirstFinderStageReconcileReport,
    FirstFinderUnresolvableRecord, FirstFinderUnresolvableSummary,
};

struct ResumeCandidate {
    exec_key: ExecutionStageIdempotencyKey,
    expected_input_fingerprint: Option<InputFingerprint>,
    last_observed_checkpoint: Option<FirstFinderCheckpointKind>,
    custodied_input_slots: Vec<SingleUseCustodySlotForm>,
    scan_lapsed_token: Option<FencingToken>,
}

struct ReclaimedMetadata {
    previous_lapsed_token: FencingToken,
    reclaimed_fencing_token: FencingToken,
    granted_at_unix_millis: u64,
    lease_expires_at_unix_millis: u64,
    recorded_fingerprint: InputFingerprint,
}

fn extract_and_drop_reclaimed(resumed: Box<ResumedInFlightStage>) -> ReclaimedMetadata {
    let metadata = ReclaimedMetadata {
        previous_lapsed_token: resumed.previous_lapsed_token,
        reclaimed_fencing_token: resumed.active_fencing_token,
        granted_at_unix_millis: resumed.granted_at_unix_millis,
        lease_expires_at_unix_millis: resumed.lease_expires_at_unix_millis,
        recorded_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
    };
    // Explicitly drop reconstructed in-flight custody slots before invoking the stage port so
    // secret buffers zeroize promptly while durable custody stays persisted in the store.
    drop(resumed);
    metadata
}

async fn reconcile_single_execution_key(
    deps: &FirstFinderStageReconcileDeps,
    member: &FirstFinderStageReconcileMember,
    params: &FirstFinderStageReconcileParams,
    accepted_output_forms: FirstFinderStageAcceptedOutputForms,
    run_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    candidate: ResumeCandidate,
) -> SingleKeyReconcileOutcome {
    let exec_key = candidate.exec_key;
    let store_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: exec_key.scope_kind(),
            custodied_input_slots: candidate.custodied_input_slots.clone(),
            expected_outcome_form: params.expected_outcome_form().clone(),
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: exec_key.scope_kind(),
                custodied_input_slots: candidate.custodied_input_slots,
                expected_outcome_form: params.expected_outcome_form().clone(),
            },
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: exec_key.into_stage_idempotency_key(),
                expected_fingerprint: candidate.expected_input_fingerprint,
                expected_outcome_form: Some(params.expected_outcome_form().clone()),
            })),
        },
    };

    let resume_outcome = call_idempotency_store(
        &deps.idempotency_store,
        params.store_call_params().clone(),
        store_payload,
    )
    .await;

    let resumed_resp = match resume_outcome {
        Ok(output) => match classify_resume_output(exec_key, candidate.scan_lapsed_token, output) {
            ResumeOutputClassification::Resumed(resp) => resp,
            ResumeOutputClassification::Unresolvable(record_outcome) => {
                return SingleKeyReconcileOutcome {
                    record_outcome,
                    granted_at_unix_millis: None,
                };
            }
        },
        Err(store_error) => {
            return SingleKeyReconcileOutcome {
                record_outcome: classify_resume_store_error(
                    exec_key,
                    candidate.scan_lapsed_token,
                    store_error,
                ),
                granted_at_unix_millis: None,
            };
        }
    };

    let reclaimed = match resumed_resp.decision {
        StageResumeDecision::SettledReplay(settled) => {
            let summary = FirstFinderSettledOutputsSummary {
                stage_key: exec_key,
                settled_fencing_token: settled.outcome_record.fencing_token(),
                settled_at_unix_millis: settled.outcome_record.settled_at_unix_millis(),
                retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                output_slot_statuses: settled.output_slot_statuses,
            };
            return SingleKeyReconcileOutcome {
                record_outcome: FirstFinderReconcileRecordOutcome::AlreadySettledOutputs(Box::new(
                    summary,
                )),
                granted_at_unix_millis: None,
            };
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => extract_and_drop_reclaimed(resumed),
    };

    emit_lapsed_lease_setting_event(
        params
            .store_call_params()
            .plan_params
            .timing_policy()
            .lease_duration_millis(),
        reclaimed.previous_lapsed_token,
        Some(reclaimed.reclaimed_fencing_token),
        exec_key.execution_scope_kind().name(),
    );

    let port_params = FirstFinderStagePortParams::from_validated(FirstFinderValidatedPortParams {
        plan_parameters: params.stage_plan_parameters(),
        phase_action: params.phase_action().into_port_phase_action(),
    });
    let port_payload =
        FirstFinderStagePortPayload::from_validated(FirstFinderStagePortPayloadParams {
            idempotency_key: exec_key,
            envelope: FirstFinderStageInvocationEnvelope::ResumeByKey(
                FirstFinderStageResumeByKeyInput::from_validated(
                    FirstFinderStageResumeByKeyInputParams {
                        fencing_token: Some(reclaimed.reclaimed_fencing_token),
                        expected_input_fingerprint: Some(reclaimed.recorded_fingerprint),
                        last_observed_checkpoint: candidate.last_observed_checkpoint,
                    },
                ),
            ),
        });

    let stage_result = member.port.invoke(port_params, port_payload).await;
    let outcome = match stage_result {
        Err(stage_error) => classify_stage_error(
            exec_key,
            reclaimed.previous_lapsed_token,
            reclaimed.reclaimed_fencing_token,
            stage_error,
        ),
        Ok(stage_output) => {
            if verify_post_invoke_output_conformance(
                accepted_output_forms,
                exec_key,
                reclaimed.reclaimed_fencing_token,
                &stage_output,
            ) {
                FirstFinderReconcileRecordOutcome::Reconciled(Box::new(
                    FirstFinderReconciledRecord {
                        stage_key: exec_key,
                        previous_lapsed_token: reclaimed.previous_lapsed_token,
                        reclaimed_fencing_token: reclaimed.reclaimed_fencing_token,
                        granted_at_unix_millis: reclaimed.granted_at_unix_millis,
                        lease_expires_at_unix_millis: reclaimed.lease_expires_at_unix_millis,
                        stage_output,
                    },
                ))
            } else {
                FirstFinderReconcileRecordOutcome::UnresolvableForEscalation(Box::new(
                    FirstFinderUnresolvableRecord {
                        summary: FirstFinderUnresolvableSummary {
                            stage_key: exec_key.into_stage_idempotency_key(),
                            previous_lapsed_token: Some(reclaimed.previous_lapsed_token),
                            reclaimed_fencing_token: Some(reclaimed.reclaimed_fencing_token),
                            escalation_reason:
                                FirstFinderReconcileEscalationReason::PostInvokeOutputConformance,
                            observed_stage_disposition: None,
                            observed_failed_capability: Some(
                                FirstFinderFailedCapability::StageAdmission,
                            ),
                            recommended_recovery_action:
                                FirstFinderRecoveryAction::ReconcileUnderExistingKey,
                            observed_store_disposition: None,
                            observed_store_refusal_kind: None,
                        },
                        cause: FirstFinderReconcileEscalationCause::ProtocolInvariant(
                            FirstFinderReconcileEscalationReason::PostInvokeOutputConformance,
                        ),
                    },
                ))
            }
        }
    };

    SingleKeyReconcileOutcome {
        record_outcome: outcome,
        granted_at_unix_millis: Some(reclaimed.granted_at_unix_millis),
    }
}

pub(super) async fn execute_first_finder_stage_reconcile(
    deps: &FirstFinderStageReconcileDeps,
    params: FirstFinderStageReconcileParams,
    payload: FirstFinderStageReconcilePayload,
) -> FirstFinderStageReconcileReturn {
    let target_phase = params.phase_action().target_phase();
    let raw_phase = target_phase.into_phase();
    let lifecycle_action = params.phase_action().lifecycle_action();

    let member = match deps.stage_members.get(&params.stage_member()) {
        Some(member) if member.declaration.member() == params.stage_member() => member,
        Some(_) | None => {
            let error = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                phase: raw_phase,
                failed_capability: FirstFinderFailedCapability::StageAdmission,
                recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
                payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                    detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
                        identifier: params.stage_member(),
                    },
                    unconsumed_inputs: None,
                },
            });
            emit_error_outcome_event(&error, 0_u64);
            return Err(error);
        }
    };

    let accepted_output_forms =
        match admit_first_finder_stage_composition(FirstFinderStageAcceptanceParams {
            declaration: &member.declaration,
            plan_parameters: params.stage_plan_parameters(),
            input_forms: params.input_forms(),
            collaborators: params.collaborators().clone(),
            finality_wiring: params.finality_wiring(),
        }) {
            Ok(forms) => forms,
            Err(composition_refusal) => {
                let error =
                    FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                        phase: raw_phase,
                        failed_capability: FirstFinderFailedCapability::StageAdmission,
                        recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
                        payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                            disposition: FirstFinderPreEffectDisposition::ValueRefusal,
                            source: Box::new(composition_refusal),
                            unconsumed_inputs: None,
                        },
                    });
                emit_error_outcome_event(&error, 0_u64);
                return Err(error);
            }
        };

    let run_key = payload.run_key();
    let call_started_at_unix_millis = payload.call_started_at_unix_millis();

    match payload.target {
        FirstFinderReconcileTarget::TargetKey(target) => {
            let exec_key = target.stage_key();
            if !lifecycle_action.admits_idempotency_scope(exec_key.execution_scope_kind()) {
                let source = FirstFinderStageReconcileSourceError::TargetKeyScopeDisallowed {
                    stage_key: exec_key,
                    scope_kind: exec_key.execution_scope_kind(),
                    lifecycle_action,
                };
                let error =
                    FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                        phase: raw_phase,
                        failed_capability: FirstFinderFailedCapability::StageAdmission,
                        recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
                        payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                            disposition: FirstFinderPreEffectDisposition::ValueRefusal,
                            source: Box::new(source),
                            unconsumed_inputs: None,
                        },
                    });
                emit_error_outcome_event(&error, 0_u64);
                return Err(error);
            }

            let candidate = ResumeCandidate {
                exec_key,
                expected_input_fingerprint: target.expected_input_fingerprint(),
                last_observed_checkpoint: target.last_observed_checkpoint(),
                custodied_input_slots: target.custodied_input_slots,
                scan_lapsed_token: None,
            };
            let single_outcome = reconcile_single_execution_key(
                deps,
                member,
                &params,
                accepted_output_forms,
                run_key,
                call_started_at_unix_millis,
                candidate,
            )
            .await;

            let report = FirstFinderStageReconcileReport {
                member_identifier: params.stage_member(),
                target_phase,
                lifecycle_action,
                target_kind: FirstFinderReconcileTargetKind::TargetKey,
                observed_at_unix_millis: None,
                records: vec![single_outcome.record_outcome],
                next_cursor: None,
            };
            let duration_millis = single_outcome
                .granted_at_unix_millis
                .map(|ts| ts.saturating_sub(call_started_at_unix_millis))
                .unwrap_or(0_u64);
            emit_success_outcome_event(&report, duration_millis);
            Ok(report)
        }
        FirstFinderReconcileTarget::ScanBatch(scan) => {
            let scan_payload = IdempotencyStoreCallPayload {
                execution_context: IdempotencyCallExecutionContext {
                    run_key,
                    call_started_at_unix_millis,
                },
                operation_slots: IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    max_records: params.max_records_per_pass(),
                },
                store_payload: IdempotencyStorePayload {
                    input_form: IdempotencyStoreInputForm::ListLapsedRecords {
                        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        max_records: params.max_records_per_pass(),
                    },
                    input: IdempotencyStoreInput::ListLapsedRecords(Box::new(
                        ListLapsedRecordsRequest {
                            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                            batch_limit: params.max_records_per_pass(),
                            resume_after_key: scan
                                .resume_after_key
                                .map(ExecutionStageIdempotencyKey::into_stage_idempotency_key),
                            filter: scan.filter,
                        },
                    )),
                },
            };

            let scan_outcome = call_idempotency_store(
                &deps.idempotency_store,
                params.store_call_params().clone(),
                scan_payload,
            )
            .await;

            let listed = match scan_outcome {
                Ok(output) => match classify_scan_output(raw_phase, output) {
                    ScanOutputClassification::Listed(listed) => listed,
                    ScanOutputClassification::Failed(error) => {
                        emit_error_outcome_event(&error, 0_u64);
                        return Err(error);
                    }
                },
                Err(store_error) => {
                    let error = map_scan_store_error(raw_phase, store_error);
                    emit_error_outcome_event(&error, 0_u64);
                    return Err(error);
                }
            };

            let entry_count = listed.entries.len();
            if entry_count >= usize::from(params.max_records_per_pass())
                || listed.next_cursor.is_some()
            {
                emit_max_records_bound_event(
                    params.max_records_per_pass(),
                    entry_count,
                    listed.next_cursor.is_some(),
                );
            }

            let lease_duration_millis = params
                .store_call_params()
                .plan_params
                .timing_policy()
                .lease_duration_millis();
            let mut records = Vec::with_capacity(entry_count);

            for entry in listed.entries {
                match entry {
                    LapsedRecordEntry::SagaRun(saga_summary) => {
                        records.push(unexpected_saga_key_outcome(
                            saga_summary.progress_record.run_key(),
                            saga_summary.lapsed_fencing_token,
                        ));
                    }
                    LapsedRecordEntry::StageLease(summary) => {
                        emit_lapsed_lease_setting_event(
                            lease_duration_millis,
                            summary.lapsed_fencing_token,
                            None,
                            summary.stage_key.scope_kind().name(),
                        );
                        match summary.stage_key.into_narrowing() {
                            StageIdempotencyKeyNarrowing::SagaRun(corrupt_saga_key) => {
                                records.push(unexpected_saga_key_outcome(
                                    corrupt_saga_key,
                                    summary.lapsed_fencing_token,
                                ));
                            }
                            StageIdempotencyKeyNarrowing::Execution(exec_key) => {
                                if !lifecycle_action
                                    .admits_idempotency_scope(exec_key.execution_scope_kind())
                                {
                                    records.push(
                                        FirstFinderReconcileRecordOutcome::SkippedScopeMismatch {
                                            stage_key: exec_key,
                                            scope_kind: exec_key.execution_scope_kind(),
                                            lifecycle_action,
                                        },
                                    );
                                    continue;
                                }
                                let custodied_input_slots = summary
                                    .custodied_slot_summaries
                                    .iter()
                                    .map(|slot| slot.slot_form)
                                    .collect();
                                let candidate = ResumeCandidate {
                                    exec_key,
                                    expected_input_fingerprint: Some(summary.input_fingerprint),
                                    last_observed_checkpoint: scan.last_observed_checkpoint,
                                    custodied_input_slots,
                                    scan_lapsed_token: Some(summary.lapsed_fencing_token),
                                };
                                let single_outcome = reconcile_single_execution_key(
                                    deps,
                                    member,
                                    &params,
                                    accepted_output_forms,
                                    run_key,
                                    call_started_at_unix_millis,
                                    candidate,
                                )
                                .await;
                                records.push(single_outcome.record_outcome);
                            }
                        }
                    }
                }
            }

            let report = FirstFinderStageReconcileReport {
                member_identifier: params.stage_member(),
                target_phase,
                lifecycle_action,
                target_kind: FirstFinderReconcileTargetKind::ScanBatch,
                observed_at_unix_millis: Some(listed.observed_at_unix_millis),
                records,
                next_cursor: listed.next_cursor,
            };
            let duration_millis = listed
                .observed_at_unix_millis
                .saturating_sub(call_started_at_unix_millis);
            emit_success_outcome_event(&report, duration_millis);
            Ok(report)
        }
    }
}
