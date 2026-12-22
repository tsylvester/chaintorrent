//! Bounded `ListLapsedRecords` batch-page execution and per-entry pre-resume screening for [`super`].

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{IdempotencyStoreCallPayload, call_idempotency_store};
use idempotency_store_port::declaration::IdempotencyRecordTableKind;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, LapsedRecordEntry, LapsedRecordFilter,
    ListLapsedRecordsRequest,
};

use super::dispatch::reconcile_single_execution_key;
use super::instrumentation::emit_scan_batch_bound_event;
use super::interface::{
    EscalationNeededEntry, InstallStageEscalationReason, InstallStageReconcileEntryOutcome,
    InstallStageReconcileError, InstallStageReconcileMode, InstallStageReconcileOutcome,
    InstallStageReconcileReturn,
};
use super::settlement::{ReconcileKeyContext, update_latest_timestamp};
use super::validation::{
    expect_lapsed_records_listed, expected_custody_slot_forms, is_execution_scope_admitted,
};

pub(super) async fn execute_lapsed_batch(
    ctx: &ReconcileKeyContext<'_>,
    batch_limit: u16,
    resume_after_key: Option<StageIdempotencyKey>,
    filter: Option<LapsedRecordFilter>,
    latest_timestamp: &mut Option<u64>,
) -> InstallStageReconcileReturn {
    let op_slots = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: batch_limit,
    };
    let list_payload = IdempotencyStoreCallPayload {
        execution_context: ctx.payload.execution_context,
        operation_slots: op_slots.clone(),
        store_payload: IdempotencyStorePayload {
            input_form: op_slots.to_input_form(),
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit,
                resume_after_key,
                filter,
            })),
        },
    };
    let listed = match call_idempotency_store(
        &ctx.deps.idempotency_store,
        ctx.params.store_call_params.clone(),
        list_payload,
    )
    .await
    {
        Ok(output) => expect_lapsed_records_listed(output)?,
        Err(store_error) => {
            return Err(InstallStageReconcileError::LapsedBatchScanFailed {
                source: Box::new(store_error),
            });
        }
    };

    update_latest_timestamp(latest_timestamp, listed.observed_at_unix_millis);
    if listed.entries.len() >= usize::from(batch_limit) || listed.next_cursor.is_some() {
        emit_scan_batch_bound_event(
            batch_limit,
            listed.entries.len(),
            listed.next_cursor.is_some(),
        );
    }

    let namespace = ctx.params.store_call_params.plan_params.namespace().clone();
    if listed.entries.is_empty() {
        return Ok(InstallStageReconcileOutcome {
            member_id: ctx.params.member_id,
            operation: ctx.admitted_outputs.operation,
            namespace,
            mode: InstallStageReconcileMode::LapsedBatch,
            entries: Vec::new(),
            next_cursor: None,
            observed_at_unix_millis: *latest_timestamp,
        });
    }

    let next_cursor = listed.next_cursor;
    let mut entries = Vec::with_capacity(listed.entries.len());
    for listed_entry in listed.entries {
        match listed_entry {
            LapsedRecordEntry::SagaRun(summary) => {
                let record_key = summary.progress_record.run_key();
                entries.push(InstallStageReconcileEntryOutcome::EscalationNeeded(
                    Box::new(EscalationNeededEntry {
                        stage_key: record_key,
                        reclaimed_fencing_token: None,
                        reason: InstallStageEscalationReason::UnexpectedSagaRunRecord {
                            record_key,
                        },
                    }),
                ));
            }
            LapsedRecordEntry::StageLease(summary) => {
                let execution_key = match summary.stage_key.into_narrowing() {
                    StageIdempotencyKeyNarrowing::SagaRun(record_key) => {
                        entries.push(InstallStageReconcileEntryOutcome::EscalationNeeded(
                            Box::new(EscalationNeededEntry {
                                stage_key: record_key,
                                reclaimed_fencing_token: None,
                                reason: InstallStageEscalationReason::UnexpectedSagaRunRecord {
                                    record_key,
                                },
                            }),
                        ));
                        continue;
                    }
                    StageIdempotencyKeyNarrowing::Execution(exec) => exec,
                };
                let key_scope = execution_key.execution_scope_kind();
                if !is_execution_scope_admitted(
                    key_scope,
                    ctx.admitted_outputs.idempotency_scope,
                    ctx.admitted_outputs.finality_mode,
                ) {
                    entries.push(InstallStageReconcileEntryOutcome::EscalationNeeded(
                        Box::new(EscalationNeededEntry {
                            stage_key: summary.stage_key,
                            reclaimed_fencing_token: None,
                            reason: InstallStageEscalationReason::ExecutionScopeDisallowed {
                                key_scope,
                                plan_scope: ctx.admitted_outputs.idempotency_scope,
                                finality_mode: ctx.admitted_outputs.finality_mode,
                            },
                        }),
                    ));
                    continue;
                }
                let expected_custody = expected_custody_slot_forms(
                    ctx.admitted_outputs,
                    &ctx.payload.stage_input_forms,
                    key_scope,
                );
                let custody_ok = summary.custodied_slot_summaries.len() == expected_custody.len()
                    && summary
                        .custodied_slot_summaries
                        .iter()
                        .zip(expected_custody.iter())
                        .all(|(s, expected)| s.slot_form == *expected);
                if !custody_ok {
                    entries.push(InstallStageReconcileEntryOutcome::EscalationNeeded(
                        Box::new(EscalationNeededEntry {
                            stage_key: summary.stage_key,
                            reclaimed_fencing_token: None,
                            reason: InstallStageEscalationReason::CustodyFormMismatch {
                                expected_slot_count: expected_custody.len(),
                                actual_slot_count: summary.custodied_slot_summaries.len(),
                                operating_mode: ctx.admitted_outputs.operating_mode,
                            },
                        }),
                    ));
                    continue;
                }
                let entry = reconcile_single_execution_key(
                    ctx,
                    execution_key,
                    Some(summary.input_fingerprint),
                    latest_timestamp,
                )
                .await?;
                entries.push(entry);
            }
        }
    }

    Ok(InstallStageReconcileOutcome {
        member_id: ctx.params.member_id,
        operation: ctx.admitted_outputs.operation,
        namespace,
        mode: InstallStageReconcileMode::LapsedBatch,
        entries,
        next_cursor,
        observed_at_unix_millis: *latest_timestamp,
    })
}
