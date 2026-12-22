//! Async lapsed-lease reconciliation execution engine for [`super::reconcile_lapsed_identity_stage_leases`].

use boundary_wrappers::idempotency_primitives::{
    MIN_ISSUED_AT_UNIX_MILLIS, StageIdempotencyKeyNarrowing,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyStoreCallParams, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::IdempotencyRecordTableKind;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, LapsedRecordEntry, ListLapsedRecordsRequest,
};

use crate::acceptance::{IdentityStageAcceptanceParams, admit_identity_stage_composition};
use crate::declaration::{
    IdentityStageFinalityMode, IdentityStageInvocationEnvelope, IdentityStageOperationKind,
    IdentityStageOutputFormBundle, IdentityStagePayload, IdentityStagePortParams,
    IdentityStageSideEffectDeclaration,
};
use crate::error::{
    IdentityStageDisposition, IdentityStageFailedCapability, IdentityStageRecoveryAction,
    IdentityStageRefusalDetail,
};

use super::interface::{
    IdentityStageEscalationCandidate, IdentityStageEscalationCause, IdentityStageEscalationReason,
    IdentityStageReconcileDeps, IdentityStageReconcileEntryOutcome,
    IdentityStageReconcileEntryRecord, IdentityStageReconcileError, IdentityStageReconcileMember,
    IdentityStageReconcileParams, IdentityStageReconcilePayload, IdentityStageReconcileReport,
    IdentityStageReconcileReturn, MAX_RECONCILE_BATCH_RECORDS, MIN_RECONCILE_BATCH_RECORDS,
};
use super::telemetry::{
    emit_cursor_pagination_bound_event, emit_entry_escalation_event, emit_error_outcome_event,
    emit_lapsed_lease_observed_event, emit_live_lease_conflict_deferred_event,
    emit_scan_batch_limit_bound_event, emit_success_outcome_event, store_error_duration_millis,
};
use super::validation::{
    check_output_conformance, check_stage_lease_policy,
    refuse_member_declaration_identifier_mismatch, validate_and_assemble_effective_filter,
    validate_store_list_output,
};

struct ReconcilePassCounters {
    settled_output_count: usize,
    settled_observed_failure_count: usize,
    settled_already_claimed_count: usize,
    deferred_live_lease_count: usize,
    escalated_count: usize,
}

impl ReconcilePassCounters {
    const fn zero() -> Self {
        Self {
            settled_output_count: 0,
            settled_observed_failure_count: 0,
            settled_already_claimed_count: 0,
            deferred_live_lease_count: 0,
            escalated_count: 0,
        }
    }
}

struct EntryReconcileContext<'a> {
    member: &'a IdentityStageReconcileMember,
    params: &'a IdentityStageReconcileParams,
    operation: IdentityStageOperationKind,
    finality_mode: IdentityStageFinalityMode,
    expected_output_bundle: &'a IdentityStageOutputFormBundle,
    observed_at_unix_millis: u64,
}

async fn reconcile_single_entry(
    ctx: &EntryReconcileContext<'_>,
    entry: LapsedRecordEntry,
    counters: &mut ReconcilePassCounters,
) -> IdentityStageReconcileEntryRecord {
    let summary = match entry {
        LapsedRecordEntry::SagaRun(saga_summary) => {
            let run_key = saga_summary.progress_record.run_key();
            let lapsed_fencing_token = saga_summary.lapsed_fencing_token;
            let lease_expires_at_unix_millis = saga_summary.lease_expires_at_unix_millis;
            emit_lapsed_lease_observed_event(
                lapsed_fencing_token,
                lease_expires_at_unix_millis,
                ctx.observed_at_unix_millis,
            );
            let reason = IdentityStageEscalationReason::UnexpectedSagaRunRecord;
            let failed_capability = IdentityStageFailedCapability::IdempotencyCustody;
            let recovery_action = IdentityStageRecoveryAction::ReconcileInFlightStage;
            emit_entry_escalation_event(
                reason,
                failed_capability,
                recovery_action,
                lapsed_fencing_token,
            );
            counters.escalated_count = counters.escalated_count.saturating_add(1);
            return IdentityStageReconcileEntryRecord {
                stage_key: run_key,
                lapsed_fencing_token,
                lease_expires_at_unix_millis,
                outcome: IdentityStageReconcileEntryOutcome::EscalationRequired(Box::new(
                    IdentityStageEscalationCandidate {
                        stage_key: run_key,
                        lapsed_fencing_token,
                        lease_expires_at_unix_millis,
                        operation_kind: ctx.operation,
                        finality_mode: ctx.finality_mode,
                        escalation_reason: reason,
                        failed_capability,
                        recovery_action,
                        deduplication_summary: None,
                        custodied_slot_summaries: Vec::new(),
                        cause: IdentityStageEscalationCause::UnexpectedSagaRunEntry { run_key },
                    },
                )),
            };
        }
        LapsedRecordEntry::StageLease(summary) => *summary,
    };

    let stage_key = summary.stage_key;
    let lapsed_fencing_token = summary.lapsed_fencing_token;
    let lease_expires_at_unix_millis = summary.lease_expires_at_unix_millis;
    emit_lapsed_lease_observed_event(
        lapsed_fencing_token,
        lease_expires_at_unix_millis,
        ctx.observed_at_unix_millis,
    );

    let execution_key = match stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(key) => key,
        StageIdempotencyKeyNarrowing::SagaRun(saga_key) => {
            let reason = IdentityStageEscalationReason::InvalidStageKeyScope;
            let failed_capability = IdentityStageFailedCapability::IdempotencyCustody;
            let recovery_action = IdentityStageRecoveryAction::ReconcileInFlightStage;
            emit_entry_escalation_event(
                reason,
                failed_capability,
                recovery_action,
                lapsed_fencing_token,
            );
            counters.escalated_count = counters.escalated_count.saturating_add(1);
            return IdentityStageReconcileEntryRecord {
                stage_key,
                lapsed_fencing_token,
                lease_expires_at_unix_millis,
                outcome: IdentityStageReconcileEntryOutcome::EscalationRequired(Box::new(
                    IdentityStageEscalationCandidate {
                        stage_key,
                        lapsed_fencing_token,
                        lease_expires_at_unix_millis,
                        operation_kind: ctx.operation,
                        finality_mode: ctx.finality_mode,
                        escalation_reason: reason,
                        failed_capability,
                        recovery_action,
                        deduplication_summary: summary.deduplication_summary,
                        custodied_slot_summaries: summary.custodied_slot_summaries,
                        cause: IdentityStageEscalationCause::InvalidStageKeyScope {
                            scope_kind: saga_key.scope_kind(),
                        },
                    },
                )),
            };
        }
    };

    if let Some(violation) = check_stage_lease_policy(
        &ctx.params.identity_stage_plan_params,
        &summary.custodied_slot_summaries,
        summary.deduplication_summary,
    ) {
        let (failed_capability, recovery_action) = if violation.is_memory_only_custody {
            (
                IdentityStageFailedCapability::IdempotencyCustody,
                IdentityStageRecoveryAction::VerifyCustodyAndRollback,
            )
        } else {
            (
                IdentityStageFailedCapability::from_operation_kind(ctx.operation),
                IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings,
            )
        };
        emit_entry_escalation_event(
            violation.reason,
            failed_capability,
            recovery_action,
            lapsed_fencing_token,
        );
        counters.escalated_count = counters.escalated_count.saturating_add(1);
        return IdentityStageReconcileEntryRecord {
            stage_key,
            lapsed_fencing_token,
            lease_expires_at_unix_millis,
            outcome: IdentityStageReconcileEntryOutcome::EscalationRequired(Box::new(
                IdentityStageEscalationCandidate {
                    stage_key,
                    lapsed_fencing_token,
                    lease_expires_at_unix_millis,
                    operation_kind: ctx.operation,
                    finality_mode: ctx.finality_mode,
                    escalation_reason: violation.reason,
                    failed_capability,
                    recovery_action,
                    deduplication_summary: summary.deduplication_summary,
                    custodied_slot_summaries: summary.custodied_slot_summaries,
                    cause: violation.cause,
                },
            )),
        };
    }

    let invoke_result = ctx
        .member
        .port
        .invoke(
            IdentityStagePortParams {
                plan_params: ctx.params.identity_stage_plan_params.clone(),
            },
            IdentityStagePayload {
                idempotency_key: execution_key,
                envelope: IdentityStageInvocationEnvelope::ResumeByKey,
            },
        )
        .await;

    let outcome = match invoke_result {
        Ok(output) => match check_output_conformance(ctx.expected_output_bundle, &output) {
            None => {
                counters.settled_output_count = counters.settled_output_count.saturating_add(1);
                IdentityStageReconcileEntryOutcome::SettledOutput(Box::new(output))
            }
            Some(mismatch) => {
                let reason = IdentityStageEscalationReason::OutputConformanceMismatch;
                let failed_capability =
                    IdentityStageFailedCapability::from_operation_kind(ctx.operation);
                let recovery_action = IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan;
                emit_entry_escalation_event(
                    reason,
                    failed_capability,
                    recovery_action,
                    lapsed_fencing_token,
                );
                counters.escalated_count = counters.escalated_count.saturating_add(1);
                IdentityStageReconcileEntryOutcome::EscalationRequired(Box::new(
                    IdentityStageEscalationCandidate {
                        stage_key,
                        lapsed_fencing_token,
                        lease_expires_at_unix_millis,
                        operation_kind: ctx.operation,
                        finality_mode: ctx.finality_mode,
                        escalation_reason: reason,
                        failed_capability,
                        recovery_action,
                        deduplication_summary: summary.deduplication_summary,
                        custodied_slot_summaries: summary.custodied_slot_summaries,
                        cause: IdentityStageEscalationCause::OutputMismatch(mismatch),
                    },
                ))
            }
        },
        Err(error) => match error.refusal_detail() {
            Some(IdentityStageRefusalDetail::ReplayedFailure { outcome }) => {
                let outcome = outcome.clone();
                let recovery_action = error.recovery_action();
                counters.settled_observed_failure_count =
                    counters.settled_observed_failure_count.saturating_add(1);
                IdentityStageReconcileEntryOutcome::SettledObservedFailure {
                    outcome,
                    recovery_action,
                }
            }
            Some(IdentityStageRefusalDetail::AlreadyClaimedSingleUseOutput) => {
                let recovery_action = error.recovery_action();
                counters.settled_already_claimed_count =
                    counters.settled_already_claimed_count.saturating_add(1);
                IdentityStageReconcileEntryOutcome::SettledAlreadyClaimed { recovery_action }
            }
            Some(IdentityStageRefusalDetail::LiveLeaseConflict) => {
                emit_live_lease_conflict_deferred_event(
                    lapsed_fencing_token,
                    lease_expires_at_unix_millis,
                );
                counters.deferred_live_lease_count =
                    counters.deferred_live_lease_count.saturating_add(1);
                IdentityStageReconcileEntryOutcome::DeferredLiveLeaseConflict
            }
            Some(
                IdentityStageRefusalDetail::ReceiptFormRefusal { .. }
                | IdentityStageRefusalDetail::UnselectedIdentifier { .. }
                | IdentityStageRefusalDetail::KeyPayloadMismatch,
            )
            | None => {
                let reason = match error.disposition() {
                    IdentityStageDisposition::ValueRefusal => {
                        IdentityStageEscalationReason::StageValueRefusal
                    }
                    IdentityStageDisposition::PreEffectFailure => {
                        IdentityStageEscalationReason::PreEffectMemberFailure
                    }
                    IdentityStageDisposition::SettledPostEffectFailure => {
                        IdentityStageEscalationReason::SettledPostEffectMemberFailure
                    }
                    IdentityStageDisposition::AmbiguousInFlightFailure => {
                        IdentityStageEscalationReason::AmbiguousInFlightMemberFailure
                    }
                };
                let failed_capability = error.failed_capability();
                let recovery_action = error.recovery_action();
                emit_entry_escalation_event(
                    reason,
                    failed_capability,
                    recovery_action,
                    lapsed_fencing_token,
                );
                counters.escalated_count = counters.escalated_count.saturating_add(1);
                IdentityStageReconcileEntryOutcome::EscalationRequired(Box::new(
                    IdentityStageEscalationCandidate {
                        stage_key,
                        lapsed_fencing_token,
                        lease_expires_at_unix_millis,
                        operation_kind: ctx.operation,
                        finality_mode: ctx.finality_mode,
                        escalation_reason: reason,
                        failed_capability,
                        recovery_action,
                        deduplication_summary: summary.deduplication_summary,
                        custodied_slot_summaries: summary.custodied_slot_summaries,
                        cause: IdentityStageEscalationCause::PortError(Box::new(error)),
                    },
                ))
            }
        },
    };

    IdentityStageReconcileEntryRecord {
        stage_key,
        lapsed_fencing_token,
        lease_expires_at_unix_millis,
        outcome,
    }
}

pub(super) async fn execute_reconcile_lapsed_identity_stage_leases(
    deps: &IdentityStageReconcileDeps,
    params: IdentityStageReconcileParams,
    payload: IdentityStageReconcilePayload,
) -> IdentityStageReconcileReturn {
    let member = match deps
        .identity_stage_members
        .get(&params.identity_stage_identifier)
    {
        Some(member) => member,
        None => {
            let error = IdentityStageReconcileError::UnselectedIdentityStageMember {
                identifier: params.identity_stage_identifier,
            };
            emit_error_outcome_event(&error, 0_u64);
            return Err(error);
        }
    };

    if member.declaration.identifier() != params.identity_stage_identifier {
        return Err(refuse_member_declaration_identifier_mismatch(
            params.identity_stage_identifier,
            member.declaration.identifier(),
        ));
    }

    let expected_output_bundle =
        match admit_identity_stage_composition(IdentityStageAcceptanceParams {
            declaration: &member.declaration,
            plan_params: &params.identity_stage_plan_params,
            input_forms: params.expected_input_forms,
        }) {
            Ok(bundle) => bundle,
            Err(refusal) => {
                let error = IdentityStageReconcileError::StageCompositionRefused(Box::new(refusal));
                emit_error_outcome_event(&error, 0_u64);
                return Err(error);
            }
        };

    let operation = params.identity_stage_plan_params.operation_kind();
    let (finality_mode, crash_repetition) =
        match member.declaration.side_effect_declaration_for(operation) {
            Some(IdentityStageSideEffectDeclaration::Irreversible(irreversible)) => (
                irreversible.finality.finality_mode(),
                irreversible.crash_repetition,
            ),
            Some(IdentityStageSideEffectDeclaration::NonIrreversible { .. }) | None => {
                let error = IdentityStageReconcileError::OperationNotIrreversible { operation };
                emit_error_outcome_event(&error, 0_u64);
                return Err(error);
            }
        };

    if params.max_lapsed_records_per_pass < MIN_RECONCILE_BATCH_RECORDS
        || params.max_lapsed_records_per_pass > MAX_RECONCILE_BATCH_RECORDS
    {
        emit_scan_batch_limit_bound_event(
            params.max_lapsed_records_per_pass,
            MIN_RECONCILE_BATCH_RECORDS,
            MAX_RECONCILE_BATCH_RECORDS,
        );
        let error = IdentityStageReconcileError::InvalidScanBatchLimit {
            requested_records: params.max_lapsed_records_per_pass,
            min_records: MIN_RECONCILE_BATCH_RECORDS,
            max_records: MAX_RECONCILE_BATCH_RECORDS,
        };
        emit_error_outcome_event(&error, 0_u64);
        return Err(error);
    }

    if payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        let error = IdentityStageReconcileError::ExecutionTimestampZero;
        emit_error_outcome_event(&error, 0_u64);
        return Err(error);
    }

    if let Some(cursor) = payload.resume_after_key
        && !IdempotencyRecordTableKind::StageLeasesAndOutcomes
            .admits_scope_kind(cursor.scope_kind())
    {
        let error = IdentityStageReconcileError::ResumeCursorScopeInvalid {
            scope_kind: cursor.scope_kind(),
        };
        emit_error_outcome_event(&error, 0_u64);
        return Err(error);
    }

    let effective_filter = match validate_and_assemble_effective_filter(
        &params.identity_stage_plan_params,
        payload.record_filter,
    ) {
        Ok(filter) => filter,
        Err(refusal) => {
            let error = IdentityStageReconcileError::InvalidRecordFilter(refusal);
            emit_error_outcome_event(&error, 0_u64);
            return Err(error);
        }
    };

    let operation_slots = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: params.max_lapsed_records_per_pass,
    };
    let input_form = operation_slots.to_input_form();
    let store_call_params = IdempotencyStoreCallParams {
        identifier: params.store_identifier,
        plan_params: params.store_plan_params.clone(),
    };
    let store_call_payload = IdempotencyStoreCallPayload {
        execution_context: payload.execution_context,
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit: params.max_lapsed_records_per_pass,
                resume_after_key: payload.resume_after_key,
                filter: effective_filter,
            })),
        },
    };

    let store_output = match call_idempotency_store(
        &deps.idempotency_store,
        store_call_params,
        store_call_payload,
    )
    .await
    {
        Ok(output) => output,
        Err(store_error) => {
            let duration_millis = store_error_duration_millis(
                &store_error,
                payload.execution_context.call_started_at_unix_millis,
            );
            let error = IdentityStageReconcileError::StoreListFailed(Box::new(store_error));
            emit_error_outcome_event(&error, duration_millis);
            return Err(error);
        }
    };

    let (listed, duration_millis) = validate_store_list_output(
        store_output,
        params.max_lapsed_records_per_pass,
        payload.resume_after_key,
        payload.execution_context.call_started_at_unix_millis,
    )?;

    let observed_at_unix_millis = listed.observed_at_unix_millis;
    let next_cursor = listed.next_cursor;

    if listed.entries.is_empty() {
        if next_cursor.is_some() {
            emit_cursor_pagination_bound_event(0, params.max_lapsed_records_per_pass);
        }
        let report = IdentityStageReconcileReport {
            store_identifier: params.store_identifier,
            identity_stage_identifier: params.identity_stage_identifier,
            operation_kind: operation,
            finality_mode,
            crash_repetition,
            observed_at_unix_millis,
            scanned_count: 0,
            settled_output_count: 0,
            settled_observed_failure_count: 0,
            settled_already_claimed_count: 0,
            deferred_live_lease_count: 0,
            escalated_count: 0,
            next_cursor,
            entries: Vec::new(),
        };
        emit_success_outcome_event(&report, duration_millis);
        return Ok(report);
    }

    let entry_ctx = EntryReconcileContext {
        member,
        params: &params,
        operation,
        finality_mode,
        expected_output_bundle: &expected_output_bundle,
        observed_at_unix_millis,
    };
    let mut counters = ReconcilePassCounters::zero();
    let mut entries = Vec::with_capacity(listed.entries.len());
    for entry in listed.entries {
        let record = reconcile_single_entry(&entry_ctx, entry, &mut counters).await;
        entries.push(record);
    }

    let scanned_count = entries.len();
    if next_cursor.is_some() {
        emit_cursor_pagination_bound_event(scanned_count, params.max_lapsed_records_per_pass);
    }
    let report = IdentityStageReconcileReport {
        store_identifier: params.store_identifier,
        identity_stage_identifier: params.identity_stage_identifier,
        operation_kind: operation,
        finality_mode,
        crash_repetition,
        observed_at_unix_millis,
        scanned_count,
        settled_output_count: counters.settled_output_count,
        settled_observed_failure_count: counters.settled_observed_failure_count,
        settled_already_claimed_count: counters.settled_already_claimed_count,
        deferred_live_lease_count: counters.deferred_live_lease_count,
        escalated_count: counters.escalated_count,
        next_cursor,
        entries,
    };
    emit_success_outcome_event(&report, duration_millis);
    Ok(report)
}
