//! Lapsed-batch discovery, per-record `ResumeStageByKey` -> `IResolutionStagePort::invoke` dispatch, and cancel-safe pass orchestration for [`super::reconcile_resolution_stage`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    StageIdempotencyKeyNarrowing,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, MAX_SINGLE_USE_CUSTODY_SLOTS,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::IdempotencyStoreRefusalDetail;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, LapsedRecordEntry, ListLapsedRecordsRequest,
    ResumeStageByKeyRequest, StageResumeDecision,
};

use crate::declaration::{
    ResolutionStageExecutionContext, ResolutionStageExecutionContextConstructorParams,
    ResolutionStageInvocationEnvelope, ResolutionStagePayload, ResolutionStagePortParams,
    ResolutionStageResumeInput,
};

use super::interface::{
    NarrowedScannedEntriesReturn, NarrowedScannedStageEntry, ReconciledAlreadySettledFailure,
    ReconciledAlreadySettledOutput, ReconciledDeferredRetry, ReconciledLiveLeaseConflict,
    ResolutionStageReconcileDeps, ResolutionStageReconcileEntry, ResolutionStageReconcileError,
    ResolutionStageReconcileOutcome, ResolutionStageReconcileParams,
    ResolutionStageReconcilePayload, ResolutionStageReconcileReport,
    ResolutionStageReconcileReturn, ResolutionStageReconcileTarget,
    ResolutionStageUnresolvableCause,
};
use super::settlement::{
    ReconcileRunContext, SingleRecordResult, StageErrorAction, classify_stage_error,
    expect_lapsed_records_listed, expect_stage_resumed_or_replay, make_unresolvable_entry,
    settle_committed_output, settle_observed_failure,
};
use super::telemetry::{
    emit_entry_outcome_event, emit_lease_duration_setting_event,
    emit_max_single_use_custody_slots_setting_event, emit_pass_error_event,
    emit_pass_outcome_event, emit_scan_batch_limit_setting_event,
};
use super::validation::{is_custody_slot_compatible, validate_pre_dispatch};

struct SingleRecordInput {
    stage_key: ExecutionStageIdempotencyKey,
    expected_fingerprint: Option<InputFingerprint>,
    expected_custody_slots: Vec<SingleUseCustodySlotForm>,
    fallback_lapsed_token: Option<FencingToken>,
}

async fn reconcile_single_record(
    ctx: &ReconcileRunContext<'_>,
    input: SingleRecordInput,
) -> SingleRecordResult {
    let stage_key = input.stage_key;
    let scope_kind = stage_key.scope_kind();
    let resume_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: ctx.run_key,
            call_started_at_unix_millis: ctx.reconciled_at_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind,
            custodied_input_slots: input.expected_custody_slots.clone(),
            expected_outcome_form: ctx.params.expected_outcome_form.clone(),
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind,
                custodied_input_slots: input.expected_custody_slots.clone(),
                expected_outcome_form: ctx.params.expected_outcome_form.clone(),
            },
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: stage_key.into_stage_idempotency_key(),
                expected_fingerprint: input.expected_fingerprint,
                expected_outcome_form: Some(ctx.params.expected_outcome_form.clone()),
            })),
        },
    };

    let resumed = match call_idempotency_store(
        &ctx.deps.idempotency_store_deps,
        ctx.params.idempotency_store_params.clone(),
        resume_payload,
    )
    .await
    {
        Err(store_error) => match store_error.refusal_detail() {
            Some(IdempotencyStoreRefusalDetail::ReplayedFailure(_)) => {
                let outcome = ResolutionStageReconcileOutcome::AlreadySettledObservedFailure(
                    Box::new(ReconciledAlreadySettledFailure {
                        store_error: Box::new(store_error),
                    }),
                );
                emit_entry_outcome_event(stage_key, outcome.outcome_kind(), 0_u64);
                return SingleRecordResult {
                    entry: ResolutionStageReconcileEntry { stage_key, outcome },
                    observed_at_unix_millis: ctx.reconciled_at_unix_millis,
                };
            }
            Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
                let outcome = ResolutionStageReconcileOutcome::DeferredLiveLeaseConflict(Box::new(
                    ReconciledLiveLeaseConflict {
                        store_error: Box::new(store_error),
                    },
                ));
                emit_entry_outcome_event(stage_key, outcome.outcome_kind(), 0_u64);
                return SingleRecordResult {
                    entry: ResolutionStageReconcileEntry { stage_key, outcome },
                    observed_at_unix_millis: ctx.reconciled_at_unix_millis,
                };
            }
            Some(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
            )
            | None => {
                return make_unresolvable_entry(
                    stage_key,
                    input.fallback_lapsed_token,
                    None,
                    ResolutionStageUnresolvableCause::IdempotencyStore(Box::new(store_error)),
                    ctx.reconciled_at_unix_millis,
                    ctx.reconciled_at_unix_millis,
                );
            }
        },
        Ok(store_output) => match expect_stage_resumed_or_replay(store_output) {
            Ok(resp) => match resp.decision {
                StageResumeDecision::SettledReplay(settled) => {
                    let outcome = ResolutionStageReconcileOutcome::AlreadySettledOutput(Box::new(
                        ReconciledAlreadySettledOutput {
                            settled_replay: *settled,
                        },
                    ));
                    emit_entry_outcome_event(stage_key, outcome.outcome_kind(), 0_u64);
                    return SingleRecordResult {
                        entry: ResolutionStageReconcileEntry { stage_key, outcome },
                        observed_at_unix_millis: ctx.reconciled_at_unix_millis,
                    };
                }
                StageResumeDecision::ReclaimedInFlight(resumed) => *resumed,
            },
            Err(cause) => {
                return make_unresolvable_entry(
                    stage_key,
                    input.fallback_lapsed_token,
                    None,
                    cause,
                    ctx.reconciled_at_unix_millis,
                    ctx.reconciled_at_unix_millis,
                );
            }
        },
    };

    let observed_base = ctx
        .reconciled_at_unix_millis
        .max(resumed.granted_at_unix_millis);
    if resumed.in_flight_custody_slots.len() != input.expected_custody_slots.len() {
        return make_unresolvable_entry(
            stage_key,
            Some(resumed.previous_lapsed_token),
            Some(resumed.active_fencing_token),
            ResolutionStageUnresolvableCause::CustodiedSlotCountMismatch {
                expected_count: input.expected_custody_slots.len(),
                actual_count: resumed.in_flight_custody_slots.len(),
            },
            observed_base,
            ctx.reconciled_at_unix_millis,
        );
    }
    for (slot_index, (&expected_form, actual_slot)) in input
        .expected_custody_slots
        .iter()
        .zip(resumed.in_flight_custody_slots.iter())
        .enumerate()
    {
        if actual_slot.slot_form() != expected_form {
            return make_unresolvable_entry(
                stage_key,
                Some(resumed.previous_lapsed_token),
                Some(resumed.active_fencing_token),
                ResolutionStageUnresolvableCause::CustodiedSlotFormMismatch {
                    slot_index,
                    expected_form,
                    actual_form: actual_slot.slot_form(),
                },
                observed_base,
                ctx.reconciled_at_unix_millis,
            );
        }
    }

    emit_lease_duration_setting_event(
        ctx.params
            .idempotency_store_params
            .plan_params
            .timing_policy()
            .lease_duration_millis(),
    );

    let operation_kind = ctx.params.plan_parameters.operation_kind();
    let execution_context = match ResolutionStageExecutionContext::try_new(
        ResolutionStageExecutionContextConstructorParams {
            operation_kind,
            idempotency_key: stage_key,
            fencing_token: Some(resumed.active_fencing_token),
            input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
            outcome_record_version: ctx.params.outcome_record_version,
        },
    ) {
        Ok(exec_ctx) => exec_ctx,
        Err(decl_err) => {
            return make_unresolvable_entry(
                stage_key,
                Some(resumed.previous_lapsed_token),
                Some(resumed.active_fencing_token),
                ResolutionStageUnresolvableCause::StageDeclaration(decl_err),
                observed_base,
                ctx.reconciled_at_unix_millis,
            );
        }
    };

    let port_params = ResolutionStagePortParams {
        plan_parameters: ctx.params.plan_parameters.clone(),
        accepted_input_form: ctx.params.accepted_input_form,
        expected_output_form: ctx.expected_output_form,
    };
    let stage_payload = ResolutionStagePayload {
        execution_context,
        envelope: ResolutionStageInvocationEnvelope::ResumeByKey(ResolutionStageResumeInput {
            operation_kind,
            input_form: ctx.params.accepted_input_form,
            expected_fencing_token: resumed.active_fencing_token,
            recorded_settlement: None,
        }),
    };

    match ctx
        .registered_member
        .port
        .invoke(port_params, stage_payload)
        .await
    {
        Ok(stage_output) => settle_committed_output(ctx, stage_key, resumed, stage_output).await,
        Err(stage_error) => match classify_stage_error(&stage_error) {
            StageErrorAction::SettleObservation(observation) => {
                settle_observed_failure(ctx, stage_key, resumed, stage_error, observation).await
            }
            StageErrorAction::SettleNoEffect => {
                let observation = match ObservedServiceSettlement::try_new(
                    ObservedServiceSettlementConstructorParams {
                        fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                        observed_at_unix_millis: ctx.reconciled_at_unix_millis,
                        observed_fact_bytes: Vec::new(),
                    },
                ) {
                    Ok(obs) => obs,
                    Err(prim_err) => {
                        return make_unresolvable_entry(
                            stage_key,
                            Some(resumed.previous_lapsed_token),
                            Some(resumed.active_fencing_token),
                            ResolutionStageUnresolvableCause::IdempotencyPrimitive(prim_err),
                            observed_base,
                            ctx.reconciled_at_unix_millis,
                        );
                    }
                };
                settle_observed_failure(ctx, stage_key, resumed, stage_error, observation).await
            }
            StageErrorAction::DeferForRetry => {
                let outcome = super::interface::ResolutionStageReconcileOutcome::DeferredForRetry(
                    Box::new(ReconciledDeferredRetry {
                        previous_lapsed_token: resumed.previous_lapsed_token,
                        reclaimed_fencing_token: resumed.active_fencing_token,
                        stage_error: Box::new(stage_error),
                    }),
                );
                emit_entry_outcome_event(
                    stage_key,
                    outcome.outcome_kind(),
                    observed_base.saturating_sub(ctx.reconciled_at_unix_millis),
                );
                SingleRecordResult {
                    entry: ResolutionStageReconcileEntry { stage_key, outcome },
                    observed_at_unix_millis: observed_base,
                }
            }
            StageErrorAction::EscalateUnresolvable => make_unresolvable_entry(
                stage_key,
                Some(resumed.previous_lapsed_token),
                Some(resumed.active_fencing_token),
                ResolutionStageUnresolvableCause::ResolutionStage(Box::new(stage_error)),
                observed_base,
                ctx.reconciled_at_unix_millis,
            ),
        },
    }
}

fn narrow_scanned_entries(entries: Vec<LapsedRecordEntry>) -> NarrowedScannedEntriesReturn {
    let mut narrowed = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            LapsedRecordEntry::SagaRun(_) => {
                return Err(ResolutionStageReconcileError::UnexpectedLapsedRecordTable {
                    expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    actual_table: IdempotencyRecordTableKind::SagaRuns,
                });
            }
            LapsedRecordEntry::StageLease(summary) => match summary.stage_key.into_narrowing() {
                StageIdempotencyKeyNarrowing::SagaRun(_) => {
                    return Err(ResolutionStageReconcileError::UnexpectedLapsedRecordTable {
                        expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        actual_table: IdempotencyRecordTableKind::SagaRuns,
                    });
                }
                StageIdempotencyKeyNarrowing::Execution(exec_key) => {
                    narrowed.push(NarrowedScannedStageEntry {
                        stage_key: exec_key,
                        summary,
                    });
                }
            },
        }
    }
    Ok(narrowed)
}

pub(super) async fn execute_reconcile(
    deps: &ResolutionStageReconcileDeps,
    params: ResolutionStageReconcileParams,
    payload: ResolutionStageReconcilePayload,
) -> ResolutionStageReconcileReturn {
    let validated = match validate_pre_dispatch(deps, &params, &payload) {
        Ok(v) => v,
        Err(err) => {
            emit_pass_error_event(&params, &err, 0_u64);
            return Err(err);
        }
    };

    let ctx = ReconcileRunContext {
        deps,
        params: &params,
        registered_member: &validated.registered_member,
        expected_output_form: validated.expected_output_form,
        slot_zero_declaration: validated.slot_zero_declaration,
        run_key: payload.run_key,
        reconciled_at_unix_millis: payload.reconciled_at_unix_millis,
    };

    match payload.target {
        ResolutionStageReconcileTarget::ScanLapsedBatch {
            resume_after_key,
            filter,
        } => {
            let list_payload = IdempotencyStoreCallPayload {
                execution_context: IdempotencyCallExecutionContext {
                    run_key: ctx.run_key,
                    call_started_at_unix_millis: ctx.reconciled_at_unix_millis,
                },
                operation_slots: IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    max_records: params.scan_batch_limit,
                },
                store_payload: IdempotencyStorePayload {
                    input_form: IdempotencyStoreInputForm::ListLapsedRecords {
                        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        max_records: params.scan_batch_limit,
                    },
                    input: IdempotencyStoreInput::ListLapsedRecords(Box::new(
                        ListLapsedRecordsRequest {
                            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                            batch_limit: params.scan_batch_limit,
                            resume_after_key,
                            filter,
                        },
                    )),
                },
            };

            let listed = match call_idempotency_store(
                &deps.idempotency_store_deps,
                params.idempotency_store_params.clone(),
                list_payload,
            )
            .await
            {
                Ok(store_output) => match expect_lapsed_records_listed(store_output) {
                    Ok(listed) => *listed,
                    Err(err) => {
                        emit_pass_error_event(&params, &err, 0_u64);
                        return Err(err);
                    }
                },
                Err(store_error) => {
                    let err =
                        ResolutionStageReconcileError::IdempotencyStore(Box::new(store_error));
                    emit_pass_error_event(&params, &err, 0_u64);
                    return Err(err);
                }
            };

            if listed.table_kind != IdempotencyRecordTableKind::StageLeasesAndOutcomes {
                let err = ResolutionStageReconcileError::UnexpectedLapsedRecordTable {
                    expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    actual_table: listed.table_kind,
                };
                emit_pass_error_event(&params, &err, 0_u64);
                return Err(err);
            }

            let narrowed = match narrow_scanned_entries(listed.entries) {
                Ok(items) => items,
                Err(err) => {
                    emit_pass_error_event(&params, &err, 0_u64);
                    return Err(err);
                }
            };

            let scanned_count = narrowed.len();
            if narrowed.is_empty() {
                let report = ResolutionStageReconcileReport {
                    operating_mode: params.plan_parameters.operating_mode(),
                    operation_kind: params.plan_parameters.operation_kind(),
                    member_id: params.member_id,
                    expected_output_form: validated.expected_output_form,
                    observed_at_unix_millis: listed.observed_at_unix_millis,
                    next_cursor: listed.next_cursor,
                    entries: Vec::new(),
                };
                emit_pass_outcome_event(&report, payload.reconciled_at_unix_millis);
                return Ok(report);
            }

            let mut entries = Vec::with_capacity(scanned_count);
            for NarrowedScannedStageEntry {
                stage_key: exec_key,
                summary,
            } in narrowed
            {
                if summary.custodied_slot_summaries.len() > MAX_SINGLE_USE_CUSTODY_SLOTS {
                    emit_max_single_use_custody_slots_setting_event(
                        summary.custodied_slot_summaries.len(),
                    );
                    let res = make_unresolvable_entry(
                        exec_key,
                        Some(summary.lapsed_fencing_token),
                        None,
                        ResolutionStageUnresolvableCause::CustodiedSlotCountMismatch {
                            expected_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
                            actual_count: summary.custodied_slot_summaries.len(),
                        },
                        listed.observed_at_unix_millis,
                        ctx.reconciled_at_unix_millis,
                    );
                    entries.push(res.entry);
                    continue;
                }
                let mut incompatible = None;
                for (slot_index, slot_summary) in
                    summary.custodied_slot_summaries.iter().enumerate()
                {
                    if !is_custody_slot_compatible(
                        params.accepted_input_form,
                        slot_summary.slot_form,
                    ) {
                        incompatible = Some((slot_index, slot_summary.slot_form));
                        break;
                    }
                }
                if let Some((slot_index, slot_form)) = incompatible {
                    let res = make_unresolvable_entry(
                        exec_key,
                        Some(summary.lapsed_fencing_token),
                        None,
                        ResolutionStageUnresolvableCause::IncompatibleCustodiedSlot {
                            slot_index,
                            slot_form,
                        },
                        listed.observed_at_unix_millis,
                        ctx.reconciled_at_unix_millis,
                    );
                    entries.push(res.entry);
                    continue;
                }
                let expected_custody_slots = summary
                    .custodied_slot_summaries
                    .iter()
                    .map(|s| s.slot_form)
                    .collect();
                let res = reconcile_single_record(
                    &ctx,
                    SingleRecordInput {
                        stage_key: exec_key,
                        expected_fingerprint: Some(summary.input_fingerprint),
                        expected_custody_slots,
                        fallback_lapsed_token: Some(summary.lapsed_fencing_token),
                    },
                )
                .await;
                entries.push(res.entry);
            }

            if scanned_count >= usize::from(params.scan_batch_limit) {
                emit_scan_batch_limit_setting_event(params.scan_batch_limit, "saturated");
            }

            let report = ResolutionStageReconcileReport {
                operating_mode: params.plan_parameters.operating_mode(),
                operation_kind: params.plan_parameters.operation_kind(),
                member_id: params.member_id,
                expected_output_form: validated.expected_output_form,
                observed_at_unix_millis: listed.observed_at_unix_millis,
                next_cursor: listed.next_cursor,
                entries,
            };
            emit_pass_outcome_event(&report, payload.reconciled_at_unix_millis);
            Ok(report)
        }
        ResolutionStageReconcileTarget::SingleStageKey {
            stage_key,
            expected_fingerprint,
            custodied_input_slots,
        } => {
            let res = reconcile_single_record(
                &ctx,
                SingleRecordInput {
                    stage_key,
                    expected_fingerprint,
                    expected_custody_slots: custodied_input_slots,
                    fallback_lapsed_token: None,
                },
            )
            .await;
            let report = ResolutionStageReconcileReport {
                operating_mode: params.plan_parameters.operating_mode(),
                operation_kind: params.plan_parameters.operation_kind(),
                member_id: params.member_id,
                expected_output_form: validated.expected_output_form,
                observed_at_unix_millis: res.observed_at_unix_millis,
                next_cursor: None,
                entries: vec![res.entry],
            };
            emit_pass_outcome_event(&report, payload.reconciled_at_unix_millis);
            Ok(report)
        }
    }
}
