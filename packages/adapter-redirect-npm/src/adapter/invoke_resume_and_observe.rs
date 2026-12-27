//! `IRedirectPort::invoke` `ResumeByKey` (caller key-resume and reconciler-owned reclaimed lease) and non-mutating `IRedirectPort::observe_settlement` for [`super`].

use std::sync::atomic::{AtomicBool, Ordering};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{IdempotencyStoreInputForm, SingleUseCustodySlotForm};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, StageResumeDecision,
};
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectExecutionPayload, RedirectOutputSlotForms,
};
use redirect_port::error::{
    RedirectPostCustodyDisposition, RedirectPreEffectDisposition, RedirectReceiptSlot,
};
use redirect_port::port::{
    RedirectObserveParams, RedirectObservePayload, RedirectPortParams,
    RedirectPortPreEffectErrorParams, RedirectPortValidationError, RedirectSettlementObservation,
};
use redirect_port::reconcile::{
    RedirectOutcomeSlotVersion, RedirectSettledOutput, RedirectSettledOutputCandidate,
    RedirectSettledOutputConstructorParams,
};

use crate::error::{
    NpmRedirectError, NpmRedirectLocalDetail, NpmRedirectLocalPostCustodyParams,
    NpmRedirectLocalPreEffectParams,
};

use super::fs_ops::{FsCallContext, fs_read_npmrc};
use super::host_ops::{HostTransitionArgs, execute_host_operation, is_live_npmrc_drifted};
use super::interface::{
    CachedReclaimedContext, InternalInvokeReturn, InternalObserveReturn, NpmRedirectAdapter,
    RecordedExecutionEntry, RecordedExecutionInputs, RecordedExecutionOutcome, lock_journal,
};
use super::store_ops::{
    SettleOutputArgs, binding_parts_from_form_and_root, map_store_error_to_redirect_error,
    store_settle_output,
};

fn output_forms_align_with_plan(
    forms: &RedirectOutputSlotForms,
    params: &RedirectPortParams,
) -> bool {
    forms.operation == params.plan_params.operation
        && forms.active_scope_form.scoped_binding.scope() == params.plan_params.scope
        && forms.active_scope_form.backup_policy == params.plan_params.backup_policy
}

pub(super) async fn execute_resume_invoke(
    adapter: &NpmRedirectAdapter,
    params: RedirectPortParams,
    payload: RedirectExecutionPayload,
    deadline_millis: u64,
    custody_acquired: &AtomicBool,
) -> InternalInvokeReturn {
    let execution_scope = match params.validate_payload(&payload) {
        Ok(scope) => scope,
        Err(val_err) => {
            return Err(Box::new(val_err.into_redirect_error(
                RedirectPortPreEffectErrorParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use: None,
                },
            )));
        }
    };

    match params.reclaimed_lease_token {
        None => {
            execute_resume_unfenced(
                adapter,
                params,
                payload.idempotency_key,
                execution_scope,
                deadline_millis,
                custody_acquired,
            )
            .await
        }
        Some(fencing_token) => {
            custody_acquired.store(true, Ordering::Release);
            execute_resume_reclaimed_fenced(
                adapter,
                params,
                payload.idempotency_key,
                execution_scope,
                fencing_token,
                deadline_millis,
            )
            .await
        }
    }
}

async fn execute_resume_unfenced(
    adapter: &NpmRedirectAdapter,
    params: RedirectPortParams,
    idempotency_key: ExecutionStageIdempotencyKey,
    execution_scope: ExecutionIdempotencyScopeKind,
    deadline_millis: u64,
    custody_acquired: &AtomicBool,
) -> InternalInvokeReturn {
    let operation = params.plan_params.operation;
    let scope = params.plan_params.scope;

    let (custodied_input_slots, recorded_expected_forms): (
        Vec<SingleUseCustodySlotForm>,
        Option<RedirectOutputSlotForms>,
    ) = {
        let guard = lock_journal(&adapter.journal);
        match guard.executions.get(&idempotency_key) {
            Some(entry) => (
                entry.inputs.custodied_input_slots.clone(),
                Some(entry.inputs.expected_output_forms.clone()),
            ),
            None => (Vec::new(), None),
        }
    };

    let stage_key = idempotency_key.into_stage_idempotency_key();
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let current_ts = adapter.current_observed_unix_millis();

    let resume_res = call_idempotency_store(
        &adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: adapter.store_member,
            plan_params: adapter.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: current_ts,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: stage_key.scope_kind(),
                custodied_input_slots: custodied_input_slots.clone(),
                expected_outcome_form: expected_outcome_form.clone(),
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                    scope_kind: stage_key.scope_kind(),
                    custodied_input_slots,
                    expected_outcome_form: expected_outcome_form.clone(),
                },
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key,
                    expected_fingerprint: None,
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    )
    .await;

    let decision = match resume_res {
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => resp.decision,
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => {
            return Err(Box::new(
                NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
                    operation,
                    scope: Some(scope),
                    execution_scope: Some(execution_scope),
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
                })
                .into_redirect_error(),
            ));
        }
        Err(store_err) => {
            return Err(Box::new(map_store_error_to_redirect_error(
                store_err,
                operation,
                scope,
                Some(execution_scope),
            )));
        }
    };

    match decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let Some(expected_forms) = recorded_expected_forms
                .filter(|forms| output_forms_align_with_plan(forms, &params))
            else {
                return Err(Box::new(
                    NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                        operation,
                        scope: Some(scope),
                        execution_scope: Some(execution_scope),
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
                        unconsumed_presence_nonce: None,
                    })
                    .into_redirect_error(),
                ));
            };
            RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
                expected_forms,
                candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(
                    settled_replay.outcome_record,
                )),
            })
            .map(RedirectSettledOutput::into_output)
            .map_err(|_| {
                Box::new(
                    NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
                        operation,
                        scope: Some(scope),
                        execution_scope: Some(execution_scope),
                        disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                        detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
                    })
                    .into_redirect_error(),
                )
            })
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => {
            custody_acquired.store(true, Ordering::Release);
            let active_token = resumed.active_fencing_token;
            let fingerprint = resumed.recorded_fingerprint.composite_fingerprint();
            let settled_at = adapter.advance_observed_unix_millis(resumed.granted_at_unix_millis);

            let maybe_entry = {
                let guard = lock_journal(&adapter.journal);
                guard.executions.get(&idempotency_key).cloned()
            };
            let Some(entry) = maybe_entry
                .filter(|e| output_forms_align_with_plan(&e.inputs.expected_output_forms, &params))
            else {
                return Err(Box::new(
                    NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
                        operation,
                        scope: Some(scope),
                        execution_scope: Some(execution_scope),
                        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                        detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
                    })
                    .into_redirect_error(),
                ));
            };

            let output = match entry.outcome {
                RecordedExecutionOutcome::Committed(out) => *out,
                RecordedExecutionOutcome::InFlightUnapplied
                | RecordedExecutionOutcome::ObservedServiceState(_) => {
                    execute_host_operation(
                        adapter,
                        HostTransitionArgs {
                            operation,
                            execution_scope,
                            idempotency_key,
                            fencing_token: active_token,
                            expected_output_forms: entry.inputs.expected_output_forms.clone(),
                            authorizing_principal: entry.inputs.authorizing_principal.clone(),
                            scoped_binding: entry.inputs.scoped_binding.clone(),
                            target_binding: entry.inputs.target_binding,
                            loopback_port: entry.inputs.loopback_port,
                            prior_snapshot: entry.inputs.prior_snapshot.clone(),
                            deadline_millis,
                            drift_as_value_refusal: false,
                        },
                    )
                    .await?
                }
            };

            let settled = store_settle_output(
                adapter,
                SettleOutputArgs {
                    operation,
                    scope,
                    execution_scope: Some(execution_scope),
                    idempotency_key,
                    fencing_token: active_token,
                    input_fingerprint: fingerprint,
                    deduplication_identity: None,
                    settled_at_unix_millis: settled_at,
                    expected_output_forms: &entry.inputs.expected_output_forms,
                    output,
                },
            )
            .await?;

            {
                let mut guard = lock_journal(&adapter.journal);
                let _ = guard.executions.insert(
                    idempotency_key,
                    RecordedExecutionEntry {
                        highest_fencing_token: active_token,
                        inputs: entry.inputs,
                        outcome: RecordedExecutionOutcome::Committed(Box::new(settled.clone())),
                    },
                );
            }
            Ok(settled)
        }
    }
}

async fn execute_resume_reclaimed_fenced(
    adapter: &NpmRedirectAdapter,
    params: RedirectPortParams,
    idempotency_key: ExecutionStageIdempotencyKey,
    execution_scope: ExecutionIdempotencyScopeKind,
    fencing_token: FencingToken,
    deadline_millis: u64,
) -> InternalInvokeReturn {
    let operation = params.plan_params.operation;
    let scope = params.plan_params.scope;

    let execution_inputs = {
        let mut guard = lock_journal(&adapter.journal);
        if let Some(existing) = guard.executions.get(&idempotency_key)
            && existing.highest_fencing_token > fencing_token
        {
            return Err(Box::new(
                NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                    operation,
                    scope: Some(scope),
                    execution_scope: Some(execution_scope),
                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                    detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
                    unconsumed_presence_nonce: None,
                })
                .into_redirect_error(),
            ));
        }
        match guard
            .reclaimed_contexts
            .remove(&(idempotency_key, fencing_token))
        {
            Some(ctx) if output_forms_align_with_plan(&ctx.expected_output_forms, &params) => {
                let existing_slots = guard
                    .executions
                    .get(&idempotency_key)
                    .map(|e| e.inputs.custodied_input_slots.clone())
                    .unwrap_or_default();
                RecordedExecutionInputs {
                    expected_output_forms: ctx.expected_output_forms,
                    custodied_input_slots: existing_slots,
                    authorizing_principal: ctx.authorizing_principal,
                    scoped_binding: ctx.scoped_binding,
                    target_binding: ctx.target_binding,
                    loopback_port: ctx.loopback_port,
                    prior_snapshot: ctx.prior_snapshot,
                }
            }
            Some(_) | None => match guard.executions.get(&idempotency_key) {
                Some(existing)
                    if output_forms_align_with_plan(
                        &existing.inputs.expected_output_forms,
                        &params,
                    ) =>
                {
                    existing.inputs.clone()
                }
                Some(_) | None => {
                    return Err(Box::new(
                        NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                            operation,
                            scope: Some(scope),
                            execution_scope: Some(execution_scope),
                            disposition: RedirectPreEffectDisposition::PreEffectFailure,
                            detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
                            unconsumed_presence_nonce: None,
                        })
                        .into_redirect_error(),
                    ));
                }
            },
        }
    };

    let output = execute_host_operation(
        adapter,
        HostTransitionArgs {
            operation,
            execution_scope,
            idempotency_key,
            fencing_token,
            expected_output_forms: execution_inputs.expected_output_forms.clone(),
            authorizing_principal: execution_inputs.authorizing_principal.clone(),
            scoped_binding: execution_inputs.scoped_binding.clone(),
            target_binding: execution_inputs.target_binding,
            loopback_port: execution_inputs.loopback_port,
            prior_snapshot: execution_inputs.prior_snapshot.clone(),
            deadline_millis,
            drift_as_value_refusal: true,
        },
    )
    .await?;

    {
        let mut guard = lock_journal(&adapter.journal);
        let _ = guard.executions.insert(
            idempotency_key,
            RecordedExecutionEntry {
                highest_fencing_token: fencing_token,
                inputs: execution_inputs,
                outcome: RecordedExecutionOutcome::Committed(Box::new(output.clone())),
            },
        );
    }

    Ok(output)
}

pub(super) async fn execute_observe_settlement(
    adapter: &NpmRedirectAdapter,
    params: RedirectObserveParams,
    payload: RedirectObservePayload,
    deadline_millis: u64,
) -> InternalObserveReturn {
    let validated = match params.validate_payload(&payload) {
        Ok(view) => view,
        Err(val_err) => {
            return Err(Box::new(val_err.into_redirect_error(
                RedirectPortPreEffectErrorParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use: None,
                },
            )));
        }
    };

    let target_binding = match binding_parts_from_form_and_root(
        params.expected_active_scope_form.scoped_binding,
        validated.directory_root,
    ) {
        Ok(parts) => parts,
        Err(decl_err) => {
            return Err(Box::new(
                RedirectPortValidationError::DeclarationReceipt {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    source: Box::new(decl_err),
                }
                .into_redirect_error(RedirectPortPreEffectErrorParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use: None,
                }),
            ));
        }
    };

    let existing_outcome = {
        let guard = lock_journal(&adapter.journal);
        guard
            .executions
            .get(&payload.idempotency_key)
            .map(|entry| entry.outcome.clone())
    };
    if let Some(outcome) = existing_outcome {
        match outcome {
            RecordedExecutionOutcome::Committed(output) => {
                return Ok(RedirectSettlementObservation::CommittedOutput(output));
            }
            RecordedExecutionOutcome::ObservedServiceState(settlement) => {
                return Ok(RedirectSettlementObservation::ObservedServiceState(
                    settlement,
                ));
            }
            RecordedExecutionOutcome::InFlightUnapplied => {}
        }
    }

    let fs_ctx = FsCallContext {
        operation: params.plan_params.operation,
        scope: params.plan_params.scope,
        execution_scope: Some(payload.idempotency_key.execution_scope_kind()),
        binding: target_binding,
        idempotency_key: payload.idempotency_key,
        deadline_millis,
    };
    let live_bytes = fs_read_npmrc(adapter, fs_ctx, false).await?;

    if let Some(prior_view) = validated.prior_snapshot.as_ref()
        && params.plan_params.backup_policy == RedirectBackupPolicy::FailClosedOnConfigDrift
        && is_live_npmrc_drifted(
            live_bytes.as_ref(),
            prior_view.applied_config_root,
            &adapter.digest_key,
            params.expected_active_scope_form.applied_config_root_form,
        )
    {
        let observed_ts = adapter.current_observed_unix_millis();
        let settlement =
            ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: observed_ts,
                observed_fact_bytes: Vec::new(),
            })
            .map_err(|prim_err| {
                Box::new(
                NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
                    operation: params.plan_params.operation,
                    scope: Some(params.plan_params.scope),
                    execution_scope: Some(payload.idempotency_key.execution_scope_kind()),
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    detail: NpmRedirectLocalDetail::RedirectDeclaration(
                        redirect_port::declaration::RedirectDeclarationError::IdempotencyPrimitive(
                            prim_err,
                        ),
                    ),
                })
                .into_redirect_error(),
            )
            })?;
        return Ok(RedirectSettlementObservation::ObservedServiceState(
            Box::new(settlement),
        ));
    }

    {
        let mut guard = lock_journal(&adapter.journal);
        let _ = guard.reclaimed_contexts.insert(
            (payload.idempotency_key, params.reclaimed_lease_token),
            CachedReclaimedContext {
                expected_output_forms: validated.expected_output_forms,
                authorizing_principal: payload.authorizing_principal,
                scoped_binding: payload.scoped_binding,
                target_binding,
                loopback_port: params.plan_params.loopback_port,
                prior_snapshot: payload.prior_snapshot.map(|boxed| *boxed),
            },
        );
    }

    Ok(RedirectSettlementObservation::UnappliedOnHost)
}
