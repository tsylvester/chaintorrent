//! Post-invoke `CasOutput` conformance validation, fenced `SettleStageOutcome` commits (output products and observed service settlements), and single-use ticket custody commit/extraction for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest,
};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{CasFinalityMode, CasOperationKind, CasOutputSlotForms};
use crate::error::CasError;
use crate::port::{CasCommitVisibility, CasOutput};

use super::interface::{
    CAS_RECONCILE_OUTCOME_SLOT_INDEX, CasObservedFactFrame, CasOutcomeSlotFrame,
    CasOutcomeSlotFrameConstructorParams, CasOutcomeSlotSource, CasReconcileCommittedReport,
    CasReconcileDeps, CasReconcileError, CasReconcileExecutionPath, CasReconcileParams,
    CasReconcilePayload, CasReconcileSettledFailure, CasReconcileSuccessReturn,
    CasReconcileUnresolvedCause, CasReconcileUnresolvedFailure, CasValidObservedFactParams,
    TimedCasReconcileOutcome,
};
use super::telemetry::emit_cas_refusal_setting_events;
use super::validation::{
    ValidatedPreStoreContext, ValidatedReclaimedLease, output_verified_root,
    store_output_operation_kind,
};

pub(super) fn commit_reconstructed_ticket_to_durable_custody(ticket: Option<SingleUseWrapper>) {
    if let Some(wrapper) = ticket {
        let _ = wrapper.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        });
    }
}

pub(super) fn build_unresolved_error(
    stage_key: ExecutionStageIdempotencyKey,
    reclaimed: &ValidatedReclaimedLease,
    execution_path: CasReconcileExecutionPath,
    cause: CasReconcileUnresolvedCause,
) -> CasReconcileError {
    CasReconcileError::UnresolvedInFlight(Box::new(CasReconcileUnresolvedFailure {
        stage_key,
        active_fencing_token: reclaimed.active_fencing_token,
        execution_path,
        cause,
    }))
}

fn validate_post_invoke_output(
    params: &CasReconcileParams,
    expected_cas_output_forms: &CasOutputSlotForms,
    reclaimed: &ValidatedReclaimedLease,
    expected_root: Option<CtMerkle512Root>,
    cas_output: &CasOutput,
) -> Result<(), CasReconcileUnresolvedCause> {
    let expected_operation = params.cas_plan_params.operation;
    let actual_operation = cas_output.operation_kind();
    if actual_operation != expected_operation {
        return Err(CasReconcileUnresolvedCause::EmittedOperationMismatch {
            expected_operation,
            actual_operation,
        });
    }
    let actual_forms = cas_output.output_slot_forms();
    if &actual_forms != expected_cas_output_forms {
        return Err(
            CasReconcileUnresolvedCause::EmittedOutputSlotFormsMismatch {
                expected_forms: Box::new(expected_cas_output_forms.clone()),
                actual_forms: Box::new(actual_forms),
            },
        );
    }
    let actual_token = cas_output.settled_fencing_token();
    if actual_token != Some(reclaimed.active_fencing_token) {
        return Err(CasReconcileUnresolvedCause::SettledFencingTokenMismatch {
            expected_token: reclaimed.active_fencing_token,
            actual_token,
        });
    }
    if expected_operation == CasOperationKind::CommitArtifact
        && params.cas_plan_params.requested_finality == Some(CasFinalityMode::Resumable)
        && let CasOutput::CommitArtifact(out) = cas_output
        && out.committed_artifact.commit_visibility
            == CasCommitVisibility::ProvisionalAwaitingFinalizer
    {
        return Err(CasReconcileUnresolvedCause::ResumableCommitRemainsProvisional);
    }
    if let Some(req_root) = expected_root
        && let Some(emitted_root) = output_verified_root(cas_output)
        && emitted_root != req_root
    {
        return Err(CasReconcileUnresolvedCause::EmittedRootMismatch {
            expected_root: Box::new(req_root),
            actual_root: Box::new(emitted_root),
        });
    }
    cas_output
        .validate_receipt()
        .map_err(|err| CasReconcileUnresolvedCause::EmittedReceiptValidation(Box::new(err)))
}

pub(super) struct SettlementContext<'a> {
    pub(super) deps: &'a CasReconcileDeps,
    pub(super) params: &'a CasReconcileParams,
    pub(super) payload: &'a CasReconcilePayload,
    pub(super) pre_store: &'a ValidatedPreStoreContext<'a>,
    pub(super) reclaimed: &'a ValidatedReclaimedLease,
    pub(super) execution_path: CasReconcileExecutionPath,
}

pub(super) async fn settle_committed_output(
    sc: SettlementContext<'_>,
    cas_output: CasOutput,
) -> TimedCasReconcileOutcome {
    let SettlementContext {
        deps,
        params,
        payload,
        pre_store: ctx,
        reclaimed,
        execution_path,
    } = sc;
    let expected_root = payload
        .expected_target_root
        .or(reclaimed.recorded_root)
        .or(ctx.rerun_decoded_root);
    if let Err(cause) = validate_post_invoke_output(
        params,
        &ctx.expected_cas_output_forms,
        reclaimed,
        expected_root,
        &cas_output,
    ) {
        let duration_millis = reclaimed
            .granted_at_unix_millis
            .saturating_sub(payload.observed_at_unix_millis);
        return TimedCasReconcileOutcome {
            outcome: Err(build_unresolved_error(
                ctx.exec_stage_key,
                reclaimed,
                execution_path,
                cause,
            )),
            duration_millis,
        };
    }
    let frame = match CasOutcomeSlotFrame::try_new(CasOutcomeSlotFrameConstructorParams {
        source: CasOutcomeSlotSource::MutatingOutput(&cas_output),
    }) {
        Ok(frame) => frame,
        Err(err) => {
            return TimedCasReconcileOutcome {
                outcome: Err(build_unresolved_error(
                    ctx.exec_stage_key,
                    reclaimed,
                    execution_path,
                    CasReconcileUnresolvedCause::OutcomeEncoding(Box::new(err)),
                )),
                duration_millis: reclaimed
                    .granted_at_unix_millis
                    .saturating_sub(payload.observed_at_unix_millis),
            };
        }
    };
    let settled_slot = match frame.into_settled_output_slot() {
        Ok(slot) => slot,
        Err(err) => {
            return TimedCasReconcileOutcome {
                outcome: Err(build_unresolved_error(
                    ctx.exec_stage_key,
                    reclaimed,
                    execution_path,
                    CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(Box::new(err)),
                )),
                duration_millis: reclaimed
                    .granted_at_unix_millis
                    .saturating_sub(payload.observed_at_unix_millis),
            };
        }
    };
    let record_version = ctx.cas_member.declaration.outcome_record_version();
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: CAS_RECONCILE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: record_version,
            output_slot: slot_decl,
        });
    let settled_at_unix_millis = payload
        .observed_at_unix_millis
        .max(reclaimed.granted_at_unix_millis)
        .max(payload.stage_key.issued_at_unix_millis());
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version,
            fencing_token: reclaimed.active_fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts {
                slots: vec![settled_slot],
            },
        }) {
            Ok(env) => env,
            Err(err) => {
                return TimedCasReconcileOutcome {
                    outcome: Err(build_unresolved_error(
                        ctx.exec_stage_key,
                        reclaimed,
                        execution_path,
                        CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(Box::new(err)),
                    )),
                    duration_millis: reclaimed
                        .granted_at_unix_millis
                        .saturating_sub(payload.observed_at_unix_millis),
                };
            }
        };
    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.store_plan_params.namespace().clone(),
            stage_key: payload.stage_key,
            input_fingerprint: reclaimed.recorded_fingerprint,
            deduplication_identity: reclaimed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: vec![slot_decl],
        }) {
            Ok(rec) => rec,
            Err(err) => {
                return TimedCasReconcileOutcome {
                    outcome: Err(build_unresolved_error(
                        ctx.exec_stage_key,
                        reclaimed,
                        execution_path,
                        CasReconcileUnresolvedCause::OutcomeRecordBuild(Box::new(err)),
                    )),
                    duration_millis: reclaimed
                        .granted_at_unix_millis
                        .saturating_sub(payload.observed_at_unix_millis),
                };
            }
        };
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: payload.stage_key.scope_kind(),
        record_version,
        outcome_form,
        observed_fact_kind: None,
    };
    let store_res = call_idempotency_store(
        &deps.store_call_deps,
        IdempotencyStoreCallParams {
            identifier: params.store_identifier,
            plan_params: params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.run_key,
                call_started_at_unix_millis: payload.observed_at_unix_millis,
            },
            operation_slots: op_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: op_slots.to_input_form(),
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: reclaimed.active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await;
    match store_res {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled)) => {
            let duration_millis = settled
                .settled_at_unix_millis
                .saturating_sub(payload.observed_at_unix_millis);
            TimedCasReconcileOutcome {
                outcome: Ok(CasReconcileSuccessReturn::ReconciledCommitted(Box::new(
                    CasReconcileCommittedReport {
                        stage_key: ctx.exec_stage_key,
                        cas_identifier: params.cas_identifier,
                        store_identifier: params.store_identifier,
                        execution_path,
                        previous_lapsed_token: reclaimed.previous_lapsed_token,
                        settled_fencing_token: reclaimed.active_fencing_token,
                        settled_at_unix_millis: settled.settled_at_unix_millis,
                        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                        cas_output,
                    },
                ))),
                duration_millis,
            }
        }
        Ok(other) => TimedCasReconcileOutcome {
            outcome: Err(build_unresolved_error(
                ctx.exec_stage_key,
                reclaimed,
                execution_path,
                CasReconcileUnresolvedCause::SettlementUnexpectedStoreArm {
                    actual_operation: store_output_operation_kind(&other),
                },
            )),
            duration_millis: reclaimed
                .granted_at_unix_millis
                .saturating_sub(payload.observed_at_unix_millis),
        },
        Err(store_error) => TimedCasReconcileOutcome {
            outcome: Err(build_unresolved_error(
                ctx.exec_stage_key,
                reclaimed,
                execution_path,
                CasReconcileUnresolvedCause::SettlementStoreCall(Box::new(store_error)),
            )),
            duration_millis: reclaimed
                .granted_at_unix_millis
                .saturating_sub(payload.observed_at_unix_millis),
        },
    }
}

pub(super) async fn settle_definitive_cas_failure(
    sc: SettlementContext<'_>,
    fact_kind: ObservedSettlementFactKind,
    cas_error: CasError,
) -> TimedCasReconcileOutcome {
    let SettlementContext {
        deps,
        params,
        payload,
        pre_store: ctx,
        reclaimed,
        execution_path,
    } = sc;
    emit_cas_refusal_setting_events(params, &cas_error);
    let split = cas_error.into_recovery_split();
    commit_reconstructed_ticket_to_durable_custody(split.unconsumed_single_use_ticket);

    let resolved_root = payload
        .expected_target_root
        .or(reclaimed.recorded_root)
        .or(ctx.rerun_decoded_root);
    let fact_params = match ctx.root_or_evict_op {
        Some(operation) => CasValidObservedFactParams::RootTargeted {
            operation,
            target_root: resolved_root,
        },
        None => CasValidObservedFactParams::EnforceQuotaEviction,
    };
    let observed_fact_bytes = CasObservedFactFrame::from_valid(fact_params).encode_fact_bytes();
    let settled_at_unix_millis = payload
        .observed_at_unix_millis
        .max(reclaimed.granted_at_unix_millis)
        .max(payload.stage_key.issued_at_unix_millis());
    let observed_settlement =
        match ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind,
            observed_at_unix_millis: settled_at_unix_millis,
            observed_fact_bytes,
        }) {
            Ok(obs) => obs,
            Err(err) => {
                return TimedCasReconcileOutcome {
                    outcome: Err(build_unresolved_error(
                        ctx.exec_stage_key,
                        reclaimed,
                        execution_path,
                        CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(Box::new(err)),
                    )),
                    duration_millis: reclaimed
                        .granted_at_unix_millis
                        .saturating_sub(payload.observed_at_unix_millis),
                };
            }
        };
    let record_version = ctx.cas_member.declaration.outcome_record_version();
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version,
            fencing_token: reclaimed.active_fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(observed_settlement),
        }) {
            Ok(env) => env,
            Err(err) => {
                return TimedCasReconcileOutcome {
                    outcome: Err(build_unresolved_error(
                        ctx.exec_stage_key,
                        reclaimed,
                        execution_path,
                        CasReconcileUnresolvedCause::OutcomeEnvelopeBuild(Box::new(err)),
                    )),
                    duration_millis: reclaimed
                        .granted_at_unix_millis
                        .saturating_sub(payload.observed_at_unix_millis),
                };
            }
        };
    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.store_plan_params.namespace().clone(),
            stage_key: payload.stage_key,
            input_fingerprint: reclaimed.recorded_fingerprint,
            deduplication_identity: reclaimed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: Vec::new(),
        }) {
            Ok(rec) => rec,
            Err(err) => {
                return TimedCasReconcileOutcome {
                    outcome: Err(build_unresolved_error(
                        ctx.exec_stage_key,
                        reclaimed,
                        execution_path,
                        CasReconcileUnresolvedCause::OutcomeRecordBuild(Box::new(err)),
                    )),
                    duration_millis: reclaimed
                        .granted_at_unix_millis
                        .saturating_sub(payload.observed_at_unix_millis),
                };
            }
        };
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: record_version,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: payload.stage_key.scope_kind(),
        record_version,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    let store_res = call_idempotency_store(
        &deps.store_call_deps,
        IdempotencyStoreCallParams {
            identifier: params.store_identifier,
            plan_params: params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.run_key,
                call_started_at_unix_millis: payload.observed_at_unix_millis,
            },
            operation_slots: op_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: op_slots.to_input_form(),
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: reclaimed.active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await;
    match store_res {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled)) => {
            let released_single_use_ticket = match fact_kind {
                ObservedSettlementFactKind::NoEffectObserved => settled
                    .released_unconsumed_inputs
                    .raw_wrappers
                    .into_iter()
                    .next()
                    .map(|slot| slot.wrapper),
                ObservedSettlementFactKind::CounterpartyStateOccupied
                | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
                | ObservedSettlementFactKind::RevertedOnServiceState => None,
            };
            let duration_millis = settled
                .settled_at_unix_millis
                .saturating_sub(payload.observed_at_unix_millis);
            TimedCasReconcileOutcome {
                outcome: Err(CasReconcileError::SettledCasFailure(Box::new(
                    CasReconcileSettledFailure {
                        stage_key: ctx.exec_stage_key,
                        active_fencing_token: reclaimed.active_fencing_token,
                        observed_fact_kind: fact_kind,
                        settled_at_unix_millis: settled.settled_at_unix_millis,
                        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                        cas_error: split.error,
                        released_single_use_ticket,
                    },
                ))),
                duration_millis,
            }
        }
        Ok(other) => TimedCasReconcileOutcome {
            outcome: Err(build_unresolved_error(
                ctx.exec_stage_key,
                reclaimed,
                execution_path,
                CasReconcileUnresolvedCause::SettlementUnexpectedStoreArm {
                    actual_operation: store_output_operation_kind(&other),
                },
            )),
            duration_millis: reclaimed
                .granted_at_unix_millis
                .saturating_sub(payload.observed_at_unix_millis),
        },
        Err(store_error) => TimedCasReconcileOutcome {
            outcome: Err(build_unresolved_error(
                ctx.exec_stage_key,
                reclaimed,
                execution_path,
                CasReconcileUnresolvedCause::SettlementStoreCall(Box::new(store_error)),
            )),
            duration_millis: reclaimed
                .granted_at_unix_millis
                .saturating_sub(payload.observed_at_unix_millis),
        },
    }
}
