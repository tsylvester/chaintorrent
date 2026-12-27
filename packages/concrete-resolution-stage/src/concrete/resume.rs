//! `ResumeByKey` lease-fenced reconciliation, inner reconciler coordination, and data-only `ObservedSettlementOutcome` settlement for [`super::HedgedResolutionStage`].

use boundary_wrappers::idempotency_primitives::FencingTokenComparison;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyStoreOperationKind, ObservedSettlementOutcomeRecord,
};
use idempotency_store_port::error::IdempotencyStoreRefusalDetail;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, StageResumeDecision,
};
use resolution_stage_port::declaration::{
    ResolutionStageDeclarationError, ResolutionStageExecutionContext, ResolutionStageOperationKind,
    ResolutionStageOutput, ResolutionStagePortParams, ResolutionStageResumeInput,
    ResolutionStageUnconsumedSingleUseInputs,
};
use resolution_stage_port::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParams,
};

use crate::error::HedgedResolutionError;

use super::interface::HedgedResolutionStage;
use super::resume_helpers::{
    BoxedStageResult, build_refusal_with_fallback, build_settle_output_payload,
    default_public_outcome_form, derive_store_call_params, emit_resumed_output,
    observed_record_to_outcome, project_member_err, read_now_unix_millis, replayed_failure_error,
};
use super::resume_reconcilers::run_configured_inner_reconcilers;

pub(super) async fn execute_resume_by_key(
    stage: &HedgedResolutionStage,
    params: ResolutionStagePortParams,
    execution_context: ResolutionStageExecutionContext,
    resume: ResolutionStageResumeInput,
) -> BoxedStageResult<ResolutionStageOutput> {
    let operating_mode = params.plan_parameters.operating_mode();
    let operation_kind = params.plan_parameters.operation_kind();

    // BRANCH-INVOKE-RESUME-NON-RECONCILABLE-OPERATION-REFUSED
    let reconcilable_capability = match operation_kind {
        ResolutionStageOperationKind::EnqueueGrantRequestBatch => {
            Some(ResolutionFailedCapability::GrantRequestBatching)
        }
        ResolutionStageOperationKind::PrefetchSetMatch => {
            Some(ResolutionFailedCapability::SetMatchPrefetch)
        }
        ResolutionStageOperationKind::ResolvePackage
        | ResolutionStageOperationKind::SynthesizeOutagePackument
        | ResolutionStageOperationKind::EvaluateIndependenceHealth => None,
    };
    let Some(reconcilable_capability) = reconcilable_capability else {
        let _ = operation_kind.requires_reconciliation_on_lease_lapse();
        return Err(build_refusal_with_fallback(
            ResolutionStageRefusalErrorParams {
                disposition: ResolutionStageDisposition::ValueRefusal,
                operating_mode,
                operation_kind,
                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                    expected_slot: params.accepted_input_form.input_slot(),
                },
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            },
        ));
    };

    // BRANCH-INVOKE-RESUME-FENCING-TOKEN-CONFLICT
    let fencing_current = match execution_context.fencing_token() {
        Some(token) => match token.compare_to_grant(resume.expected_fencing_token) {
            FencingTokenComparison::Current => true,
            FencingTokenComparison::Superseded | FencingTokenComparison::AheadOfGrant => false,
        },
        None => false,
    };
    if !fencing_current {
        return Err(build_refusal_with_fallback(
            ResolutionStageRefusalErrorParams {
                disposition: ResolutionStageDisposition::ValueRefusal,
                operating_mode,
                operation_kind,
                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                recovery_action: ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            },
        ));
    }

    // BRANCH-INVOKE-RESUME-REPLAYED-FAILURE-SHORT-CIRCUIT
    if let Some(outcome) = resume.recorded_settlement {
        return Err(replayed_failure_error(
            operating_mode,
            operation_kind,
            reconcilable_capability,
            outcome,
        ));
    }

    let (Some(remote_deps), Some(remote_config)) = (
        stage.deps.remote.as_ref(),
        stage.runtime_config.remote.as_ref(),
    ) else {
        return Err(project_member_err(
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                    operating_mode,
                },
            )),
            operating_mode,
            operation_kind,
        ));
    };

    // BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-SETTLED-REPLAY
    let stage_key = execution_context
        .idempotency_key()
        .into_stage_idempotency_key();
    let call_started_ms = read_now_unix_millis(
        &stage.deps.local.clock,
        &stage.runtime_config.local.clock_read_params,
        stage_key,
        operating_mode,
        operation_kind,
    )?;
    let resume_store_params = derive_store_call_params(
        &remote_config.idempotency_store_params,
        IdempotencyStoreOperationKind::ResumeStageByKey,
    );
    let expected_outcome_form = default_public_outcome_form(operating_mode)
        .map_err(|err| project_member_err(err, operating_mode, operation_kind))?;
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form,
    };
    let resume_input_form = resume_slots.to_input_form();
    let resume_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: remote_config.run_key,
            call_started_at_unix_millis: call_started_ms,
        },
        operation_slots: resume_slots,
        store_payload: IdempotencyStorePayload {
            input_form: resume_input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint: Some(execution_context.input_fingerprint()),
                expected_outcome_form: None,
            })),
        },
    };

    let reclaimed = match call_idempotency_store(
        &remote_deps.idempotency_store,
        resume_store_params,
        resume_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => match resp.decision {
            StageResumeDecision::SettledReplay(settled) => {
                match ObservedSettlementOutcomeRecord::classify(settled.outcome_record) {
                    ClassifiedOutcomeRecord::OutputProducts(_) => {
                        return emit_resumed_output(
                            operation_kind,
                            params.expected_output_form,
                            remote_config,
                            operating_mode,
                        );
                    }
                    ClassifiedOutcomeRecord::ObservedSettlement(observed) => {
                        if let Some(outcome) = observed_record_to_outcome(&observed) {
                            return Err(replayed_failure_error(
                                operating_mode,
                                operation_kind,
                                reconcilable_capability,
                                outcome,
                            ));
                        }
                        return Err(build_refusal_with_fallback(
                            ResolutionStageRefusalErrorParams {
                                disposition: ResolutionStageDisposition::ValueRefusal,
                                operating_mode,
                                operation_kind,
                                failed_capability: reconcilable_capability,
                                recovery_action:
                                    ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                                detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
                                unconsumed_single_use_inputs:
                                    ResolutionStageUnconsumedSingleUseInputs::empty(),
                            },
                        ));
                    }
                }
            }
            StageResumeDecision::ReclaimedInFlight(reclaimed) => reclaimed,
        },
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => {
            return Err(build_refusal_with_fallback(
                ResolutionStageRefusalErrorParams {
                    disposition: ResolutionStageDisposition::ValueRefusal,
                    operating_mode,
                    operation_kind,
                    failed_capability: ResolutionFailedCapability::FamilyDispatch,
                    recovery_action: ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                    detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
                    unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
                },
            ));
        }
        Err(store_err) => {
            match store_err.refusal_detail() {
                Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
                    return Err(build_refusal_with_fallback(
                        ResolutionStageRefusalErrorParams {
                            disposition: ResolutionStageDisposition::ValueRefusal,
                            operating_mode,
                            operation_kind,
                            failed_capability: reconcilable_capability,
                            recovery_action:
                                ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                            detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
                            unconsumed_single_use_inputs:
                                ResolutionStageUnconsumedSingleUseInputs::empty(),
                        },
                    ));
                }
                Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => {
                    return Err(build_refusal_with_fallback(
                        ResolutionStageRefusalErrorParams {
                            disposition: ResolutionStageDisposition::ValueRefusal,
                            operating_mode,
                            operation_kind,
                            failed_capability: reconcilable_capability,
                            recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                            detail: ResolutionStageRefusalDetail::KeyPayloadMismatch,
                            unconsumed_single_use_inputs:
                                ResolutionStageUnconsumedSingleUseInputs::empty(),
                        },
                    ));
                }
                Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed)) => {
                    if let Some(outcome) = observed_record_to_outcome(observed) {
                        return Err(replayed_failure_error(
                            operating_mode,
                            operation_kind,
                            reconcilable_capability,
                            outcome,
                        ));
                    }
                }
                Some(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                    | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                    | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                    | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                    | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                    | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                    | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                    | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
                )
                | None => {}
            }
            return Err(project_member_err(
                HedgedResolutionError::IdempotencyStore(Box::new(store_err)),
                operating_mode,
                operation_kind,
            ));
        }
    };

    // BRANCH-INVOKE-RESUME-RECLAIMED-FENCING-DRIFT
    let active_fencing_token = reclaimed.active_fencing_token;
    let previous_lapsed_token = reclaimed.previous_lapsed_token;
    drop(reclaimed.in_flight_custody_slots);
    let reclaimed_current =
        match active_fencing_token.compare_to_grant(resume.expected_fencing_token) {
            FencingTokenComparison::Current => true,
            FencingTokenComparison::Superseded | FencingTokenComparison::AheadOfGrant => false,
        };
    if active_fencing_token <= previous_lapsed_token || !reclaimed_current {
        return Err(build_refusal_with_fallback(
            ResolutionStageRefusalErrorParams {
                disposition: ResolutionStageDisposition::PreEffectFailure,
                operating_mode,
                operation_kind,
                failed_capability: ResolutionFailedCapability::FamilyDispatch,
                recovery_action: ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            },
        ));
    }

    // BRANCH-INVOKE-RESUME-INNER-RECONCILE-ERROR
    if let Err(inner_err) = run_configured_inner_reconcilers(
        operation_kind,
        remote_deps,
        remote_config,
        &execution_context,
        active_fencing_token,
    )
    .await
    {
        return Err(project_member_err(
            inner_err,
            operating_mode,
            operation_kind,
        ));
    }

    // BRANCH-INVOKE-RESUME-SETTLE-OR-COMPLETE
    let settled_at_ms = read_now_unix_millis(
        &stage.deps.local.clock,
        &stage.runtime_config.local.clock_read_params,
        stage_key,
        operating_mode,
        operation_kind,
    )?;
    let settle_bytes = match operation_kind {
        ResolutionStageOperationKind::EnqueueGrantRequestBatch => b"GRANT_BATCH_RESUMED".to_vec(),
        ResolutionStageOperationKind::PrefetchSetMatch => b"PREFETCH_SET_MATCH_RESUMED".to_vec(),
        ResolutionStageOperationKind::ResolvePackage
        | ResolutionStageOperationKind::SynthesizeOutagePackument
        | ResolutionStageOperationKind::EvaluateIndependenceHealth => {
            b"RESOLUTION_RESUMED".to_vec()
        }
    };
    let settle_params = derive_store_call_params(
        &remote_config.idempotency_store_params,
        IdempotencyStoreOperationKind::SettleStageOutcome,
    );
    let settle_payload = build_settle_output_payload(
        remote_config,
        stage_key,
        active_fencing_token,
        execution_context.input_fingerprint(),
        settled_at_ms,
        settle_bytes,
    )
    .map_err(|err| project_member_err(err, operating_mode, operation_kind))?;

    match call_idempotency_store(
        &remote_deps.idempotency_store,
        settle_params,
        settle_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(_)) => emit_resumed_output(
            operation_kind,
            params.expected_output_form,
            remote_config,
            operating_mode,
        ),
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(build_refusal_with_fallback(
            ResolutionStageRefusalErrorParams {
                disposition: ResolutionStageDisposition::PreEffectFailure,
                operating_mode,
                operation_kind,
                failed_capability: ResolutionFailedCapability::FamilyDispatch,
                recovery_action: ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            },
        )),
        Err(store_err) => {
            if let Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(ctx)) =
                store_err.refusal_detail()
                && ctx.settled_fencing_token() == active_fencing_token
            {
                return emit_resumed_output(
                    operation_kind,
                    params.expected_output_form,
                    remote_config,
                    operating_mode,
                );
            }
            Err(project_member_err(
                HedgedResolutionError::IdempotencyStore(Box::new(store_err)),
                operating_mode,
                operation_kind,
            ))
        }
    }
}
