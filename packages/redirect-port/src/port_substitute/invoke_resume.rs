//! `IRedirectPort::invoke` `ResumeByKey` dispatcher and unfenced store-mediated path for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedServiceSettlement,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, StageResumeDecision,
};

use crate::declaration::{RedirectExecutionPayload, RedirectOutputSlotForms};
use crate::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPostCustodyMemberErrorParams,
    RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams,
};
use crate::port::{RedirectPortParams, RedirectPortPreEffectErrorParams};
use crate::reconcile::{
    RedirectOutcomeSlotVersion, RedirectSettledOutput, RedirectSettledOutputCandidate,
    RedirectSettledOutputConstructorParams,
};

use super::host_transitions::{HostTransitionRequest, apply_host_transition_locked};
use super::identifiers_and_errors::lock_state;
use super::interface::{
    RedirectPortSubstitute, RedirectSubstituteMemberError, RedirectSubstituteState,
};
use super::interface_substitute::{
    InternalInvokeReturn, RecordedExecutionOutcome, RecordedHostExecution,
};
use super::invoke_post_custody::settle_observed_state_to_store;
use super::invoke_reclaimed::execute_resume_reclaimed_fenced;
use super::invoke_store_helpers::{map_store_error_to_redirect_error, settle_output_to_store};
use super::telemetry::store_output_operation_kind;

pub(super) fn output_forms_align_with_plan(
    forms: &RedirectOutputSlotForms,
    params: &RedirectPortParams,
) -> bool {
    forms.operation == params.plan_params.operation
        && forms.active_scope_form.scoped_binding.scope() == params.plan_params.scope
        && forms.active_scope_form.backup_policy == params.plan_params.backup_policy
}

pub(super) async fn execute_resume_invoke(
    sub: &RedirectPortSubstitute,
    params: RedirectPortParams,
    payload: RedirectExecutionPayload,
) -> InternalInvokeReturn {
    let _execution_scope = match params.validate_payload(&payload) {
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
        None => execute_resume_unfenced(sub, params, payload.idempotency_key).await,
        Some(fencing_token) => {
            execute_resume_reclaimed_fenced(sub, params, payload.idempotency_key, fencing_token)
        }
    }
}

async fn execute_resume_unfenced(
    sub: &RedirectPortSubstitute,
    params: RedirectPortParams,
    idempotency_key: ExecutionStageIdempotencyKey,
) -> InternalInvokeReturn {
    let (current_unix_millis, custodied_input_slots, recorded_expected_forms): (
        u64,
        Vec<SingleUseCustodySlotForm>,
        Option<RedirectOutputSlotForms>,
    ) = {
        let guard = lock_state(&sub.shared_state);
        match guard.active_state {
            RedirectSubstituteState::PreCustodyHostUnavailable => {
                return Err(Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::HostConfigUnavailable {
                                operation: params.plan_params.operation,
                                scope: params.plan_params.scope,
                            },
                        ),
                        unconsumed_single_use: None,
                    },
                )));
            }
            RedirectSubstituteState::PreCustodyPermissionDenied => {
                return Err(Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::ValueRefusal,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::ConfigPermissionDenied {
                                operation: params.plan_params.operation,
                                scope: params.plan_params.scope,
                            },
                        ),
                        unconsumed_single_use: None,
                    },
                )));
            }
            RedirectSubstituteState::Healthy
            | RedirectSubstituteState::ConfigDriftDetected
            | RedirectSubstituteState::CrashBeforeHostMutation
            | RedirectSubstituteState::CrashAfterHostMutation
            | RedirectSubstituteState::ExternalDriftDuringInFlight
            | RedirectSubstituteState::PostSettlementNotificationLost => {}
        }
        let (slots, forms) = match guard.host_executions.get(&idempotency_key) {
            Some(rec) => (
                rec.inputs.custodied_input_slots.clone(),
                Some(rec.inputs.expected_output_forms.clone()),
            ),
            None => (Vec::new(), None),
        };
        (guard.current_unix_millis, slots, forms)
    };

    let stage_key = idempotency_key.into_stage_idempotency_key();
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let resume_res = call_idempotency_store(
        &sub.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: sub.store_member,
            plan_params: sub.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: current_unix_millis,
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
            other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_)),
        ) => {
            return Err(Box::new(RedirectError::from_post_custody_member(
                RedirectPostCustodyMemberErrorParams {
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    member_source: Box::new(
                        RedirectSubstituteMemberError::UnexpectedStoreResponseArm {
                            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                            actual_operation: store_output_operation_kind(&other),
                        },
                    ),
                },
            )));
        }
        Err(store_error) => {
            return Err(Box::new(map_store_error_to_redirect_error(
                store_error,
                params.plan_params.operation,
                true,
            )));
        }
    };

    match decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let active_token = settled_replay.outcome_record.envelope().fencing_token();
            let Some(expected_forms) = recorded_expected_forms
                .filter(|forms| output_forms_align_with_plan(forms, &params))
            else {
                return Err(Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::UnknownReclaimedExecutionContext {
                                operation: params.plan_params.operation,
                                fencing_token: active_token,
                            },
                        ),
                        unconsumed_single_use: None,
                    },
                )));
            };
            RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
                expected_forms,
                candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(
                    settled_replay.outcome_record,
                )),
            })
            .map(RedirectSettledOutput::into_output)
            .map_err(|decode_err| {
                Box::new(RedirectError::from_post_custody_member(
                    RedirectPostCustodyMemberErrorParams {
                        disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::SettledRecordDecodeFailed(Box::new(
                                decode_err,
                            )),
                        ),
                    },
                ))
            })
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => {
            let active_token = resumed.active_fencing_token;
            let fingerprint = resumed.recorded_fingerprint.composite_fingerprint();
            let granted_at = resumed.granted_at_unix_millis;

            enum ReclaimedStep {
                SettleCommitted {
                    expected_forms: Box<RedirectOutputSlotForms>,
                    output: Box<crate::declaration::RedirectOutput>,
                    settled_at: u64,
                },
                SettleObserved {
                    observed: ObservedServiceSettlement,
                    settled_at: u64,
                },
            }

            let step = {
                let mut guard = lock_state(&sub.shared_state);
                let now = guard.current_unix_millis.max(granted_at);
                let Some(existing) = guard.host_executions.get(&idempotency_key) else {
                    return Err(Box::new(RedirectError::from_post_custody_member(
                        RedirectPostCustodyMemberErrorParams {
                            disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                            member_source: Box::new(
                                RedirectSubstituteMemberError::UnknownReclaimedExecutionContext {
                                    operation: params.plan_params.operation,
                                    fencing_token: active_token,
                                },
                            ),
                        },
                    )));
                };
                if !output_forms_align_with_plan(&existing.inputs.expected_output_forms, &params) {
                    return Err(Box::new(RedirectError::from_post_custody_member(
                        RedirectPostCustodyMemberErrorParams {
                            disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                            member_source: Box::new(
                                RedirectSubstituteMemberError::UnknownReclaimedExecutionContext {
                                    operation: params.plan_params.operation,
                                    fencing_token: active_token,
                                },
                            ),
                        },
                    )));
                }
                let inputs = existing.inputs.clone();
                match &existing.outcome {
                    RecordedExecutionOutcome::Committed(output) => ReclaimedStep::SettleCommitted {
                        expected_forms: Box::new(inputs.expected_output_forms),
                        output: Box::new((**output).clone()),
                        settled_at: now,
                    },
                    RecordedExecutionOutcome::ObservedServiceState(obs) => {
                        ReclaimedStep::SettleObserved {
                            observed: (**obs).clone(),
                            settled_at: now,
                        }
                    }
                    RecordedExecutionOutcome::InFlightUnapplied => {
                        let out = match apply_host_transition_locked(
                            &mut guard,
                            HostTransitionRequest {
                                digest_key: &sub.digest_key,
                                idempotency_key,
                                expected_output_forms: &inputs.expected_output_forms,
                                authorizing_principal: &inputs.authorizing_principal,
                                scoped_binding: &inputs.scoped_binding,
                                target_binding: inputs.target_binding,
                                loopback_port: inputs.loopback_port,
                                prior_snapshot: inputs.prior_snapshot.as_ref(),
                            },
                        ) {
                            Ok(o) => o,
                            Err(decl_err) => {
                                return Err(Box::new(RedirectError::from_post_custody_member(
                                    RedirectPostCustodyMemberErrorParams {
                                        disposition:
                                            RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                                        member_source: Box::new(
                                            RedirectSubstituteMemberError::SimulatedOutputAssemblyFailed(
                                                Box::new(decl_err),
                                            ),
                                        ),
                                    },
                                )));
                            }
                        };
                        let expected_forms = Box::new(inputs.expected_output_forms.clone());
                        let _ = guard.host_executions.insert(
                            idempotency_key,
                            RecordedHostExecution {
                                highest_fencing_token: active_token,
                                inputs,
                                outcome: RecordedExecutionOutcome::Committed(Box::new(out.clone())),
                            },
                        );
                        ReclaimedStep::SettleCommitted {
                            expected_forms,
                            output: Box::new(out),
                            settled_at: now,
                        }
                    }
                }
            };

            match step {
                ReclaimedStep::SettleCommitted {
                    expected_forms,
                    output,
                    settled_at,
                } => {
                    settle_output_to_store(
                        sub,
                        idempotency_key,
                        active_token,
                        fingerprint,
                        settled_at,
                        &expected_forms,
                        *output,
                    )
                    .await
                }
                ReclaimedStep::SettleObserved {
                    observed,
                    settled_at,
                } => Err(Box::new(
                    settle_observed_state_to_store(
                        sub,
                        idempotency_key,
                        active_token,
                        fingerprint,
                        settled_at,
                        observed,
                    )
                    .await,
                )),
            }
        }
    }
}
