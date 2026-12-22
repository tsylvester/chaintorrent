//! Reconciler-owned reclaimed-lease fenced `ResumeByKey` execution for [`super::invoke_resume`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
};

use crate::declaration::RedirectDeclarationError;
use crate::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPostCustodyMemberErrorParams,
    RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams,
};
use crate::port::RedirectPortParams;

use super::host_transitions::{
    HostTransitionRequest, apply_host_transition_locked, is_pre_mutation_drift,
};
use super::identifiers_and_errors::lock_state;
use super::interface::{
    RedirectPortSubstitute, RedirectSubstituteMemberError, RedirectSubstituteState,
};
use super::interface_substitute::{
    InternalInvokeReturn, RecordedExecutionInputs, RecordedExecutionOutcome, RecordedHostExecution,
};
use super::invoke_resume::output_forms_align_with_plan;

pub(super) fn execute_resume_reclaimed_fenced(
    sub: &RedirectPortSubstitute,
    params: RedirectPortParams,
    idempotency_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
) -> InternalInvokeReturn {
    let mut guard = lock_state(&sub.shared_state);

    if let Some(existing) = guard.host_executions.get(&idempotency_key)
        && existing.highest_fencing_token > fencing_token
    {
        return Err(Box::new(RedirectError::from_pre_effect_member(
            RedirectPreEffectMemberErrorParams {
                disposition: RedirectPreEffectDisposition::PreEffectFailure,
                member_source: Box::new(
                    RedirectSubstituteMemberError::SupersededReclaimedLeaseToken {
                        presented_token: fencing_token,
                        active_token: existing.highest_fencing_token,
                    },
                ),
                unconsumed_single_use: None,
            },
        )));
    }

    let cached_context = guard
        .pending_reclaimed_contexts
        .remove(&(idempotency_key, fencing_token));
    let execution_inputs: RecordedExecutionInputs = match cached_context {
        Some(ctx) => {
            if !output_forms_align_with_plan(&ctx.expected_output_forms, &params) {
                return Err(Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::UnknownReclaimedExecutionContext {
                                operation: params.plan_params.operation,
                                fencing_token,
                            },
                        ),
                        unconsumed_single_use: None,
                    },
                )));
            }
            let existing_slots = guard
                .host_executions
                .get(&idempotency_key)
                .map(|r| r.inputs.custodied_input_slots.clone())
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
        None => match guard.host_executions.get(&idempotency_key) {
            Some(existing)
                if output_forms_align_with_plan(
                    &existing.inputs.expected_output_forms,
                    &params,
                ) =>
            {
                existing.inputs.clone()
            }
            Some(_) | None => {
                return Err(Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::UnknownReclaimedExecutionContext {
                                operation: params.plan_params.operation,
                                fencing_token,
                            },
                        ),
                        unconsumed_single_use: None,
                    },
                )));
            }
        },
    };

    let prior_applied_root = execution_inputs
        .prior_snapshot
        .as_ref()
        .and_then(|snap| snap.verify_receipt(snap.form()).ok())
        .map(|view| view.applied_config_root);

    match guard.active_state {
        RedirectSubstituteState::PreCustodyHostUnavailable => {
            return Err(Box::new(RedirectError::from_pre_effect_member(
                RedirectPreEffectMemberErrorParams {
                    disposition: RedirectPreEffectDisposition::PreEffectFailure,
                    member_source: Box::new(RedirectSubstituteMemberError::HostConfigUnavailable {
                        operation: params.plan_params.operation,
                        scope: params.plan_params.scope,
                    }),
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
        RedirectSubstituteState::CrashBeforeHostMutation => {
            let _ = guard.host_executions.insert(
                idempotency_key,
                RecordedHostExecution {
                    highest_fencing_token: fencing_token,
                    inputs: execution_inputs,
                    outcome: RecordedExecutionOutcome::InFlightUnapplied,
                },
            );
            return Err(Box::new(RedirectError::from_post_custody_member(
                RedirectPostCustodyMemberErrorParams {
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    member_source: Box::new(
                        RedirectSubstituteMemberError::MutationInterruptedBeforeWrite {
                            operation: params.plan_params.operation,
                            scope: params.plan_params.scope,
                        },
                    ),
                },
            )));
        }
        RedirectSubstituteState::ExternalDriftDuringInFlight => {
            let now = guard.current_unix_millis;
            let observed = match ObservedServiceSettlement::try_new(
                ObservedServiceSettlementConstructorParams {
                    fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                    observed_at_unix_millis: now,
                    observed_fact_bytes: Vec::new(),
                },
            ) {
                Ok(obs) => obs,
                Err(prim_err) => {
                    return Err(Box::new(RedirectError::from_post_custody_member(
                        RedirectPostCustodyMemberErrorParams {
                            disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                            member_source: Box::new(
                                RedirectSubstituteMemberError::SimulatedOutputAssemblyFailed(
                                    Box::new(RedirectDeclarationError::IdempotencyPrimitive(
                                        prim_err,
                                    )),
                                ),
                            ),
                        },
                    )));
                }
            };
            let _ = guard.host_executions.insert(
                idempotency_key,
                RecordedHostExecution {
                    highest_fencing_token: fencing_token,
                    inputs: execution_inputs,
                    outcome: RecordedExecutionOutcome::ObservedServiceState(Box::new(observed)),
                },
            );
            return Err(Box::new(RedirectError::from_post_custody_member(
                RedirectPostCustodyMemberErrorParams {
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    member_source: Box::new(
                        RedirectSubstituteMemberError::ExternalDriftDuringInFlightWrite {
                            operation: params.plan_params.operation,
                            scope: params.plan_params.scope,
                        },
                    ),
                },
            )));
        }
        RedirectSubstituteState::Healthy
        | RedirectSubstituteState::ConfigDriftDetected
        | RedirectSubstituteState::CrashAfterHostMutation
        | RedirectSubstituteState::PostSettlementNotificationLost => {}
    }

    if is_pre_mutation_drift(
        &guard,
        params.plan_params.operation,
        params.plan_params.backup_policy,
        execution_inputs.target_binding,
        prior_applied_root,
    ) {
        return Err(Box::new(RedirectError::from_pre_effect_member(
            RedirectPreEffectMemberErrorParams {
                disposition: RedirectPreEffectDisposition::ValueRefusal,
                member_source: Box::new(
                    RedirectSubstituteMemberError::ExternalConfigDriftDetected {
                        operation: params.plan_params.operation,
                        scope: params.plan_params.scope,
                        backup_policy: params.plan_params.backup_policy,
                    },
                ),
                unconsumed_single_use: None,
            },
        )));
    }

    let output = match apply_host_transition_locked(
        &mut guard,
        HostTransitionRequest {
            digest_key: &sub.digest_key,
            idempotency_key,
            expected_output_forms: &execution_inputs.expected_output_forms,
            authorizing_principal: &execution_inputs.authorizing_principal,
            scoped_binding: &execution_inputs.scoped_binding,
            target_binding: execution_inputs.target_binding,
            loopback_port: execution_inputs.loopback_port,
            prior_snapshot: execution_inputs.prior_snapshot.as_ref(),
        },
    ) {
        Ok(out) => out,
        Err(decl_err) => {
            return Err(Box::new(RedirectError::from_post_custody_member(
                RedirectPostCustodyMemberErrorParams {
                    disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                    member_source: Box::new(
                        RedirectSubstituteMemberError::SimulatedOutputAssemblyFailed(Box::new(
                            decl_err,
                        )),
                    ),
                },
            )));
        }
    };

    let active_state = guard.active_state;
    let _ = guard.host_executions.insert(
        idempotency_key,
        RecordedHostExecution {
            highest_fencing_token: fencing_token,
            inputs: execution_inputs,
            outcome: RecordedExecutionOutcome::Committed(Box::new(output.clone())),
        },
    );

    match active_state {
        RedirectSubstituteState::CrashAfterHostMutation => Err(Box::new(
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(
                    RedirectSubstituteMemberError::MutationSettledBeforeStoreCommit {
                        operation: params.plan_params.operation,
                        scope: params.plan_params.scope,
                    },
                ),
            }),
        )),
        RedirectSubstituteState::PostSettlementNotificationLost => Err(Box::new(
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                member_source: Box::new(
                    RedirectSubstituteMemberError::PostSettlementResponseDropped {
                        operation: params.plan_params.operation,
                        scope: params.plan_params.scope,
                    },
                ),
            }),
        )),
        RedirectSubstituteState::Healthy
        | RedirectSubstituteState::ConfigDriftDetected
        | RedirectSubstituteState::PreCustodyHostUnavailable
        | RedirectSubstituteState::PreCustodyPermissionDenied
        | RedirectSubstituteState::CrashBeforeHostMutation
        | RedirectSubstituteState::ExternalDriftDuringInFlight => Ok(output),
    }
}
