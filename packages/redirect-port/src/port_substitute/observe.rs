//! [`IRedirectPort`] trait implementation and non-mutating settlement observation for [`RedirectPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectDeclarationError, RedirectExecutionPayload,
    RedirectInvocationEnvelope,
};
use crate::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPostCustodyMemberErrorParams,
    RedirectPreEffectDisposition, RedirectPreEffectMemberErrorParams, RedirectReceiptSlot,
};
use crate::port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortCallFuture,
    RedirectPortObserveFuture, RedirectPortParams, RedirectPortPreEffectErrorParams,
    RedirectPortValidationError, RedirectSettlementObservation,
};

use super::host_transitions::binding_parts_from_form_and_root;
use super::identifiers_and_errors::lock_state;
use super::interface::{
    RedirectPortSubstitute, RedirectSubstituteMemberError, RedirectSubstituteState,
};
use super::interface_substitute::{
    CachedReclaimedContext, InternalObserveReturn, RecordedExecutionOutcome,
};
use super::invoke_fresh::execute_fresh_invoke;
use super::invoke_resume::execute_resume_invoke;

fn execute_observe_settlement(
    sub: &RedirectPortSubstitute,
    params: RedirectObserveParams,
    payload: RedirectObservePayload,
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

    let mut guard = lock_state(&sub.shared_state);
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
        RedirectSubstituteState::Healthy
        | RedirectSubstituteState::ConfigDriftDetected
        | RedirectSubstituteState::CrashBeforeHostMutation
        | RedirectSubstituteState::CrashAfterHostMutation
        | RedirectSubstituteState::ExternalDriftDuringInFlight
        | RedirectSubstituteState::PostSettlementNotificationLost => {}
    }

    if let Some(existing) = guard.host_executions.get(&payload.idempotency_key) {
        match &existing.outcome {
            RecordedExecutionOutcome::Committed(output) => {
                return Ok(RedirectSettlementObservation::CommittedOutput(Box::new(
                    (**output).clone(),
                )));
            }
            RecordedExecutionOutcome::ObservedServiceState(settlement) => {
                return Ok(RedirectSettlementObservation::ObservedServiceState(
                    Box::new((**settlement).clone()),
                ));
            }
            RecordedExecutionOutcome::InFlightUnapplied => {
                let host_drifted = guard
                    .host_configs
                    .get(&target_binding)
                    .is_some_and(|e| e.drifted_externally);
                if host_drifted
                    && params.plan_params.backup_policy
                        == RedirectBackupPolicy::FailClosedOnConfigDrift
                {
                    let settlement = ObservedServiceSettlement::try_new(
                        ObservedServiceSettlementConstructorParams {
                            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                            observed_at_unix_millis: guard.current_unix_millis,
                            observed_fact_bytes: Vec::new(),
                        },
                    )
                    .map_err(|prim_err| {
                        Box::new(RedirectError::from_post_custody_member(
                            RedirectPostCustodyMemberErrorParams {
                                disposition:
                                    RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                                member_source: Box::new(
                                    RedirectSubstituteMemberError::SimulatedOutputAssemblyFailed(
                                        Box::new(RedirectDeclarationError::IdempotencyPrimitive(
                                            prim_err,
                                        )),
                                    ),
                                ),
                            },
                        ))
                    })?;
                    return Ok(RedirectSettlementObservation::ObservedServiceState(
                        Box::new(settlement),
                    ));
                }
            }
        }
    }

    if guard.active_state == RedirectSubstituteState::ExternalDriftDuringInFlight {
        let settlement =
            ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: guard.current_unix_millis,
                observed_fact_bytes: Vec::new(),
            })
            .map_err(|prim_err| {
                Box::new(RedirectError::from_post_custody_member(
                    RedirectPostCustodyMemberErrorParams {
                        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                        member_source: Box::new(
                            RedirectSubstituteMemberError::SimulatedOutputAssemblyFailed(Box::new(
                                RedirectDeclarationError::IdempotencyPrimitive(prim_err),
                            )),
                        ),
                    },
                ))
            })?;
        return Ok(RedirectSettlementObservation::ObservedServiceState(
            Box::new(settlement),
        ));
    }

    let _ = guard.pending_reclaimed_contexts.insert(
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
    Ok(RedirectSettlementObservation::UnappliedOnHost)
}

impl IRedirectPort for RedirectPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: RedirectPortParams,
        payload: RedirectExecutionPayload,
    ) -> RedirectPortCallFuture<'a> {
        Box::pin(async move {
            match payload.envelope {
                RedirectInvocationEnvelope::Fresh(_) => {
                    execute_fresh_invoke(self, params, payload).await
                }
                RedirectInvocationEnvelope::ResumeByKey => {
                    execute_resume_invoke(self, params, payload).await
                }
            }
            .map_err(|boxed| *boxed)
        })
    }

    fn observe_settlement<'a>(
        &'a self,
        params: RedirectObserveParams,
        payload: RedirectObservePayload,
    ) -> RedirectPortObserveFuture<'a> {
        Box::pin(async move {
            execute_observe_settlement(self, params, payload).map_err(|boxed| *boxed)
        })
    }
}
