//! [`ILifecyclePort`] implementation for [`LifecyclePortSubstitute`] with synchronous single-mutex critical sections that never span `.await`.

use std::time::Instant;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use tracing::Instrument;

use crate::acceptance::LifecycleAcceptedForms;
use crate::declaration::{
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleFamilyInput,
    LifecycleFamilyOutput, LifecycleInspectionOperation, LifecycleInvocationEnvelope,
    LifecycleOperationNarrowing, LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams,
    LifecycleOutcomeView, SingleUseLifecycleAuthorizationProduct,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::port::{ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams};

use super::identifiers_and_errors::lock_state;
use super::interface_errors::LifecycleSubstituteMemberError;
use super::interface_identifiers_and_errors::LifecycleSubstituteState;
use super::interface_substitute::LifecyclePortSubstitute;
use super::invoke_host::{check_host_conflict_locked, inspect_lock_locked, inspect_service_locked};
use super::invoke_host_mutate::{HostMutationParams, apply_host_mutation_locked};
use super::invoke_intake::{
    LeaseAcquisitionOutcome, acquire_or_resume_lease, check_outer_pre_custody_refusals,
    validate_acceptance_and_scope,
};
use super::invoke_store::{map_store_error, reconstruct_authorization_from_recovered_inputs};
use super::invoke_store_dispatch::{
    ObservedConflictSettlementInput, SettleStageParams, call_store_settle_observed_conflict,
    call_store_settle_output,
};
use super::invoke_telemetry::{
    emit_lease_ttl_setting_event, emit_substitute_error_event, emit_substitute_success_event,
    make_invoke_span,
};

pub(super) fn box_err(spec: LifecycleErrorSpec) -> Box<LifecycleError> {
    Box::new(LifecycleError::new(LifecycleErrorVerifiedParams { spec }))
}

pub(super) fn commit_fresh_authorization(
    auth: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Result<(), Box<LifecycleError>> {
    if let Some(authorization) = auth
        && let Err(commit_err) = authorization.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
    {
        let source = commit_err.reason().clone();
        let unconsumed = commit_err.into_unconsumed();
        return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                slot: LifecycleReceiptSlot::Authorization,
                source,
            }),
            unconsumed_authorization: Some(unconsumed),
        }));
    }
    Ok(())
}

impl ILifecyclePort for LifecyclePortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        let operation = params.plan_params.operation();
        let span = make_invoke_span(
            self.declaration.identifier(),
            operation,
            payload.idempotency_key,
        );
        Box::pin(
            async move {
                let started_at = Instant::now();
                let outcome = self.invoke_inner(params, payload).await.map_err(|err| *err);
                match &outcome {
                    Ok(_) => emit_substitute_success_event(started_at),
                    Err(err) => emit_substitute_error_event(err, started_at),
                }
                outcome
            }
            .instrument(span),
        )
    }
}

impl LifecyclePortSubstitute {
    async fn invoke_inner(
        &self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
        let operation = params.plan_params.operation();
        let (initial_active_state, initial_now) = {
            let guard = lock_state(&self.shared_state);
            (guard.active_state, guard.current_unix_millis)
        };

        // 1. Outer-edge pre-custody refusals and closed-descriptor acceptance / scope checks
        let payload =
            check_outer_pre_custody_refusals(self, initial_active_state, &params, payload)?;
        let (accepted_forms, payload) = validate_acceptance_and_scope(self, &params, payload)?;

        // 2. Read-only inspections
        if let LifecycleOperationNarrowing::Inspection(inspection_op) = operation.into_narrowing() {
            return match payload.envelope {
                LifecycleInvocationEnvelope::ResumeByKey => {
                    Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        member_source: Box::new(
                            LifecycleSubstituteMemberError::InspectionForbidsResumeByKey {
                                operation: inspection_op,
                            },
                        ),
                        unconsumed_authorization: None,
                    }))
                }
                LifecycleInvocationEnvelope::Fresh(input) => {
                    self.handle_read_only_inspection(inspection_op, &accepted_forms, input)
                }
            };
        }

        // 3. Irreversible mutation: acquire or resume durable store lease (no mutex held across .await)
        let staged_key = (
            self.store_call_params.plan_params.namespace().clone(),
            payload.idempotency_key,
        );
        let stage_key_wide = payload.idempotency_key.into_stage_idempotency_key();

        let lease_ctx = match acquire_or_resume_lease(
            self,
            operation,
            payload.idempotency_key,
            initial_now,
            &accepted_forms,
            &staged_key,
            payload.envelope,
        )
        .await?
        {
            LeaseAcquisitionOutcome::Replayed(output) => return Ok(output),
            LeaseAcquisitionOutcome::Granted(ctx) => *ctx,
        };

        // 4. Post-custody crash-before-effect OR pre-effect host conflict OR host mutation
        let (post_grant_state, host_conflict, latest_now) = {
            let guard = lock_state(&self.shared_state);
            let active_state = guard.active_state;
            let now = guard.current_unix_millis;
            let conflict = if active_state == LifecycleSubstituteState::PostCustodyCrashBeforeEffect
            {
                None
            } else {
                check_host_conflict_locked(
                    &guard,
                    self.instance_id,
                    operation,
                    params.plan_params.finality_mode(),
                    &lease_ctx.cmd_view,
                )
            };
            (active_state, conflict, now)
        };

        if post_grant_state == LifecycleSubstituteState::PostCustodyCrashBeforeEffect {
            commit_fresh_authorization(lease_ctx.fresh_authorization)?;
            return Err(box_err(LifecycleErrorSpec::PostCustodyMemberSource {
                disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                member_source: Box::new(
                    LifecycleSubstituteMemberError::InFlightInterruptedBeforeEffect { operation },
                ),
            }));
        }

        if let Some(conflict) = host_conflict {
            let settled_response = call_store_settle_observed_conflict(
                self,
                SettleStageParams {
                    stage_key: stage_key_wide,
                    active_fencing_token: lease_ctx.active_fencing_token,
                    input_fingerprint: lease_ctx.input_fingerprint,
                    deduplication_identity: lease_ctx.deduplication_identity,
                    call_started_at_unix_millis: latest_now,
                },
                ObservedConflictSettlementInput {
                    fact_kind: conflict.fact_kind,
                    observed_at_unix_millis: conflict.observed_at_unix_millis,
                    observed_fact_bytes: conflict.observed_fact_bytes,
                },
            )
            .await;
            {
                let mut guard = lock_state(&self.shared_state);
                guard.staged_commands.remove(&staged_key);
            }
            let unconsumed_authorization = match settled_response {
                Ok(settled) => {
                    if lease_ctx.is_fresh {
                        lease_ctx.fresh_authorization
                    } else {
                        reconstruct_authorization_from_recovered_inputs(
                            accepted_forms.accepted_authorization_slot,
                            &settled.released_unconsumed_inputs,
                        )
                    }
                }
                Err(store_err) => {
                    return Err(Box::new(map_store_error(
                        store_err,
                        lease_ctx.fresh_authorization,
                    )));
                }
            };
            return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                member_source: Box::new(conflict.member_error),
                unconsumed_authorization,
            }));
        }

        // 5. Host mutation + post-effect crash or durable settlement
        let (mutation_result, after_state, after_now) = {
            let mut guard = lock_state(&self.shared_state);
            let res = apply_host_mutation_locked(
                &mut guard,
                HostMutationParams {
                    caller_instance_id: self.instance_id,
                    operation,
                    finality_mode: params.plan_params.finality_mode(),
                    active_fencing_token: lease_ctx.active_fencing_token,
                    computed_outcome_form: accepted_forms.computed_outcome_form,
                    binary_root_codec: accepted_forms.binary_root_codec,
                    cmd_view: &lease_ctx.cmd_view,
                },
            );
            (res, guard.active_state, guard.current_unix_millis)
        };
        let outcome = match mutation_result {
            Ok(outcome) => {
                commit_fresh_authorization(lease_ctx.fresh_authorization)?;
                outcome
            }
            Err(member_err) => {
                return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                    disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                    member_source: Box::new(member_err),
                    unconsumed_authorization: lease_ctx.fresh_authorization,
                }));
            }
        };

        if after_state == LifecycleSubstituteState::PostEffectCrashBeforeSettle {
            return Err(box_err(LifecycleErrorSpec::PostCustodyMemberSource {
                disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                member_source: Box::new(
                    LifecycleSubstituteMemberError::InFlightInterruptedBeforeSettle { operation },
                ),
            }));
        }

        let _settled = call_store_settle_output(
            self,
            SettleStageParams {
                stage_key: stage_key_wide,
                active_fencing_token: lease_ctx.active_fencing_token,
                input_fingerprint: lease_ctx.input_fingerprint,
                deduplication_identity: lease_ctx.deduplication_identity,
                call_started_at_unix_millis: after_now,
            },
            &outcome,
        )
        .await?;

        {
            let mut guard = lock_state(&self.shared_state);
            guard.staged_commands.remove(&staged_key);
        }

        if after_state == LifecycleSubstituteState::SettledPostEffectVerificationFailed {
            return Err(box_err(LifecycleErrorSpec::PostCustodyMemberSource {
                disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                member_source: Box::new(
                    LifecycleSubstituteMemberError::PostSettlementVerificationFailed { operation },
                ),
            }));
        }

        Ok(LifecycleFamilyOutput { outcome })
    }

    fn handle_read_only_inspection(
        &self,
        inspection_op: LifecycleInspectionOperation,
        accepted_forms: &LifecycleAcceptedForms,
        input: LifecycleFamilyInput,
    ) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
        let cmd_view = match input
            .command
            .decode_receipt(LifecycleCommandProductReceiptParams {
                accepted_form: accepted_forms.accepted_command_form,
            }) {
            Ok(view) => view,
            Err(source) => {
                return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                    member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                        slot: LifecycleReceiptSlot::Command,
                        source,
                    }),
                    unconsumed_authorization: input.authorization,
                }));
            }
        };

        let (outcome_view, observed_expiry) = {
            let guard = lock_state(&self.shared_state);
            match (inspection_op, &cmd_view) {
                (
                    LifecycleInspectionOperation::InspectLock,
                    LifecycleCommandView::SingleInstanceLock(lock_cmd),
                ) => {
                    let result = inspect_lock_locked(&guard, self.instance_id, lock_cmd);
                    (
                        LifecycleOutcomeView::LockOutcome(result.outcome_view),
                        result
                            .observed_expiry
                            .map(|exp| (exp, guard.current_unix_millis)),
                    )
                }
                (
                    LifecycleInspectionOperation::InspectService,
                    LifecycleCommandView::DaemonService(svc_cmd),
                ) => {
                    let codec = accepted_forms
                        .binary_root_codec
                        .unwrap_or(svc_cmd.binary_commitment.form().codec_kind());
                    let svc_view =
                        inspect_service_locked(&guard, svc_cmd, codec).map_err(|source| {
                            box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                                member_source: Box::new(
                                    LifecycleSubstituteMemberError::ProductReceipt {
                                        slot: LifecycleReceiptSlot::Outcome,
                                        source,
                                    },
                                ),
                                unconsumed_authorization: None,
                            })
                        })?;
                    (LifecycleOutcomeView::ServiceOutcome(svc_view), None)
                }
                (
                    LifecycleInspectionOperation::InspectLock,
                    LifecycleCommandView::DaemonService(_),
                )
                | (
                    LifecycleInspectionOperation::InspectService,
                    LifecycleCommandView::SingleInstanceLock(_),
                ) => {
                    return Err(box_err(LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Command,
                        },
                        unconsumed_authorization: None,
                    }));
                }
            }
        };

        if let Some((expiry, observed_at)) = observed_expiry {
            emit_lease_ttl_setting_event(inspection_op.into_operation_kind(), expiry, observed_at);
        }

        let outcome = LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
            form_descriptor: accepted_forms.computed_outcome_form,
            view: outcome_view,
        })
        .map_err(|source| {
            box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                    slot: LifecycleReceiptSlot::Outcome,
                    source,
                }),
                unconsumed_authorization: None,
            })
        })?;
        Ok(LifecycleFamilyOutput { outcome })
    }
}
