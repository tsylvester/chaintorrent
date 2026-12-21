//! [`IFirewallPort`] implementation on [`super::FirewallPortSubstitute`] coordinating receipt acceptance, read-only queries, and dispatch to store coordination and mutation helpers with zero lock guard held across `.await`.

use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use tracing::Instrument;

use crate::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, admit_firewall_composition,
};
use crate::declaration::{
    FirewallInterfaceTargetKind, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallRuleAppliedStatus, FirewallRuleSpec, FirewallStageEffectMode,
};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectMemberParams,
    FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use crate::port::{
    FirewallConsentTraceDisposition, FirewallInvocationEnvelope, FirewallOutput,
    FirewallOutputConstructorParams, FirewallOutputVerifyParams, FirewallPortFuture,
    FirewallPortLeaseContext, FirewallPortParams, FirewallPortPayload, FirewallPortReturn,
    IFirewallPort,
};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    FirewallPortSubstitute, FirewallSubstituteMemberError, FirewallSubstituteState,
};
use super::invoke_mutation::{LeasedMutationContext, execute_leased_mutation};
use super::invoke_resume::{
    ReclaimedLeaseInput, StandardResumeInput, coordinate_reclaimed_lease,
    coordinate_standard_resume,
};
use super::invoke_rules::compute_port_mapping_status;
use super::invoke_store::{
    StandardFreshInput, StoreCoordinationOutcome, coordinate_standard_fresh,
};
use super::invoke_telemetry::{
    InvokeSpanInput, build_invoke_span, check_resume_acceptance, emit_invoke_outcome_event,
    emit_setting_refusal_event, map_composition_refusal_to_slot,
};

fn read_state_and_clock(sub: &FirewallPortSubstitute) -> (FirewallSubstituteState, u64) {
    let guard = lock_state(&sub.shared_state);
    let effective = sub
        .handle_state_override
        .unwrap_or(guard.shared_active_state);
    (effective, guard.current_unix_millis)
}

fn read_clock_only(sub: &FirewallPortSubstitute) -> u64 {
    lock_state(&sub.shared_state).current_unix_millis
}

fn execute_read_only_query(
    sub: &FirewallPortSubstitute,
    rule_spec: &FirewallRuleSpec,
    effective_state: FirewallSubstituteState,
) -> FirewallPortReturn {
    let expected_output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        rule_spec.rule_form(),
        FirewallStageEffectMode::ReadOnlyInspection,
    )
    .map_err(|err| {
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(FirewallSubstituteMemberError::InvalidPresenceReceipt(
                Box::new(err),
            )),
            unconsumed_presence_nonce: None,
        })
    })?;
    let (applied_status, effective_port_range, effective_interface_target, port_mapping_status) = {
        let guard = lock_state(&sub.shared_state);
        match guard.host_rules.get(rule_spec.rule_label()) {
            Some(stored) => {
                let port_conforms = match rule_spec.rule_form().base().port_selection_mode {
                    crate::declaration::FirewallPortSelectionMode::Random => stored
                        .effective_port_range
                        .is_within(rule_spec.port_range()),
                    crate::declaration::FirewallPortSelectionMode::ExplicitPort
                    | crate::declaration::FirewallPortSelectionMode::ExplicitRange => {
                        stored.effective_port_range == rule_spec.port_range()
                    }
                };
                let target_conforms = stored.effective_interface_target.scope()
                    == rule_spec.interface_target().scope();
                let (eff_range, eff_target) = if port_conforms && target_conforms {
                    (
                        stored.effective_port_range,
                        stored.effective_interface_target,
                    )
                } else {
                    (rule_spec.port_range(), rule_spec.interface_target())
                };
                let mapping = compute_port_mapping_status(
                    rule_spec.rule_form().base().port_mapping,
                    stored.applied_status,
                    effective_state,
                    Some(stored.port_mapping_status),
                );
                (stored.applied_status, eff_range, eff_target, mapping)
            }
            None => {
                let mapping = compute_port_mapping_status(
                    rule_spec.rule_form().base().port_mapping,
                    FirewallRuleAppliedStatus::Absent,
                    effective_state,
                    None,
                );
                (
                    FirewallRuleAppliedStatus::Absent,
                    rule_spec.port_range(),
                    rule_spec.interface_target(),
                    mapping,
                )
            }
        }
    };
    let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
        rule_label: rule_spec.rule_label().clone(),
        output_form: expected_output_form,
        applied_status,
        effective_port_range,
        effective_interface_target,
        port_mapping_status,
        consent_trace_disposition: FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        authorizing_principal: rule_spec.authorizing_principal().clone(),
        settled_fencing_token: None,
    })
    .map_err(|err| {
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(FirewallSubstituteMemberError::OutputConstruction(Box::new(
                err,
            ))),
            unconsumed_presence_nonce: None,
        })
    })?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec,
            effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
        })
        .map_err(|err| {
            FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutputConstruction(
                    Box::new(err),
                )),
                unconsumed_presence_nonce: None,
            })
        })?;
    Ok(output)
}

async fn run_invoke_inner(
    sub: &FirewallPortSubstitute,
    params: FirewallPortParams,
    payload: FirewallPortPayload,
) -> FirewallPortReturn {
    let stage_key = payload.idempotency_key;
    let admitted = payload.admit_for_params(params)?;
    let plan_params = admitted.params.plan_params();
    let operation = plan_params.operation_kind();

    match &admitted.envelope {
        FirewallInvocationEnvelope::Fresh(input) => {
            let required_reachability = match input.rule_spec().interface_target().kind() {
                FirewallInterfaceTargetKind::SpecificIpv4(ep) => Some(ep.reachability()),
                FirewallInterfaceTargetKind::SpecificIpv6(ep) => Some(ep.reachability()),
                FirewallInterfaceTargetKind::AllInterfaces
                | FirewallInterfaceTargetKind::LoopbackOnly
                | FirewallInterfaceTargetKind::LocalNetworkOnly
                | FirewallInterfaceTargetKind::GlobalUnicastOnly => None,
            };
            let acceptance = admit_firewall_composition(
                &FirewallAcceptanceDeps,
                FirewallAcceptanceParams {
                    declaration: sub.declaration.clone(),
                    plan_params,
                    check_mode: FirewallAcceptanceMode::ReceiptCheck,
                    required_reachability,
                },
                FirewallAcceptancePayload {
                    input_forms: input.input_forms(),
                    expected_principal_form: Some(
                        input.rule_spec().authorizing_principal().form_descriptor(),
                    ),
                    presence_single_use_form: input.presence_single_use_form_descriptor(),
                    execution_scope: Some(admitted.execution_key.execution_scope_kind()),
                },
            );
            if let Err(refusal) = acceptance {
                emit_setting_refusal_event(&refusal);
                let slot = map_composition_refusal_to_slot(&refusal);
                return Err(FirewallError::from_pre_effect_refusal(
                    FirewallPreEffectRefusalParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot },
                        unconsumed_presence_nonce: admitted
                            .envelope
                            .into_unconsumed_presence_nonce(),
                    },
                ));
            }
            if let Err(id_err) =
                input
                    .rule_spec()
                    .authorizing_principal()
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: input.rule_spec().rule_form().base().principal_form,
                    })
            {
                return Err(FirewallError::from_pre_effect_member(
                    FirewallPreEffectMemberParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        member_source: Box::new(
                            FirewallSubstituteMemberError::InvalidPrincipalReceipt(Box::new(
                                id_err,
                            )),
                        ),
                        unconsumed_presence_nonce: admitted
                            .envelope
                            .into_unconsumed_presence_nonce(),
                    },
                ));
            }
            if let Some(nonce) = input.presence_authorization()
                && let Err(decl_err) = nonce.inspect_for_receipt(nonce.slot_form())
            {
                return Err(FirewallError::from_pre_effect_member(
                    FirewallPreEffectMemberParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        member_source: Box::new(
                            FirewallSubstituteMemberError::InvalidPresenceReceipt(Box::new(
                                decl_err,
                            )),
                        ),
                        unconsumed_presence_nonce: admitted
                            .envelope
                            .into_unconsumed_presence_nonce(),
                    },
                ));
            }
        }
        FirewallInvocationEnvelope::ResumeByKey => {
            if let Some(slot) = check_resume_acceptance(
                &sub.declaration,
                plan_params,
                admitted.execution_key.execution_scope_kind(),
            ) {
                return Err(FirewallError::from_pre_effect_refusal(
                    FirewallPreEffectRefusalParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot },
                        unconsumed_presence_nonce: None,
                    },
                ));
            }
        }
    }

    let (effective_state, call_started_at_unix_millis) = read_state_and_clock(sub);
    if effective_state == FirewallSubstituteState::FirewallDaemonUnavailable {
        return Err(FirewallError::from_pre_effect_member(
            FirewallPreEffectMemberParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                member_source: Box::new(FirewallSubstituteMemberError::FirewallDaemonUnavailable {
                    identifier: sub.declaration.identifier(),
                    operation,
                }),
                unconsumed_presence_nonce: admitted.envelope.into_unconsumed_presence_nonce(),
            },
        ));
    }

    if operation == FirewallOperationKind::QueryRule {
        return match admitted.envelope {
            FirewallInvocationEnvelope::Fresh(input) => {
                execute_read_only_query(sub, input.rule_spec(), effective_state)
            }
            FirewallInvocationEnvelope::ResumeByKey => Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::InvocationEnvelope,
                    },
                    unconsumed_presence_nonce: None,
                },
            )),
        };
    }

    let FirewallStageEffectMode::IrreversibleMutation { finality_mode } = plan_params.effect_mode()
    else {
        return Err(FirewallError::from_pre_effect_refusal(
            FirewallPreEffectRefusalParams {
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: FirewallReceiptSlot::StagePlanParameters,
                },
                unconsumed_presence_nonce: admitted.envelope.into_unconsumed_presence_nonce(),
            },
        ));
    };

    let grant = match (admitted.params.lease_context(), admitted.envelope) {
        (FirewallPortLeaseContext::StandardExecution, FirewallInvocationEnvelope::Fresh(input)) => {
            match coordinate_standard_fresh(StandardFreshInput {
                sub,
                plan_params,
                stage_key,
                execution_key: admitted.execution_key,
                call_started_at_unix_millis,
                input,
            })
            .await?
            {
                StoreCoordinationOutcome::ReplayedOutput(output) => return Ok(*output),
                StoreCoordinationOutcome::Granted(grant) => *grant,
            }
        }
        (FirewallPortLeaseContext::StandardExecution, FirewallInvocationEnvelope::ResumeByKey) => {
            match coordinate_standard_resume(StandardResumeInput {
                sub,
                plan_params,
                stage_key,
                execution_key: admitted.execution_key,
                call_started_at_unix_millis,
            })
            .await?
            {
                StoreCoordinationOutcome::ReplayedOutput(output) => return Ok(*output),
                StoreCoordinationOutcome::Granted(grant) => *grant,
            }
        }
        (
            FirewallPortLeaseContext::ReclaimedLease { fencing_token },
            FirewallInvocationEnvelope::ResumeByKey,
        ) => {
            coordinate_reclaimed_lease(ReclaimedLeaseInput {
                sub,
                stage_key,
                execution_key: admitted.execution_key,
                call_started_at_unix_millis,
                fencing_token,
            })
            .await?
        }
        (
            FirewallPortLeaseContext::ReclaimedLease { .. },
            FirewallInvocationEnvelope::Fresh(input),
        ) => {
            return Err(FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::InvocationEnvelope,
                    },
                    unconsumed_presence_nonce: input.into_unconsumed_presence_nonce(),
                },
            ));
        }
    };

    execute_leased_mutation(LeasedMutationContext {
        sub,
        plan_params,
        finality_mode,
        stage_key,
        execution_key: admitted.execution_key,
        call_started_at_unix_millis,
        effective_state,
        grant,
    })
    .await
}

impl IFirewallPort for FirewallPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        let (effective_state, started_unix_millis) = read_state_and_clock(self);
        let span = build_invoke_span(InvokeSpanInput {
            identifier: self.declaration.identifier(),
            operation: params.operation_kind(),
            lease_mode: params.lease_context().mode(),
            envelope_kind: payload.envelope.kind(),
            effective_state,
            idempotency_key: payload.idempotency_key,
        });
        Box::pin(
            async move {
                let result = run_invoke_inner(self, params, payload).await;
                let finished_unix_millis = read_clock_only(self);
                let duration_millis = finished_unix_millis.saturating_sub(started_unix_millis);
                emit_invoke_outcome_event(&result, duration_millis);
                result
            }
            .instrument(span),
        )
    }
}
