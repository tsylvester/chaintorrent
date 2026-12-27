//! [`IFirewallPort`] implementation on [`WindowsFirewallAdapter`] with pre-decode receipt admission, read-only `QueryRule`, and direct secret-free `tracing` spans/events.

use std::time::Duration;

use firewall_port::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, admit_firewall_composition,
};
use firewall_port::declaration::{
    FirewallInterfaceTargetKind, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallRuleSpec, FirewallStageEffectMode,
};
use firewall_port::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use firewall_port::port::{
    FirewallConsentTraceDisposition, FirewallInvocationEnvelope, FirewallOutput,
    FirewallOutputConstructorParams, FirewallOutputVerifyParams, FirewallPortFuture,
    FirewallPortLeaseContext, FirewallPortParams, FirewallPortPayload, FirewallPortReturn,
    IFirewallPort,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use tracing::Instrument;

use crate::declaration::WINDOWS_FIREWALL_IDENTIFIER;
use crate::error::{
    WindowsFirewallDeclarationFailureParams, WindowsFirewallError, WindowsFirewallFailureKind,
    WindowsFirewallPreEffectLocalParams,
};

use super::backend::BackendQueryRequest;
use super::interface::{
    WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET, WindowsFirewallAdapter, lock_adapter_state,
};
use super::invoke_mutation::{LeasedMutationContext, execute_leased_mutation};
use super::invoke_resume::{
    ReclaimedLeaseInput, StandardResumeInput, coordinate_reclaimed_lease,
    coordinate_standard_resume,
};
use super::invoke_store::{
    StandardFreshInput, StoreCoordinationOutcome, coordinate_standard_fresh,
};
use super::rules::{
    build_local_detail, check_resume_acceptance, compose_windows_rule_label,
    map_composition_refusal_to_slot,
};
use super::telemetry::{emit_deadline_elapsed, emit_outcome_err, emit_outcome_ok};

fn read_current_unix_millis(adapter: &WindowsFirewallAdapter) -> u64 {
    let guard = lock_adapter_state(&adapter.state);
    guard.current_unix_millis
}

async fn execute_read_only_query(
    adapter: &WindowsFirewallAdapter,
    rule_spec: &FirewallRuleSpec,
) -> FirewallPortReturn {
    let windows_rule_name = compose_windows_rule_label(
        adapter.settings.rule_label_prefix(),
        rule_spec.rule_label(),
        FirewallOperationKind::QueryRule,
    )
    .map_err(|detail| {
        WindowsFirewallError::from_pre_effect_local(WindowsFirewallPreEffectLocalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail,
            unconsumed_presence_nonce: None,
        })
        .into_firewall_error()
    })?;
    let expected_output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        rule_spec.rule_form(),
        FirewallStageEffectMode::ReadOnlyInspection,
    )
    .map_err(|err| {
        WindowsFirewallError::from_declaration_error(WindowsFirewallDeclarationFailureParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            error: err,
            unconsumed_presence_nonce: None,
        })
        .into_firewall_error()
    })?;
    let deadline_millis = adapter.settings.call_deadline_millis();
    let req = BackendQueryRequest {
        rule_spec: rule_spec.clone(),
        windows_rule_name,
        profile_scope: adapter.settings.profile_scope(),
    };
    let query_outcome = match tokio::time::timeout(
        Duration::from_millis(deadline_millis),
        adapter.backend.query_rule(req),
    )
    .await
    {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(fault)) => {
            return Err(WindowsFirewallError::from_pre_effect_local(
                WindowsFirewallPreEffectLocalParams {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    detail: fault.detail,
                    unconsumed_presence_nonce: None,
                },
            )
            .into_firewall_error());
        }
        Err(_) => {
            emit_deadline_elapsed(
                deadline_millis,
                FirewallOperationKind::QueryRule,
                "pre_effect",
            );
            return Err(WindowsFirewallError::from_pre_effect_local(
                WindowsFirewallPreEffectLocalParams {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    detail: build_local_detail(
                        WindowsFirewallFailureKind::CallDeadlineElapsed,
                        FirewallOperationKind::QueryRule,
                        Some(rule_spec.rule_label().clone()),
                    ),
                    unconsumed_presence_nonce: None,
                },
            )
            .into_firewall_error());
        }
    };

    let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
        rule_label: rule_spec.rule_label().clone(),
        output_form: expected_output_form,
        applied_status: query_outcome.applied_status,
        effective_port_range: query_outcome.effective_port_range,
        effective_interface_target: query_outcome.effective_interface_target,
        port_mapping_status: query_outcome.port_mapping_status,
        consent_trace_disposition: FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        authorizing_principal: rule_spec.authorizing_principal().clone(),
        settled_fencing_token: None,
    })
    .map_err(|_| {
        WindowsFirewallError::from_pre_effect_local(WindowsFirewallPreEffectLocalParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            detail: build_local_detail(
                WindowsFirewallFailureKind::RuleStateDriftObserved,
                FirewallOperationKind::QueryRule,
                Some(rule_spec.rule_label().clone()),
            ),
            unconsumed_presence_nonce: None,
        })
        .into_firewall_error()
    })?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec,
            effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
        })
        .map_err(|_| {
            WindowsFirewallError::from_pre_effect_local(WindowsFirewallPreEffectLocalParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                detail: build_local_detail(
                    WindowsFirewallFailureKind::RuleStateDriftObserved,
                    FirewallOperationKind::QueryRule,
                    Some(rule_spec.rule_label().clone()),
                ),
                unconsumed_presence_nonce: None,
            })
            .into_firewall_error()
        })?;
    Ok(output)
}

async fn run_invoke_inner(
    adapter: &WindowsFirewallAdapter,
    params: FirewallPortParams,
    payload: FirewallPortPayload,
) -> Result<(FirewallOutput, bool), FirewallError> {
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
                    declaration: adapter.declaration.clone(),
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
            if input
                .rule_spec()
                .authorizing_principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: input.rule_spec().rule_form().base().principal_form,
                })
                .is_err()
            {
                let label = input.rule_spec().rule_label().clone();
                return Err(WindowsFirewallError::from_pre_effect_local(
                    WindowsFirewallPreEffectLocalParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        detail: build_local_detail(
                            WindowsFirewallFailureKind::RuleEnvelopeViolation,
                            operation,
                            Some(label),
                        ),
                        unconsumed_presence_nonce: admitted
                            .envelope
                            .into_unconsumed_presence_nonce(),
                    },
                )
                .into_firewall_error());
            }
            if let Some(nonce) = input.presence_authorization()
                && let Err(decl_err) = nonce.inspect_for_receipt(nonce.slot_form())
            {
                return Err(WindowsFirewallError::from_declaration_error(
                    WindowsFirewallDeclarationFailureParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        error: decl_err,
                        unconsumed_presence_nonce: admitted
                            .envelope
                            .into_unconsumed_presence_nonce(),
                    },
                )
                .into_firewall_error());
            }
            if let Err(detail) = compose_windows_rule_label(
                adapter.settings.rule_label_prefix(),
                input.rule_spec().rule_label(),
                operation,
            ) {
                return Err(WindowsFirewallError::from_pre_effect_local(
                    WindowsFirewallPreEffectLocalParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        detail,
                        unconsumed_presence_nonce: admitted
                            .envelope
                            .into_unconsumed_presence_nonce(),
                    },
                )
                .into_firewall_error());
            }
        }
        FirewallInvocationEnvelope::ResumeByKey => {
            if let Some(slot) = check_resume_acceptance(
                &adapter.declaration,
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

    if operation == FirewallOperationKind::QueryRule {
        return match admitted.envelope {
            FirewallInvocationEnvelope::Fresh(input) => {
                let output = execute_read_only_query(adapter, input.rule_spec()).await?;
                Ok((output, false))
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

    let call_started_at_unix_millis = read_current_unix_millis(adapter);
    let grant = match (admitted.params.lease_context(), admitted.envelope) {
        (FirewallPortLeaseContext::StandardExecution, FirewallInvocationEnvelope::Fresh(input)) => {
            match coordinate_standard_fresh(StandardFreshInput {
                adapter,
                plan_params,
                stage_key,
                execution_key: admitted.execution_key,
                call_started_at_unix_millis,
                input,
            })
            .await?
            {
                StoreCoordinationOutcome::ReplayedOutput(output) => return Ok((*output, true)),
                StoreCoordinationOutcome::Granted(grant) => *grant,
            }
        }
        (FirewallPortLeaseContext::StandardExecution, FirewallInvocationEnvelope::ResumeByKey) => {
            match coordinate_standard_resume(StandardResumeInput {
                adapter,
                plan_params,
                stage_key,
                execution_key: admitted.execution_key,
                call_started_at_unix_millis,
            })
            .await?
            {
                StoreCoordinationOutcome::ReplayedOutput(output) => return Ok((*output, true)),
                StoreCoordinationOutcome::Granted(grant) => *grant,
            }
        }
        (
            FirewallPortLeaseContext::ReclaimedLease { fencing_token },
            FirewallInvocationEnvelope::ResumeByKey,
        ) => {
            coordinate_reclaimed_lease(ReclaimedLeaseInput {
                adapter,
                operation,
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

    let output = execute_leased_mutation(LeasedMutationContext {
        adapter,
        plan_params,
        finality_mode,
        stage_key,
        execution_key: admitted.execution_key,
        call_started_at_unix_millis,
        grant,
    })
    .await?;
    Ok((output, false))
}

impl IFirewallPort for WindowsFirewallAdapter {
    fn invoke<'a>(
        &'a self,
        params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        let operation = params.operation_kind();
        let effect_mode = match params.plan_params().effect_mode() {
            FirewallStageEffectMode::ReadOnlyInspection => "read_only_inspection",
            FirewallStageEffectMode::IrreversibleMutation { finality_mode } => finality_mode.name(),
        };
        let lease_mode = match params.lease_context() {
            FirewallPortLeaseContext::StandardExecution => "standard_execution",
            FirewallPortLeaseContext::ReclaimedLease { .. } => "reclaimed_lease",
        };
        let envelope_kind = payload.envelope.kind().name();
        let key_scope = payload.idempotency_key.scope_kind().name();
        let profile_scope = self.settings.profile_scope().name();
        let consent_policy = self.settings.consent_policy().name();
        let privilege_scope = self.settings.privilege_scope().name();
        let call_deadline_millis = self.settings.call_deadline_millis();

        let invoke_span = tracing::info_span!(
            target: WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET,
            "windows_firewall.invoke",
            member = WINDOWS_FIREWALL_IDENTIFIER.name(),
            operation = operation.name(),
            effect_mode,
            lease_mode,
            envelope_kind,
            key_scope,
            profile_scope,
            consent_policy,
            privilege_scope,
            call_deadline_millis,
        );

        Box::pin(
            async move {
                match run_invoke_inner(self, params, payload).await {
                    Ok((output, replayed)) => {
                        emit_outcome_ok(operation, &output, replayed);
                        Ok(output)
                    }
                    Err(error) => {
                        emit_outcome_err(operation, &error);
                        Err(error)
                    }
                }
            }
            .instrument(invoke_span),
        )
    }
}
