//! [`IFirewallPort`] implementation on [`LinuxFirewallAdapter`] with pre-decode receipt gating, read-only queries, and direct secret-free `tracing` spans and events.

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

use crate::error::{
    LinuxFirewallDeclarationRefusalParams, LinuxFirewallError, LinuxFirewallOsDetail,
    LinuxFirewallOsDetailParams, LinuxFirewallOsFailureCategory,
    LinuxFirewallPortDeclarationRefusalParams, LinuxFirewallPostCustodyOsFailureParams,
    LinuxFirewallPreEffectOsFailureKind, LinuxFirewallPreEffectOsFailureParams,
};

use super::backend::{BackendOsFailure, BackendQueryRequest};
use super::interface::{LinuxFirewallAdapter, lock_adapter_state};
use super::invoke_mutation::{LeasedMutationContext, execute_leased_mutation};
use super::invoke_resume::{
    ReclaimedLeaseInput, StandardResumeInput, coordinate_reclaimed_lease,
    coordinate_standard_resume,
};
use super::invoke_rules::{check_resume_acceptance, map_composition_refusal_to_slot};
use super::invoke_store::{
    StandardFreshInput, StoreCoordinationOutcome, coordinate_standard_fresh,
};
use super::telemetry::{
    create_invoke_span, emit_call_deadline_elapsed, emit_outcome_err, emit_outcome_ok,
};

fn read_current_timestamp(adapter: &LinuxFirewallAdapter) -> u64 {
    let guard = lock_adapter_state(&adapter.shared_state);
    guard.current_unix_millis
}

async fn execute_read_only_query(
    adapter: &LinuxFirewallAdapter,
    rule_spec: FirewallRuleSpec,
) -> FirewallPortReturn {
    let expected_output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        rule_spec.rule_form(),
        FirewallStageEffectMode::ReadOnlyInspection,
    )
    .map_err(|err| {
        LinuxFirewallError::from_firewall_declaration_refusal(
            LinuxFirewallPortDeclarationRefusalParams {
                error: err,
                unconsumed_presence_nonce: None,
            },
        )
        .into_firewall_error()
    })?;

    let deadline = adapter.settings().call_deadline();
    let query_res = tokio::time::timeout(
        deadline.as_duration(),
        adapter.backend_driver.query_rule(BackendQueryRequest {
            rule_spec: rule_spec.clone(),
        }),
    )
    .await;

    let observation = match query_res {
        Ok(Ok(obs)) => obs,
        Ok(Err(BackendOsFailure::PreEffect {
            disposition,
            failure_kind,
            detail,
            ..
        })) => {
            if detail.category() == LinuxFirewallOsFailureCategory::DeadlineExceeded {
                emit_call_deadline_elapsed(deadline.as_millis());
            }
            return Err(LinuxFirewallError::from_pre_effect_os_failure(
                LinuxFirewallPreEffectOsFailureParams {
                    disposition,
                    failure_kind,
                    detail,
                    unconsumed_presence_nonce: None,
                },
            )
            .into_firewall_error());
        }
        Ok(Err(BackendOsFailure::PostCustody {
            disposition,
            failure_kind,
            detail,
            ..
        })) => {
            if detail.category() == LinuxFirewallOsFailureCategory::DeadlineExceeded {
                emit_call_deadline_elapsed(deadline.as_millis());
            }
            return Err(LinuxFirewallError::from_post_custody_os_failure(
                LinuxFirewallPostCustodyOsFailureParams {
                    disposition,
                    failure_kind,
                    detail,
                },
            )
            .into_firewall_error());
        }
        Err(_) => {
            emit_call_deadline_elapsed(deadline.as_millis());
            return Err(LinuxFirewallError::from_pre_effect_os_failure(
                LinuxFirewallPreEffectOsFailureParams {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    failure_kind: LinuxFirewallPreEffectOsFailureKind::RuleOperationTimeout,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: adapter.backend_kind(),
                        operation: FirewallOperationKind::QueryRule,
                        category: LinuxFirewallOsFailureCategory::DeadlineExceeded,
                        os_errno: None,
                        exit_status: None,
                    }),
                    unconsumed_presence_nonce: None,
                },
            )
            .into_firewall_error());
        }
    };

    let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
        rule_label: rule_spec.rule_label().clone(),
        output_form: expected_output_form,
        applied_status: observation.applied_status,
        effective_port_range: observation.effective_port_range,
        effective_interface_target: observation.effective_interface_target,
        port_mapping_status: observation.port_mapping_status,
        consent_trace_disposition: FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        authorizing_principal: rule_spec.authorizing_principal().clone(),
        settled_fencing_token: None,
    })
    .map_err(|_| {
        LinuxFirewallError::from_pre_effect_os_failure(LinuxFirewallPreEffectOsFailureParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
            detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                backend: adapter.backend_kind(),
                operation: FirewallOperationKind::QueryRule,
                category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
                os_errno: None,
                exit_status: None,
            }),
            unconsumed_presence_nonce: None,
        })
        .into_firewall_error()
    })?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec: &rule_spec,
            effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
        })
        .map_err(|_| {
            LinuxFirewallError::from_pre_effect_os_failure(LinuxFirewallPreEffectOsFailureParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: adapter.backend_kind(),
                    operation: FirewallOperationKind::QueryRule,
                    category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
                    os_errno: None,
                    exit_status: None,
                }),
                unconsumed_presence_nonce: None,
            })
            .into_firewall_error()
        })?;
    Ok(output)
}

async fn run_invoke_inner(
    adapter: &LinuxFirewallAdapter,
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
                    declaration: adapter.member_declaration().clone(),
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
            if let Err(decl_err) = adapter.declaration.admits_rule_spec(input.rule_spec()) {
                return Err(LinuxFirewallError::from_declaration_refusal(
                    LinuxFirewallDeclarationRefusalParams {
                        error: decl_err,
                        unconsumed_presence_nonce: admitted
                            .envelope
                            .into_unconsumed_presence_nonce(),
                    },
                )
                .into_firewall_error());
            }
            if input
                .rule_spec()
                .authorizing_principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: input.rule_spec().rule_form().base().principal_form,
                })
                .is_err()
            {
                return Err(LinuxFirewallError::from_pre_effect_os_failure(
                    LinuxFirewallPreEffectOsFailureParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
                        detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                            backend: adapter.backend_kind(),
                            operation,
                            category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
                            os_errno: None,
                            exit_status: None,
                        }),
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
                return Err(LinuxFirewallError::from_firewall_declaration_refusal(
                    LinuxFirewallPortDeclarationRefusalParams {
                        error: decl_err,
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
                adapter.member_declaration(),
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
                let parts = input.into_parts();
                execute_read_only_query(adapter, parts.rule_spec).await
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

    let call_started_at_unix_millis = read_current_timestamp(adapter);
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
                StoreCoordinationOutcome::ReplayedOutput(output) => return Ok(*output),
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
                StoreCoordinationOutcome::ReplayedOutput(output) => return Ok(*output),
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

    execute_leased_mutation(LeasedMutationContext {
        adapter,
        plan_params,
        finality_mode,
        stage_key,
        execution_key: admitted.execution_key,
        call_started_at_unix_millis,
        grant,
    })
    .await
}

impl IFirewallPort for LinuxFirewallAdapter {
    fn invoke<'a>(
        &'a self,
        params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        let span = create_invoke_span(self, &params, &payload);
        Box::pin(
            async move {
                let result = run_invoke_inner(self, params, payload).await;
                match &result {
                    Ok(output) => emit_outcome_ok(output),
                    Err(error) => emit_outcome_err(error),
                }
                result
            }
            .instrument(span),
        )
    }
}
