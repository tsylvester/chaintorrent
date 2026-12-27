//! [`IFirewallPort`] implementation on [`MacosFirewallAdapter`] with direct secret-free `tracing` span/event instrumentation (zero measured durations), bounded `tokio::time::timeout`, and read-only retries for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use firewall_port::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, admit_firewall_composition,
};
use firewall_port::declaration::{
    FirewallDeclarationError, FirewallInterfaceTargetKind, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallRuleSpec, FirewallStageEffectMode,
};
use firewall_port::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use firewall_port::port::{
    FirewallConsentTraceDisposition, FirewallInvocationEnvelope, FirewallInvocationEnvelopeKind,
    FirewallLeaseExecutionMode, FirewallOutput, FirewallOutputConstructorParams,
    FirewallOutputVerifyParams, FirewallPortFuture, FirewallPortLeaseContext, FirewallPortParams,
    FirewallPortPayload, FirewallPortReturn, IFirewallPort,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::error::{
    MacosFirewallDeclarationErrorParams, MacosFirewallError, MacosFirewallLocalCause,
    MacosFirewallPreEffectFaultParams,
};

use super::backend::{
    bound_reached_setting, check_resume_acceptance, map_composition_refusal_to_slot,
    run_backend_query, select_backend_surface,
};
use super::identifiers::lock_state;
use super::interface::{
    MACOS_FIREWALL_EVENT_BOUND_REACHED, MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED,
    MACOS_FIREWALL_EVENT_LEASE_STATE, MACOS_FIREWALL_EVENT_OUTCOME, MACOS_FIREWALL_EVENT_RETRY,
    MACOS_FIREWALL_SPAN_INVOKE, MACOS_FIREWALL_TELEMETRY_TARGET, MacosFirewallAdapter,
    MacosFirewallAdapterHealthState,
};
use super::invoke_mutation::{LeasedMutationRequest, execute_leased_mutation};
use super::store_coord::{
    StandardFreshRequest, StoreCoordinationOutcome, coordinate_standard_fresh,
};
use super::store_settle::{
    ReclaimedLeaseRequest, StandardResumeRequest, coordinate_reclaimed_lease,
    coordinate_standard_resume,
};

struct SpanInstrumentedFuture<'a, T> {
    span: tracing::Span,
    inner: Pin<Box<dyn Future<Output = T> + Send + 'a>>,
}

impl<T> Future for SpanInstrumentedFuture<'_, T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        let _entered = this.span.enter();
        this.inner.as_mut().poll(cx)
    }
}

const fn effect_mode_name(mode: FirewallStageEffectMode) -> &'static str {
    match mode {
        FirewallStageEffectMode::ReadOnlyInspection => "read_only_inspection",
        FirewallStageEffectMode::IrreversibleMutation { finality_mode } => finality_mode.name(),
    }
}

fn emit_outcome_event(result: &FirewallPortReturn) {
    match result {
        Ok(output) => {
            tracing::info!(
                target: MACOS_FIREWALL_TELEMETRY_TARGET,
                event = MACOS_FIREWALL_EVENT_OUTCOME,
                outcome = "ok",
                applied_status = output.applied_status().name(),
                port_mapping_status = output.port_mapping_status().name(),
                consent_trace = output.consent_trace_disposition().name(),
            );
        }
        Err(err) => {
            let refusal_kind = err
                .refusal_kind()
                .map_or("none", firewall_port::error::FirewallRefusalKind::name);
            let recovery_action = err
                .downcast_member_source::<MacosFirewallError>()
                .map_or("none", |m| m.recovery_action().name());
            tracing::warn!(
                target: MACOS_FIREWALL_TELEMETRY_TARGET,
                event = MACOS_FIREWALL_EVENT_OUTCOME,
                outcome = "err",
                disposition = err.disposition().name(),
                cause_kind = err.cause_kind().name(),
                refusal_kind = refusal_kind,
                recovery_action = recovery_action,
            );
        }
    }
}

fn read_logical_call_start(adapter: &MacosFirewallAdapter) -> u64 {
    let guard = lock_state(&adapter.shared_state);
    guard.current_call_started_at_unix_millis
}

pub(super) fn update_health_state(
    adapter: &MacosFirewallAdapter,
    next: MacosFirewallAdapterHealthState,
) {
    let mut guard = lock_state(&adapter.shared_state);
    guard.health_state = next;
}

async fn execute_read_only_query(
    adapter: &MacosFirewallAdapter,
    rule_spec: &FirewallRuleSpec,
) -> FirewallPortReturn {
    let deadline_ms = adapter.settings.call_deadline_millis();
    let max_retries = adapter.settings.max_retry_attempts();
    let backoff_ms = adapter.settings.retry_backoff_millis();
    let surface = select_backend_surface(
        adapter.settings.backend_mode(),
        rule_spec.rule_form().base().privilege_scope,
    );

    let mut attempt: u8 = 0;
    let observation = loop {
        let timed = tokio::time::timeout(
            Duration::from_millis(deadline_ms),
            run_backend_query(adapter, rule_spec),
        )
        .await;
        match timed {
            Ok(Ok(obs)) => break obs,
            Ok(Err(cause)) => {
                let is_transient = matches!(
                    cause,
                    MacosFirewallLocalCause::AnchorUnavailable { .. }
                        | MacosFirewallLocalCause::BackendCommandRejected { .. }
                );
                if is_transient && attempt < max_retries {
                    attempt = attempt.saturating_add(1);
                    tracing::warn!(
                        target: MACOS_FIREWALL_TELEMETRY_TARGET,
                        event = MACOS_FIREWALL_EVENT_RETRY,
                        setting = "max_retry_attempts",
                        backoff_setting = "retry_backoff_millis",
                        attempt = attempt,
                        failure_kind = cause.failure_kind().name(),
                    );
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    continue;
                }
                update_health_state(adapter, MacosFirewallAdapterHealthState::Unavailable);
                return Err(MacosFirewallError::from_pre_effect_macos_fault(
                    MacosFirewallPreEffectFaultParams {
                        disposition: FirewallPreEffectDisposition::PreEffectFailure,
                        cause,
                        unconsumed_presence_nonce: None,
                    },
                )
                .into_firewall_error());
            }
            Err(_) => {
                tracing::warn!(
                    target: MACOS_FIREWALL_TELEMETRY_TARGET,
                    event = MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED,
                    setting = "call_deadline_millis",
                    operation = FirewallOperationKind::QueryRule.name(),
                    surface = surface.name(),
                );
                update_health_state(adapter, MacosFirewallAdapterHealthState::Unavailable);
                return Err(MacosFirewallError::from_pre_effect_macos_fault(
                    MacosFirewallPreEffectFaultParams {
                        disposition: FirewallPreEffectDisposition::PreEffectFailure,
                        cause: MacosFirewallLocalCause::CallDeadlineElapsed {
                            operation: FirewallOperationKind::QueryRule,
                            surface,
                            deadline_millis: deadline_ms,
                        },
                        unconsumed_presence_nonce: None,
                    },
                )
                .into_firewall_error());
            }
        }
    };

    update_health_state(adapter, observation.next_health);
    let expected_output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        rule_spec.rule_form(),
        FirewallStageEffectMode::ReadOnlyInspection,
    )
    .map_err(|err| {
        MacosFirewallError::from_declaration_error(MacosFirewallDeclarationErrorParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            error: err,
            unconsumed_presence_nonce: None,
        })
        .into_firewall_error()
    })?;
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
        MacosFirewallError::from_pre_effect_macos_fault(MacosFirewallPreEffectFaultParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            cause: MacosFirewallLocalCause::BackendCommandRejected {
                operation: FirewallOperationKind::QueryRule,
                surface,
                exit_code: None,
            },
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
            MacosFirewallError::from_pre_effect_macos_fault(MacosFirewallPreEffectFaultParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                cause: MacosFirewallLocalCause::BackendCommandRejected {
                    operation: FirewallOperationKind::QueryRule,
                    surface,
                    exit_code: None,
                },
                unconsumed_presence_nonce: None,
            })
            .into_firewall_error()
        })?;
    Ok(output)
}

async fn run_invoke_inner(
    adapter: &MacosFirewallAdapter,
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
                if let Some(setting) = bound_reached_setting(&refusal) {
                    tracing::warn!(
                        target: MACOS_FIREWALL_TELEMETRY_TARGET,
                        event = MACOS_FIREWALL_EVENT_BOUND_REACHED,
                        setting = setting,
                        operation = operation.name(),
                    );
                }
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
                return Err(MacosFirewallError::from_declaration_error(
                    MacosFirewallDeclarationErrorParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        error: FirewallDeclarationError::DeploymentIdentity(id_err),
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
                return Err(MacosFirewallError::from_declaration_error(
                    MacosFirewallDeclarationErrorParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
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
            if let Some((slot, setting)) = check_resume_acceptance(
                &adapter.declaration,
                plan_params,
                admitted.execution_key.execution_scope_kind(),
            ) {
                if let Some(bound_setting) = setting {
                    tracing::warn!(
                        target: MACOS_FIREWALL_TELEMETRY_TARGET,
                        event = MACOS_FIREWALL_EVENT_BOUND_REACHED,
                        setting = bound_setting,
                        operation = operation.name(),
                    );
                }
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
                execute_read_only_query(adapter, input.rule_spec()).await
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

    let call_started_at_unix_millis = read_logical_call_start(adapter);
    let grant = match (admitted.params.lease_context(), admitted.envelope) {
        (FirewallPortLeaseContext::StandardExecution, FirewallInvocationEnvelope::Fresh(input)) => {
            match coordinate_standard_fresh(StandardFreshRequest {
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
            match coordinate_standard_resume(StandardResumeRequest {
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
            tracing::info!(
                target: MACOS_FIREWALL_TELEMETRY_TARGET,
                event = MACOS_FIREWALL_EVENT_LEASE_STATE,
                setting = "lease_duration_millis",
                lease_mode = FirewallLeaseExecutionMode::ReclaimedLease.name(),
            );
            coordinate_reclaimed_lease(ReclaimedLeaseRequest {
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

    execute_leased_mutation(LeasedMutationRequest {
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

impl IFirewallPort for MacosFirewallAdapter {
    fn invoke<'a>(
        &'a self,
        params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        let plan = params.plan_params();
        let envelope_kind = match &payload.envelope {
            FirewallInvocationEnvelope::Fresh(_) => FirewallInvocationEnvelopeKind::Fresh,
            FirewallInvocationEnvelope::ResumeByKey => FirewallInvocationEnvelopeKind::ResumeByKey,
        };
        let presence_slot_form = match &payload.envelope {
            FirewallInvocationEnvelope::Fresh(input) => {
                input.input_forms().presence_authorization.name()
            }
            FirewallInvocationEnvelope::ResumeByKey => "resume_by_key",
        };
        let lease_mode = match params.lease_context() {
            FirewallPortLeaseContext::StandardExecution => {
                FirewallLeaseExecutionMode::StandardExecution
            }
            FirewallPortLeaseContext::ReclaimedLease { .. } => {
                FirewallLeaseExecutionMode::ReclaimedLease
            }
        };
        let span = tracing::info_span!(
            target: MACOS_FIREWALL_TELEMETRY_TARGET,
            MACOS_FIREWALL_SPAN_INVOKE,
            member_id = self.declaration.identifier().name(),
            operation = plan.operation_kind().name(),
            effect_mode = effect_mode_name(plan.effect_mode()),
            lease_mode = lease_mode.name(),
            envelope_kind = envelope_kind.name(),
            stage_key_scope = payload.idempotency_key.scope_kind().name(),
            backend_mode = self.settings.backend_mode().name(),
            privilege_scope = plan.privilege_scope().name(),
            consent_policy = plan.consent_policy().name(),
            presence_slot_form = presence_slot_form,
        );
        let inner = Box::pin(async move {
            let result = run_invoke_inner(self, params, payload).await;
            emit_outcome_event(&result);
            result
        });
        Box::pin(SpanInstrumentedFuture { span, inner })
    }
}
