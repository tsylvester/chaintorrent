//! Leased Windows Defender Firewall mutation execution, call-deadline enforcement, and settlement dispatch for [`super::invoke`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedSettlementFactKind, StageIdempotencyKey,
};
#[cfg(any(test, feature = "test-support"))]
use firewall_port::declaration::FirewallRuleAppliedStatus;
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallOutputFormDescriptor, FirewallStagePlanParams,
};
use firewall_port::error::{FirewallPostCustodyDisposition, FirewallPreEffectDisposition};
use firewall_port::port::{
    FirewallOutput, FirewallOutputConstructorParams, FirewallOutputVerifyParams, FirewallPortReturn,
};
use idempotency_store_port::declaration::{NamespacedExecutionStageKeyParams, NamespacedStageKey};

use crate::error::{
    WindowsFirewallError, WindowsFirewallFailureKind, WindowsFirewallPostCustodyLocalParams,
    WindowsFirewallPreEffectLocalParams,
};

use super::backend::{BackendMutationFault, BackendMutationRequest};
use super::interface::{WindowsFirewallAdapter, lock_adapter_state};
use super::invoke_settle::{
    SettleObservedParams, SettleOutputParams, rehydrate_released_nonce, settle_observed_in_store,
    settle_output_in_store,
};
use super::invoke_store::ActiveLeaseGrant;
use super::rules::{build_local_detail, compose_windows_rule_label, compute_windows_consent_trace};
use super::telemetry::emit_deadline_elapsed;

pub(super) struct LeasedMutationContext<'a> {
    pub(super) adapter: &'a WindowsFirewallAdapter,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) grant: ActiveLeaseGrant,
}

pub(super) async fn execute_leased_mutation(ctx: LeasedMutationContext<'_>) -> FirewallPortReturn {
    let operation = ctx.plan_params.operation_kind();
    let settled_at_unix_millis = ctx
        .grant
        .granted_at_unix_millis
        .max(ctx.stage_key.issued_at_unix_millis());
    let ns_key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
        namespace: ctx.adapter.store_plan_params.namespace().clone(),
        execution_key: ctx.execution_key,
    });
    let windows_rule_name = compose_windows_rule_label(
        ctx.adapter.settings.rule_label_prefix(),
        ctx.grant.rule_spec.rule_label(),
        operation,
    )
    .map_err(|detail| {
        WindowsFirewallError::from_pre_effect_local(WindowsFirewallPreEffectLocalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail,
            unconsumed_presence_nonce: None,
        })
        .into_firewall_error()
    })?;

    let deadline_millis = ctx.adapter.settings.call_deadline_millis();
    let mutation_req = BackendMutationRequest {
        operation,
        finality_mode: ctx.finality_mode,
        rule_spec: ctx.grant.rule_spec.clone(),
        windows_rule_name,
        profile_scope: ctx.adapter.settings.profile_scope(),
        active_fencing_token: ctx.grant.active_fencing_token,
    };

    let mutation_outcome = match tokio::time::timeout(
        Duration::from_millis(deadline_millis),
        ctx.adapter.backend.mutate_rule(mutation_req),
    )
    .await
    {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(BackendMutationFault::DefinitivePreMutation {
            observed_status,
            disposition,
            detail,
        })) => {
            if ctx.grant.is_reclaimed_lease {
                return Err(WindowsFirewallError::from_pre_effect_local(
                    WindowsFirewallPreEffectLocalParams {
                        disposition,
                        detail,
                        unconsumed_presence_nonce: None,
                    },
                )
                .into_firewall_error());
            }
            let Some(recorded_fingerprint) = ctx.grant.recorded_fingerprint else {
                return Err(WindowsFirewallError::from_pre_effect_local(
                    WindowsFirewallPreEffectLocalParams {
                        disposition,
                        detail,
                        unconsumed_presence_nonce: None,
                    },
                )
                .into_firewall_error());
            };
            let settled = settle_observed_in_store(SettleObservedParams {
                adapter: ctx.adapter,
                stage_key: ctx.stage_key,
                call_started_at_unix_millis: ctx.call_started_at_unix_millis,
                fencing_token: ctx.grant.active_fencing_token,
                recorded_fingerprint,
                recorded_deduplication: ctx.grant.recorded_deduplication,
                settled_at_unix_millis,
                planned_operation: operation,
                finality_mode: ctx.finality_mode,
                observed_status,
                rule_spec: &ctx.grant.rule_spec,
                fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            })
            .await?;
            {
                let mut guard = lock_adapter_state(&ctx.adapter.state);
                let _ = guard.staged_specs.remove(&ns_key);
                let _ = guard.staged_presence_forms.remove(&ns_key);
            }
            let recovered_nonce = rehydrate_released_nonce(
                settled.released_unconsumed_inputs,
                ctx.grant.active_presence_form,
            );
            return Err(WindowsFirewallError::from_pre_effect_local(
                WindowsFirewallPreEffectLocalParams {
                    disposition,
                    detail,
                    unconsumed_presence_nonce: recovered_nonce,
                },
            )
            .into_firewall_error());
        }
        #[cfg(any(test, feature = "test-support"))]
        Ok(Err(BackendMutationFault::AmbiguousInFlight { detail })) => {
            return Err(WindowsFirewallError::from_post_custody_local(
                WindowsFirewallPostCustodyLocalParams {
                    disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                    detail,
                },
            )
            .into_firewall_error());
        }
        #[cfg(any(test, feature = "test-support"))]
        Ok(Err(BackendMutationFault::PostEffectDrift { detail })) => {
            if !ctx.grant.is_reclaimed_lease
                && let Some(recorded_fingerprint) = ctx.grant.recorded_fingerprint
            {
                let _ = settle_observed_in_store(SettleObservedParams {
                    adapter: ctx.adapter,
                    stage_key: ctx.stage_key,
                    call_started_at_unix_millis: ctx.call_started_at_unix_millis,
                    fencing_token: ctx.grant.active_fencing_token,
                    recorded_fingerprint,
                    recorded_deduplication: ctx.grant.recorded_deduplication,
                    settled_at_unix_millis,
                    planned_operation: operation,
                    finality_mode: ctx.finality_mode,
                    observed_status: FirewallRuleAppliedStatus::CompensatedRemoved,
                    rule_spec: &ctx.grant.rule_spec,
                    fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                })
                .await?;
                let mut guard = lock_adapter_state(&ctx.adapter.state);
                let _ = guard.staged_specs.remove(&ns_key);
                let _ = guard.staged_presence_forms.remove(&ns_key);
            }
            return Err(WindowsFirewallError::from_post_custody_local(
                WindowsFirewallPostCustodyLocalParams {
                    disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                    detail,
                },
            )
            .into_firewall_error());
        }
        Err(_) => {
            emit_deadline_elapsed(deadline_millis, operation, "in_flight");
            return Err(WindowsFirewallError::from_post_custody_local(
                WindowsFirewallPostCustodyLocalParams {
                    disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                    detail: build_local_detail(
                        WindowsFirewallFailureKind::CallDeadlineElapsed,
                        operation,
                        Some(ctx.grant.rule_spec.rule_label().clone()),
                    ),
                },
            )
            .into_firewall_error());
        }
    };

    let drift_err = || {
        WindowsFirewallError::from_post_custody_local(WindowsFirewallPostCustodyLocalParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            detail: build_local_detail(
                WindowsFirewallFailureKind::RuleStateDriftObserved,
                operation,
                Some(ctx.grant.rule_spec.rule_label().clone()),
            ),
        })
        .into_firewall_error()
    };
    let output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        ctx.grant.rule_spec.rule_form(),
        ctx.plan_params.effect_mode(),
    )
    .map_err(|_| drift_err())?;
    let consent_trace_disposition = compute_windows_consent_trace(operation, output_form);
    let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
        rule_label: ctx.grant.rule_spec.rule_label().clone(),
        output_form,
        applied_status: mutation_outcome.applied_status,
        effective_port_range: mutation_outcome.effective_port_range,
        effective_interface_target: mutation_outcome.effective_interface_target,
        port_mapping_status: mutation_outcome.port_mapping_status,
        consent_trace_disposition,
        authorizing_principal: ctx.grant.rule_spec.authorizing_principal().clone(),
        settled_fencing_token: Some(ctx.grant.active_fencing_token),
    })
    .map_err(|_| drift_err())?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec: &ctx.grant.rule_spec,
            effect_mode: ctx.plan_params.effect_mode(),
        })
        .map_err(|_| drift_err())?;

    if !ctx.grant.is_reclaimed_lease
        && let Some(recorded_fingerprint) = ctx.grant.recorded_fingerprint
    {
        settle_output_in_store(SettleOutputParams {
            adapter: ctx.adapter,
            operation,
            stage_key: ctx.stage_key,
            call_started_at_unix_millis: ctx.call_started_at_unix_millis,
            fencing_token: ctx.grant.active_fencing_token,
            recorded_fingerprint,
            recorded_deduplication: ctx.grant.recorded_deduplication,
            settled_at_unix_millis,
            output: output.clone(),
        })
        .await?;
    }

    {
        let mut guard = lock_adapter_state(&ctx.adapter.state);
        let _ = guard.staged_specs.remove(&ns_key);
        let _ = guard.staged_presence_forms.remove(&ns_key);
    }

    Ok(output)
}
