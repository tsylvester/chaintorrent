//! Bounded leased Linux firewall mutation execution, pre-effect/post-custody failure settlement, and outcome verification for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedSettlementFactKind, StageIdempotencyKey,
};
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallOutputFormDescriptor, FirewallRuleAppliedStatus,
    FirewallStagePlanParams,
};
use firewall_port::error::FirewallPostCustodyDisposition;
use firewall_port::port::{
    FirewallOutput, FirewallOutputConstructorParams, FirewallOutputVerifyParams, FirewallPortReturn,
};
use idempotency_store_port::declaration::{NamespacedExecutionStageKeyParams, NamespacedStageKey};

use crate::error::{
    LinuxFirewallError, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
    LinuxFirewallOsFailureCategory, LinuxFirewallPostCustodyOsFailureKind,
    LinuxFirewallPostCustodyOsFailureParams, LinuxFirewallPreEffectOsFailureParams,
};

use super::backend::{BackendMutateRequest, BackendOsFailure};
use super::interface::{LinuxFirewallAdapter, lock_adapter_state};
use super::invoke_rules::compute_consent_trace;
use super::invoke_settle::{
    SettleObservedParams, SettleOutputParams, rehydrate_released_nonce, settle_observed_in_store,
    settle_output_in_store,
};
use super::invoke_store::ActiveLeaseGrant;
use super::telemetry::emit_call_deadline_elapsed;

pub(super) struct LeasedMutationContext<'a> {
    pub(super) adapter: &'a LinuxFirewallAdapter,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) grant: ActiveLeaseGrant,
}

pub(super) async fn execute_leased_mutation(ctx: LeasedMutationContext<'_>) -> FirewallPortReturn {
    let operation = ctx.plan_params.operation_kind();
    let deadline = ctx.adapter.settings().call_deadline();
    let settled_at_unix_millis = ctx
        .grant
        .granted_at_unix_millis
        .max(ctx.stage_key.issued_at_unix_millis());
    let ns_key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
        namespace: ctx.adapter.store_plan_params().namespace().clone(),
        execution_key: ctx.execution_key,
    });

    let mutate_res = tokio::time::timeout(
        deadline.as_duration(),
        ctx.adapter
            .backend_driver
            .mutate_rule(BackendMutateRequest {
                rule_spec: ctx.grant.rule_spec.clone(),
                operation,
                finality_mode: ctx.finality_mode,
                active_fencing_token: ctx.grant.active_fencing_token,
            }),
    )
    .await;

    let outcome = match mutate_res {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(BackendOsFailure::PreEffect {
            disposition,
            failure_kind,
            detail,
            observed_status,
        })) => {
            if detail.category() == LinuxFirewallOsFailureCategory::DeadlineExceeded {
                emit_call_deadline_elapsed(deadline.as_millis());
            }
            if ctx.grant.is_reclaimed_lease {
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
            let Some(recorded_fingerprint) = ctx.grant.recorded_fingerprint else {
                return Err(LinuxFirewallError::from_pre_effect_os_failure(
                    LinuxFirewallPreEffectOsFailureParams {
                        disposition,
                        failure_kind,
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
                let mut guard = lock_adapter_state(&ctx.adapter.shared_state);
                let _ = guard.staged_specs.remove(&ns_key);
                let _ = guard.staged_presence_forms.remove(&ns_key);
            }
            let recovered_nonce = rehydrate_released_nonce(
                settled.released_unconsumed_inputs,
                ctx.grant.active_presence_form,
            );
            return Err(LinuxFirewallError::from_pre_effect_os_failure(
                LinuxFirewallPreEffectOsFailureParams {
                    disposition,
                    failure_kind,
                    detail,
                    unconsumed_presence_nonce: recovered_nonce,
                },
            )
            .into_firewall_error());
        }
        Ok(Err(BackendOsFailure::PostCustody {
            disposition,
            failure_kind,
            detail,
            reverted_on_host,
        })) => {
            if detail.category() == LinuxFirewallOsFailureCategory::DeadlineExceeded {
                emit_call_deadline_elapsed(deadline.as_millis());
            }
            if reverted_on_host
                && !ctx.grant.is_reclaimed_lease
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
                let mut guard = lock_adapter_state(&ctx.adapter.shared_state);
                let _ = guard.staged_specs.remove(&ns_key);
                let _ = guard.staged_presence_forms.remove(&ns_key);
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
            return Err(LinuxFirewallError::from_post_custody_os_failure(
                LinuxFirewallPostCustodyOsFailureParams {
                    disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                    failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleOperationTimeout,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: ctx.adapter.backend_kind(),
                        operation,
                        category: LinuxFirewallOsFailureCategory::DeadlineExceeded,
                        os_errno: None,
                        exit_status: None,
                    }),
                },
            )
            .into_firewall_error());
        }
    };

    let output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        ctx.grant.rule_spec.rule_form(),
        ctx.plan_params.effect_mode(),
    )
    .map_err(|_| {
        LinuxFirewallError::from_post_custody_os_failure(LinuxFirewallPostCustodyOsFailureParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
            detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                backend: ctx.adapter.backend_kind(),
                operation,
                category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
                os_errno: None,
                exit_status: None,
            }),
        })
        .into_firewall_error()
    })?;
    let consent_trace_disposition = compute_consent_trace(operation, output_form);
    let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
        rule_label: ctx.grant.rule_spec.rule_label().clone(),
        output_form,
        applied_status: outcome.applied_status,
        effective_port_range: outcome.effective_port_range,
        effective_interface_target: outcome.effective_interface_target,
        port_mapping_status: outcome.port_mapping_status,
        consent_trace_disposition,
        authorizing_principal: ctx.grant.rule_spec.authorizing_principal().clone(),
        settled_fencing_token: Some(ctx.grant.active_fencing_token),
    })
    .map_err(|_| {
        LinuxFirewallError::from_post_custody_os_failure(LinuxFirewallPostCustodyOsFailureParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
            detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                backend: ctx.adapter.backend_kind(),
                operation,
                category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
                os_errno: None,
                exit_status: None,
            }),
        })
        .into_firewall_error()
    })?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec: &ctx.grant.rule_spec,
            effect_mode: ctx.plan_params.effect_mode(),
        })
        .map_err(|_| {
            LinuxFirewallError::from_post_custody_os_failure(
                LinuxFirewallPostCustodyOsFailureParams {
                    disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                    failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: ctx.adapter.backend_kind(),
                        operation,
                        category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
                        os_errno: None,
                        exit_status: None,
                    }),
                },
            )
            .into_firewall_error()
        })?;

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
        let mut guard = lock_adapter_state(&ctx.adapter.shared_state);
        let _ = guard.staged_specs.remove(&ns_key);
        let _ = guard.staged_presence_forms.remove(&ns_key);
    }

    Ok(output)
}
