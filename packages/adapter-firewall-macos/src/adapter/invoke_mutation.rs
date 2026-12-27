//! Leased macOS firewall mutation execution, timeout handling, pre-effect refusal recovery, and durable settlement for [`super::invoke`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedSettlementFactKind, StageIdempotencyKey,
};
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallOutputFormDescriptor, FirewallRuleAppliedStatus,
    FirewallStagePlanParams,
};
use firewall_port::error::{FirewallPostCustodyDisposition, FirewallPreEffectDisposition};
use firewall_port::port::{
    FirewallOutput, FirewallOutputConstructorParams, FirewallOutputVerifyParams, FirewallPortReturn,
};
use idempotency_store_port::declaration::{NamespacedExecutionStageKeyParams, NamespacedStageKey};

use crate::error::{
    MacosFirewallBackendSurface, MacosFirewallError, MacosFirewallLocalCause,
    MacosFirewallPostCustodyCause, MacosFirewallPostCustodyFaultParams,
    MacosFirewallPreEffectFaultParams,
};

use super::backend::{
    BackendMutationError, compute_consent_trace, run_backend_mutation, select_backend_surface,
};
use super::identifiers::lock_state;
use super::interface::{
    MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED, MACOS_FIREWALL_EVENT_LEASE_STATE,
    MACOS_FIREWALL_TELEMETRY_TARGET, MacosFirewallAdapter, MacosFirewallAdapterHealthState,
};
use super::invoke::update_health_state;
use super::store_coord::ActiveLeaseGrant;
use super::store_settle::{
    SettleObservedRequest, SettleOutputRequest, rehydrate_released_nonce, settle_observed_in_store,
    settle_output_in_store,
};

pub(super) struct LeasedMutationRequest<'a> {
    pub(super) adapter: &'a MacosFirewallAdapter,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) grant: ActiveLeaseGrant,
}

pub(super) async fn execute_leased_mutation(req: LeasedMutationRequest<'_>) -> FirewallPortReturn {
    let adapter = req.adapter;
    let plan_params = req.plan_params;
    let finality_mode = req.finality_mode;
    let stage_key = req.stage_key;
    let execution_key = req.execution_key;
    let call_started_at_unix_millis = req.call_started_at_unix_millis;
    let grant = req.grant;
    let operation = plan_params.operation_kind();
    let deadline_ms = adapter.settings.call_deadline_millis();
    let surface = select_backend_surface(
        adapter.settings.backend_mode(),
        plan_params.privilege_scope(),
    );
    let settled_at_unix_millis = grant
        .granted_at_unix_millis
        .max(stage_key.issued_at_unix_millis());
    let ns_key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
        namespace: adapter.store_plan_params().namespace().clone(),
        execution_key,
    });

    let timed = tokio::time::timeout(
        Duration::from_millis(deadline_ms),
        run_backend_mutation(
            adapter,
            plan_params,
            finality_mode,
            &grant.rule_spec,
            grant.active_fencing_token,
        ),
    )
    .await;

    let mutation_res = match timed {
        Ok(res) => res,
        Err(_) => {
            tracing::warn!(
                target: MACOS_FIREWALL_TELEMETRY_TARGET,
                event = MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED,
                setting = "call_deadline_millis",
                operation = operation.name(),
                surface = surface.name(),
            );
            #[cfg(test)]
            let is_pre_effect_timeout = {
                let guard = lock_state(&adapter.shared_state);
                let eff = adapter
                    .handle_behavior_override
                    .or_else(|| guard.in_memory_backend.as_ref().map(|b| b.behavior));
                matches!(
                    eff,
                    Some(super::interface::MacosHarnessBehavior::PreEffectMutationExceedsDeadline)
                )
            };
            #[cfg(not(test))]
            let is_pre_effect_timeout = false;

            if is_pre_effect_timeout {
                Err(BackendMutationError::PreEffect {
                    cause: MacosFirewallLocalCause::CallDeadlineElapsed {
                        operation,
                        surface,
                        deadline_millis: deadline_ms,
                    },
                    observed_status: FirewallRuleAppliedStatus::Absent,
                    is_value_refusal: false,
                })
            } else {
                Err(BackendMutationError::AmbiguousInFlight {
                    cause: MacosFirewallPostCustodyCause::CallDeadlineElapsed {
                        operation,
                        surface,
                        deadline_millis: deadline_ms,
                    },
                })
            }
        }
    };

    let success = match mutation_res {
        Ok(ok) => ok,
        Err(BackendMutationError::PreEffect {
            cause,
            observed_status,
            is_value_refusal,
        }) => {
            if matches!(cause, MacosFirewallLocalCause::AnchorUnavailable { .. }) {
                update_health_state(adapter, MacosFirewallAdapterHealthState::Unavailable);
            }
            let pre_disp = if is_value_refusal {
                FirewallPreEffectDisposition::ValueRefusal
            } else {
                FirewallPreEffectDisposition::PreEffectFailure
            };
            if grant.is_reclaimed_lease {
                return Err(MacosFirewallError::from_pre_effect_macos_fault(
                    MacosFirewallPreEffectFaultParams {
                        disposition: pre_disp,
                        cause,
                        unconsumed_presence_nonce: None,
                    },
                )
                .into_firewall_error());
            }
            let recovered_nonce = if let Some(recorded_fingerprint) = grant.recorded_fingerprint {
                let settled = settle_observed_in_store(SettleObservedRequest {
                    adapter,
                    stage_key,
                    call_started_at_unix_millis,
                    fencing_token: grant.active_fencing_token,
                    recorded_fingerprint,
                    recorded_deduplication: grant.recorded_deduplication,
                    settled_at_unix_millis,
                    planned_operation: operation,
                    finality_mode,
                    observed_status,
                    rule_spec: &grant.rule_spec,
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                })
                .await?;
                {
                    let mut guard = lock_state(&adapter.shared_state);
                    let _ = guard.staged_specs.remove(&ns_key);
                    let _ = guard.staged_presence_forms.remove(&ns_key);
                }
                rehydrate_released_nonce(
                    settled.released_unconsumed_inputs,
                    grant.active_presence_form,
                )
            } else {
                None
            };
            return Err(MacosFirewallError::from_pre_effect_macos_fault(
                MacosFirewallPreEffectFaultParams {
                    disposition: pre_disp,
                    cause,
                    unconsumed_presence_nonce: recovered_nonce,
                },
            )
            .into_firewall_error());
        }
        Err(BackendMutationError::AmbiguousInFlight { cause }) => {
            tracing::warn!(
                target: MACOS_FIREWALL_TELEMETRY_TARGET,
                event = MACOS_FIREWALL_EVENT_LEASE_STATE,
                setting = "lease_duration_millis",
                lease_state = "unsettled_ambiguous_in_flight",
            );
            return Err(MacosFirewallError::from_post_custody_macos_fault(
                MacosFirewallPostCustodyFaultParams {
                    disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                    cause,
                },
            )
            .into_firewall_error());
        }
        #[cfg(any(test, feature = "test-support"))]
        Err(BackendMutationError::SettledPostEffectRollback { cause }) => {
            if !grant.is_reclaimed_lease
                && let Some(recorded_fingerprint) = grant.recorded_fingerprint
            {
                let _ = settle_observed_in_store(SettleObservedRequest {
                    adapter,
                    stage_key,
                    call_started_at_unix_millis,
                    fencing_token: grant.active_fencing_token,
                    recorded_fingerprint,
                    recorded_deduplication: grant.recorded_deduplication,
                    settled_at_unix_millis,
                    planned_operation: operation,
                    finality_mode,
                    observed_status: FirewallRuleAppliedStatus::CompensatedRemoved,
                    rule_spec: &grant.rule_spec,
                    fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                })
                .await?;
                let mut guard = lock_state(&adapter.shared_state);
                let _ = guard.staged_specs.remove(&ns_key);
                let _ = guard.staged_presence_forms.remove(&ns_key);
            }
            return Err(MacosFirewallError::from_post_custody_macos_fault(
                MacosFirewallPostCustodyFaultParams {
                    disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                    cause,
                },
            )
            .into_firewall_error());
        }
    };

    let output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        grant.rule_spec.rule_form(),
        plan_params.effect_mode(),
    )
    .map_err(|_| {
        MacosFirewallError::from_post_custody_macos_fault(MacosFirewallPostCustodyFaultParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            cause: MacosFirewallPostCustodyCause::BackendCommandRejected {
                operation,
                surface,
                exit_code: None,
            },
        })
        .into_firewall_error()
    })?;
    let consent_trace_disposition = compute_consent_trace(operation, output_form);
    let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
        rule_label: grant.rule_spec.rule_label().clone(),
        output_form,
        applied_status: success.applied_status,
        effective_port_range: success.effective_port_range,
        effective_interface_target: success.effective_interface_target,
        port_mapping_status: success.port_mapping_status,
        consent_trace_disposition,
        authorizing_principal: grant.rule_spec.authorizing_principal().clone(),
        settled_fencing_token: Some(grant.active_fencing_token),
    })
    .map_err(|_| {
        MacosFirewallError::from_post_custody_macos_fault(MacosFirewallPostCustodyFaultParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            cause: MacosFirewallPostCustodyCause::BackendCommandRejected {
                operation,
                surface,
                exit_code: None,
            },
        })
        .into_firewall_error()
    })?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec: &grant.rule_spec,
            effect_mode: plan_params.effect_mode(),
        })
        .map_err(|_| {
            MacosFirewallError::from_post_custody_macos_fault(MacosFirewallPostCustodyFaultParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                cause: MacosFirewallPostCustodyCause::BackendCommandRejected {
                    operation,
                    surface: MacosFirewallBackendSurface::ApplicationFirewall,
                    exit_code: None,
                },
            })
            .into_firewall_error()
        })?;

    update_health_state(adapter, success.next_health);
    if !grant.is_reclaimed_lease
        && let Some(recorded_fingerprint) = grant.recorded_fingerprint
    {
        settle_output_in_store(SettleOutputRequest {
            adapter,
            operation,
            stage_key,
            call_started_at_unix_millis,
            fencing_token: grant.active_fencing_token,
            recorded_fingerprint,
            recorded_deduplication: grant.recorded_deduplication,
            settled_at_unix_millis,
            output: output.clone(),
        })
        .await?;
    }
    {
        let mut guard = lock_state(&adapter.shared_state);
        let _ = guard.staged_specs.remove(&ns_key);
        let _ = guard.staged_presence_forms.remove(&ns_key);
    }
    Ok(output)
}
