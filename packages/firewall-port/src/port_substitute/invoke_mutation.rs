//! Leased host firewall rule mutation, simulated fault injection, and settlement execution for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedSettlementFactKind, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{NamespacedExecutionStageKeyParams, NamespacedStageKey};

use crate::declaration::{
    FirewallFinalityMode, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallRuleAppliedStatus, FirewallStagePlanParams,
};
use crate::error::{
    FirewallError, FirewallPostCustodyDisposition, FirewallPostCustodyMemberParams,
    FirewallPreEffectDisposition, FirewallPreEffectMemberParams,
};
use crate::port::{
    FirewallOutput, FirewallOutputConstructorParams, FirewallOutputVerifyParams, FirewallPortReturn,
};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    FirewallPortSubstitute, FirewallSubstituteMemberError, FirewallSubstituteState,
};
use super::interface_substitute::StoredFirewallHostRule;
use super::invoke_rules::{
    compute_consent_trace, compute_port_mapping_status, resolve_effective_port_and_target,
    stored_rule_conflicts_with_spec,
};
use super::invoke_store::ActiveLeaseGrant;
use super::invoke_support::{
    SettleObservedParams, SettleOutputParams, rehydrate_released_nonce, settle_observed_in_store,
    settle_output_in_store,
};

pub(super) struct LeasedMutationContext<'a> {
    pub(super) sub: &'a FirewallPortSubstitute,
    pub(super) plan_params: FirewallStagePlanParams,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) effective_state: FirewallSubstituteState,
    pub(super) grant: ActiveLeaseGrant,
}

pub(super) async fn execute_leased_mutation(ctx: LeasedMutationContext<'_>) -> FirewallPortReturn {
    let operation = ctx.plan_params.operation_kind();
    let identifier = ctx.sub.declaration.identifier();
    let settled_at_unix_millis = ctx
        .grant
        .granted_at_unix_millis
        .max(ctx.stage_key.issued_at_unix_millis());
    let ns_key = NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
        namespace: ctx.sub.store_plan_params().namespace().clone(),
        execution_key: ctx.execution_key,
    });

    if ctx.effective_state == FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation {
        return Err(FirewallError::from_post_custody_member(
            FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(
                    FirewallSubstituteMemberError::InterruptedBeforeHostMutation {
                        identifier,
                        operation,
                    },
                ),
            },
        ));
    }

    let refusal_or_resolution = {
        let guard = lock_state(&ctx.sub.shared_state);
        let observed_status = guard
            .host_rules
            .get(ctx.grant.rule_spec.rule_label())
            .map_or(FirewallRuleAppliedStatus::Absent, |r| r.applied_status);
        if ctx.effective_state == FirewallSubstituteState::PrivilegeRefused {
            Err((
                observed_status,
                FirewallSubstituteMemberError::PrivilegeRefused {
                    identifier,
                    operation,
                    privilege_scope: ctx.plan_params.privilege_scope(),
                },
            ))
        } else if ctx.effective_state == FirewallSubstituteState::InteractiveConsentDeclined
            && matches!(
                operation,
                FirewallOperationKind::ApplyRule | FirewallOperationKind::FinalizeRule
            )
        {
            Err((
                observed_status,
                FirewallSubstituteMemberError::InteractiveConsentDeclined {
                    identifier,
                    operation,
                },
            ))
        } else if operation == FirewallOperationKind::FinalizeRule
            && matches!(
                observed_status,
                FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved
            )
        {
            Err((
                observed_status,
                FirewallSubstituteMemberError::MissingProvisionalRuleForFinalize {
                    rule_label: ctx.grant.rule_spec.rule_label().clone(),
                    observed_status,
                },
            ))
        } else if matches!(
            operation,
            FirewallOperationKind::ApplyRule | FirewallOperationKind::FinalizeRule
        ) && let Some(existing) = guard.host_rules.get(ctx.grant.rule_spec.rule_label())
            && stored_rule_conflicts_with_spec(
                existing,
                &ctx.grant.rule_spec,
                operation,
                ctx.plan_params.effect_mode(),
            )
        {
            Err((
                observed_status,
                FirewallSubstituteMemberError::ConflictingActiveRuleForLabel {
                    rule_label: ctx.grant.rule_spec.rule_label().clone(),
                    observed_status: existing.applied_status,
                },
            ))
        } else {
            resolve_effective_port_and_target(&ctx.grant.rule_spec, &guard.host_rules, operation)
                .map_err(|err| (observed_status, err))
        }
    };

    let (effective_port_range, effective_interface_target) = match refusal_or_resolution {
        Ok(resolved) => resolved,
        Err((observed_status, member_err)) => {
            if ctx.grant.is_reclaimed_lease {
                return Err(FirewallError::from_pre_effect_member(
                    FirewallPreEffectMemberParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        member_source: Box::new(member_err),
                        unconsumed_presence_nonce: None,
                    },
                ));
            }
            let Some(recorded_fingerprint) = ctx.grant.recorded_fingerprint else {
                return Err(FirewallError::from_pre_effect_member(
                    FirewallPreEffectMemberParams {
                        disposition: FirewallPreEffectDisposition::ValueRefusal,
                        member_source: Box::new(member_err),
                        unconsumed_presence_nonce: None,
                    },
                ));
            };
            let settled = settle_observed_in_store(SettleObservedParams {
                substitute: ctx.sub,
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
                let mut guard = lock_state(&ctx.sub.shared_state);
                let _ = guard.staged_specs.remove(&ns_key);
                let _ = guard.staged_presence_forms.remove(&ns_key);
            }
            let recovered_nonce = rehydrate_released_nonce(
                settled.released_unconsumed_inputs,
                ctx.grant.active_presence_form,
            );
            return Err(FirewallError::from_pre_effect_member(
                FirewallPreEffectMemberParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    member_source: Box::new(member_err),
                    unconsumed_presence_nonce: recovered_nonce,
                },
            ));
        }
    };

    let target_status = match (operation, ctx.finality_mode) {
        (FirewallOperationKind::ApplyRule, FirewallFinalityMode::Compensable) => {
            FirewallRuleAppliedStatus::Provisional
        }
        (FirewallOperationKind::ApplyRule, FirewallFinalityMode::Resumable)
        | (
            FirewallOperationKind::FinalizeRule,
            FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
        ) => FirewallRuleAppliedStatus::CommittedActive,
        (
            FirewallOperationKind::CompensateRule | FirewallOperationKind::QueryRule,
            FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
        ) => FirewallRuleAppliedStatus::CompensatedRemoved,
    };
    let port_mapping_status = compute_port_mapping_status(
        ctx.grant.rule_spec.rule_form().base().port_mapping,
        target_status,
        ctx.effective_state,
        None,
    );

    if ctx.effective_state == FirewallSubstituteState::CrashAfterHostMutationBeforeSettlement {
        {
            let mut guard = lock_state(&ctx.sub.shared_state);
            let _ = guard.host_rules.insert(
                ctx.grant.rule_spec.rule_label().clone(),
                StoredFirewallHostRule {
                    rule_spec: ctx.grant.rule_spec,
                    applied_status: target_status,
                    effective_port_range,
                    effective_interface_target,
                    port_mapping_status,
                    settled_fencing_token: Some(ctx.grant.active_fencing_token),
                },
            );
        }
        return Err(FirewallError::from_post_custody_member(
            FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(
                    FirewallSubstituteMemberError::InterruptedAfterHostMutation {
                        identifier,
                        operation,
                    },
                ),
            },
        ));
    }

    if ctx.effective_state == FirewallSubstituteState::PostEffectRollbackFailed {
        let reverted_mapping = compute_port_mapping_status(
            ctx.grant.rule_spec.rule_form().base().port_mapping,
            FirewallRuleAppliedStatus::CompensatedRemoved,
            ctx.effective_state,
            None,
        );
        {
            let mut guard = lock_state(&ctx.sub.shared_state);
            let _ = guard.host_rules.insert(
                ctx.grant.rule_spec.rule_label().clone(),
                StoredFirewallHostRule {
                    rule_spec: ctx.grant.rule_spec.clone(),
                    applied_status: FirewallRuleAppliedStatus::CompensatedRemoved,
                    effective_port_range,
                    effective_interface_target,
                    port_mapping_status: reverted_mapping,
                    settled_fencing_token: Some(ctx.grant.active_fencing_token),
                },
            );
        }
        if !ctx.grant.is_reclaimed_lease
            && let Some(recorded_fingerprint) = ctx.grant.recorded_fingerprint
        {
            let _ = settle_observed_in_store(SettleObservedParams {
                substitute: ctx.sub,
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
            let mut guard = lock_state(&ctx.sub.shared_state);
            let _ = guard.staged_specs.remove(&ns_key);
            let _ = guard.staged_presence_forms.remove(&ns_key);
        }
        return Err(FirewallError::from_post_custody_member(
            FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                member_source: Box::new(
                    FirewallSubstituteMemberError::PostEffectVerificationFailed {
                        identifier,
                        operation,
                    },
                ),
            },
        ));
    }

    let output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        ctx.grant.rule_spec.rule_form(),
        ctx.plan_params.effect_mode(),
    )
    .map_err(|err| {
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(FirewallSubstituteMemberError::InvalidPresenceReceipt(
                Box::new(err),
            )),
        })
    })?;
    let consent_trace_disposition = compute_consent_trace(operation, output_form);
    let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
        rule_label: ctx.grant.rule_spec.rule_label().clone(),
        output_form,
        applied_status: target_status,
        effective_port_range,
        effective_interface_target,
        port_mapping_status,
        consent_trace_disposition,
        authorizing_principal: ctx.grant.rule_spec.authorizing_principal().clone(),
        settled_fencing_token: Some(ctx.grant.active_fencing_token),
    })
    .map_err(|err| {
        FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            member_source: Box::new(FirewallSubstituteMemberError::OutputConstruction(Box::new(
                err,
            ))),
        })
    })?;
    let _ = output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec: &ctx.grant.rule_spec,
            effect_mode: ctx.plan_params.effect_mode(),
        })
        .map_err(|err| {
            FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: Box::new(FirewallSubstituteMemberError::OutputConstruction(
                    Box::new(err),
                )),
            })
        })?;

    {
        let mut guard = lock_state(&ctx.sub.shared_state);
        let _ = guard.host_rules.insert(
            ctx.grant.rule_spec.rule_label().clone(),
            StoredFirewallHostRule {
                rule_spec: ctx.grant.rule_spec.clone(),
                applied_status: target_status,
                effective_port_range,
                effective_interface_target,
                port_mapping_status,
                settled_fencing_token: Some(ctx.grant.active_fencing_token),
            },
        );
    }

    if !ctx.grant.is_reclaimed_lease
        && let Some(recorded_fingerprint) = ctx.grant.recorded_fingerprint
    {
        settle_output_in_store(SettleOutputParams {
            substitute: ctx.sub,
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
        let mut guard = lock_state(&ctx.sub.shared_state);
        let _ = guard.staged_specs.remove(&ns_key);
        let _ = guard.staged_presence_forms.remove(&ns_key);
    }

    Ok(output)
}
