//! Lapsed-lease reconciliation (`ReexecutedUnderLease`, `SettledReplay`, `ObservedOnHost`, and `ContradictoryObservedRuleState` escalation) check for [`super::run_firewall_port_contract`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, ObservedSettlementFactKind};

use crate::call::{FirewallCallParams, FirewallCallPayload, invoke_firewall};
use crate::declaration::{FirewallFinalityMode, FirewallOperationKind, FirewallStageEffectMode};
use crate::port::{FirewallInput, FirewallInputParts, FirewallInvocationEnvelope};
use crate::reconcile::{
    FirewallEscalationDisposition, FirewallReconcileError, FirewallReconciliationResolution,
    ReconcileFirewallParams, ReconcileFirewallPayload, reconcile_firewall,
};

use super::contract_helpers::{
    advance_clock, check_failed, make_call_deps, make_key, make_nonce, make_plan_and_spec,
    make_reconcile_deps, prepare_subject, select_template,
};
use super::interface::{
    FirewallPortContractCheck, FirewallPortContractDeps, FirewallPortContractError,
    FirewallPortContractParams, FirewallSubstituteState, FirewallUnexpectedCallErrorDetail,
    FirewallUnexpectedReconcileErrorDetail,
};
use super::interface_identifiers_and_errors::InternalPortContractUnitReturn;

pub(super) async fn check_lapsed_lease_reconcile_paths(
    deps: &FirewallPortContractDeps,
    params: FirewallPortContractParams,
) -> InternalPortContractUnitReturn {
    let check = FirewallPortContractCheck::LapsedLeaseReconcileReexecuteAndObservedOnHost;
    let mut transitions = 0_u32;

    let sub_reexec = prepare_subject(
        deps,
        check,
        FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation,
        params.initial_unix_millis,
    )
    .await?;
    let decl = sub_reexec.registered_member.declaration().clone();
    let tmpl = select_template(check, &decl, false)?;
    let (apply_plan, apply_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        "contract.reconcile.reexec",
    )?;
    let fault_deps = make_call_deps(check, sub_reexec.registered_member.clone())?;
    let rec_deps = make_reconcile_deps(check, &sub_reexec)?;
    let run_key = make_key(
        check,
        IdempotencyScopeKind::SagaRun,
        0x50,
        params.initial_unix_millis,
    )?;
    let key_a = make_key(
        check,
        IdempotencyScopeKind::StageExecution,
        0x51,
        params.initial_unix_millis,
    )?;
    let _ = invoke_firewall(
        &fault_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: key_a,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: apply_spec.clone(),
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x51)?),
                },
            )),
        },
    )
    .await;
    let lease_ms = sub_reexec
        .store_plan_params
        .timing_policy()
        .lease_duration_millis();
    let t_reexec = advance_clock(&sub_reexec, check, lease_ms.saturating_add(1))?;
    let rec_a = reconcile_firewall(
        &rec_deps,
        ReconcileFirewallParams {
            firewall_identifier: decl.identifier(),
            firewall_plan_params: apply_plan,
            store_identifier: sub_reexec.store_identifier,
            store_plan_params: sub_reexec.store_plan_params.clone(),
        },
        ReconcileFirewallPayload {
            run_key,
            stage_key: key_a,
            call_started_at_unix_millis: t_reexec,
            rule_spec: apply_spec.clone(),
            custodied_presence_form: tmpl.active_presence,
            expected_fingerprint: None,
            fingerprint_context: Some(sub_reexec.fingerprint_context.clone()),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedReconcileError(Box::new(
            FirewallUnexpectedReconcileErrorDetail {
                check,
                diagnostic: "ReexecutedUnderLease reconciliation failed".to_owned(),
                source,
            },
        ))
    })?;
    if !matches!(
        rec_a.resolution,
        FirewallReconciliationResolution::ReexecutedUnderLease { .. }
    ) {
        return Err(check_failed(
            check,
            "expected ReexecutedUnderLease resolution",
        ));
    }
    transitions = transitions.saturating_add(1);

    let rec_replay = reconcile_firewall(
        &rec_deps,
        ReconcileFirewallParams {
            firewall_identifier: decl.identifier(),
            firewall_plan_params: apply_plan,
            store_identifier: sub_reexec.store_identifier,
            store_plan_params: sub_reexec.store_plan_params.clone(),
        },
        ReconcileFirewallPayload {
            run_key,
            stage_key: key_a,
            call_started_at_unix_millis: t_reexec,
            rule_spec: apply_spec,
            custodied_presence_form: tmpl.active_presence,
            expected_fingerprint: None,
            fingerprint_context: Some(sub_reexec.fingerprint_context.clone()),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedReconcileError(Box::new(
            FirewallUnexpectedReconcileErrorDetail {
                check,
                diagnostic: "SettledReplay reconciliation failed".to_owned(),
                source,
            },
        ))
    })?;
    if !matches!(
        rec_replay.resolution,
        FirewallReconciliationResolution::SettledReplay { .. }
    ) {
        return Err(check_failed(
            check,
            "expected SettledReplay on second reconcile",
        ));
    }
    transitions = transitions.saturating_add(1);

    let sub_obs = prepare_subject(
        deps,
        check,
        FirewallSubstituteState::CrashAfterHostMutationBeforeSettlement,
        params.initial_unix_millis,
    )
    .await?;
    let (_, obs_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        "contract.reconcile.observed",
    )?;
    let fault_obs_deps = make_call_deps(check, sub_obs.registered_member.clone())?;
    let rec_obs_deps = make_reconcile_deps(check, &sub_obs)?;
    let key_b = make_key(
        check,
        IdempotencyScopeKind::StageExecution,
        0x52,
        params.initial_unix_millis,
    )?;
    let _ = invoke_firewall(
        &fault_obs_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: key_b,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: obs_spec.clone(),
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x52)?),
                },
            )),
        },
    )
    .await;
    let t_obs = advance_clock(&sub_obs, check, lease_ms.saturating_add(1))?;
    let rec_b = reconcile_firewall(
        &rec_obs_deps,
        ReconcileFirewallParams {
            firewall_identifier: decl.identifier(),
            firewall_plan_params: apply_plan,
            store_identifier: sub_obs.store_identifier,
            store_plan_params: sub_obs.store_plan_params.clone(),
        },
        ReconcileFirewallPayload {
            run_key,
            stage_key: key_b,
            call_started_at_unix_millis: t_obs,
            rule_spec: obs_spec,
            custodied_presence_form: tmpl.active_presence,
            expected_fingerprint: None,
            fingerprint_context: Some(sub_obs.fingerprint_context.clone()),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedReconcileError(Box::new(
            FirewallUnexpectedReconcileErrorDetail {
                check,
                diagnostic: "ObservedOnHost reconciliation failed".to_owned(),
                source,
            },
        ))
    })?;
    if !matches!(
        rec_b.resolution,
        FirewallReconciliationResolution::ObservedOnHost { .. }
    ) {
        return Err(check_failed(check, "expected ObservedOnHost resolution"));
    }
    transitions = transitions.saturating_add(1);

    let sub_drift = prepare_subject(
        deps,
        check,
        FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation,
        params.initial_unix_millis,
    )
    .await?;
    let healthy_deps = make_call_deps(check, sub_drift.recovery_member.clone())?;
    let fault_drift_deps = make_call_deps(check, sub_drift.registered_member.clone())?;
    let rec_drift_deps = make_reconcile_deps(check, &sub_drift)?;
    let (apply_d_plan, apply_d_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        "contract.reconcile.drift",
    )?;
    let (fin_d_plan, fin_d_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::FinalizeRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        "contract.reconcile.drift",
    )?;
    let (comp_d_plan, comp_d_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::CompensateRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        "contract.reconcile.drift",
    )?;
    let _ = invoke_firewall(
        &healthy_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: apply_d_plan,
        },
        FirewallCallPayload {
            idempotency_key: make_key(
                check,
                IdempotencyScopeKind::StageExecution,
                0x53,
                params.initial_unix_millis,
            )?,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: apply_d_spec,
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x53)?),
                },
            )),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            FirewallUnexpectedCallErrorDetail {
                check,
                diagnostic: "seeding provisional rule for drift check failed".to_owned(),
                source,
            },
        ))
    })?;
    let key_fin_drift = make_key(
        check,
        IdempotencyScopeKind::SagaFinalizer,
        0x54,
        params.initial_unix_millis,
    )?;
    let _ = invoke_firewall(
        &fault_drift_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: fin_d_plan,
        },
        FirewallCallPayload {
            idempotency_key: key_fin_drift,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: fin_d_spec.clone(),
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x54)?),
                },
            )),
        },
    )
    .await;
    let _ = invoke_firewall(
        &healthy_deps,
        FirewallCallParams {
            identifier: decl.identifier(),
            plan_params: comp_d_plan,
        },
        FirewallCallPayload {
            idempotency_key: make_key(
                check,
                IdempotencyScopeKind::SagaCompensation,
                0x55,
                params.initial_unix_millis,
            )?,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: comp_d_spec,
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x55)?),
                },
            )),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            FirewallUnexpectedCallErrorDetail {
                check,
                diagnostic: "out-of-band compensation for drift check failed".to_owned(),
                source,
            },
        ))
    })?;
    let t_drift = advance_clock(&sub_drift, check, lease_ms.saturating_add(1))?;
    let drift_res = reconcile_firewall(
        &rec_drift_deps,
        ReconcileFirewallParams {
            firewall_identifier: decl.identifier(),
            firewall_plan_params: fin_d_plan,
            store_identifier: sub_drift.store_identifier,
            store_plan_params: sub_drift.store_plan_params.clone(),
        },
        ReconcileFirewallPayload {
            run_key,
            stage_key: key_fin_drift,
            call_started_at_unix_millis: t_drift,
            rule_spec: fin_d_spec,
            custodied_presence_form: tmpl.active_presence,
            expected_fingerprint: None,
            fingerprint_context: Some(sub_drift.fingerprint_context.clone()),
        },
    )
    .await;
    let Err(drift_err) = drift_res else {
        return Err(check_failed(
            check,
            "contradictory drift reconciliation unexpectedly succeeded",
        ));
    };
    if !matches!(
        &drift_err,
        FirewallReconcileError::ContradictoryObservedRuleState(detail)
            if detail.fact_kind == ObservedSettlementFactKind::RevertedOnServiceState
    ) || drift_err.escalation_disposition() != FirewallEscalationDisposition::EscalateToOperator
    {
        return Err(check_failed(
            check,
            "contradictory host state did not escalate with RevertedOnServiceState",
        ));
    }

    Ok(transitions.saturating_add(1))
}
