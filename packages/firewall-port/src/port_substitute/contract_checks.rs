//! Lifecycle, NAT port-mapping fallback, and privilege/consent single-use recovery checks for [`super::run_firewall_port_contract`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use subtle::ConstantTimeEq;

use crate::call::{FirewallCallParams, FirewallCallPayload, invoke_firewall};
use crate::declaration::{
    FirewallFinalityMode, FirewallOperationKind, FirewallPortMappingPolicy,
    FirewallRuleAppliedStatus, FirewallStageEffectMode,
};
use crate::error::FirewallDisposition;
use crate::port::{
    FirewallConsentTraceDisposition, FirewallInput, FirewallInputParts, FirewallInvocationEnvelope,
    FirewallPortMappingStatus,
};

use super::contract_helpers::{
    check_failed, make_call_deps, make_key, make_nonce, make_plan_and_spec, prepare_subject,
    select_template,
};
use super::interface::{
    FirewallPortContractCheck, FirewallPortContractDeps, FirewallPortContractError,
    FirewallPortContractParams, FirewallSubstituteState, FirewallUnexpectedCallErrorDetail,
};
use super::interface_identifiers_and_errors::InternalPortContractUnitReturn;

pub(super) async fn check_compensable_lifecycle_and_rollback(
    deps: &FirewallPortContractDeps,
    params: FirewallPortContractParams,
) -> InternalPortContractUnitReturn {
    let check = FirewallPortContractCheck::CompensableLifecycleAndIdempotentRollback;
    let subject = prepare_subject(
        deps,
        check,
        FirewallSubstituteState::Healthy,
        params.initial_unix_millis,
    )
    .await?;
    let decl = subject.registered_member.declaration().clone();
    if !decl
        .supported_finality_modes()
        .contains(&FirewallFinalityMode::Compensable)
    {
        return Ok(1);
    }
    let tmpl = select_template(check, &decl, true)?;
    let call_deps = make_call_deps(check, subject.registered_member.clone())?;
    let id = decl.identifier();
    let label = "contract.compensable.rule";
    let (query_plan, query_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::QueryRule,
        FirewallStageEffectMode::ReadOnlyInspection,
        label,
    )?;
    let (apply_plan, apply_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        label,
    )?;
    let (fin_plan, fin_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::FinalizeRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        label,
    )?;
    let (comp_plan, comp_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::CompensateRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        label,
    )?;

    let mut transitions = 0_u32;
    let q0 = invoke_firewall(
        &call_deps,
        FirewallCallParams {
            identifier: id,
            plan_params: query_plan,
        },
        FirewallCallPayload {
            idempotency_key: make_key(
                check,
                IdempotencyScopeKind::StageExecution,
                0x11,
                params.initial_unix_millis,
            )?,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: query_spec.clone(),
                    presence_authorization: None,
                },
            )),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            FirewallUnexpectedCallErrorDetail {
                check,
                diagnostic: "initial QueryRule failed".to_owned(),
                source,
            },
        ))
    })?;
    if q0.applied_status() != FirewallRuleAppliedStatus::Absent {
        return Err(check_failed(check, "initial unseen rule was not Absent"));
    }
    transitions = transitions.saturating_add(1);

    let applied = invoke_firewall(
        &call_deps,
        FirewallCallParams {
            identifier: id,
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: make_key(
                check,
                IdempotencyScopeKind::StageExecution,
                0x12,
                params.initial_unix_millis,
            )?,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: apply_spec,
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x41)?),
                },
            )),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            FirewallUnexpectedCallErrorDetail {
                check,
                diagnostic: "Compensable ApplyRule failed".to_owned(),
                source,
            },
        ))
    })?;
    if applied.applied_status() != FirewallRuleAppliedStatus::Provisional {
        return Err(check_failed(
            check,
            "Compensable ApplyRule did not yield Provisional",
        ));
    }
    transitions = transitions.saturating_add(1);

    let finalized = invoke_firewall(
        &call_deps,
        FirewallCallParams {
            identifier: id,
            plan_params: fin_plan,
        },
        FirewallCallPayload {
            idempotency_key: make_key(
                check,
                IdempotencyScopeKind::SagaFinalizer,
                0x13,
                params.initial_unix_millis,
            )?,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: fin_spec,
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x42)?),
                },
            )),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            FirewallUnexpectedCallErrorDetail {
                check,
                diagnostic: "FinalizeRule failed".to_owned(),
                source,
            },
        ))
    })?;
    if finalized.applied_status() != FirewallRuleAppliedStatus::CommittedActive
        || finalized.consent_trace_disposition()
            != FirewallConsentTraceDisposition::PreConsentedApplied
    {
        return Err(check_failed(
            check,
            "FinalizeRule did not commit CommittedActive with PreConsentedApplied",
        ));
    }
    transitions = transitions.saturating_add(1);

    for tag in [0x14_u8, 0x15_u8] {
        let comp = invoke_firewall(
            &call_deps,
            FirewallCallParams {
                identifier: id,
                plan_params: comp_plan,
            },
            FirewallCallPayload {
                idempotency_key: make_key(
                    check,
                    IdempotencyScopeKind::SagaCompensation,
                    tag,
                    params.initial_unix_millis,
                )?,
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: comp_spec.clone(),
                        presence_authorization: Some(make_nonce(check, tmpl.active_presence, tag)?),
                    },
                )),
            },
        )
        .await
        .map_err(|source| {
            FirewallPortContractError::UnexpectedFirewallError(Box::new(
                FirewallUnexpectedCallErrorDetail {
                    check,
                    diagnostic: "CompensateRule rollback failed".to_owned(),
                    source,
                },
            ))
        })?;
        if comp.applied_status() != FirewallRuleAppliedStatus::CompensatedRemoved
            || comp.consent_trace_disposition()
                != FirewallConsentTraceDisposition::CompensationNoPrompt
        {
            return Err(check_failed(
                check,
                "CompensateRule did not yield CompensatedRemoved with CompensationNoPrompt",
            ));
        }
        transitions = transitions.saturating_add(1);
    }

    let q_end = invoke_firewall(
        &call_deps,
        FirewallCallParams {
            identifier: id,
            plan_params: query_plan,
        },
        FirewallCallPayload {
            idempotency_key: make_key(
                check,
                IdempotencyScopeKind::StageExecution,
                0x16,
                params.initial_unix_millis,
            )?,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: query_spec,
                    presence_authorization: None,
                },
            )),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            FirewallUnexpectedCallErrorDetail {
                check,
                diagnostic: "post-rollback QueryRule failed".to_owned(),
                source,
            },
        ))
    })?;
    if q_end.applied_status() != FirewallRuleAppliedStatus::CompensatedRemoved {
        return Err(check_failed(
            check,
            "post-rollback QueryRule did not report CompensatedRemoved",
        ));
    }
    Ok(transitions.saturating_add(1))
}

pub(super) async fn check_resumable_and_port_mapping_fallback(
    deps: &FirewallPortContractDeps,
    params: FirewallPortContractParams,
) -> InternalPortContractUnitReturn {
    let check = FirewallPortContractCheck::ResumableApplyAndPortMappingFallback;
    let subject = prepare_subject(
        deps,
        check,
        FirewallSubstituteState::PortMappingGatewayUnavailable,
        params.initial_unix_millis,
    )
    .await?;
    let decl = subject.registered_member.declaration().clone();
    let tmpl = select_template(check, &decl, true)?;
    let call_deps = make_call_deps(check, subject.registered_member.clone())?;
    let id = decl.identifier();
    let finality = if decl
        .supported_finality_modes()
        .contains(&FirewallFinalityMode::Resumable)
    {
        FirewallFinalityMode::Resumable
    } else {
        FirewallFinalityMode::Compensable
    };
    let expected_status = match finality {
        FirewallFinalityMode::Resumable => FirewallRuleAppliedStatus::CommittedActive,
        FirewallFinalityMode::Compensable => FirewallRuleAppliedStatus::Provisional,
    };
    let (apply_plan, apply_spec) = make_plan_and_spec(
        check,
        &tmpl,
        FirewallOperationKind::ApplyRule,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: finality,
        },
        "contract.resumable.fallback",
    )?;
    let key = make_key(
        check,
        IdempotencyScopeKind::StageExecution,
        0x21,
        params.initial_unix_millis,
    )?;
    let out = invoke_firewall(
        &call_deps,
        FirewallCallParams {
            identifier: id,
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: key,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: apply_spec,
                    presence_authorization: Some(make_nonce(check, tmpl.active_presence, 0x43)?),
                },
            )),
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            FirewallUnexpectedCallErrorDetail {
                check,
                diagnostic: "ApplyRule under PortMappingGatewayUnavailable failed".to_owned(),
                source,
            },
        ))
    })?;
    if out.applied_status() != expected_status {
        return Err(check_failed(
            check,
            "unexpected applied_status under gateway fallback",
        ));
    }
    if tmpl.base.port_mapping == FirewallPortMappingPolicy::On
        && out.port_mapping_status() != FirewallPortMappingStatus::UnavailableFallback
    {
        return Err(check_failed(
            check,
            "PortMappingPolicy::On under PortMappingGatewayUnavailable did not report UnavailableFallback",
        ));
    }
    let replay = invoke_firewall(
        &call_deps,
        FirewallCallParams {
            identifier: id,
            plan_params: apply_plan,
        },
        FirewallCallPayload {
            idempotency_key: key,
            envelope: FirewallInvocationEnvelope::ResumeByKey,
        },
    )
    .await
    .map_err(|source| {
        FirewallPortContractError::UnexpectedFirewallError(Box::new(
            FirewallUnexpectedCallErrorDetail {
                check,
                diagnostic: "settled ResumeByKey replay failed".to_owned(),
                source,
            },
        ))
    })?;
    if replay != out {
        return Err(check_failed(
            check,
            "ResumeByKey replay diverged from initial output",
        ));
    }
    Ok(2)
}

pub(super) async fn check_privilege_and_consent_refusal_recovery(
    deps: &FirewallPortContractDeps,
    params: FirewallPortContractParams,
) -> InternalPortContractUnitReturn {
    let check = FirewallPortContractCheck::PrivilegeAndConsentRefusalSingleUseRecovery;
    let mut transitions = 0_u32;

    for (state, expected_disp, tag) in [
        (
            FirewallSubstituteState::PrivilegeRefused,
            FirewallDisposition::ValueRefusal,
            0x31_u8,
        ),
        (
            FirewallSubstituteState::InteractiveConsentDeclined,
            FirewallDisposition::ValueRefusal,
            0x32_u8,
        ),
        (
            FirewallSubstituteState::FirewallDaemonUnavailable,
            FirewallDisposition::PreEffectFailure,
            0x33_u8,
        ),
    ] {
        let subject = prepare_subject(deps, check, state, params.initial_unix_millis).await?;
        let decl = subject.registered_member.declaration().clone();
        let tmpl = select_template(check, &decl, false)?;
        let call_deps = make_call_deps(check, subject.registered_member.clone())?;
        let (apply_plan, apply_spec) = make_plan_and_spec(
            check,
            &tmpl,
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            "contract.refusal.rule",
        )?;
        let expected_nonce = make_nonce(check, tmpl.active_presence, tag)?;
        let nonce_in = make_nonce(check, tmpl.active_presence, tag)?;
        let key = make_key(
            check,
            IdempotencyScopeKind::StageExecution,
            tag,
            params.initial_unix_millis,
        )?;
        let res = invoke_firewall(
            &call_deps,
            FirewallCallParams {
                identifier: decl.identifier(),
                plan_params: apply_plan,
            },
            FirewallCallPayload {
                idempotency_key: key,
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: apply_spec,
                        presence_authorization: Some(nonce_in),
                    },
                )),
            },
        )
        .await;
        let err = match res {
            Ok(_) => {
                return Err(check_failed(
                    check,
                    format!("state {} unexpectedly succeeded", state.name()),
                ));
            }
            Err(e) => e,
        };
        if err.disposition() != expected_disp {
            return Err(check_failed(
                check,
                format!(
                    "state {} returned wrong disposition {}",
                    state.name(),
                    err.disposition().name()
                ),
            ));
        }
        let Some(recovered) = err.into_unconsumed_presence_nonce() else {
            return Err(check_failed(
                check,
                format!(
                    "state {} lost unconsumed FirewallPresenceNonce",
                    state.name()
                ),
            ));
        };
        if !bool::from(recovered.ct_eq(&expected_nonce)) {
            return Err(check_failed(
                check,
                format!(
                    "state {} recovered altered FirewallPresenceNonce bytes",
                    state.name()
                ),
            ));
        }
        transitions = transitions.saturating_add(1);

        if state == FirewallSubstituteState::InteractiveConsentDeclined {
            let (comp_plan, comp_spec) = make_plan_and_spec(
                check,
                &tmpl,
                FirewallOperationKind::CompensateRule,
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Compensable,
                },
                "contract.refusal.rule",
            )?;
            let comp_out = invoke_firewall(
                &call_deps,
                FirewallCallParams {
                    identifier: decl.identifier(),
                    plan_params: comp_plan,
                },
                FirewallCallPayload {
                    idempotency_key: make_key(
                        check,
                        IdempotencyScopeKind::SagaCompensation,
                        0x34,
                        params.initial_unix_millis,
                    )?,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: comp_spec,
                            presence_authorization: Some(make_nonce(
                                check,
                                tmpl.active_presence,
                                0x34,
                            )?),
                        },
                    )),
                },
            )
            .await
            .map_err(|source| {
                FirewallPortContractError::UnexpectedFirewallError(Box::new(
                    FirewallUnexpectedCallErrorDetail {
                        check,
                        diagnostic: "CompensateRule under InteractiveConsentDeclined failed"
                            .to_owned(),
                        source,
                    },
                ))
            })?;
            if comp_out.applied_status() != FirewallRuleAppliedStatus::CompensatedRemoved {
                return Err(check_failed(
                    check,
                    "CompensateRule under InteractiveConsentDeclined did not remove",
                ));
            }
            transitions = transitions.saturating_add(1);
        }
    }

    Ok(transitions)
}
