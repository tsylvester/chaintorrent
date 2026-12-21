//! Synchronous consumer-contract refusal-case builders covering unselected identifiers, unaccepted descriptors, cross-slot violations, and invalid fresh keys/envelopes.

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};

use crate::declaration::{
    FirewallActivePresenceForm, FirewallFinalityMode, FirewallIdentifier, FirewallInterfaceScope,
    FirewallMemberDeclaration, FirewallOperationKind, FirewallPortMappingPolicy, FirewallPortRange,
    FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope,
    FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams, FirewallRuleSpec, FirewallRuleSpecConstructorParams,
    FirewallStageEffectMode, FirewallTransportProtocol,
};
use crate::error::FirewallDisposition;

use super::contract_samples::{
    build_admitted_port_range, build_interface_target_for_scope, build_plan_params_for_rule_form,
    make_stage_key_for_operation, make_stage_key_with_scope,
};
use super::interface::FirewallCallDeps;
use super::interface_contract::{
    AcceptedCombination, FirewallConsumerContractCheck, FirewallConsumerRegressionCase,
    FirewallConsumerRegressionSubject, FirewallPresenceNonceSample, InternalConsumerCasesGenReturn,
    InternalPrincipalIdGenReturn, InternalRuleSpecGenReturn,
};

fn build_canonical_principal(form: PrincipalIdFormDescriptor) -> InternalPrincipalIdGenReturn {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x2A_u8; 20],
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: [0x2B_u8; 64],
            })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|err| format!("canonical PrincipalId construction failed: {err}"))
}

pub(super) fn default_presence_sample_for(
    presence_form: FirewallPresenceSlotFormDescriptor,
    fill_byte: u8,
) -> Option<FirewallPresenceNonceSample> {
    match presence_form {
        FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery => None,
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32 => {
            Some(FirewallPresenceNonceSample {
                active_form: FirewallActivePresenceForm::SingleUsePresenceNonce32,
                nonce_bytes: vec![
                    fill_byte.max(1_u8);
                    FirewallActivePresenceForm::SingleUsePresenceNonce32
                        .declared_nonce_bytes()
                ],
            })
        }
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64 => {
            Some(FirewallPresenceNonceSample {
                active_form: FirewallActivePresenceForm::SingleUsePresenceNonce64,
                nonce_bytes: vec![
                    fill_byte.max(1_u8);
                    FirewallActivePresenceForm::SingleUsePresenceNonce64
                        .declared_nonce_bytes()
                ],
            })
        }
    }
}

pub(super) fn build_spec_with_label(
    label_text: String,
    rule_form: FirewallRuleFormDescriptor,
    port_range: FirewallPortRange,
) -> InternalRuleSpecGenReturn {
    let rule_label =
        FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams { label: label_text })
            .map_err(|err| format!("rule label build failed: {err}"))?;
    let interface_target = build_interface_target_for_scope(
        rule_form.base().interface_scope,
        port_range.start_port(),
        false,
    )?;
    let authorizing_principal = build_canonical_principal(rule_form.base().principal_form)?;
    FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label,
        rule_form,
        port_range,
        interface_target,
        authorizing_principal,
    })
    .map_err(|err| format!("rule spec build failed: {err}"))
}

fn mutate_rule_base_for_unaccepted(
    declaration: &FirewallMemberDeclaration,
    seed_form: FirewallRuleFormDescriptor,
) -> Vec<FirewallRuleFormDescriptor> {
    let mut unaccepted = Vec::new();
    let base = seed_form.base();

    let mut candidate_bases = Vec::new();
    for platform in FirewallIdentifier::ALL {
        if platform != base.platform {
            candidate_bases.push(FirewallRuleBaseForm { platform, ..base });
        }
    }
    for protocol in FirewallTransportProtocol::ALL {
        if protocol != base.protocol {
            candidate_bases.push(FirewallRuleBaseForm { protocol, ..base });
        }
    }
    for port_selection_mode in FirewallPortSelectionMode::ALL {
        if port_selection_mode != base.port_selection_mode {
            candidate_bases.push(FirewallRuleBaseForm {
                port_selection_mode,
                ..base
            });
        }
    }
    for interface_scope in FirewallInterfaceScope::ALL {
        if interface_scope != base.interface_scope {
            candidate_bases.push(FirewallRuleBaseForm {
                interface_scope,
                ..base
            });
        }
    }
    for port_mapping in FirewallPortMappingPolicy::ALL {
        if port_mapping != base.port_mapping {
            candidate_bases.push(FirewallRuleBaseForm {
                port_mapping,
                ..base
            });
        }
    }
    for privilege_scope in FirewallPrivilegeScope::ALL {
        if privilege_scope != base.privilege_scope {
            candidate_bases.push(FirewallRuleBaseForm {
                privilege_scope,
                ..base
            });
        }
    }
    for principal_form in PrincipalIdFormDescriptor::ALL {
        if principal_form != base.principal_form {
            candidate_bases.push(FirewallRuleBaseForm {
                principal_form,
                ..base
            });
        }
    }

    for candidate_base in candidate_bases {
        let candidate_form = match seed_form {
            FirewallRuleFormDescriptor::ApplyConsentedRule { consent_policy, .. } => {
                FirewallRuleFormDescriptor::ApplyConsentedRule {
                    base: candidate_base,
                    consent_policy,
                }
            }
            FirewallRuleFormDescriptor::QueryRuleState { consent_policy, .. } => {
                FirewallRuleFormDescriptor::QueryRuleState {
                    base: candidate_base,
                    consent_policy,
                }
            }
            FirewallRuleFormDescriptor::CompensateRule { consent_policy, .. } => {
                FirewallRuleFormDescriptor::CompensateRule {
                    base: candidate_base,
                    consent_policy,
                }
            }
            FirewallRuleFormDescriptor::FinalizeProvisionalRule { consent_policy, .. } => {
                FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                    base: candidate_base,
                    consent_policy,
                }
            }
        };
        if !declaration.accepted_rule_forms().contains(&candidate_form) {
            unaccepted.push(candidate_form);
        }
    }
    unaccepted
}

/// Builds consumer refusal cases covering unselected identifiers, unaccepted rule/presence/finality descriptors, cross-slot violations, and invalid fresh keys.
pub(super) fn build_unaccepted_and_key_refusal_cases(
    call_deps: &FirewallCallDeps,
    declaration: &FirewallMemberDeclaration,
    accepted: &[AcceptedCombination],
) -> InternalConsumerCasesGenReturn {
    let mut cases = Vec::new();
    let identifier = declaration.identifier();
    let mut seq = 5_000_u64;

    let Some(first_combo) = accepted.first().copied() else {
        return Err("no accepted combination available for refusal probes".to_owned());
    };
    let first_range = build_admitted_port_range(
        declaration,
        first_combo.rule_form.base().privilege_scope,
        first_combo.rule_form.base().port_selection_mode,
        0_u16,
    )
    .ok_or_else(|| "unable to build port range for refusal probes".to_owned())?;
    let first_plan = build_plan_params_for_rule_form(
        first_combo.rule_form,
        first_combo.effect_mode,
        first_range,
    )?;
    let first_spec = build_spec_with_label(
        "probe.base.rule".to_owned(),
        first_combo.rule_form,
        first_range,
    )?;
    let first_presence = default_presence_sample_for(first_combo.presence_form, 0x3A_u8);

    // 1) UnselectedIdentifierRefused
    for candidate_id in FirewallIdentifier::ALL {
        if !call_deps.contains_identifier(candidate_id) {
            seq = seq.saturating_add(1);
            cases.push(FirewallConsumerRegressionCase {
                check: FirewallConsumerContractCheck::UnselectedIdentifierRefused,
                subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                    target_identifier: candidate_id,
                    plan_params: first_plan,
                    rule_spec: first_spec.clone(),
                    presence_sample: first_presence.clone(),
                    idempotency_key: make_stage_key_for_operation(
                        first_combo.rule_form.operation_kind(),
                        0x51_u8,
                        seq,
                    )?,
                    expected_disposition: FirewallDisposition::PreEffectFailure,
                },
            });
        }
    }

    // 2) UnacceptedRuleFormRefused (mutated base forms + unsupported finality modes)
    for bad_form in mutate_rule_base_for_unaccepted(declaration, first_combo.rule_form)
        .into_iter()
        .take(6)
    {
        if let Some(range) = build_admitted_port_range(
            declaration,
            bad_form.base().privilege_scope,
            bad_form.base().port_selection_mode,
            0_u16,
        ) && let Ok(plan) =
            build_plan_params_for_rule_form(bad_form, first_combo.effect_mode, range)
            && let Ok(spec) =
                build_spec_with_label("probe.unaccepted.form".to_owned(), bad_form, range)
        {
            seq = seq.saturating_add(1);
            cases.push(FirewallConsumerRegressionCase {
                check: FirewallConsumerContractCheck::UnacceptedRuleFormRefused,
                subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                    target_identifier: identifier,
                    plan_params: plan,
                    rule_spec: spec,
                    presence_sample: first_presence.clone(),
                    idempotency_key: make_stage_key_for_operation(
                        bad_form.operation_kind(),
                        0x52_u8,
                        seq,
                    )?,
                    expected_disposition: FirewallDisposition::ValueRefusal,
                },
            });
        }
    }

    if let Some(mutating_combo) = accepted.iter().copied().find(|c| match c.rule_form {
        FirewallRuleFormDescriptor::ApplyConsentedRule { .. } => true,
        FirewallRuleFormDescriptor::QueryRuleState { .. }
        | FirewallRuleFormDescriptor::CompensateRule { .. }
        | FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. } => false,
    }) {
        for finality in FirewallFinalityMode::ALL {
            if !declaration.supported_finality_modes().contains(&finality)
                && let Some(range) = build_admitted_port_range(
                    declaration,
                    mutating_combo.rule_form.base().privilege_scope,
                    mutating_combo.rule_form.base().port_selection_mode,
                    0_u16,
                )
                && let Ok(plan) = build_plan_params_for_rule_form(
                    mutating_combo.rule_form,
                    FirewallStageEffectMode::IrreversibleMutation {
                        finality_mode: finality,
                    },
                    range,
                )
                && let Ok(spec) = build_spec_with_label(
                    "probe.unaccepted.finality".to_owned(),
                    mutating_combo.rule_form,
                    range,
                )
            {
                seq = seq.saturating_add(1);
                cases.push(FirewallConsumerRegressionCase {
                    check: FirewallConsumerContractCheck::UnacceptedRuleFormRefused,
                    subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                        target_identifier: identifier,
                        plan_params: plan,
                        rule_spec: spec,
                        presence_sample: default_presence_sample_for(
                            mutating_combo.presence_form,
                            0x53_u8,
                        ),
                        idempotency_key: make_stage_key_for_operation(
                            mutating_combo.rule_form.operation_kind(),
                            0x53_u8,
                            seq,
                        )?,
                        expected_disposition: FirewallDisposition::ValueRefusal,
                    },
                });
            }
        }
    }

    // 3) UnacceptedPresenceFormRefused
    if let Some(mutating_combo) = accepted
        .iter()
        .copied()
        .find(|c| c.rule_form.performs_irreversible_effect())
        && let Some(range) = build_admitted_port_range(
            declaration,
            mutating_combo.rule_form.base().privilege_scope,
            mutating_combo.rule_form.base().port_selection_mode,
            0_u16,
        )
        && let Ok(plan) = build_plan_params_for_rule_form(
            mutating_combo.rule_form,
            mutating_combo.effect_mode,
            range,
        )
        && let Ok(spec) = build_spec_with_label(
            "probe.unaccepted.presence".to_owned(),
            mutating_combo.rule_form,
            range,
        )
    {
        for presence_form in FirewallPresenceSlotFormDescriptor::ALL {
            if !declaration
                .accepted_presence_forms()
                .contains(&presence_form)
                && let Some(sample) = default_presence_sample_for(presence_form, 0x54_u8)
            {
                seq = seq.saturating_add(1);
                cases.push(FirewallConsumerRegressionCase {
                    check: FirewallConsumerContractCheck::UnacceptedPresenceFormRefused,
                    subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                        target_identifier: identifier,
                        plan_params: plan,
                        rule_spec: spec.clone(),
                        presence_sample: Some(sample),
                        idempotency_key: make_stage_key_for_operation(
                            mutating_combo.rule_form.operation_kind(),
                            0x54_u8,
                            seq,
                        )?,
                        expected_disposition: FirewallDisposition::ValueRefusal,
                    },
                });
            }
        }
    }

    // 4) CrossSlotViolationRefused
    if let Some(mutating_combo) = accepted
        .iter()
        .copied()
        .find(|c| c.rule_form.performs_irreversible_effect())
        && let Some(range) = build_admitted_port_range(
            declaration,
            mutating_combo.rule_form.base().privilege_scope,
            mutating_combo.rule_form.base().port_selection_mode,
            0_u16,
        )
        && let Ok(plan) = build_plan_params_for_rule_form(
            mutating_combo.rule_form,
            mutating_combo.effect_mode,
            range,
        )
        && let Ok(spec) = build_spec_with_label(
            "probe.cross.slot.mut".to_owned(),
            mutating_combo.rule_form,
            range,
        )
    {
        seq = seq.saturating_add(1);
        cases.push(FirewallConsumerRegressionCase {
            check: FirewallConsumerContractCheck::CrossSlotViolationRefused,
            subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                target_identifier: identifier,
                plan_params: plan,
                rule_spec: spec,
                presence_sample: None,
                idempotency_key: make_stage_key_for_operation(
                    mutating_combo.rule_form.operation_kind(),
                    0x55_u8,
                    seq,
                )?,
                expected_disposition: FirewallDisposition::ValueRefusal,
            },
        });
    }
    if let Some(query_combo) = accepted
        .iter()
        .copied()
        .find(|c| !c.rule_form.performs_irreversible_effect())
        && let Some(range) = build_admitted_port_range(
            declaration,
            query_combo.rule_form.base().privilege_scope,
            query_combo.rule_form.base().port_selection_mode,
            0_u16,
        )
        && let Ok(plan) =
            build_plan_params_for_rule_form(query_combo.rule_form, query_combo.effect_mode, range)
        && let Ok(spec) = build_spec_with_label(
            "probe.cross.slot.query".to_owned(),
            query_combo.rule_form,
            range,
        )
    {
        seq = seq.saturating_add(1);
        cases.push(FirewallConsumerRegressionCase {
            check: FirewallConsumerContractCheck::CrossSlotViolationRefused,
            subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                target_identifier: identifier,
                plan_params: plan,
                rule_spec: spec,
                presence_sample: default_presence_sample_for(
                    FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                    0x56_u8,
                ),
                idempotency_key: make_stage_key_for_operation(
                    query_combo.rule_form.operation_kind(),
                    0x56_u8,
                    seq,
                )?,
                expected_disposition: FirewallDisposition::ValueRefusal,
            },
        });
    }

    // 5) InvalidKeyOrEnvelopeRefused (SagaRun key + incompatible execution scope)
    seq = seq.saturating_add(1);
    cases.push(FirewallConsumerRegressionCase {
        check: FirewallConsumerContractCheck::InvalidKeyOrEnvelopeRefused,
        subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
            target_identifier: identifier,
            plan_params: first_plan,
            rule_spec: first_spec.clone(),
            presence_sample: first_presence.clone(),
            idempotency_key: make_stage_key_with_scope(
                IdempotencyScopeKind::SagaRun,
                0x57_u8,
                seq,
            )?,
            expected_disposition: FirewallDisposition::ValueRefusal,
        },
    });
    let disallowed_scope = match first_combo.rule_form.operation_kind() {
        FirewallOperationKind::ApplyRule
        | FirewallOperationKind::QueryRule
        | FirewallOperationKind::CompensateRule => ExecutionIdempotencyScopeKind::SagaFinalizer,
        FirewallOperationKind::FinalizeRule => ExecutionIdempotencyScopeKind::StageExecution,
    };
    seq = seq.saturating_add(1);
    cases.push(FirewallConsumerRegressionCase {
        check: FirewallConsumerContractCheck::InvalidKeyOrEnvelopeRefused,
        subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
            target_identifier: identifier,
            plan_params: first_plan,
            rule_spec: first_spec,
            presence_sample: first_presence,
            idempotency_key: make_stage_key_with_scope(
                disallowed_scope.into_scope_kind(),
                0x58_u8,
                seq,
            )?,
            expected_disposition: FirewallDisposition::ValueRefusal,
        },
    });

    Ok(cases)
}
