//! Pure deterministic rule-descriptor, reachability, slot-form, port-bound, finality, and saga-wiring validators for [`super`].

use std::collections::BTreeSet;

use protocol_products::swarm_locators::PeerIpReachability;

use crate::declaration::{
    FirewallFinalityMode, FirewallInterfaceScope, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPrivilegeScope, FirewallRuleFormDescriptor,
    FirewallStageEffectMode, MIN_UNPRIVILEGED_FIREWALL_PORT,
};

use super::interface::{
    FirewallAcceptanceMode, FirewallAcceptanceParams, FirewallAcceptancePayload,
    FirewallCompositionRefusal, InternalOutputFormReturn, InternalReachabilitiesReturn,
    InternalValidationReturn,
};

pub(super) fn validate_rule_and_plan_parity(
    params: &FirewallAcceptanceParams,
    payload: &FirewallAcceptancePayload,
) -> InternalOutputFormReturn {
    let declared_identifier = params.declaration.identifier();
    let rule_spec = payload.input_forms.rule_spec;
    let base = rule_spec.base();

    if base.platform != declared_identifier {
        return Err(FirewallCompositionRefusal::PlatformMismatch {
            declared_identifier,
            actual_platform: base.platform,
        });
    }
    if let Some(expected_form) = payload.expected_principal_form
        && base.principal_form != expected_form
    {
        return Err(FirewallCompositionRefusal::PrincipalFormMismatch {
            expected_form,
            actual_form: base.principal_form,
        });
    }
    let rule_outcome_form = FirewallOutputFormDescriptor::derive_from_rule_form(
        rule_spec,
        params.plan_params.effect_mode(),
    )
    .map_err(
        |_err| FirewallCompositionRefusal::IncompatibleOperationAndEffectMode {
            rule_operation: rule_spec.operation_kind(),
            stage_effect_mode: params.plan_params.effect_mode(),
        },
    )?;

    if rule_spec.operation_kind() != params.plan_params.operation_kind() {
        return Err(FirewallCompositionRefusal::OperationKindMismatch {
            planned_operation: params.plan_params.operation_kind(),
            actual_operation: rule_spec.operation_kind(),
        });
    }
    if rule_spec.consent_policy() != params.plan_params.consent_policy() {
        return Err(FirewallCompositionRefusal::ConsentPolicyMismatch {
            planned_consent_policy: params.plan_params.consent_policy(),
            actual_consent_policy: rule_spec.consent_policy(),
        });
    }
    if base.privilege_scope != params.plan_params.privilege_scope() {
        return Err(FirewallCompositionRefusal::PrivilegeScopeMismatch {
            planned_privilege_scope: params.plan_params.privilege_scope(),
            actual_privilege_scope: base.privilege_scope,
        });
    }
    if base.protocol != params.plan_params.protocol() {
        return Err(FirewallCompositionRefusal::TransportProtocolMismatch {
            planned_protocol: params.plan_params.protocol(),
            actual_protocol: base.protocol,
        });
    }
    if base.port_selection_mode != params.plan_params.port_selection_mode() {
        return Err(FirewallCompositionRefusal::PortSelectionModeMismatch {
            planned_mode: params.plan_params.port_selection_mode(),
            actual_mode: base.port_selection_mode,
        });
    }
    if base.interface_scope != params.plan_params.interface_scope() {
        return Err(FirewallCompositionRefusal::InterfaceScopeMismatch {
            planned_scope: params.plan_params.interface_scope(),
            actual_scope: base.interface_scope,
        });
    }
    if base.port_mapping != params.plan_params.port_mapping() {
        return Err(FirewallCompositionRefusal::PortMappingPolicyMismatch {
            planned_policy: params.plan_params.port_mapping(),
            actual_policy: base.port_mapping,
        });
    }
    Ok(rule_outcome_form)
}

fn admitted_reachabilities_for_scope(
    interface_scope: FirewallInterfaceScope,
) -> BTreeSet<PeerIpReachability> {
    match interface_scope {
        FirewallInterfaceScope::Loopback => BTreeSet::from([PeerIpReachability::Loopback]),
        FirewallInterfaceScope::LocalNetwork => BTreeSet::from([
            PeerIpReachability::PrivateOrLan,
            PeerIpReachability::Loopback,
        ]),
        FirewallInterfaceScope::GlobalUnicast => {
            BTreeSet::from([PeerIpReachability::GlobalUnicast])
        }
        FirewallInterfaceScope::All | FirewallInterfaceScope::SpecificEndpoint => BTreeSet::from([
            PeerIpReachability::GlobalUnicast,
            PeerIpReachability::PrivateOrLan,
            PeerIpReachability::Loopback,
        ]),
    }
}

pub(super) fn validate_reachability_and_execution_scope(
    params: &FirewallAcceptanceParams,
    payload: &FirewallAcceptancePayload,
) -> InternalReachabilitiesReturn {
    let interface_scope = params.plan_params.interface_scope();
    let scope_reachabilities = admitted_reachabilities_for_scope(interface_scope);
    let admitted_reachabilities = match params.required_reachability {
        Some(requested_reachability) => {
            if !scope_reachabilities.contains(&requested_reachability) {
                return Err(
                    FirewallCompositionRefusal::DisallowedInterfaceReachability {
                        interface_scope,
                        requested_reachability,
                    },
                );
            }
            BTreeSet::from([requested_reachability])
        }
        None => scope_reachabilities,
    };

    if let Some(scope) = payload.execution_scope {
        let operation = params.plan_params.operation_kind();
        if !operation.admits_execution_scope(scope) {
            return Err(FirewallCompositionRefusal::IncompatibleExecutionScope {
                operation,
                scope,
            });
        }
    }
    Ok(admitted_reachabilities)
}

pub(super) fn validate_member_slots_and_single_use(
    params: &FirewallAcceptanceParams,
    payload: &FirewallAcceptancePayload,
) -> InternalValidationReturn {
    let identifier = params.declaration.identifier();
    let rule_spec = payload.input_forms.rule_spec;
    let presence_form = payload.input_forms.presence_authorization;

    if !params
        .declaration
        .accepted_rule_forms()
        .contains(&rule_spec)
    {
        return Err(FirewallCompositionRefusal::UnacceptedRuleForm {
            identifier,
            rejected_form: rule_spec,
        });
    }
    for &relation in params.declaration.required_cross_slot_relations() {
        if !payload.input_forms.satisfies_cross_slot_relation(relation) {
            return Err(FirewallCompositionRefusal::CrossSlotRelationViolation {
                relation,
                rule_form: rule_spec,
                presence_form,
            });
        }
    }
    if !params
        .declaration
        .accepted_presence_forms()
        .contains(&presence_form)
    {
        return Err(FirewallCompositionRefusal::UnacceptedPresenceForm {
            identifier,
            rejected_form: presence_form,
        });
    }
    if let Some(actual_single_use_form) = payload.presence_single_use_form {
        if let Some(secret_form) = actual_single_use_form.secret_form() {
            return Err(
                FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { secret_form },
            );
        }
        let expected_single_use_form = presence_form.single_use_form_descriptor();
        if Some(actual_single_use_form) != expected_single_use_form {
            return Err(FirewallCompositionRefusal::PresenceSingleUseFormMismatch {
                expected_single_use_form,
                actual_single_use_form,
            });
        }
    }
    Ok(())
}

pub(super) fn validate_port_bounds(params: &FirewallAcceptanceParams) -> InternalValidationReturn {
    let port_range = params.plan_params.port_range();
    let privilege_scope = params.plan_params.privilege_scope();

    if privilege_scope == FirewallPrivilegeScope::UnprivilegedApplicationPrompt
        && port_range.start_port() < MIN_UNPRIVILEGED_FIREWALL_PORT
    {
        return Err(
            FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope {
                port_range,
                privilege_scope,
                min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            },
        );
    }
    let admitted_envelope = params.declaration.admitted_port_envelope();
    if !port_range.is_within(admitted_envelope) {
        return Err(FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope {
            planned_range: port_range,
            admitted_envelope,
        });
    }
    let member_max_explicit_ports = params.declaration.max_explicit_range_ports();
    if port_range
        .validate_for_selection_mode(
            params.plan_params.port_selection_mode(),
            member_max_explicit_ports,
        )
        .is_err()
    {
        return Err(
            FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum {
                port_count: port_range.port_count(),
                member_max_explicit_ports,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_finality_and_wiring(
    params: &FirewallAcceptanceParams,
    payload: &FirewallAcceptancePayload,
) -> InternalValidationReturn {
    let identifier = params.declaration.identifier();
    let effect_mode = params.plan_params.effect_mode();

    match effect_mode {
        FirewallStageEffectMode::ReadOnlyInspection => {}
        FirewallStageEffectMode::IrreversibleMutation { finality_mode } => {
            if !params
                .declaration
                .supported_finality_modes()
                .contains(&finality_mode)
            {
                return Err(FirewallCompositionRefusal::UnsupportedFinalityMode {
                    identifier,
                    requested_finality: finality_mode,
                });
            }
        }
    }

    match (payload.input_forms.rule_spec, effect_mode) {
        (
            FirewallRuleFormDescriptor::ApplyConsentedRule {
                base,
                consent_policy,
            },
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
        ) => {
            let compensate_form = FirewallRuleFormDescriptor::CompensateRule {
                base,
                consent_policy: consent_policy.into_consent_policy(),
            };
            let finalize_form = FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base,
                consent_policy,
            };
            let missing_compensate_form = !params
                .declaration
                .accepted_rule_forms()
                .contains(&compensate_form);
            let missing_finalize_form = !params
                .declaration
                .accepted_rule_forms()
                .contains(&finalize_form);
            if missing_compensate_form || missing_finalize_form {
                return Err(
                    FirewallCompositionRefusal::MissingCompensableCompanionForms {
                        identifier,
                        missing_compensate_form,
                        missing_finalize_form,
                    },
                );
            }
        }
        (
            FirewallRuleFormDescriptor::ApplyConsentedRule { .. },
            FirewallStageEffectMode::ReadOnlyInspection
            | FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Resumable,
            },
        )
        | (
            FirewallRuleFormDescriptor::QueryRuleState { .. }
            | FirewallRuleFormDescriptor::CompensateRule { .. }
            | FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. },
            FirewallStageEffectMode::ReadOnlyInspection
            | FirewallStageEffectMode::IrreversibleMutation { .. },
        ) => {}
    }

    match params.check_mode {
        FirewallAcceptanceMode::ReceiptCheck => Ok(()),
        FirewallAcceptanceMode::PlanFold(wiring) => {
            let operation = params.plan_params.operation_kind();
            match (operation, effect_mode) {
                (
                    FirewallOperationKind::ApplyRule,
                    FirewallStageEffectMode::IrreversibleMutation {
                        finality_mode: FirewallFinalityMode::Compensable,
                    },
                ) => {
                    if !wiring.compensation_wired || !wiring.finalizer_wired {
                        return Err(FirewallCompositionRefusal::MissingCompensableSagaWiring {
                            compensation_wired: wiring.compensation_wired,
                            finalizer_wired: wiring.finalizer_wired,
                        });
                    }
                    Ok(())
                }
                (
                    FirewallOperationKind::ApplyRule
                    | FirewallOperationKind::QueryRule
                    | FirewallOperationKind::CompensateRule
                    | FirewallOperationKind::FinalizeRule,
                    FirewallStageEffectMode::IrreversibleMutation {
                        finality_mode: FirewallFinalityMode::Resumable,
                    },
                ) => {
                    if wiring.compensation_wired || wiring.finalizer_wired {
                        return Err(
                            FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage {
                                operation,
                                compensation_wired: wiring.compensation_wired,
                                finalizer_wired: wiring.finalizer_wired,
                            },
                        );
                    }
                    if !wiring.strictly_downstream_of_refusal_stages {
                        return Err(
                            FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages {
                                operation,
                            },
                        );
                    }
                    Ok(())
                }
                (
                    FirewallOperationKind::ApplyRule
                    | FirewallOperationKind::QueryRule
                    | FirewallOperationKind::CompensateRule
                    | FirewallOperationKind::FinalizeRule,
                    FirewallStageEffectMode::ReadOnlyInspection,
                )
                | (
                    FirewallOperationKind::QueryRule
                    | FirewallOperationKind::CompensateRule
                    | FirewallOperationKind::FinalizeRule,
                    FirewallStageEffectMode::IrreversibleMutation {
                        finality_mode: FirewallFinalityMode::Compensable,
                    },
                ) => {
                    if wiring.compensation_wired || wiring.finalizer_wired {
                        return Err(
                            FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage {
                                operation,
                                compensation_wired: wiring.compensation_wired,
                                finalizer_wired: wiring.finalizer_wired,
                            },
                        );
                    }
                    Ok(())
                }
            }
        }
    }
}
