//! Host firewall port-mapping, `SI-19` consent-trace, random listening-port resolution, and active-rule conflict helpers for [`super::invoke`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::{Ipv4PeerEndpoint, Ipv6PeerEndpoint};

use crate::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, FirewallCompositionRefusal, admit_firewall_composition,
};
use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallFinalityMode,
    FirewallInputForms, FirewallInterfaceTarget, FirewallInterfaceTargetKind,
    FirewallMemberDeclaration, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
    FirewallPortSelectionMode, FirewallRuleAppliedStatus, FirewallRuleLabel, FirewallRuleSpec,
    FirewallStageEffectMode, FirewallStagePlanParams,
};
use crate::error::FirewallReceiptSlot;
use crate::port::{FirewallConsentTraceDisposition, FirewallPortMappingStatus};

use super::interface::{FirewallSubstituteMemberError, FirewallSubstituteState};
use super::interface_substitute::StoredFirewallHostRule;

pub(super) const fn compute_port_mapping_status(
    policy: FirewallPortMappingPolicy,
    applied_status: FirewallRuleAppliedStatus,
    effective_state: FirewallSubstituteState,
    stored_status: Option<FirewallPortMappingStatus>,
) -> FirewallPortMappingStatus {
    match policy {
        FirewallPortMappingPolicy::Off => FirewallPortMappingStatus::NotRequested,
        FirewallPortMappingPolicy::On => match applied_status {
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved => {
                FirewallPortMappingStatus::Unmapped
            }
            FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive => {
                if matches!(
                    effective_state,
                    FirewallSubstituteState::PortMappingGatewayUnavailable
                ) {
                    FirewallPortMappingStatus::UnavailableFallback
                } else {
                    match stored_status {
                        Some(FirewallPortMappingStatus::UnavailableFallback) => {
                            FirewallPortMappingStatus::UnavailableFallback
                        }
                        Some(
                            FirewallPortMappingStatus::MappedActive
                            | FirewallPortMappingStatus::NotRequested
                            | FirewallPortMappingStatus::Unmapped,
                        )
                        | None => FirewallPortMappingStatus::MappedActive,
                    }
                }
            }
        },
    }
}

pub(super) const fn compute_consent_trace(
    operation: FirewallOperationKind,
    output_form: FirewallOutputFormDescriptor,
) -> FirewallConsentTraceDisposition {
    match (operation, output_form) {
        (
            FirewallOperationKind::FinalizeRule,
            FirewallOutputFormDescriptor::CommittedRuleActive { .. },
        ) => FirewallConsentTraceDisposition::PreConsentedApplied,
        (
            FirewallOperationKind::ApplyRule,
            FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                consent_policy: FirewallActiveConsentPolicy::Prompt,
                ..
            }
            | FirewallOutputFormDescriptor::CommittedRuleActive {
                consent_policy: FirewallActiveConsentPolicy::Prompt,
                ..
            },
        ) => FirewallConsentTraceDisposition::PromptShownAndApproved,
        (
            FirewallOperationKind::ApplyRule,
            FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
                ..
            }
            | FirewallOutputFormDescriptor::CommittedRuleActive {
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
                ..
            },
        ) => FirewallConsentTraceDisposition::PreConsentedApplied,
        (
            FirewallOperationKind::QueryRule,
            FirewallOutputFormDescriptor::ObservedRuleStatus { .. },
        ) => FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        (
            FirewallOperationKind::CompensateRule,
            FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. },
        ) => FirewallConsentTraceDisposition::CompensationNoPrompt,
        (
            FirewallOperationKind::ApplyRule
            | FirewallOperationKind::QueryRule
            | FirewallOperationKind::CompensateRule
            | FirewallOperationKind::FinalizeRule,
            FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. }
            | FirewallOutputFormDescriptor::CommittedRuleActive { .. }
            | FirewallOutputFormDescriptor::ObservedRuleStatus { .. }
            | FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. },
        ) => FirewallConsentTraceDisposition::PreConsentedApplied,
    }
}

pub(super) fn resolve_effective_port_and_target(
    rule_spec: &FirewallRuleSpec,
    existing_rules: &BTreeMap<FirewallRuleLabel, StoredFirewallHostRule>,
    operation: FirewallOperationKind,
) -> Result<(FirewallPortRange, FirewallInterfaceTarget), FirewallSubstituteMemberError> {
    let selection_mode = rule_spec.rule_form().base().port_selection_mode;
    match selection_mode {
        FirewallPortSelectionMode::ExplicitPort | FirewallPortSelectionMode::ExplicitRange => {
            Ok((rule_spec.port_range(), rule_spec.interface_target()))
        }
        FirewallPortSelectionMode::Random => {
            if matches!(
                operation,
                FirewallOperationKind::FinalizeRule | FirewallOperationKind::CompensateRule
            ) && let Some(stored) = existing_rules.get(rule_spec.rule_label())
                && stored
                    .effective_port_range
                    .is_within(rule_spec.port_range())
                && stored.effective_interface_target.scope() == rule_spec.interface_target().scope()
            {
                return Ok((
                    stored.effective_port_range,
                    stored.effective_interface_target,
                ));
            }
            if matches!(operation, FirewallOperationKind::CompensateRule) {
                return Ok((rule_spec.port_range(), rule_spec.interface_target()));
            }
            let mut occupied_ports = BTreeSet::new();
            for (label, stored) in existing_rules {
                if label == rule_spec.rule_label() {
                    continue;
                }
                if matches!(
                    stored.applied_status,
                    FirewallRuleAppliedStatus::Provisional
                        | FirewallRuleAppliedStatus::CommittedActive
                ) {
                    let mut p = stored.effective_port_range.start_port();
                    loop {
                        occupied_ports.insert(p);
                        if p == stored.effective_port_range.end_port() {
                            break;
                        }
                        p = p.saturating_add(1);
                    }
                }
            }
            let requested = rule_spec.port_range();
            let chosen_port = if let Some(spec_port) = rule_spec.interface_target().specific_port()
                && requested.contains_port(spec_port)
                && !occupied_ports.contains(&spec_port)
            {
                Some(spec_port)
            } else {
                let mut found = None;
                let mut p = requested.start_port();
                loop {
                    if !occupied_ports.contains(&p) {
                        found = Some(p);
                        break;
                    }
                    if p == requested.end_port() {
                        break;
                    }
                    p = p.saturating_add(1);
                }
                found
            };
            let Some(port) = chosen_port else {
                return Err(
                    FirewallSubstituteMemberError::NoAvailablePortInRequestedRange {
                        requested_range: requested,
                    },
                );
            };
            let effective_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: port,
                end_port: port,
            })
            .map_err(|err| {
                FirewallSubstituteMemberError::OutputConstruction(Box::new(
                    crate::port::FirewallPortConstructionError::Declaration(err),
                ))
            })?;
            let effective_target = match rule_spec.interface_target().kind() {
                FirewallInterfaceTargetKind::SpecificIpv4(ep) => FirewallInterfaceTarget::try_new(
                    crate::declaration::FirewallInterfaceTargetConstructorParams {
                        target: FirewallInterfaceTargetKind::SpecificIpv4(Ipv4PeerEndpoint {
                            octets: ep.octets,
                            port,
                        }),
                    },
                )
                .map_err(|err| {
                    FirewallSubstituteMemberError::OutputConstruction(Box::new(
                        crate::port::FirewallPortConstructionError::Declaration(err),
                    ))
                })?,
                FirewallInterfaceTargetKind::SpecificIpv6(ep) => FirewallInterfaceTarget::try_new(
                    crate::declaration::FirewallInterfaceTargetConstructorParams {
                        target: FirewallInterfaceTargetKind::SpecificIpv6(Ipv6PeerEndpoint {
                            octets: ep.octets,
                            port,
                        }),
                    },
                )
                .map_err(|err| {
                    FirewallSubstituteMemberError::OutputConstruction(Box::new(
                        crate::port::FirewallPortConstructionError::Declaration(err),
                    ))
                })?,
                FirewallInterfaceTargetKind::AllInterfaces
                | FirewallInterfaceTargetKind::LoopbackOnly
                | FirewallInterfaceTargetKind::LocalNetworkOnly
                | FirewallInterfaceTargetKind::GlobalUnicastOnly => rule_spec.interface_target(),
            };
            Ok((effective_range, effective_target))
        }
    }
}

pub(super) fn stored_rule_conflicts_with_spec(
    stored: &StoredFirewallHostRule,
    requested: &FirewallRuleSpec,
    operation: FirewallOperationKind,
    effect_mode: FirewallStageEffectMode,
) -> bool {
    if !matches!(
        stored.applied_status,
        FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive
    ) {
        return false;
    }
    if matches!(
        (operation, effect_mode, stored.applied_status),
        (
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallRuleAppliedStatus::CommittedActive,
        )
    ) {
        return true;
    }
    stored.rule_spec.rule_form().base() != requested.rule_form().base()
        || stored.rule_spec.port_range() != requested.port_range()
        || stored.rule_spec.interface_target() != requested.interface_target()
        || stored.rule_spec.authorizing_principal() != requested.authorizing_principal()
}

pub(super) const fn map_composition_refusal_to_slot(
    refusal: &FirewallCompositionRefusal,
) -> FirewallReceiptSlot {
    match refusal {
        FirewallCompositionRefusal::PlatformMismatch { .. }
        | FirewallCompositionRefusal::PrincipalFormMismatch { .. }
        | FirewallCompositionRefusal::OperationKindMismatch { .. }
        | FirewallCompositionRefusal::ConsentPolicyMismatch { .. }
        | FirewallCompositionRefusal::PrivilegeScopeMismatch { .. }
        | FirewallCompositionRefusal::TransportProtocolMismatch { .. }
        | FirewallCompositionRefusal::PortSelectionModeMismatch { .. }
        | FirewallCompositionRefusal::InterfaceScopeMismatch { .. }
        | FirewallCompositionRefusal::PortMappingPolicyMismatch { .. }
        | FirewallCompositionRefusal::DisallowedInterfaceReachability { .. }
        | FirewallCompositionRefusal::UnacceptedRuleForm { .. } => FirewallReceiptSlot::RuleSpec,
        FirewallCompositionRefusal::CrossSlotRelationViolation { .. } => {
            FirewallReceiptSlot::CrossSlotRelation
        }
        FirewallCompositionRefusal::UnacceptedPresenceForm { .. }
        | FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { .. }
        | FirewallCompositionRefusal::PresenceSingleUseFormMismatch { .. } => {
            FirewallReceiptSlot::PresenceAuthorization
        }
        FirewallCompositionRefusal::IncompatibleOperationAndEffectMode { .. }
        | FirewallCompositionRefusal::IncompatibleExecutionScope { .. }
        | FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { .. }
        | FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { .. }
        | FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { .. }
        | FirewallCompositionRefusal::UnsupportedFinalityMode { .. }
        | FirewallCompositionRefusal::MissingCompensableCompanionForms { .. }
        | FirewallCompositionRefusal::MissingCompensableSagaWiring { .. }
        | FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { .. }
        | FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { .. } => {
            FirewallReceiptSlot::StagePlanParameters
        }
    }
}

const fn refusal_progress_rank(refusal: &FirewallCompositionRefusal) -> u8 {
    match refusal {
        FirewallCompositionRefusal::PlatformMismatch { .. }
        | FirewallCompositionRefusal::PrincipalFormMismatch { .. }
        | FirewallCompositionRefusal::IncompatibleOperationAndEffectMode { .. }
        | FirewallCompositionRefusal::OperationKindMismatch { .. }
        | FirewallCompositionRefusal::ConsentPolicyMismatch { .. }
        | FirewallCompositionRefusal::PrivilegeScopeMismatch { .. }
        | FirewallCompositionRefusal::TransportProtocolMismatch { .. }
        | FirewallCompositionRefusal::PortSelectionModeMismatch { .. }
        | FirewallCompositionRefusal::InterfaceScopeMismatch { .. }
        | FirewallCompositionRefusal::PortMappingPolicyMismatch { .. }
        | FirewallCompositionRefusal::DisallowedInterfaceReachability { .. }
        | FirewallCompositionRefusal::IncompatibleExecutionScope { .. } => 1_u8,
        FirewallCompositionRefusal::UnacceptedRuleForm { .. } => 2_u8,
        FirewallCompositionRefusal::CrossSlotRelationViolation { .. } => 3_u8,
        FirewallCompositionRefusal::UnacceptedPresenceForm { .. }
        | FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { .. }
        | FirewallCompositionRefusal::PresenceSingleUseFormMismatch { .. } => 4_u8,
        FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { .. }
        | FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { .. }
        | FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { .. }
        | FirewallCompositionRefusal::UnsupportedFinalityMode { .. }
        | FirewallCompositionRefusal::MissingCompensableCompanionForms { .. }
        | FirewallCompositionRefusal::MissingCompensableSagaWiring { .. }
        | FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { .. }
        | FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { .. } => 5_u8,
    }
}

pub(super) fn check_resume_acceptance(
    declaration: &FirewallMemberDeclaration,
    plan_params: FirewallStagePlanParams,
    execution_scope: ExecutionIdempotencyScopeKind,
) -> Option<FirewallReceiptSlot> {
    let mut best_refusal: Option<FirewallCompositionRefusal> = None;
    let identifier = declaration.identifier();
    for principal_form in PrincipalIdFormDescriptor::ALL {
        let rule_spec = plan_params.expected_rule_form(identifier, principal_form);
        for active_presence in FirewallActivePresenceForm::ALL {
            let presence_authorization = active_presence.into_slot_form();
            let check = admit_firewall_composition(
                &FirewallAcceptanceDeps,
                FirewallAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params,
                    check_mode: FirewallAcceptanceMode::ReceiptCheck,
                    required_reachability: None,
                },
                FirewallAcceptancePayload {
                    input_forms: FirewallInputForms {
                        rule_spec,
                        presence_authorization,
                    },
                    expected_principal_form: Some(principal_form),
                    presence_single_use_form: Some(active_presence.single_use_form_descriptor()),
                    execution_scope: Some(execution_scope),
                },
            );
            match check {
                Ok(_) => return None,
                Err(refusal) => {
                    let replace = match &best_refusal {
                        None => true,
                        Some(current) => {
                            refusal_progress_rank(&refusal) > refusal_progress_rank(current)
                        }
                    };
                    if replace {
                        best_refusal = Some(refusal);
                    }
                }
            }
        }
    }
    let slot = best_refusal.map_or(FirewallReceiptSlot::StagePlanParameters, |refusal| {
        map_composition_refusal_to_slot(&refusal)
    });
    Some(slot)
}
