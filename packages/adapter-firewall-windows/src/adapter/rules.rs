//! Pure Windows Defender Firewall rule-label, port-mapping, consent-trace, port-resolution, conflict, and acceptance-slot helpers for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use firewall_port::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, FirewallCompositionRefusal, admit_firewall_composition,
};
use firewall_port::declaration::{
    FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallFinalityMode,
    FirewallInputForms, FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams,
    FirewallInterfaceTargetKind, FirewallMemberDeclaration, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPortMappingPolicy, FirewallPortRange,
    FirewallPortRangeConstructorParams, FirewallPortSelectionMode, FirewallRuleAppliedStatus,
    FirewallRuleLabel, FirewallRuleSpec, FirewallStagePlanParams,
};
use firewall_port::error::FirewallReceiptSlot;
use firewall_port::port::{FirewallConsentTraceDisposition, FirewallPortMappingStatus};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::{Ipv4PeerEndpoint, Ipv6PeerEndpoint};

use crate::error::{
    WindowsFirewallFailureKind, WindowsFirewallLocalDetail,
    WindowsFirewallLocalDetailConstructorParams,
};

use super::backend::StoredWindowsRule;
use super::interface::{
    MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES, WINDOWS_FIREWALL_RULE_NAME_SEPARATOR,
};

pub(super) fn validate_windows_os_rule_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(super) fn compose_windows_rule_label(
    prefix: &FirewallRuleLabel,
    suffix: &FirewallRuleLabel,
    operation: FirewallOperationKind,
) -> Result<String, WindowsFirewallLocalDetail> {
    let prefix_str = prefix.as_str();
    let suffix_str = suffix.as_str();
    let mut composed = String::with_capacity(
        prefix_str
            .len()
            .saturating_add(WINDOWS_FIREWALL_RULE_NAME_SEPARATOR.len())
            .saturating_add(suffix_str.len()),
    );
    composed.push_str(prefix_str);
    composed.push_str(WINDOWS_FIREWALL_RULE_NAME_SEPARATOR);
    composed.push_str(suffix_str);
    if !validate_windows_os_rule_name(&composed) {
        return Err(build_local_detail(
            WindowsFirewallFailureKind::RuleEnvelopeViolation,
            operation,
            Some(suffix.clone()),
        ));
    }
    Ok(composed)
}

pub(super) fn build_local_detail(
    failure_kind: WindowsFirewallFailureKind,
    operation: FirewallOperationKind,
    rule_label: Option<FirewallRuleLabel>,
) -> WindowsFirewallLocalDetail {
    match WindowsFirewallLocalDetail::try_new(WindowsFirewallLocalDetailConstructorParams {
        failure_kind,
        operation,
        com_operation: None,
        hresult: None,
        rule_label,
    }) {
        Ok(detail) => detail,
        Err(_) => unreachable!("non-ComApiFault WindowsFirewallLocalDetail is always valid"),
    }
}

pub(super) const fn compute_windows_port_mapping_status(
    policy: FirewallPortMappingPolicy,
    applied_status: FirewallRuleAppliedStatus,
    gateway_unavailable: bool,
    stored_status: Option<FirewallPortMappingStatus>,
) -> FirewallPortMappingStatus {
    match policy {
        FirewallPortMappingPolicy::Off => FirewallPortMappingStatus::NotRequested,
        FirewallPortMappingPolicy::On => match applied_status {
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved => {
                FirewallPortMappingStatus::Unmapped
            }
            FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive => {
                if gateway_unavailable {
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

pub(super) const fn compute_windows_consent_trace(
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

pub(super) const fn target_status_for(
    operation: FirewallOperationKind,
    finality_mode: FirewallFinalityMode,
) -> FirewallRuleAppliedStatus {
    match (operation, finality_mode) {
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
    }
}

pub(super) fn resolve_windows_port_and_target(
    rule_spec: &FirewallRuleSpec,
    existing_rules: &BTreeMap<FirewallRuleLabel, StoredWindowsRule>,
    operation: FirewallOperationKind,
) -> Result<(FirewallPortRange, FirewallInterfaceTarget), WindowsFirewallLocalDetail> {
    match rule_spec.rule_form().base().port_selection_mode {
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
                        let _ = occupied_ports.insert(p);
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
            let port = chosen_port.unwrap_or_else(|| {
                rule_spec
                    .interface_target()
                    .specific_port()
                    .filter(|&spec_port| requested.contains_port(spec_port))
                    .unwrap_or_else(|| requested.start_port())
            });
            let effective_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: port,
                end_port: port,
            })
            .map_err(|_| {
                build_local_detail(
                    WindowsFirewallFailureKind::RuleEnvelopeViolation,
                    operation,
                    Some(rule_spec.rule_label().clone()),
                )
            })?;
            let effective_target = match rule_spec.interface_target().kind() {
                FirewallInterfaceTargetKind::SpecificIpv4(ep) => {
                    FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
                        target: FirewallInterfaceTargetKind::SpecificIpv4(Ipv4PeerEndpoint {
                            octets: ep.octets,
                            port,
                        }),
                    })
                    .map_err(|_| {
                        build_local_detail(
                            WindowsFirewallFailureKind::RuleEnvelopeViolation,
                            operation,
                            Some(rule_spec.rule_label().clone()),
                        )
                    })?
                }
                FirewallInterfaceTargetKind::SpecificIpv6(ep) => {
                    FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
                        target: FirewallInterfaceTargetKind::SpecificIpv6(Ipv6PeerEndpoint {
                            octets: ep.octets,
                            port,
                        }),
                    })
                    .map_err(|_| {
                        build_local_detail(
                            WindowsFirewallFailureKind::RuleEnvelopeViolation,
                            operation,
                            Some(rule_spec.rule_label().clone()),
                        )
                    })?
                }
                FirewallInterfaceTargetKind::AllInterfaces
                | FirewallInterfaceTargetKind::LoopbackOnly
                | FirewallInterfaceTargetKind::LocalNetworkOnly
                | FirewallInterfaceTargetKind::GlobalUnicastOnly => rule_spec.interface_target(),
            };
            Ok((effective_range, effective_target))
        }
    }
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
