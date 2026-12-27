//! Private macOS Application Firewall (`socketfilterfw`) and `pf` (`pfctl` anchor) backend driver, bounded `pf` tag derivation, and composition-refusal mapping for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use firewall_port::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, FirewallCompositionRefusal, admit_firewall_composition,
};
#[cfg(any(test, feature = "test-support"))]
use firewall_port::declaration::FirewallPortMappingPolicy;
use firewall_port::declaration::{
    FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallFinalityMode,
    FirewallInputForms, FirewallInterfaceTarget, FirewallMemberDeclaration, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPortRange, FirewallPrivilegeScope,
    FirewallRuleAppliedStatus, FirewallRuleLabel, FirewallRuleSpec, FirewallStagePlanParams,
};
use firewall_port::error::FirewallReceiptSlot;
use firewall_port::port::{FirewallConsentTraceDisposition, FirewallPortMappingStatus};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::error::{
    MacosFirewallBackendSurface, MacosFirewallLocalCause, MacosFirewallPostCustodyCause,
};
use crate::settings::{MACOS_PF_ANCHOR_MAX_BYTES, MacosFirewallBackendMode};

use super::interface::{MacosFirewallAdapter, MacosFirewallAdapterHealthState};

pub(super) const fn select_backend_surface(
    backend_mode: MacosFirewallBackendMode,
    privilege_scope: FirewallPrivilegeScope,
) -> MacosFirewallBackendSurface {
    match (backend_mode, privilege_scope) {
        (MacosFirewallBackendMode::ApplicationFirewallOnly, _) => {
            MacosFirewallBackendSurface::ApplicationFirewall
        }
        (MacosFirewallBackendMode::PfAnchorOnly, _) => {
            MacosFirewallBackendSurface::PacketFilterAnchor
        }
        (
            MacosFirewallBackendMode::PfAnchorWithAppFallback,
            FirewallPrivilegeScope::ElevatedSystemRule,
        ) => MacosFirewallBackendSurface::PacketFilterAnchor,
        (
            MacosFirewallBackendMode::PfAnchorWithAppFallback,
            FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
        ) => MacosFirewallBackendSurface::ApplicationFirewall,
    }
}

/// Derives a deterministic bounded macOS `pf` anchor tag (`<= MACOS_PF_ANCHOR_MAX_BYTES`, `63` bytes) from `prefix` and `rule_label`.
pub(super) fn derive_bounded_pf_tag(prefix: &str, rule_label: &FirewallRuleLabel) -> String {
    let label = rule_label.as_str();
    let combined_len = prefix.len().saturating_add(1).saturating_add(label.len());
    if combined_len <= MACOS_PF_ANCHOR_MAX_BYTES {
        return format!("{prefix}.{label}");
    }
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in prefix
        .as_bytes()
        .iter()
        .chain(b".".iter())
        .chain(label.as_bytes())
    {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3_u64);
    }
    let suffix = format!(".{hash:016x}");
    let max_prefix_slice = MACOS_PF_ANCHOR_MAX_BYTES.saturating_sub(suffix.len());
    let truncated_prefix: String = prefix.chars().take(max_prefix_slice).collect();
    format!("{truncated_prefix}{suffix}")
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

#[cfg(any(test, feature = "test-support"))]
pub(super) const fn compute_port_mapping_status(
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

pub(super) const fn bound_reached_setting(
    refusal: &FirewallCompositionRefusal,
) -> Option<&'static str> {
    match refusal {
        FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { .. }
        | FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { .. } => {
            Some("admitted_port_range_start")
        }
        FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { .. } => {
            Some("max_explicit_port_span")
        }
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
        | FirewallCompositionRefusal::IncompatibleExecutionScope { .. }
        | FirewallCompositionRefusal::UnacceptedRuleForm { .. }
        | FirewallCompositionRefusal::CrossSlotRelationViolation { .. }
        | FirewallCompositionRefusal::UnacceptedPresenceForm { .. }
        | FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { .. }
        | FirewallCompositionRefusal::PresenceSingleUseFormMismatch { .. }
        | FirewallCompositionRefusal::UnsupportedFinalityMode { .. }
        | FirewallCompositionRefusal::MissingCompensableCompanionForms { .. }
        | FirewallCompositionRefusal::MissingCompensableSagaWiring { .. }
        | FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { .. }
        | FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { .. } => None,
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
) -> Option<(FirewallReceiptSlot, Option<&'static str>)> {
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
    let slot = best_refusal.as_ref().map_or(
        FirewallReceiptSlot::StagePlanParameters,
        map_composition_refusal_to_slot,
    );
    let setting = best_refusal.as_ref().and_then(bound_reached_setting);
    Some((slot, setting))
}

pub(super) struct BackendQueryObservation {
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
    pub(super) next_health: MacosFirewallAdapterHealthState,
}

pub(super) struct BackendMutationSuccess {
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
    pub(super) next_health: MacosFirewallAdapterHealthState,
}

pub(super) enum BackendMutationError {
    PreEffect {
        cause: MacosFirewallLocalCause,
        observed_status: FirewallRuleAppliedStatus,
        is_value_refusal: bool,
    },
    AmbiguousInFlight {
        cause: MacosFirewallPostCustodyCause,
    },
    #[cfg(any(test, feature = "test-support"))]
    SettledPostEffectRollback {
        cause: MacosFirewallPostCustodyCause,
    },
}

pub(super) async fn run_backend_query(
    adapter: &MacosFirewallAdapter,
    rule_spec: &FirewallRuleSpec,
) -> Result<BackendQueryObservation, MacosFirewallLocalCause> {
    let surface = select_backend_surface(
        adapter.settings.backend_mode(),
        rule_spec.rule_form().base().privilege_scope,
    );
    let deadline_ms = adapter.settings.call_deadline_millis();

    #[cfg(any(test, feature = "test-support"))]
    if let Some(res) =
        super::backend_harness::try_run_harness_query(adapter, rule_spec, surface, deadline_ms)
            .await
    {
        return res;
    }

    let _ = deadline_ms;
    let _ = derive_bounded_pf_tag(
        adapter.settings.rule_label_prefix().as_str(),
        rule_spec.rule_label(),
    );
    Err(MacosFirewallLocalCause::AnchorUnavailable {
        operation: FirewallOperationKind::QueryRule,
        surface,
        os_status_code: None,
    })
}

pub(super) async fn run_backend_mutation(
    adapter: &MacosFirewallAdapter,
    plan_params: FirewallStagePlanParams,
    finality_mode: FirewallFinalityMode,
    rule_spec: &FirewallRuleSpec,
    active_fencing_token: FencingToken,
) -> Result<BackendMutationSuccess, BackendMutationError> {
    let operation = plan_params.operation_kind();
    let surface = select_backend_surface(
        adapter.settings.backend_mode(),
        plan_params.privilege_scope(),
    );
    let pf_tag = derive_bounded_pf_tag(
        adapter.settings.rule_label_prefix().as_str(),
        rule_spec.rule_label(),
    );

    #[cfg(any(test, feature = "test-support"))]
    if let Some(res) = super::backend_harness::try_run_harness_mutation(
        adapter,
        plan_params,
        finality_mode,
        rule_spec,
        active_fencing_token,
        surface,
        pf_tag.clone(),
    )
    .await
    {
        return res;
    }

    let _ = (finality_mode, active_fencing_token, pf_tag);
    Err(BackendMutationError::PreEffect {
        cause: MacosFirewallLocalCause::AnchorUnavailable {
            operation,
            surface,
            os_status_code: None,
        },
        observed_status: FirewallRuleAppliedStatus::Absent,
        is_value_refusal: false,
    })
}
