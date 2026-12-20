//! Core closed unit domain, member, operation, network, and consent identifier tables, canonical spellings, and boundary admission for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use super::interface::{
    FirewallActiveConsentPolicy, FirewallActiveConsentPolicyAdmissionReturn, FirewallConsentPolicy,
    FirewallConsentPolicyAdmissionReturn, FirewallConsentPolicyNarrowing, FirewallDeclarationError,
    FirewallDomain, FirewallDomainAdmissionReturn, FirewallIdentifier,
    FirewallIdentifierAdmissionReturn, FirewallInterfaceScope,
    FirewallInterfaceScopeAdmissionReturn, FirewallOperationKind,
    FirewallOperationKindAdmissionReturn, FirewallPortMappingPolicy,
    FirewallPortMappingPolicyAdmissionReturn, FirewallPortSelectionMode,
    FirewallPortSelectionModeAdmissionReturn, FirewallTransportProtocol,
    FirewallTransportProtocolAdmissionReturn,
};
use super::interface_types::InternalAdmissionReturn;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FirewallDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(FirewallDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl FirewallDomain {
    /// Complete ordered array of all [`FirewallDomain`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 20] = [
        Self::Domain,
        Self::Identifier,
        Self::OperationKind,
        Self::TransportProtocol,
        Self::PortSelectionMode,
        Self::InterfaceScope,
        Self::PortMappingPolicy,
        Self::ConsentPolicy,
        Self::ActiveConsentPolicy,
        Self::PrivilegeScope,
        Self::FinalityMode,
        Self::CrashRepetitionBehavior,
        Self::RefusalPosture,
        Self::InputSlot,
        Self::OutputSlot,
        Self::PresenceSlotForm,
        Self::ActivePresenceForm,
        Self::CrossSlotRelation,
        Self::InheritedFormField,
        Self::RuleAppliedStatus,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Identifier => "identifier",
            Self::OperationKind => "operation_kind",
            Self::TransportProtocol => "transport_protocol",
            Self::PortSelectionMode => "port_selection_mode",
            Self::InterfaceScope => "interface_scope",
            Self::PortMappingPolicy => "port_mapping_policy",
            Self::ConsentPolicy => "consent_policy",
            Self::ActiveConsentPolicy => "active_consent_policy",
            Self::PrivilegeScope => "privilege_scope",
            Self::FinalityMode => "finality_mode",
            Self::CrashRepetitionBehavior => "crash_repetition_behavior",
            Self::RefusalPosture => "refusal_posture",
            Self::InputSlot => "input_slot",
            Self::OutputSlot => "output_slot",
            Self::PresenceSlotForm => "presence_slot_form",
            Self::ActivePresenceForm => "active_presence_form",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::InheritedFormField => "inherited_form_field",
            Self::RuleAppliedStatus => "rule_applied_status",
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`FirewallDomain`].
    pub fn try_from_name(name: &str) -> FirewallDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::Domain, name)
    }
}

impl TryFrom<&str> for FirewallDomain {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallDomainAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallIdentifier {
    /// Complete ordered array of all [`FirewallIdentifier`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Windows, Self::Macos, Self::Linux];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
        }
    }

    /// Admits a canonical host firewall member spelling into [`FirewallIdentifier`].
    pub fn try_from_name(name: &str) -> FirewallIdentifierAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::Identifier, name)
    }
}

impl TryFrom<&str> for FirewallIdentifier {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallIdentifierAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallOperationKind {
    /// Complete ordered array of all [`FirewallOperationKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::ApplyRule,
        Self::QueryRule,
        Self::CompensateRule,
        Self::FinalizeRule,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ApplyRule => "apply_rule",
            Self::QueryRule => "query_rule",
            Self::CompensateRule => "compensate_rule",
            Self::FinalizeRule => "finalize_rule",
        }
    }

    /// Admits a canonical operation-kind spelling into [`FirewallOperationKind`].
    pub fn try_from_name(name: &str) -> FirewallOperationKindAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::OperationKind, name)
    }

    /// Reports whether `self` performs an irreversible OS host-firewall side effect (`false` on `QueryRule` alone).
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::ApplyRule | Self::CompensateRule | Self::FinalizeRule => true,
            Self::QueryRule => false,
        }
    }

    /// Reports whether `self` admits `scope` under lifecycle isolation rules.
    #[must_use]
    pub const fn admits_execution_scope(self, scope: ExecutionIdempotencyScopeKind) -> bool {
        match (self, scope) {
            (
                Self::ApplyRule | Self::QueryRule,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ) => true,
            (
                Self::ApplyRule | Self::QueryRule,
                ExecutionIdempotencyScopeKind::SagaCompensation
                | ExecutionIdempotencyScopeKind::SagaFinalizer,
            ) => false,
            (
                Self::CompensateRule,
                ExecutionIdempotencyScopeKind::SagaCompensation
                | ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ) => true,
            (Self::CompensateRule, ExecutionIdempotencyScopeKind::SagaFinalizer) => false,
            (Self::FinalizeRule, ExecutionIdempotencyScopeKind::SagaFinalizer) => true,
            (
                Self::FinalizeRule,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall
                | ExecutionIdempotencyScopeKind::SagaCompensation,
            ) => false,
        }
    }
}

impl TryFrom<&str> for FirewallOperationKind {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallOperationKindAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallTransportProtocol {
    /// Complete ordered array of all [`FirewallTransportProtocol`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Tcp, Self::Udp, Self::TcpAndUdp];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::TcpAndUdp => "tcp_and_udp",
        }
    }

    /// Admits a canonical transport-protocol spelling into [`FirewallTransportProtocol`].
    pub fn try_from_name(name: &str) -> FirewallTransportProtocolAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::TransportProtocol,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallTransportProtocol {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallTransportProtocolAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallPortSelectionMode {
    /// Complete ordered array of all [`FirewallPortSelectionMode`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Random, Self::ExplicitPort, Self::ExplicitRange];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Random => "random",
            Self::ExplicitPort => "explicit_port",
            Self::ExplicitRange => "explicit_range",
        }
    }

    /// Admits a canonical port-selection-mode spelling into [`FirewallPortSelectionMode`].
    pub fn try_from_name(name: &str) -> FirewallPortSelectionModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::PortSelectionMode,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallPortSelectionMode {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallPortSelectionModeAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallInterfaceScope {
    /// Complete ordered array of all [`FirewallInterfaceScope`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::All,
        Self::Loopback,
        Self::LocalNetwork,
        Self::GlobalUnicast,
        Self::SpecificEndpoint,
    ];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Loopback => "loopback",
            Self::LocalNetwork => "local_network",
            Self::GlobalUnicast => "global_unicast",
            Self::SpecificEndpoint => "specific_endpoint",
        }
    }

    /// Admits a canonical interface-scope spelling into [`FirewallInterfaceScope`].
    pub fn try_from_name(name: &str) -> FirewallInterfaceScopeAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::InterfaceScope, name)
    }
}

impl TryFrom<&str> for FirewallInterfaceScope {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallInterfaceScopeAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallPortMappingPolicy {
    /// Complete ordered array of all [`FirewallPortMappingPolicy`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::On, Self::Off];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// Admits a canonical port-mapping-policy spelling into [`FirewallPortMappingPolicy`].
    pub fn try_from_name(name: &str) -> FirewallPortMappingPolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::PortMappingPolicy,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallPortMappingPolicy {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallPortMappingPolicyAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallConsentPolicy {
    /// Complete ordered array of all [`FirewallConsentPolicy`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Prompt, Self::PreConsented, Self::Disabled];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::PreConsented => "pre_consented",
            Self::Disabled => "disabled",
        }
    }

    /// Admits a canonical consent-policy spelling into [`FirewallConsentPolicy`].
    pub fn try_from_name(name: &str) -> FirewallConsentPolicyAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, FirewallDomain::ConsentPolicy, name)
    }

    /// Narrows `self` into active consented posture vs disabled posture without runtime re-validation.
    #[must_use]
    pub const fn into_narrowing(self) -> FirewallConsentPolicyNarrowing {
        match self {
            Self::Prompt => {
                FirewallConsentPolicyNarrowing::Active(FirewallActiveConsentPolicy::Prompt)
            }
            Self::PreConsented => {
                FirewallConsentPolicyNarrowing::Active(FirewallActiveConsentPolicy::PreConsented)
            }
            Self::Disabled => FirewallConsentPolicyNarrowing::Disabled,
        }
    }
}

impl TryFrom<&str> for FirewallConsentPolicy {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallConsentPolicyAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl FirewallActiveConsentPolicy {
    /// Complete ordered array of all [`FirewallActiveConsentPolicy`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Prompt, Self::PreConsented];

    /// Canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::PreConsented => "pre_consented",
        }
    }

    /// Admits a canonical active-consent-policy spelling into [`FirewallActiveConsentPolicy`].
    pub fn try_from_name(name: &str) -> FirewallActiveConsentPolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallDomain::ActiveConsentPolicy,
            name,
        )
    }

    /// Infallibly widens `self` back to [`FirewallConsentPolicy`].
    #[must_use]
    pub const fn into_consent_policy(self) -> FirewallConsentPolicy {
        match self {
            Self::Prompt => FirewallConsentPolicy::Prompt,
            Self::PreConsented => FirewallConsentPolicy::PreConsented,
        }
    }
}

impl TryFrom<&str> for FirewallActiveConsentPolicy {
    type Error = FirewallDeclarationError;

    fn try_from(name: &str) -> FirewallActiveConsentPolicyAdmissionReturn {
        Self::try_from_name(name)
    }
}
