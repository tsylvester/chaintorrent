//! Parameterized closed form descriptors, output inheritance rules, and validated rule-label, port-range, and interface-target value objects for [`super`].

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::{Ipv4PeerEndpoint, Ipv6PeerEndpoint};

use super::interface::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallFinalityMode, FirewallIdentifier,
    FirewallInheritedFormField, FirewallInputSlot, FirewallInterfaceScope, FirewallOutputSlot,
    FirewallPortMappingPolicy, FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor,
    FirewallPrivilegeScope, FirewallTransportProtocol,
};
use super::interface_types::FirewallDeclarationError;

/// Shared platform, transport, port-selection, interface, port-mapping, privilege, and principal form properties carried by every firewall rule form descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallRuleBaseForm {
    /// Target operating-system host firewall adapter member.
    pub platform: FirewallIdentifier,
    /// Listening-port transport protocol scope.
    pub protocol: FirewallTransportProtocol,
    /// Listening-port selection mode (`Random`, `ExplicitPort`, or `ExplicitRange`).
    pub port_selection_mode: FirewallPortSelectionMode,
    /// Host network interface binding category.
    pub interface_scope: FirewallInterfaceScope,
    /// Automatic port-mapping control posture.
    pub port_mapping: FirewallPortMappingPolicy,
    /// Privilege boundary governing host rule application.
    pub privilege_scope: FirewallPrivilegeScope,
    /// Closed form descriptor required on the authorizing principal identifier.
    pub principal_form: PrincipalIdFormDescriptor,
}

/// Parameterized closed rule input form descriptor computable strictly from stage plan parameters and declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallRuleFormDescriptor {
    /// Consented host firewall listening-port rule installation (`Disabled` consent excluded by construction).
    ApplyConsentedRule {
        base: FirewallRuleBaseForm,
        consent_policy: FirewallActiveConsentPolicy,
    },
    /// Read-only host firewall rule status inspection.
    QueryRuleState {
        base: FirewallRuleBaseForm,
        consent_policy: FirewallConsentPolicy,
    },
    /// Compensating removal of an owned host firewall listening-port rule.
    CompensateRule {
        base: FirewallRuleBaseForm,
        consent_policy: FirewallConsentPolicy,
    },
    /// Post-refusal-window finalization promoting a provisional rule to committed active state (`Disabled` consent excluded by construction).
    FinalizeProvisionalRule {
        base: FirewallRuleBaseForm,
        consent_policy: FirewallActiveConsentPolicy,
    },
}

/// Per-slot input form bundle pairing [`FirewallInputSlot::RuleSpec`] and [`FirewallInputSlot::PresenceAuthorization`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallInputForms {
    /// Closed rule-specification form carried in [`FirewallInputSlot::RuleSpec`].
    pub rule_spec: FirewallRuleFormDescriptor,
    /// Closed presence-authorization form carried in [`FirewallInputSlot::PresenceAuthorization`].
    pub presence_authorization: FirewallPresenceSlotFormDescriptor,
}

/// Closed stage execution effect posture partitioning read-only inspection from irreversible host firewall mutations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallStageEffectMode {
    /// Non-mutating host firewall rule inspection.
    ReadOnlyInspection,
    /// Irreversible host firewall mutation governed by `Compensable` or `Resumable` finality.
    IrreversibleMutation { finality_mode: FirewallFinalityMode },
}

/// Parameterized closed output form descriptor derived from [`FirewallRuleFormDescriptor`] and [`FirewallStageEffectMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallOutputFormDescriptor {
    /// Provisional `Compensable` host firewall rule installed ahead of finalization.
    ProvisionalRuleApplied {
        base: FirewallRuleBaseForm,
        consent_policy: FirewallActiveConsentPolicy,
    },
    /// Committed active host firewall rule following `Resumable` application or `Compensable` finalization.
    CommittedRuleActive {
        base: FirewallRuleBaseForm,
        consent_policy: FirewallActiveConsentPolicy,
    },
    /// Read-only observed status of a host firewall rule.
    ObservedRuleStatus {
        base: FirewallRuleBaseForm,
        consent_policy: FirewallConsentPolicy,
    },
    /// Host firewall rule removed by compensating cleanup.
    CompensatedRuleRemoved {
        base: FirewallRuleBaseForm,
        consent_policy: FirewallConsentPolicy,
    },
}

/// Two-arm return type for [`FirewallOutputFormDescriptor::derive_from_rule_form`].
pub type FirewallDerivedOutputFormReturn =
    Result<FirewallOutputFormDescriptor, FirewallDeclarationError>;

/// Declarative mapping binding one inherited property on [`FirewallOutputSlot`] to its owning [`FirewallInputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallOutputInheritanceRule {
    /// Output slot inheriting `inherited_field`.
    pub output_slot: FirewallOutputSlot,
    /// Inherited form property copied unchanged from `source_input_slot`.
    pub inherited_field: FirewallInheritedFormField,
    /// Input slot supplying `inherited_field`.
    pub source_input_slot: FirewallInputSlot,
}

/// Complete static table of all eight output-form inheritance rules from [`FirewallInputSlot::RuleSpec`] to [`FirewallOutputSlot::RuleOutcome`].
pub const FIREWALL_OUTPUT_INHERITANCE_RULES: [FirewallOutputInheritanceRule; 8] = [
    FirewallOutputInheritanceRule {
        output_slot: FirewallOutputSlot::RuleOutcome,
        inherited_field: FirewallInheritedFormField::Platform,
        source_input_slot: FirewallInputSlot::RuleSpec,
    },
    FirewallOutputInheritanceRule {
        output_slot: FirewallOutputSlot::RuleOutcome,
        inherited_field: FirewallInheritedFormField::Protocol,
        source_input_slot: FirewallInputSlot::RuleSpec,
    },
    FirewallOutputInheritanceRule {
        output_slot: FirewallOutputSlot::RuleOutcome,
        inherited_field: FirewallInheritedFormField::PortSelectionMode,
        source_input_slot: FirewallInputSlot::RuleSpec,
    },
    FirewallOutputInheritanceRule {
        output_slot: FirewallOutputSlot::RuleOutcome,
        inherited_field: FirewallInheritedFormField::InterfaceScope,
        source_input_slot: FirewallInputSlot::RuleSpec,
    },
    FirewallOutputInheritanceRule {
        output_slot: FirewallOutputSlot::RuleOutcome,
        inherited_field: FirewallInheritedFormField::PortMappingPolicy,
        source_input_slot: FirewallInputSlot::RuleSpec,
    },
    FirewallOutputInheritanceRule {
        output_slot: FirewallOutputSlot::RuleOutcome,
        inherited_field: FirewallInheritedFormField::ConsentPolicy,
        source_input_slot: FirewallInputSlot::RuleSpec,
    },
    FirewallOutputInheritanceRule {
        output_slot: FirewallOutputSlot::RuleOutcome,
        inherited_field: FirewallInheritedFormField::PrivilegeScope,
        source_input_slot: FirewallInputSlot::RuleSpec,
    },
    FirewallOutputInheritanceRule {
        output_slot: FirewallOutputSlot::RuleOutcome,
        inherited_field: FirewallInheritedFormField::PrincipalForm,
        source_input_slot: FirewallInputSlot::RuleSpec,
    },
];

/// Constructor input parameters for [`FirewallRuleLabel::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallRuleLabelConstructorParams {
    /// Candidate owned host firewall rule identifier (`[A-Za-z0-9][A-Za-z0-9._-]*`, `1..=128` bytes).
    pub label: String,
}

/// Validated non-empty OS-safe host firewall rule identifier bounded to `1..=128` ASCII identifier bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallRuleLabel {
    pub(super) label: String,
}

/// Two-arm return type for [`FirewallRuleLabel::try_new`].
pub type FirewallRuleLabelReturn = Result<FirewallRuleLabel, FirewallDeclarationError>;

/// Constructor input parameters for [`FirewallPortRange::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallPortRangeConstructorParams {
    /// Inclusive lower listening port (`1..=65_535`).
    pub start_port: u16,
    /// Inclusive upper listening port (`start_port..=65_535`).
    pub end_port: u16,
}

/// Validated inclusive host firewall listening-port range (`1 <= start_port <= end_port <= 65_535`).
///
/// # Examples
///
/// ```
/// // Covers: ST-06, BRANCH-PORT-RANGE-VALID, BRANCH-PORT-RANGE-SELECTION-MODE-ADMITTED
/// // Contract: FirewallPortRange::try_new admits valid inclusive bounds and validate_for_selection_mode admits explicit ranges within the 64-port span ceiling.
/// // Arrange: inclusive listening port range 6881..=6890.
/// // Act: construct FirewallPortRange and validate it under ExplicitRange with ceiling 64.
/// // Assert: port_count equals 10, contains_port(6885) holds, Display formats "6881..=6890", and validation returns Ok(range).
/// use firewall_port::declaration::{
///     FirewallDeclarationError, FirewallPortRange, FirewallPortRangeConstructorParams,
///     FirewallPortSelectionMode, MAX_EXPLICIT_FIREWALL_PORT_SPAN,
/// };
///
/// // Arrange
/// let params = FirewallPortRangeConstructorParams {
///     start_port: 6_881,
///     end_port: 6_890,
/// };
///
/// // Act
/// let range = FirewallPortRange::try_new(params)?;
/// let validated = range.validate_for_selection_mode(
///     FirewallPortSelectionMode::ExplicitRange,
///     MAX_EXPLICIT_FIREWALL_PORT_SPAN,
/// )?;
///
/// // Assert
/// assert_eq!(validated.port_count(), 10);
/// assert!(validated.contains_port(6_885));
/// assert_eq!(validated.to_string(), "6881..=6890");
/// # Ok::<(), FirewallDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallPortRange {
    pub(super) start_port: u16,
    pub(super) end_port: u16,
}

/// Two-arm return type for [`FirewallPortRange::try_new`] and [`FirewallPortRange::validate_for_selection_mode`].
pub type FirewallPortRangeReturn = Result<FirewallPortRange, FirewallDeclarationError>;

/// Closed host network interface binding target distinguishing scope-wide categories from validated specific sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallInterfaceTargetKind {
    AllInterfaces,
    LoopbackOnly,
    LocalNetworkOnly,
    GlobalUnicastOnly,
    SpecificIpv4(Ipv4PeerEndpoint),
    SpecificIpv6(Ipv6PeerEndpoint),
}

/// Constructor input parameters for [`FirewallInterfaceTarget::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallInterfaceTargetConstructorParams {
    /// Candidate host network interface binding target.
    pub target: FirewallInterfaceTargetKind,
}

/// Validated host network interface binding target refusing wildcard port `0_u16` and bogon IP socket endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallInterfaceTarget {
    pub(super) kind: FirewallInterfaceTargetKind,
}

/// Two-arm return type for [`FirewallInterfaceTarget::try_new`].
pub type FirewallInterfaceTargetReturn = Result<FirewallInterfaceTarget, FirewallDeclarationError>;
