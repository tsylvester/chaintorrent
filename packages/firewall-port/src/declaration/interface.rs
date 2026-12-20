//! Public constants, closed unit domain/member/policy/finality/slot identifiers, narrowing sums, and boundary admission return aliases for [`super`].

pub use super::interface_forms::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallDerivedOutputFormReturn, FirewallInputForms,
    FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind,
    FirewallInterfaceTargetReturn, FirewallOutputFormDescriptor, FirewallOutputInheritanceRule,
    FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortRangeReturn,
    FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams, FirewallRuleLabelReturn, FirewallStageEffectMode,
};
pub use super::interface_types::{
    FirewallDeclarationError, FirewallInputFingerprintParams, FirewallInputFingerprintReturn,
    FirewallKeyedDigestReturn, FirewallMemberDeclaration,
    FirewallMemberDeclarationConstructorParams, FirewallMemberDeclarationReturn,
    FirewallPresenceCommitReturn, FirewallPresenceInspectReturn, FirewallPresenceNonce,
    FirewallPresenceNonceCommitError, FirewallPresenceNonceConstructorParams,
    FirewallPresenceNonceReturn, FirewallRuleDigestParams, FirewallRuleSpec,
    FirewallRuleSpecConstructorParams, FirewallRuleSpecReturn, FirewallStagePlanParams,
    FirewallStagePlanParamsConstructorParams, FirewallStagePlanParamsReturn,
};

/// Minimum addressable listening port admitted for host firewall rules (`1_u16`, refusing wildcard `0_u16`).
pub const MIN_FIREWALL_PORT: u16 = 1_u16;

/// Maximum addressable listening port admitted for host firewall rules (`65_535_u16`).
pub const MAX_FIREWALL_PORT: u16 = u16::MAX;

/// Minimum unprivileged daemon listening port separating privileged system ports `1..=1_023` (`1_024_u16`).
pub const MIN_UNPRIVILEGED_FIREWALL_PORT: u16 = 1_024_u16;

/// Maximum contiguous port span permitted on one explicit multi-port host firewall rule (`64_u16`).
pub const MAX_EXPLICIT_FIREWALL_PORT_SPAN: u16 = 64_u16;

/// Minimum byte length of a validated [`FirewallRuleLabel`] (`1`).
pub const MIN_FIREWALL_RULE_LABEL_BYTES: usize = 1;

/// Maximum byte length of a validated [`FirewallRuleLabel`] (`128`).
pub const MAX_FIREWALL_RULE_LABEL_BYTES: usize = 128;

/// Standard `256`-bit interactive local presence-confirmation nonce byte width (`32`).
pub const FIREWALL_PRESENCE_NONCE_BYTES: usize = 32;

/// Wide `512`-bit post-quantum and `KMAC256`-aligned interactive presence-confirmation nonce byte width (`64`).
pub const FIREWALL_PRESENCE_NONCE_WIDE_BYTES: usize = 64;

/// `NIST SP 800-185` `KMAC256` customization string isolating single-use presence-nonce digests (`38` bytes).
pub const FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.firewall-port.presence.v1";

/// `NIST SP 800-185` `KMAC256` customization string isolating [`FirewallRuleSpec`] transcripts (`34` bytes).
pub const FIREWALL_RULE_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.firewall-port.rule.v1";

/// Default `NIST SP 800-185` `KMAC256` customization string for [`FirewallRuleSpec::input_fingerprint`] (`35` bytes).
pub const FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.firewall-port.input.v1";

/// Maximum caller context byte length accepted by [`FirewallRuleSpec::keyed_digest`] (`32_768`).
pub const MAX_FIREWALL_DIGEST_CONTEXT_BYTES: usize = 32_768;

/// Closed identifier naming every unit identifier domain in [`super`] for typed unknown-name refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallDomain {
    Domain,
    Identifier,
    OperationKind,
    TransportProtocol,
    PortSelectionMode,
    InterfaceScope,
    PortMappingPolicy,
    ConsentPolicy,
    ActiveConsentPolicy,
    PrivilegeScope,
    FinalityMode,
    CrashRepetitionBehavior,
    RefusalPosture,
    InputSlot,
    OutputSlot,
    PresenceSlotForm,
    ActivePresenceForm,
    CrossSlotRelation,
    InheritedFormField,
    RuleAppliedStatus,
}

/// Two-arm boundary admission return type for [`FirewallDomain`].
pub type FirewallDomainAdmissionReturn = Result<FirewallDomain, FirewallDeclarationError>;

/// Closed operating-system host firewall adapter member identifier (`SI-19`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: FirewallIdentifier round-trips canonical spellings via try_from_name and refuses unrecognized member names with FirewallDomain::Identifier.
/// // Arrange: FirewallIdentifier::Linux and unknown name "freebsd".
/// // Act: read name(), admit "linux", and attempt admission of "freebsd".
/// // Assert: "linux" admits Linux and "freebsd" fails with UnknownIdentifierName for FirewallDomain::Identifier.
/// use firewall_port::declaration::{
///     FirewallDeclarationError, FirewallDomain, FirewallIdentifier,
/// };
///
/// // Arrange
/// let linux = FirewallIdentifier::Linux;
///
/// // Act
/// let spelling = linux.name();
/// let admitted = FirewallIdentifier::try_from_name(spelling)?;
/// let rejected = FirewallIdentifier::try_from_name("freebsd");
///
/// // Assert
/// assert_eq!(spelling, "linux");
/// assert_eq!(admitted, FirewallIdentifier::Linux);
/// assert_eq!(
///     rejected,
///     Err(FirewallDeclarationError::UnknownIdentifierName {
///         domain: FirewallDomain::Identifier,
///         unrecognized_name: "freebsd".to_owned(),
///     })
/// );
/// # Ok::<(), FirewallDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallIdentifier {
    Windows,
    Macos,
    Linux,
}

/// Two-arm boundary admission return type for [`FirewallIdentifier`].
pub type FirewallIdentifierAdmissionReturn = Result<FirewallIdentifier, FirewallDeclarationError>;

/// Closed host firewall rule operation kind distinguishing rule installation, inspection, compensation, and finalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallOperationKind {
    ApplyRule,
    QueryRule,
    CompensateRule,
    FinalizeRule,
}

/// Two-arm boundary admission return type for [`FirewallOperationKind`].
pub type FirewallOperationKindAdmissionReturn =
    Result<FirewallOperationKind, FirewallDeclarationError>;

/// Closed transport protocol classification for listening-port host firewall rules (`ST-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallTransportProtocol {
    Tcp,
    Udp,
    TcpAndUdp,
}

/// Two-arm boundary admission return type for [`FirewallTransportProtocol`].
pub type FirewallTransportProtocolAdmissionReturn =
    Result<FirewallTransportProtocol, FirewallDeclarationError>;

/// Closed listening-port selection posture (`"random"` default under `ST-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPortSelectionMode {
    Random,
    ExplicitPort,
    ExplicitRange,
}

/// Two-arm boundary admission return type for [`FirewallPortSelectionMode`].
pub type FirewallPortSelectionModeAdmissionReturn =
    Result<FirewallPortSelectionMode, FirewallDeclarationError>;

/// Closed host network interface binding scope (`"all"` default under `ST-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallInterfaceScope {
    All,
    Loopback,
    LocalNetwork,
    GlobalUnicast,
    SpecificEndpoint,
}

/// Two-arm boundary admission return type for [`FirewallInterfaceScope`].
pub type FirewallInterfaceScopeAdmissionReturn =
    Result<FirewallInterfaceScope, FirewallDeclarationError>;

/// Closed automatic port-mapping posture (`"on"` default under `ST-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPortMappingPolicy {
    On,
    Off,
}

/// Two-arm boundary admission return type for [`FirewallPortMappingPolicy`].
pub type FirewallPortMappingPolicyAdmissionReturn =
    Result<FirewallPortMappingPolicy, FirewallDeclarationError>;

/// Closed operator consent policy governing host firewall rule operations (`"prompt"` default under `SI-19`/`ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-CONSENT-NARROW-ACTIVE, BRANCH-CONSENT-NARROW-DISABLED, BRANCH-ACTIVE-CONSENT-WIDEN
/// // Contract: FirewallConsentPolicy::into_narrowing separates Prompt from Disabled and FirewallActiveConsentPolicy::into_consent_policy widens losslessly.
/// // Arrange: FirewallConsentPolicy::Prompt and FirewallConsentPolicy::Disabled.
/// // Act: narrow both policies and widen the active Prompt policy back.
/// // Assert: Prompt narrows to Active(Prompt) and widens to Prompt, while Disabled narrows to Disabled.
/// use firewall_port::declaration::{
///     FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallConsentPolicyNarrowing,
/// };
///
/// // Arrange
/// let prompt = FirewallConsentPolicy::Prompt;
/// let disabled = FirewallConsentPolicy::Disabled;
///
/// // Act
/// let active = prompt.into_narrowing();
/// let inactive = disabled.into_narrowing();
/// let widened = FirewallActiveConsentPolicy::Prompt.into_consent_policy();
///
/// // Assert
/// assert_eq!(
///     active,
///     FirewallConsentPolicyNarrowing::Active(FirewallActiveConsentPolicy::Prompt)
/// );
/// assert_eq!(inactive, FirewallConsentPolicyNarrowing::Disabled);
/// assert_eq!(widened, FirewallConsentPolicy::Prompt);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallConsentPolicy {
    Prompt,
    PreConsented,
    Disabled,
}

/// Two-arm boundary admission return type for [`FirewallConsentPolicy`].
pub type FirewallConsentPolicyAdmissionReturn =
    Result<FirewallConsentPolicy, FirewallDeclarationError>;

/// Narrowed active consent policy excluding [`FirewallConsentPolicy::Disabled`] on rule-applying and rule-finalizing forms (`SI-19`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallActiveConsentPolicy {
    Prompt,
    PreConsented,
}

/// Two-arm boundary admission return type for [`FirewallActiveConsentPolicy`].
pub type FirewallActiveConsentPolicyAdmissionReturn =
    Result<FirewallActiveConsentPolicy, FirewallDeclarationError>;

/// Closed narrowing sum partitioning [`FirewallConsentPolicy`] into active consented posture vs disabled posture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallConsentPolicyNarrowing {
    Active(FirewallActiveConsentPolicy),
    Disabled,
}

/// Closed privilege-boundary posture distinguishing application prompts from consented administrative packet-filter rules (`SI-19`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPrivilegeScope {
    UnprivilegedApplicationPrompt,
    ElevatedSystemRule,
}

/// Two-arm boundary admission return type for [`FirewallPrivilegeScope`].
pub type FirewallPrivilegeScopeAdmissionReturn =
    Result<FirewallPrivilegeScope, FirewallDeclarationError>;

/// Closed irreversibility finality mode for host firewall mutations, excluding `terminal` by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallFinalityMode {
    Compensable,
    Resumable,
}

/// Two-arm boundary admission return type for [`FirewallFinalityMode`].
pub type FirewallFinalityModeAdmissionReturn =
    Result<FirewallFinalityMode, FirewallDeclarationError>;

/// Closed crash-repetition recovery posture declared by a host firewall adapter member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallCrashRepetitionBehavior {
    LeaseFencedIdempotent,
    ReadOnlySafeReplay,
}

/// Two-arm boundary admission return type for [`FirewallCrashRepetitionBehavior`].
pub type FirewallCrashRepetitionBehaviorAdmissionReturn =
    Result<FirewallCrashRepetitionBehavior, FirewallDeclarationError>;

/// Closed post-admission refusal posture eliminating contradictory `!can_raise && can_follow` states by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallRefusalPosture {
    NoPostAdmissionRefusal,
    PreEffectRefusalOnly,
    RefusalMayFollowProvisionalEffect,
}

/// Two-arm boundary admission return type for [`FirewallRefusalPosture`].
pub type FirewallRefusalPostureAdmissionReturn =
    Result<FirewallRefusalPosture, FirewallDeclarationError>;

/// Closed input slot identifier for `firewall-port` family calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallInputSlot {
    RuleSpec,
    PresenceAuthorization,
}

/// Two-arm boundary admission return type for [`FirewallInputSlot`].
pub type FirewallInputSlotAdmissionReturn = Result<FirewallInputSlot, FirewallDeclarationError>;

/// Closed output slot identifier for `firewall-port` family calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallOutputSlot {
    RuleOutcome,
}

/// Two-arm boundary admission return type for [`FirewallOutputSlot`].
pub type FirewallOutputSlotAdmissionReturn = Result<FirewallOutputSlot, FirewallDeclarationError>;

/// Closed presence-authorization input slot form descriptor governing read-only queries vs single-use presence nonces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPresenceSlotFormDescriptor {
    AbsentForReadOnlyQuery,
    SingleUsePresenceNonce32,
    SingleUsePresenceNonce64,
}

/// Two-arm boundary admission return type for [`FirewallPresenceSlotFormDescriptor`].
pub type FirewallPresenceSlotFormDescriptorAdmissionReturn =
    Result<FirewallPresenceSlotFormDescriptor, FirewallDeclarationError>;

/// Narrowed active single-use presence-confirmation nonce form excluding [`FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallActivePresenceForm {
    SingleUsePresenceNonce32,
    SingleUsePresenceNonce64,
}

/// Two-arm boundary admission return type for [`FirewallActivePresenceForm`].
pub type FirewallActivePresenceFormAdmissionReturn =
    Result<FirewallActivePresenceForm, FirewallDeclarationError>;

/// Closed narrowing sum partitioning [`FirewallPresenceSlotFormDescriptor`] into read-only absence vs active single-use nonce forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPresenceSlotFormNarrowing {
    Absent,
    Active(FirewallActivePresenceForm),
}

/// Closed cross-slot invariant relating [`FirewallInputSlot::RuleSpec`] and [`FirewallInputSlot::PresenceAuthorization`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallCrossSlotRelation {
    MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
}

/// Two-arm boundary admission return type for [`FirewallCrossSlotRelation`].
pub type FirewallCrossSlotRelationAdmissionReturn =
    Result<FirewallCrossSlotRelation, FirewallDeclarationError>;

/// Closed identifier naming every field inherited by [`FirewallOutputSlot::RuleOutcome`] from [`FirewallInputSlot::RuleSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallInheritedFormField {
    Platform,
    Protocol,
    PortSelectionMode,
    InterfaceScope,
    PortMappingPolicy,
    ConsentPolicy,
    PrivilegeScope,
    PrincipalForm,
}

/// Two-arm boundary admission return type for [`FirewallInheritedFormField`].
pub type FirewallInheritedFormFieldAdmissionReturn =
    Result<FirewallInheritedFormField, FirewallDeclarationError>;

/// Closed observed or post-mutation host firewall rule status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallRuleAppliedStatus {
    Absent,
    Provisional,
    CommittedActive,
    CompensatedRemoved,
}

/// Two-arm boundary admission return type for [`FirewallRuleAppliedStatus`].
pub type FirewallRuleAppliedStatusAdmissionReturn =
    Result<FirewallRuleAppliedStatus, FirewallDeclarationError>;
