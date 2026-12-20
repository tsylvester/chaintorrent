//! Move-only single-use presence-confirmation nonce, validated rule specification, stage plan parameters, member declaration, and thread-safe error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, IdempotencyPrimitiveError,
    InputFingerprint,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseWrapper, SingleUseWrapperError,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::swarm_locators::PeerIpReachability;

use super::interface::{
    FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallConsentPolicy,
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDomain,
    FirewallFinalityMode, FirewallIdentifier, FirewallInputSlot, FirewallInterfaceScope,
    FirewallOperationKind, FirewallPortMappingPolicy, FirewallPortSelectionMode,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRefusalPosture,
    FirewallTransportProtocol,
};
use super::interface_forms::{
    FirewallInterfaceTarget, FirewallPortRange, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallStageEffectMode,
};

/// Constructor input moving an interactive presence-confirmation nonce buffer into move-only [`FirewallPresenceNonce`] custody.
#[derive(Clone, PartialEq, Eq)]
pub struct FirewallPresenceNonceConstructorParams {
    /// Presence slot form descriptor declaring expected nonce byte width (`32` or `64`; `AbsentForReadOnlyQuery` refused).
    pub slot_form: FirewallPresenceSlotFormDescriptor,
    /// Non-zero presence-confirmation nonce byte buffer moved into private zeroize-on-drop single-use custody.
    pub nonce_bytes: Vec<u8>,
}

/// Move-only single-use interactive presence-confirmation nonce wrapper enforcing borrow-only inspection and single commit consumption.
///
/// # Examples
///
/// ```
/// // Covers: SI-19, BRANCH-PRESENCE-NONCE-TRY-NEW-VALID, BRANCH-PRESENCE-NONCE-INSPECT-VALID, BRANCH-PRESENCE-NONCE-COMMIT-VALID
/// // Contract: FirewallPresenceNonce wraps a nonzero 32-byte nonce, supports borrow-only inspect_for_receipt, and commits once under DurableStoreCustody.
/// // Arrange: 32 nonzero bytes paired with SingleUsePresenceNonce32.
/// // Act: construct FirewallPresenceNonce, borrow bytes via inspect_for_receipt, and consume via commit(DurableStoreCustody).
/// // Assert: borrowed slice has length 32 and commit returns DurableStoreCustody receipt.
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use firewall_port::declaration::{
///     FIREWALL_PRESENCE_NONCE_BYTES, FirewallDeclarationError, FirewallPresenceNonce,
///     FirewallPresenceNonceConstructorParams, FirewallPresenceSlotFormDescriptor,
/// };
///
/// // Arrange
/// let nonce = FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
///     slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     nonce_bytes: vec![0x5A_u8; FIREWALL_PRESENCE_NONCE_BYTES],
/// })?;
///
/// // Act
/// let inspected_len = nonce
///     .inspect_for_receipt(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32)?
///     .len();
/// let receipt = nonce
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::DurableStoreCustody,
///     })
///     .map_err(|err| err.reason().clone())?;
///
/// // Assert
/// assert_eq!(inspected_len, FIREWALL_PRESENCE_NONCE_BYTES);
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::DurableStoreCustody);
/// # Ok::<(), FirewallDeclarationError>(())
/// ```
pub struct FirewallPresenceNonce {
    pub(super) active_form: FirewallActivePresenceForm,
    pub(super) wrapper: SingleUseWrapper,
}

/// Two-arm construction return type for [`FirewallPresenceNonce::try_new`].
pub type FirewallPresenceNonceReturn = Result<FirewallPresenceNonce, FirewallDeclarationError>;

/// Two-arm borrow-only receipt inspection return type for [`FirewallPresenceNonce::inspect_for_receipt`].
pub type FirewallPresenceInspectReturn<'a> = Result<&'a [u8], FirewallDeclarationError>;

/// Two-arm `64`-byte `KMAC256` keyed-digest return type for [`FirewallPresenceNonce::keyed_digest`] and [`FirewallRuleSpec::keyed_digest`].
pub type FirewallKeyedDigestReturn = Result<KeyedDigest, FirewallDeclarationError>;

/// Move-only pre-effect commit refusal pairing a secret-free [`FirewallDeclarationError`] with the intact unconsumed [`FirewallPresenceNonce`].
pub struct FirewallPresenceNonceCommitError {
    pub(super) reason: Box<FirewallDeclarationError>,
    pub(super) unconsumed: FirewallPresenceNonce,
}

/// Two-arm consuming commit return type for [`FirewallPresenceNonce::commit`].
pub type FirewallPresenceCommitReturn =
    Result<SingleUseCommitReceipt, FirewallPresenceNonceCommitError>;

/// Constructor input parameters for [`FirewallRuleSpec::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallRuleSpecConstructorParams {
    /// Validated owned host firewall rule label.
    pub rule_label: FirewallRuleLabel,
    /// Closed rule form descriptor governing platform, protocol, port mode, interface scope, consent, privilege, and principal form.
    pub rule_form: FirewallRuleFormDescriptor,
    /// Validated inclusive host listening-port range.
    pub port_range: FirewallPortRange,
    /// Validated host network interface binding target.
    pub interface_target: FirewallInterfaceTarget,
    /// Validated authorizing principal identifier matching `rule_form.base().principal_form`.
    pub authorizing_principal: PrincipalId,
}

/// Validated owned host firewall rule specification consumed by `firewall-port` operations and keyed fingerprinting.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallRuleSpec {
    pub(super) rule_label: FirewallRuleLabel,
    pub(super) rule_form: FirewallRuleFormDescriptor,
    pub(super) port_range: FirewallPortRange,
    pub(super) interface_target: FirewallInterfaceTarget,
    pub(super) authorizing_principal: PrincipalId,
}

/// Two-arm construction return type for [`FirewallRuleSpec::try_new`].
pub type FirewallRuleSpecReturn = Result<FirewallRuleSpec, FirewallDeclarationError>;

/// Domain-separated `KMAC256` transcript fingerprinting parameters for [`FirewallRuleSpec::keyed_digest`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirewallRuleDigestParams<'a> {
    /// Borrowed [`SecretWrapper`] delegating keyed `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// Keying material slice bounded to `1..=1024` bytes.
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_FIREWALL_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Idempotency input-fingerprinting parameters for [`FirewallRuleSpec::input_fingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirewallInputFingerprintParams<'a> {
    /// Borrowed [`SecretWrapper`] delegating keyed `KMAC256` computation.
    pub secret: &'a SecretWrapper,
    /// Keying material slice bounded to `1..=1024` bytes.
    pub digest_key: &'a [u8],
    /// Non-empty domain customization string bounded to `1..=256` bytes.
    pub customization: &'a [u8],
    /// Non-`SagaRun` execution idempotency key whose scope must be admitted by `rule_form.operation_kind()`.
    pub execution_key: &'a ExecutionStageIdempotencyKey,
    /// Optional borrowed single-use presence-confirmation nonce (required for mutations, forbidden for read-only queries).
    pub presence_nonce: Option<&'a FirewallPresenceNonce>,
}

/// Two-arm return type for [`FirewallRuleSpec::input_fingerprint`].
pub type FirewallInputFingerprintReturn = Result<InputFingerprint, FirewallDeclarationError>;

/// Private narrowed operation-and-consent pairing making unconsented `ApplyRule`/`FinalizeRule` unrepresentable inside [`FirewallStagePlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum FirewallStageOperationPlan {
    Apply {
        consent_policy: FirewallActiveConsentPolicy,
    },
    Query {
        consent_policy: FirewallConsentPolicy,
    },
    Compensate {
        consent_policy: FirewallConsentPolicy,
    },
    Finalize {
        consent_policy: FirewallActiveConsentPolicy,
    },
}

/// Constructor input parameters for [`FirewallStagePlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallStagePlanParamsConstructorParams {
    pub operation_kind: FirewallOperationKind,
    pub effect_mode: FirewallStageEffectMode,
    pub protocol: FirewallTransportProtocol,
    pub port_selection_mode: FirewallPortSelectionMode,
    pub port_range: FirewallPortRange,
    pub interface_scope: FirewallInterfaceScope,
    pub port_mapping: FirewallPortMappingPolicy,
    pub consent_policy: FirewallConsentPolicy,
    pub privilege_scope: FirewallPrivilegeScope,
}

/// Validated stage plan parameters deterministically projecting [`FirewallRuleFormDescriptor`] without runtime payload inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallStagePlanParams {
    pub(super) operation_plan: FirewallStageOperationPlan,
    pub(super) effect_mode: FirewallStageEffectMode,
    pub(super) protocol: FirewallTransportProtocol,
    pub(super) port_selection_mode: FirewallPortSelectionMode,
    pub(super) port_range: FirewallPortRange,
    pub(super) interface_scope: FirewallInterfaceScope,
    pub(super) port_mapping: FirewallPortMappingPolicy,
    pub(super) privilege_scope: FirewallPrivilegeScope,
}

/// Two-arm construction return type for [`FirewallStagePlanParams::try_new`].
pub type FirewallStagePlanParamsReturn = Result<FirewallStagePlanParams, FirewallDeclarationError>;

/// Constructor input parameters for [`FirewallMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallMemberDeclarationConstructorParams {
    pub identifier: FirewallIdentifier,
    pub accepted_rule_forms: BTreeSet<FirewallRuleFormDescriptor>,
    pub accepted_presence_forms: BTreeSet<FirewallPresenceSlotFormDescriptor>,
    pub required_cross_slot_relations: BTreeSet<FirewallCrossSlotRelation>,
    pub admitted_port_envelope: FirewallPortRange,
    pub max_explicit_range_ports: u16,
    pub supported_finality_modes: BTreeSet<FirewallFinalityMode>,
    pub supported_crash_repetitions: BTreeSet<FirewallCrashRepetitionBehavior>,
    pub refusal_posture: FirewallRefusalPosture,
}

/// Validated host firewall adapter member declaration governing slot forms, cross-slot relations, port envelopes, finality modes, crash repetition, and refusal posture.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallMemberDeclaration {
    pub(super) identifier: FirewallIdentifier,
    pub(super) accepted_rule_forms: BTreeSet<FirewallRuleFormDescriptor>,
    pub(super) accepted_presence_forms: BTreeSet<FirewallPresenceSlotFormDescriptor>,
    pub(super) required_cross_slot_relations: BTreeSet<FirewallCrossSlotRelation>,
    pub(super) admitted_port_envelope: FirewallPortRange,
    pub(super) max_explicit_range_ports: u16,
    pub(super) supported_finality_modes: BTreeSet<FirewallFinalityMode>,
    pub(super) supported_crash_repetitions: BTreeSet<FirewallCrashRepetitionBehavior>,
    pub(super) refusal_posture: FirewallRefusalPosture,
}

/// Two-arm construction return type for [`FirewallMemberDeclaration::try_new`].
pub type FirewallMemberDeclarationReturn =
    Result<FirewallMemberDeclaration, FirewallDeclarationError>;

pub(super) type InternalAdmissionReturn<T> = Result<T, FirewallDeclarationError>;

/// Uniquely owned, thread-safe, secret-free typed error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallDeclarationError {
    /// Upstream [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Upstream [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Boundary string matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        domain: FirewallDomain,
        unrecognized_name: String,
    },
    /// Candidate rule label was empty below [`super::MIN_FIREWALL_RULE_LABEL_BYTES`].
    EmptyRuleLabel,
    /// Candidate rule label exceeded [`super::MAX_FIREWALL_RULE_LABEL_BYTES`].
    RuleLabelExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    /// Candidate rule label violated `[A-Za-z0-9][A-Za-z0-9._-]*` syntax at `byte_offset`.
    InvalidRuleLabelSyntax {
        offending_byte: u8,
        byte_offset: usize,
    },
    /// Wildcard port `0_u16` was supplied below [`super::MIN_FIREWALL_PORT`].
    ZeroFirewallPort,
    /// Inclusive port bounds had `start_port > end_port`.
    InvertedPortRange { start_port: u16, end_port: u16 },
    /// Port range count or `max_explicit_span` disagreed with `mode`.
    PortRangeCountMismatchForSelectionMode {
        mode: FirewallPortSelectionMode,
        port_count: u16,
        max_explicit_span: u16,
    },
    /// Specific host interface socket endpoint classified as [`PeerIpReachability::Bogon`].
    BogonInterfaceEndpointRefused { reachability: PeerIpReachability },
    /// [`FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery`] cannot carry a single-use presence nonce.
    AbsentPresenceFormCarriesNoNonce,
    /// Interactive presence-confirmation nonce buffer contained only `0_u8` bytes.
    AllZeroPresenceNonce { declared_byte_length: usize },
    /// Firewall operation kind disagreed with stage effect or finality mode.
    IncompatibleOperationAndEffectMode {
        operation: FirewallOperationKind,
        effect_mode: FirewallStageEffectMode,
    },
    /// [`FirewallConsentPolicy::Disabled`] forbids rule installation or finalization (`SI-19`).
    DisabledConsentPolicyForbidsMutation { operation: FirewallOperationKind },
    /// [`FirewallInterfaceTarget::scope`] disagreed with `rule_form.base().interface_scope`.
    InterfaceScopeMismatch {
        expected_scope: FirewallInterfaceScope,
        actual_scope: FirewallInterfaceScope,
    },
    /// Specific host socket port lay outside `range`.
    SpecificEndpointPortOutsideRange {
        endpoint_port: u16,
        range: FirewallPortRange,
    },
    /// Authorizing [`PrincipalId::form_descriptor`] disagreed with `rule_form.base().principal_form`.
    PrincipalFormMismatch {
        expected_form: PrincipalIdFormDescriptor,
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Execution idempotency scope disagreed with `operation`.
    IncompatibleExecutionScope {
        operation: FirewallOperationKind,
        scope: ExecutionIdempotencyScopeKind,
    },
    /// Presence-authorization slot form violated the mandatory cross-slot relation for `operation`.
    CrossSlotPresenceViolation {
        operation: FirewallOperationKind,
        presence_form: FirewallPresenceSlotFormDescriptor,
    },
    /// Member declaration left `slot` with zero accepted forms.
    EmptyAcceptedSlotForms { slot: FirewallInputSlot },
    /// Member declaration omitted mandatory cross-slot relation `relation`.
    MissingMandatoryCrossSlotRelation { relation: FirewallCrossSlotRelation },
    /// Member declaration contained a rule form targeting a platform other than `declared_identifier`.
    DeclaredRuleFormPlatformMismatch {
        declared_identifier: FirewallIdentifier,
        offending_platform: FirewallIdentifier,
    },
    /// Declared rule form had zero compatible presence forms in `accepted_presence_forms`.
    UnsatisfiableDeclaredCrossSlotForms { operation: FirewallOperationKind },
    /// Declared `max_explicit_range_ports` was zero, exceeded `MAX_EXPLICIT_FIREWALL_PORT_SPAN`, or exceeded `envelope_port_count`.
    InvalidMaxExplicitRangePorts {
        max_explicit_range_ports: u16,
        envelope_port_count: u16,
    },
    /// Member declaration declared zero supported finality modes.
    EmptySupportedFinalityModes,
    /// Member declaration included `FinalizeProvisionalRule` without `FirewallFinalityMode::Compensable`.
    FinalizerFormRequiresCompensableFinality,
    /// Member declaration with post-provisional-effect refusal posture must support strictly `{Compensable}` finality.
    PostEffectRefusalRequiresStrictlyCompensableFinality,
    /// Member declaration omitted crash-repetition behavior `required` for its declared rule forms.
    MissingRequiredCrashRepetition {
        required: FirewallCrashRepetitionBehavior,
    },
}
