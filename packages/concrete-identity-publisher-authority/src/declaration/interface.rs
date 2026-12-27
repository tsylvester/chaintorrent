//! Public static member-declaration constants, standalone four-slot declaration types, return and function aliases, and pre-fold declaration refusal error for [`super`].

use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityFinalityMode, IdentityIdentifier,
    IdentityMemberDeclaration, IdentityOperationKind, IdentitySlotRelation,
    PublisherAuthorityBindingFormDescriptor,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::settings::PublisherAuthorityIdentitySettings;

/// Static `identity-port` member identifier declared by `concrete-identity-publisher-authority` (`PC-01`, `S42`).
pub const PUBLISHER_AUTHORITY_MEMBER_IDENTIFIER: IdentityIdentifier =
    IdentityIdentifier::PublisherAuthority;

/// Static deployment authority posture declared by `concrete-identity-publisher-authority` (`PC-01`, `S42`).
pub const PUBLISHER_AUTHORITY_AUTHORITY_POSTURE: DeploymentAuthorityPosture =
    DeploymentAuthorityPosture::ExplicitPublisher;

/// Static closed finality mode declared by `concrete-identity-publisher-authority` (`NonIrreversible`, zero `reconcile`, zero durable lease custody) (`PC-01`).
pub const PUBLISHER_AUTHORITY_FINALITY_MODE: IdentityFinalityMode =
    IdentityFinalityMode::NonIrreversible;

/// Whether `concrete-identity-publisher-authority` can raise a post-admission `ValueRefusal` or `PreEffectFailure` during runtime cryptographic, DID-JCS, or cross-slot validation (`true`) (`IW-01`, `IW-03`, `PC-01`, `S42`).
pub const PUBLISHER_AUTHORITY_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true;

/// Whether a refusal from `concrete-identity-publisher-authority` can follow an own irreversible side effect (`false`, because zero irreversible side effects occur) (`PC-01`).
pub const PUBLISHER_AUTHORITY_REFUSAL_CAN_FOLLOW_OWN_EFFECT: bool = false;

/// Closed array of supported `identity-port` operations in strictly ascending `Ord` order, strictly excluding [`IdentityOperationKind::CommitZeroMaintainerEscrow`] (`IW-01`, `IW-03`, `PC-01`, `S42`).
pub const PUBLISHER_AUTHORITY_SUPPORTED_OPERATIONS: [IdentityOperationKind; 3] = [
    IdentityOperationKind::BindPublisherAuthority,
    IdentityOperationKind::ConstructDidAnchor,
    IdentityOperationKind::VerifyDidAnchor,
];

/// Closed array of accepted settlement chain-forms profiles in strictly ascending `Ord` order (`IW-01`, `IW-03`, `PC-01`, `S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_CHAIN_FORMS: [SuiteChainFormsIdentifier; 2] = [
    SuiteChainFormsIdentifier::Evm,
    SuiteChainFormsIdentifier::ChainPq,
];

/// Closed array of accepted principal-identifier form descriptors (`EvmBytes20`, `ProtocolBytes64`) in strictly ascending `Ord` order (`IW-01`, `IW-03`, `PC-01`, `S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_PRINCIPAL_FORMS: [PrincipalIdFormDescriptor; 2] =
    PrincipalIdFormDescriptor::ALL;

/// Closed array of accepted publisher-authority binding form descriptors in strictly ascending `Ord` order (`IW-01`, `IW-03`, `PC-01`, `S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_BINDING_FORMS: [PublisherAuthorityBindingFormDescriptor; 4] =
    PublisherAuthorityBindingFormDescriptor::ALL;

/// Closed array of accepted handshake key-commitment form descriptors in strictly ascending `Ord` order, strictly excluding [`HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner`] (`S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_HANDSHAKE_FORMS: [HandshakeKeyCommitmentFormDescriptor; 2] = [
    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
];

/// Closed array of accepted Day-1 `ML-DSA-87` post-quantum anchor form descriptors in strictly ascending `Ord` order (`IW-03`, `S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_PQ_ANCHOR_FORMS: [PqKeyCommitmentFormDescriptor; 2] = [
    PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
];

/// Closed array of accepted DID document anchor form descriptors (`OnChainJcsDigest`, `W3cCidRfc9964AkpProfile`, `W3cCidMultikeyDocument`) in strictly ascending `Ord` order (`IW-03`, `S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_DID_ANCHOR_FORMS: [DidDocumentAnchorFormDescriptor; 3] =
    DidDocumentAnchorFormDescriptor::ALL;

/// Closed array of accepted recipient-delivery-only envelope public-key form descriptors in strictly ascending `Ord` order, strictly excluding `Q17g` pairwise forms (`IW-01`, `IW-03`, `S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_ENVELOPE_PUBLIC_KEY_FORMS:
    [EnvelopePublicKeyFormDescriptor; 5] = [
    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
    EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
    EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
    EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
    EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
];

/// Closed array of accepted recipient-delivery-only PoP statement form descriptors in strictly ascending `Ord` order, strictly excluding `Q17g` pairwise device-binding forms (`IW-01`, `IW-03`, `S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_POP_STATEMENT_FORMS: [PopStatementFormDescriptor; 5] = [
    PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
    PopStatementFormDescriptor::SchnorrBls12_381Pop,
    PopStatementFormDescriptor::SchnorrBn254Pop,
    PopStatementFormDescriptor::AlternativeDDualPop,
    PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
];

/// Closed array of accepted explicit nonce/counter replay-keying modes in strictly ascending `Ord` order (`IW-03`, `S42`).
pub const PUBLISHER_AUTHORITY_ACCEPTED_REPLAY_KEYING_MODES: [ReplayKeyingModeIdentifier; 3] =
    ReplayKeyingModeIdentifier::ALL;

/// Closed array of required cross-slot relations in strictly ascending `Ord` order, strictly excluding escrow-only [`IdentitySlotRelation::EscrowForbidsMaintainerCommitmentAndFinderRights`] (`IW-01`, `IW-03`, `PC-01`, `S42`).
pub const PUBLISHER_AUTHORITY_REQUIRED_SLOT_RELATIONS: [IdentitySlotRelation; 4] = [
    IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
    IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
    IdentitySlotRelation::DistinctCapabilityLayersBound,
    IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
];

/// Closed array of distinct identity capability layers in strictly ascending `Ord` order (`IW-01`).
pub const PUBLISHER_AUTHORITY_CAPABILITY_LAYERS: [IdentityCapabilityLayer; 7] =
    IdentityCapabilityLayer::ALL;

/// Fieldless dependency struct for standalone four-slot pre-fold declaration emission because constructing the static declaration invokes no external port (`PC-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityIdentityDeclarationDeps {}

/// Standalone four-slot parameters identifying the expected `identity-port` member identifier for static declaration emission (`PC-01`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityDeclarationParams {
    /// Expected `identity-port` member identifier; must equal [`IdentityIdentifier::PublisherAuthority`].
    pub expected_member_identifier: IdentityIdentifier,
}

/// Standalone four-slot payload binding pre-fold declaration emission to admitted zero-setting [`PublisherAuthorityIdentitySettings`] (`IW-01`, `IW-03`, `PC-01`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityDeclarationPayload {
    /// Admitted zero-setting configuration from [`crate::settings`].
    pub settings: PublisherAuthorityIdentitySettings,
}

/// Distinct pre-fold declaration refusal error for `concrete-identity-publisher-authority`, separate from every family error and runtime value refusal (`IW-01`, `IW-03`, `PC-01`, `S42`).
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, S42, BRANCH-DECLARATION-ERROR-DISPLAY, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE, BRANCH-DECLARATION-ERROR-SOURCE-NONE
/// // Contract: PublisherAuthorityIdentityDeclarationError renders secret-free Display text, returns None from source() on UnexpectedMemberIdentifier, and delegates source() to the inner IdentityDeclarationError on IdentityDeclaration.
/// // Arrange: UnexpectedMemberIdentifier and IdentityDeclaration error values.
/// // Act: inspect Display output and std::error::Error::source on both variants.
/// // Assert: UnexpectedMemberIdentifier formats with member spellings and yields None; IdentityDeclaration delegates Display and downcasts source() to IdentityDeclarationError.
/// use std::error::Error as StdError;
/// use concrete_identity_publisher_authority::declaration::PublisherAuthorityIdentityDeclarationError;
/// use identity_port::declaration::{
///     IdentityDeclarationError, IdentityDeclarationSetKind, IdentityIdentifier,
/// };
///
/// // Arrange
/// let wrong_member = PublisherAuthorityIdentityDeclarationError::UnexpectedMemberIdentifier {
///     expected: IdentityIdentifier::PublisherAuthority,
///     actual: IdentityIdentifier::Escrow,
/// };
/// let inner = IdentityDeclarationError::EmptyDeclarationSet {
///     set_kind: IdentityDeclarationSetKind::SupportedOperations,
/// };
/// let wrapped = PublisherAuthorityIdentityDeclarationError::IdentityDeclaration(inner.clone());
///
/// // Act
/// let wrong_member_display = wrong_member.to_string();
/// let wrong_member_source = wrong_member.source();
/// let wrapped_display = wrapped.to_string();
/// let wrapped_source = wrapped
///     .source()
///     .and_then(|source| source.downcast_ref::<IdentityDeclarationError>());
///
/// // Assert
/// assert!(wrong_member_display.contains("publisher_authority"));
/// assert!(wrong_member_source.is_none());
/// assert_eq!(wrapped_display, inner.to_string());
/// assert_eq!(wrapped_source, Some(&inner));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherAuthorityIdentityDeclarationError {
    /// Expected or settings-bound member identifier did not match [`IdentityIdentifier::PublisherAuthority`].
    UnexpectedMemberIdentifier {
        /// Expected member identifier ([`IdentityIdentifier::PublisherAuthority`]).
        expected: IdentityIdentifier,
        /// Actual member identifier encountered during declaration validation.
        actual: IdentityIdentifier,
    },
    /// Underlying `identity-port/declaration` invariant validation refused the assembled member declaration.
    IdentityDeclaration(IdentityDeclarationError),
}

/// Two-arm return type for [`super::declare_publisher_authority_identity`].
pub type PublisherAuthorityIdentityDeclarationReturn =
    Result<IdentityMemberDeclaration, PublisherAuthorityIdentityDeclarationError>;

/// Standalone four-slot validating function signature for static publisher-authority identity declaration emission.
pub type PublisherAuthorityIdentityDeclarationFn =
    fn(
        &PublisherAuthorityIdentityDeclarationDeps,
        PublisherAuthorityIdentityDeclarationParams,
        PublisherAuthorityIdentityDeclarationPayload,
    ) -> PublisherAuthorityIdentityDeclarationReturn;
