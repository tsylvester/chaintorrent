//! Typed views, owned boundary product wrappers, constructor and receipt parameter structs, and product return aliases for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment, ReplayKeyingModeIdentifier,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityCapabilityLayer,
    PublisherAuthorityBindingFormDescriptor,
};
use super::interface_error::IdentityDeclarationError;

/// Two-arm `64`-byte `KMAC256` keyed-digest outcome returned by `<Product>::keyed_digest`.
pub type IdentityDeclarationKeyedDigestReturn = Result<KeyedDigest, IdentityDeclarationError>;

/// Decoded typed view for [`PublisherAuthorityBindingProduct`] (`IW-01`, `IW-03`, `PC-01`, `S42`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingView {
    /// Deployment authority posture (`DeploymentAuthorityPosture::ExplicitPublisher`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Chain-forms profile matching the product form descriptor (`Evm` vs `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Bound publisher principal matching `chain_forms.principal_form()`.
    pub principal_id: PrincipalId,
    /// Scheme-tagged handshake key commitment (`PostQuantumOrHybridHandshake` on `ChainPq*`; PQ/hybrid or `LaunchStageHandshake` on `BaseEvm*`).
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Pure `ML-DSA-87` post-quantum anchor commitment (`InitialMlDsa87Anchor` or `RotationGuardedMlDsa87`).
    pub pq_key_commitment: PqKeyCommitment,
    /// Validated RFC 8785 JCS DID document anchor (`OnChainJcsDigest`, `RFC 9964 AKP`, or `Multikey`).
    pub did_document_anchor: DidDocumentAnchor,
    /// Recipient-delivery-only envelope public-key form descriptor (never `Q17g` pairwise).
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Registration proof-of-possession form descriptor aligned with `envelope_public_key_form`.
    pub pop_statement_form: PopStatementFormDescriptor,
    /// Non-zero `64`-byte digest committing the recipient envelope public key.
    pub envelope_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-empty ordered set of bound `IW-01` capability layers.
    pub capability_layers: BTreeSet<IdentityCapabilityLayer>,
    /// Explicit signed nonce/counter replay-keying mode identifier.
    pub replay_keying_mode: ReplayKeyingModeIdentifier,
}

/// Form-encoder input parameters for [`PublisherAuthorityBindingProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingConstructorParams {
    /// Target closed [`PublisherAuthorityBindingFormDescriptor`].
    pub form_descriptor: PublisherAuthorityBindingFormDescriptor,
    /// Typed publisher authority binding view matching `form_descriptor`.
    pub view: PublisherAuthorityBindingView,
}

/// Receipt-decoder conformance parameters for [`PublisherAuthorityBindingProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingReceiptParams {
    /// Accepted [`PublisherAuthorityBindingFormDescriptor`] checked ahead of wire decoding.
    pub accepted_form: PublisherAuthorityBindingFormDescriptor,
}

/// Two-arm form-encoder return type for [`PublisherAuthorityBindingProduct::try_new`].
pub type PublisherAuthorityBindingTryNewReturn =
    Result<PublisherAuthorityBindingProduct, IdentityDeclarationError>;

/// Two-arm receipt-decoder return type for [`PublisherAuthorityBindingProduct::decode_receipt`].
pub type PublisherAuthorityBindingDecodeReceiptReturn =
    Result<PublisherAuthorityBindingView, IdentityDeclarationError>;

/// Owned publisher authority binding boundary product pairing [`PublisherAuthorityBindingFormDescriptor`] with a private `V1`-prefixed canonical little-endian encoding.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, S42, BRANCH-PUBLISHER-BINDING-ENCODE-VALID, BRANCH-PUBLISHER-BINDING-DECODE-VALID, BRANCH-PRODUCT-FORM-DESCRIPTOR-READ
/// // Contract: PublisherAuthorityBindingProduct::try_new encodes an explicit-publisher ChainPq binding and decode_receipt round-trips it identically.
/// // Arrange: ChainPqExplicitPublisher constructor params with ProtocolBytes64 principal, PQ handshake, ML-DSA-87 anchor, DID anchor, ModuleLweCat5 envelope/PoP forms, and distinct capability layers.
/// // Act: encode via try_new, read form_descriptor(), and decode via decode_receipt.
/// // Assert: form_descriptor equals ChainPqExplicitPublisher and decoded view equals the input view.
/// use std::collections::BTreeSet;
/// use identity_port::declaration::{
///     IdentityCapabilityLayer, IdentityDeclarationError,
///     PublisherAuthorityBindingConstructorParams, PublisherAuthorityBindingFormDescriptor,
///     PublisherAuthorityBindingProduct, PublisherAuthorityBindingReceiptParams,
///     PublisherAuthorityBindingView,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchor, DidDocumentAnchorConstructorParams, DidDocumentAnchorFormDescriptor,
///     DidDocumentAnchorView, HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView,
///     InitialPqKeyCommitmentView, OnChainDidDocumentAnchorView, PqKeyCommitment,
///     PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
///     ReplayKeyingModeIdentifier, SignatureSchemeId,
/// };
///
/// // Arrange
/// let principal_id = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// }).map_err(IdentityDeclarationError::DeploymentIdentity)?;
/// let handshake_key_commitment = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     view: HandshakeKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// }).map_err(IdentityDeclarationError::KeyCommitment)?;
/// let pq_key_commitment = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// }).map_err(IdentityDeclarationError::KeyCommitment)?;
/// let did_document_anchor = DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
///     form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///     view: DidDocumentAnchorView::OnChainJcsDigest(OnChainDidDocumentAnchorView {
///         jcs_anchor_digest: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// }).map_err(IdentityDeclarationError::KeyCommitment)?;
/// let expected_view = PublisherAuthorityBindingView {
///     authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     principal_id,
///     handshake_key_commitment,
///     pq_key_commitment,
///     did_document_anchor,
///     envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///     pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///     envelope_public_key_digest: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     capability_layers: BTreeSet::from([
///         IdentityCapabilityLayer::PrincipalAccount,
///         IdentityCapabilityLayer::PostQuantumAnchor,
///         IdentityCapabilityLayer::RecipientEnvelopeKey,
///     ]),
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
/// };
///
/// // Act
/// let product = PublisherAuthorityBindingProduct::try_new(PublisherAuthorityBindingConstructorParams {
///     form_descriptor: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
///     view: expected_view.clone(),
/// })?;
/// let form = product.form_descriptor();
/// let decoded = product.decode_receipt(PublisherAuthorityBindingReceiptParams {
///     accepted_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
/// })?;
///
/// // Assert
/// assert_eq!(form, PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), IdentityDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingProduct {
    pub(super) form_descriptor: PublisherAuthorityBindingFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`EscrowIdentityCommitmentProduct`] carrying zero maintainer commitment and zero finder publisher rights (`PC-02`, `S42`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EscrowIdentityCommitmentView {
    /// Deployment authority posture (`DeploymentAuthorityPosture::FirstFinderEscrow`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Chain-forms profile governing the escrow deployment.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Non-zero `64`-byte deployment identifier (`CanonicalBytes64`).
    pub deployment_id: DeploymentId,
    /// Non-zero `64`-byte committed escrow asset root.
    pub asset_root: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte escrow parameter-set digest (`CanonicalBytes64`).
    pub escrow_parameter_set: ParameterSetDigest,
    /// Non-empty trimmed printable UTF-8 source provenance descriptor (`1..=4_096` bytes).
    pub source_provenance: String,
    /// Recorded absence or signed upstream source attestation.
    pub upstream_attestation: HashCardUpstreamAttestationView,
    /// Distinct non-zero superseded dead root present solely on `AppendOnlyDeadRootReplacement`.
    pub superseded_dead_root: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Form-encoder input parameters for [`EscrowIdentityCommitmentProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EscrowIdentityCommitmentConstructorParams {
    /// Target closed [`EscrowIdentityCommitmentFormDescriptor`].
    pub form_descriptor: EscrowIdentityCommitmentFormDescriptor,
    /// Typed zero-maintainer escrow view matching `form_descriptor`.
    pub view: EscrowIdentityCommitmentView,
}

/// Receipt-decoder conformance parameters for [`EscrowIdentityCommitmentProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EscrowIdentityCommitmentReceiptParams {
    /// Accepted [`EscrowIdentityCommitmentFormDescriptor`] checked ahead of wire decoding.
    pub accepted_form: EscrowIdentityCommitmentFormDescriptor,
}

/// Two-arm form-encoder return type for [`EscrowIdentityCommitmentProduct::try_new`].
pub type EscrowIdentityCommitmentTryNewReturn =
    Result<EscrowIdentityCommitmentProduct, IdentityDeclarationError>;

/// Two-arm receipt-decoder return type for [`EscrowIdentityCommitmentProduct::decode_receipt`].
pub type EscrowIdentityCommitmentDecodeReceiptReturn =
    Result<EscrowIdentityCommitmentView, IdentityDeclarationError>;

/// Owned zero-maintainer First Finder escrow identity commitment boundary product pairing [`EscrowIdentityCommitmentFormDescriptor`] with a private `V1`-prefixed canonical little-endian encoding.
///
/// # Examples
///
/// ```
/// // Covers: PC-02, S42, BRANCH-ESCROW-ENCODE-VALID, BRANCH-ESCROW-DECODE-VALID, BRANCH-PRODUCT-FORM-DESCRIPTOR-READ
/// // Contract: EscrowIdentityCommitmentProduct::try_new encodes a zero-maintainer FirstFinderEscrow commitment and decode_receipt round-trips it cleanly.
/// // Arrange: InitialAssetEscrow params with FirstFinderEscrow posture, non-zero asset_root, trimmed provenance, and RecordedAbsence attestation.
/// // Act: encode via try_new, read form_descriptor(), and decode via decode_receipt.
/// // Assert: form_descriptor equals InitialAssetEscrow and decoded view equals the input view.
/// use identity_port::declaration::{
///     EscrowIdentityCommitmentConstructorParams, EscrowIdentityCommitmentFormDescriptor,
///     EscrowIdentityCommitmentProduct, EscrowIdentityCommitmentReceiptParams,
///     EscrowIdentityCommitmentView, IdentityDeclarationError,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// }).map_err(IdentityDeclarationError::DeploymentIdentity)?;
/// let escrow_parameter_set = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES] },
/// }).map_err(IdentityDeclarationError::DeploymentIdentity)?;
/// let expected_view = EscrowIdentityCommitmentView {
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     deployment_id,
///     asset_root: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     escrow_parameter_set,
///     source_provenance: "registry:pkg@1.0.0".to_owned(),
///     upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
///     superseded_dead_root: None,
/// };
///
/// // Act
/// let product = EscrowIdentityCommitmentProduct::try_new(EscrowIdentityCommitmentConstructorParams {
///     form_descriptor: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///     view: expected_view.clone(),
/// })?;
/// let form = product.form_descriptor();
/// let decoded = product.decode_receipt(EscrowIdentityCommitmentReceiptParams {
///     accepted_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
/// })?;
///
/// // Assert
/// assert_eq!(form, EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), IdentityDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EscrowIdentityCommitmentProduct {
    pub(super) form_descriptor: EscrowIdentityCommitmentFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`DidAnchorRecordProduct`] (`IW-03`, `S42`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DidAnchorRecordView {
    /// Chain-forms profile matching the DID record form descriptor.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Principal identifier matching `chain_forms.principal_form()`.
    pub principal_id: PrincipalId,
    /// Validated `W3C CID v1.0` / RFC 8785 JCS DID document anchor.
    pub did_document_anchor: DidDocumentAnchor,
    /// Non-zero `64`-byte on-chain JCS digest equal to `did_document_anchor`'s decoded `jcs_anchor_digest`.
    pub on_chain_jcs_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Pure `ML-DSA-87` post-quantum anchor commitment.
    pub pq_anchor_commitment: PqKeyCommitment,
    /// Recipient-delivery-only envelope public-key form descriptor (never `Q17g` pairwise).
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
}

/// Form-encoder input parameters for [`DidAnchorRecordProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DidAnchorRecordConstructorParams {
    /// Target closed [`DidAnchorRecordFormDescriptor`].
    pub form_descriptor: DidAnchorRecordFormDescriptor,
    /// Typed DID anchor record view matching `form_descriptor`.
    pub view: DidAnchorRecordView,
}

/// Receipt-decoder conformance parameters for [`DidAnchorRecordProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DidAnchorRecordReceiptParams {
    /// Accepted [`DidAnchorRecordFormDescriptor`] checked ahead of wire decoding.
    pub accepted_form: DidAnchorRecordFormDescriptor,
}

/// Two-arm form-encoder return type for [`DidAnchorRecordProduct::try_new`].
pub type DidAnchorRecordTryNewReturn = Result<DidAnchorRecordProduct, IdentityDeclarationError>;

/// Two-arm receipt-decoder return type for [`DidAnchorRecordProduct::decode_receipt`].
pub type DidAnchorRecordDecodeReceiptReturn = Result<DidAnchorRecordView, IdentityDeclarationError>;

/// Owned `W3C CID v1.0` `bytes64` DID anchor record boundary product pairing [`DidAnchorRecordFormDescriptor`] with a private `V1`-prefixed canonical little-endian encoding.
///
/// # Examples
///
/// ```
/// // Covers: IW-03, S42, BRANCH-DID-RECORD-ENCODE-VALID, BRANCH-DID-RECORD-DECODE-VALID, BRANCH-PRODUCT-FORM-DESCRIPTOR-READ
/// // Contract: DidAnchorRecordProduct::try_new enforces exact on_chain_jcs_digest binding to DidDocumentAnchor and decode_receipt round-trips cleanly.
/// // Arrange: ChainPqOnChainDigest params with matching 64-byte on_chain_jcs_digest, ProtocolBytes64 principal, ML-DSA-87 anchor, and ModuleLweCat5Recipient envelope form.
/// // Act: encode via try_new, read form_descriptor(), and decode via decode_receipt.
/// // Assert: form_descriptor equals ChainPqOnChainDigest and decoded view equals the input view.
/// use identity_port::declaration::{
///     DidAnchorRecordConstructorParams, DidAnchorRecordFormDescriptor, DidAnchorRecordProduct,
///     DidAnchorRecordReceiptParams, DidAnchorRecordView, IdentityDeclarationError,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor;
/// use protocol_products::key_commitment::{
///     DidDocumentAnchor, DidDocumentAnchorConstructorParams, DidDocumentAnchorFormDescriptor,
///     DidDocumentAnchorView, InitialPqKeyCommitmentView, OnChainDidDocumentAnchorView,
///     PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
///     PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let digest = [0x7E_u8; BYTES64_IDENTIFIER_BYTES];
/// let principal_id = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// }).map_err(IdentityDeclarationError::DeploymentIdentity)?;
/// let did_document_anchor = DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
///     form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///     view: DidDocumentAnchorView::OnChainJcsDigest(OnChainDidDocumentAnchorView {
///         jcs_anchor_digest: digest,
///     }),
/// }).map_err(IdentityDeclarationError::KeyCommitment)?;
/// let pq_anchor_commitment = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// }).map_err(IdentityDeclarationError::KeyCommitment)?;
/// let expected_view = DidAnchorRecordView {
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     principal_id,
///     did_document_anchor,
///     on_chain_jcs_digest: digest,
///     pq_anchor_commitment,
///     envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
/// };
///
/// // Act
/// let product = DidAnchorRecordProduct::try_new(DidAnchorRecordConstructorParams {
///     form_descriptor: DidAnchorRecordFormDescriptor::ChainPqOnChainDigest,
///     view: expected_view.clone(),
/// })?;
/// let form = product.form_descriptor();
/// let decoded = product.decode_receipt(DidAnchorRecordReceiptParams {
///     accepted_form: DidAnchorRecordFormDescriptor::ChainPqOnChainDigest,
/// })?;
///
/// // Assert
/// assert_eq!(form, DidAnchorRecordFormDescriptor::ChainPqOnChainDigest);
/// assert_eq!(decoded, expected_view);
/// # Ok::<(), IdentityDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DidAnchorRecordProduct {
    pub(super) form_descriptor: DidAnchorRecordFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
