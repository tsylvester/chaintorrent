//! Public bound, ceiling, and domain-customization constants, closed identifier and form-descriptor enums, boundary admission return aliases, and internal framing helpers for [`super`].

#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use super::interface_error::IdentityDeclarationError;

/// Inclusive minimum UTF-8 byte length of `EscrowIdentityCommitmentView::source_provenance` (`1`).
pub const MIN_SOURCE_PROVENANCE_BYTES: usize = 1;

/// Inclusive maximum UTF-8 byte length of `EscrowIdentityCommitmentView::source_provenance` (`4_096`).
pub const MAX_SOURCE_PROVENANCE_BYTES: usize = 4_096;

/// Inclusive maximum caller transcript context byte length accepted by `<Product>::keyed_digest` (`16_384`).
pub const MAX_IDENTITY_DIGEST_CONTEXT_BYTES: usize = 16_384;

/// Maximum versioned canonical LE encoded byte length of [`super::PublisherAuthorityBindingProduct`] (`32_294`).
pub const MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES: usize = 32_294;

/// Maximum versioned canonical LE encoded byte length of [`super::EscrowIdentityCommitmentProduct`] (`13_263`).
pub const MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES: usize = 13_263;

/// Maximum versioned canonical LE encoded byte length of [`super::DidAnchorRecordProduct`] (`32_216`).
pub const MAX_DID_ANCHOR_RECORD_ENCODED_BYTES: usize = 32_216;

/// Non-empty `43`-byte `NIST SP 800-185` `KMAC256` domain customization tag isolating `identity-port/declaration` product fingerprints.
pub const IDENTITY_DECLARATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.identity-declaration.digest.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU8 {
    pub(super) value: u8,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU16 {
    pub(super) value: u16,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU32 {
    pub(super) value: u32,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU64 {
    pub(super) value: u64,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedFixed64 {
    pub(super) bytes: [u8; protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedSlice<'a> {
    pub(super) slice: &'a [u8],
    pub(super) next_cursor: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DecodedDidAnchor {
    pub(super) anchor: protocol_products::key_commitment::DidDocumentAnchor,
    pub(super) jcs_anchor_digest:
        [u8; protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
    pub(super) next_cursor: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DecodedValue<T> {
    pub(super) value: T,
    pub(super) next_cursor: usize,
}

pub(super) type InternalReturn<T> = Result<T, IdentityDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), IdentityDeclarationError>;
pub(super) type InternalUsizeReturn = Result<usize, IdentityDeclarationError>;
pub(super) type InternalU32Return = Result<u32, IdentityDeclarationError>;
pub(super) type InternalDecodedU8Return = Result<DecodedU8, IdentityDeclarationError>;
pub(super) type InternalDecodedU16Return = Result<DecodedU16, IdentityDeclarationError>;
pub(super) type InternalDecodedU32Return = Result<DecodedU32, IdentityDeclarationError>;
pub(super) type InternalDecodedU64Return = Result<DecodedU64, IdentityDeclarationError>;
pub(super) type InternalDecodedFixed64Return = Result<DecodedFixed64, IdentityDeclarationError>;
pub(super) type InternalDecodedSliceReturn<'a> = Result<DecodedSlice<'a>, IdentityDeclarationError>;
pub(super) type InternalDecodedDidAnchorReturn = Result<DecodedDidAnchor, IdentityDeclarationError>;
pub(super) type InternalDecodedValueReturn<T> = Result<DecodedValue<T>, IdentityDeclarationError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type U8Strategy = BoxedStrategy<u8>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type RawBytesStrategy = BoxedStrategy<Vec<u8>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type Fixed64Strategy =
    BoxedStrategy<[u8; protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES]>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type CapabilityLayerSetStrategy =
    BoxedStrategy<std::collections::BTreeSet<IdentityCapabilityLayer>>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type SourceProvenanceStrategy = BoxedStrategy<String>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type UpstreamAttestationStrategy =
    BoxedStrategy<protocol_products::compatibility_suite::HashCardUpstreamAttestationView>;

/// Closed identifier naming every closed identifier and form-descriptor domain in [`super`] for typed boundary refusals (`1_u8..=13_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityDeclarationDomain {
    /// Domain of [`IdentityDeclarationDomain`] itself (`"domain"`, wire code `1`).
    Domain,
    /// Domain of [`IdentityDeclarationSetKind`] (`"declaration_set_kind"`, wire code `2`).
    DeclarationSetKind,
    /// Domain of [`IdentityEncodingVersion`] (`"encoding_version"`, wire code `3`).
    EncodingVersion,
    /// Domain of [`IdentityIdentifier`] (`"member_identifier"`, wire code `4`).
    MemberIdentifier,
    /// Domain of [`IdentityOperationKind`] (`"operation_kind"`, wire code `5`).
    OperationKind,
    /// Domain of [`IdentityCapabilityLayer`] (`"capability_layer"`, wire code `6`).
    CapabilityLayer,
    /// Domain of [`IdentitySlotIdentifier`] (`"slot_identifier"`, wire code `7`).
    SlotIdentifier,
    /// Domain of [`IdentitySlotRelation`] (`"slot_relation"`, wire code `8`).
    SlotRelation,
    /// Domain of [`IdentityOutputProperty`] (`"output_property"`, wire code `9`).
    OutputProperty,
    /// Domain of [`IdentityFinalityMode`] (`"finality_mode"`, wire code `10`).
    FinalityMode,
    /// Domain of [`PublisherAuthorityBindingFormDescriptor`] (`"publisher_authority_binding_form"`, wire code `11`).
    PublisherAuthorityBindingForm,
    /// Domain of [`EscrowIdentityCommitmentFormDescriptor`] (`"escrow_identity_commitment_form"`, wire code `12`).
    EscrowIdentityCommitmentForm,
    /// Domain of [`DidAnchorRecordFormDescriptor`] (`"did_anchor_record_form"`, wire code `13`).
    DidAnchorRecordForm,
}

/// Two-arm boundary admission return type for [`IdentityDeclarationDomain`].
pub type IdentityDeclarationDomainAdmissionReturn =
    Result<IdentityDeclarationDomain, IdentityDeclarationError>;

/// Closed identifier typing empty declaration-set refusals across [`super::IdentityMemberDeclaration`] (`1_u8..=13_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityDeclarationSetKind {
    /// `supported_operations` declaration set (`"supported_operations"`, wire code `1`).
    SupportedOperations,
    /// `accepted_chain_forms` declaration set (`"accepted_chain_forms"`, wire code `2`).
    AcceptedChainForms,
    /// `accepted_principal_forms` declaration set (`"accepted_principal_forms"`, wire code `3`).
    AcceptedPrincipalForms,
    /// `accepted_publisher_binding_forms` declaration set (`"accepted_publisher_binding_forms"`, wire code `4`).
    AcceptedPublisherBindingForms,
    /// `accepted_handshake_forms` declaration set (`"accepted_handshake_forms"`, wire code `5`).
    AcceptedHandshakeForms,
    /// `accepted_pq_anchor_forms` declaration set (`"accepted_pq_anchor_forms"`, wire code `6`).
    AcceptedPqAnchorForms,
    /// `accepted_did_anchor_forms` declaration set (`"accepted_did_anchor_forms"`, wire code `7`).
    AcceptedDidAnchorForms,
    /// `accepted_envelope_public_key_forms` declaration set (`"accepted_envelope_public_key_forms"`, wire code `8`).
    AcceptedEnvelopePublicKeyForms,
    /// `accepted_pop_statement_forms` declaration set (`"accepted_pop_statement_forms"`, wire code `9`).
    AcceptedPopStatementForms,
    /// `accepted_replay_keying_modes` declaration set (`"accepted_replay_keying_modes"`, wire code `10`).
    AcceptedReplayKeyingModes,
    /// `accepted_escrow_forms` declaration set (`"accepted_escrow_forms"`, wire code `11`).
    AcceptedEscrowForms,
    /// `accepted_upstream_attestation_presences` declaration set (`"accepted_upstream_attestation_presences"`, wire code `12`).
    AcceptedUpstreamAttestationPresences,
    /// `required_slot_relations` declaration set (`"required_slot_relations"`, wire code `13`).
    RequiredSlotRelations,
}

/// Two-arm boundary admission return type for [`IdentityDeclarationSetKind`].
pub type IdentityDeclarationSetKindAdmissionReturn =
    Result<IdentityDeclarationSetKind, IdentityDeclarationError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every `identity-port/declaration` product frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityEncodingVersion {
    /// Initial `1`-byte versioned little-endian canonical binary framing (`"v1"`, wire code `1`).
    V1,
}

/// Two-arm boundary admission return type for [`IdentityEncodingVersion`].
pub type IdentityEncodingVersionAdmissionReturn =
    Result<IdentityEncodingVersion, IdentityDeclarationError>;

/// Closed `identity-port` family member identifier carrying zero member-specific projections (`PC-01`, `PC-02`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: IdentityIdentifier exposes canonical snake-case spellings and nonzero wire codes that round-trip through try_from_name and try_from_wire_code.
/// // Arrange: IdentityIdentifier::PublisherAuthority and IdentityIdentifier::Escrow.
/// // Act: inspect name() and wire_code() and admit both values via try_from_name and try_from_wire_code.
/// // Assert: spellings equal "publisher_authority" and "escrow", wire codes equal 1 and 2, and round-trip admissions return the original variants.
/// use identity_port::declaration::{IdentityDeclarationError, IdentityIdentifier};
///
/// // Arrange
/// let publisher = IdentityIdentifier::PublisherAuthority;
/// let escrow = IdentityIdentifier::Escrow;
///
/// // Act
/// let pub_from_name = IdentityIdentifier::try_from_name(publisher.name())?;
/// let esc_from_code = IdentityIdentifier::try_from_wire_code(escrow.wire_code())?;
///
/// // Assert
/// assert_eq!(publisher.name(), "publisher_authority");
/// assert_eq!(publisher.wire_code(), 1_u8);
/// assert_eq!(escrow.name(), "escrow");
/// assert_eq!(escrow.wire_code(), 2_u8);
/// assert_eq!(pub_from_name, IdentityIdentifier::PublisherAuthority);
/// assert_eq!(esc_from_code, IdentityIdentifier::Escrow);
/// # Ok::<(), IdentityDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityIdentifier {
    /// Explicit publisher authority binding and DID-anchor member (`"publisher_authority"`, wire code `1`).
    PublisherAuthority,
    /// Zero-maintainer First Finder escrow identity member (`"escrow"`, wire code `2`).
    Escrow,
}

/// Two-arm boundary admission return type for [`IdentityIdentifier`].
pub type IdentityIdentifierAdmissionReturn = Result<IdentityIdentifier, IdentityDeclarationError>;

/// Closed operation identifier across the `identity-port` family (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityOperationKind {
    /// Bind an explicit publisher principal, handshake key, PQ anchor, DID anchor, and recipient envelope key (`"bind_publisher_authority"`, wire code `1`).
    BindPublisherAuthority,
    /// Commit a zero-maintainer First Finder escrow deployment identity (`"commit_zero_maintainer_escrow"`, wire code `2`).
    CommitZeroMaintainerEscrow,
    /// Construct a `W3C CID v1.0` `RFC 9964` `AKP` / `Multikey` JCS `bytes64` DID anchor record (`"construct_did_anchor"`, wire code `3`).
    ConstructDidAnchor,
    /// Verify a `W3C CID v1.0` `bytes64` DID anchor record against expected principal and on-chain digest (`"verify_did_anchor"`, wire code `4`).
    VerifyDidAnchor,
}

/// Two-arm boundary admission return type for [`IdentityOperationKind`].
pub type IdentityOperationKindAdmissionReturn =
    Result<IdentityOperationKind, IdentityDeclarationError>;

/// Closed identity capability-layer identifier enforcing distinct key layers and custody classification (`IW-01`).
///
/// # Examples
///
/// ```
/// // Covers: IW-01, BRANCH-CAPABILITY-LAYER-CUSTODY-PROJECTION, BRANCH-CAPABILITY-LAYER-DISTINCT-KEYS-AND-REUSE-GUARD
/// // Contract: IdentityCapabilityLayer classifies PrincipalAccount as public (None) and every secret-bearing layer as CustodyProtected while forbidding key reuse between RecipientEnvelopeKey and signing/anchor layers.
/// // Arrange: IdentityCapabilityLayer::PrincipalAccount, RecipientEnvelopeKey, and PostQuantumAnchor.
/// // Act: inspect secret_material_kind, custody_class, admits_distinct_key_from, and forbids_key_reuse_with.
/// // Assert: PrincipalAccount projects None custody, RecipientEnvelopeKey and PostQuantumAnchor project CustodyProtected, distinct keys are admitted, and reuse between envelope and anchor layers is forbidden.
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use identity_port::declaration::IdentityCapabilityLayer;
///
/// // Arrange
/// let account = IdentityCapabilityLayer::PrincipalAccount;
/// let envelope = IdentityCapabilityLayer::RecipientEnvelopeKey;
/// let pq_anchor = IdentityCapabilityLayer::PostQuantumAnchor;
///
/// // Act
/// let account_custody = account.custody_class();
/// let envelope_kind = envelope.secret_material_kind();
/// let envelope_custody = envelope.custody_class();
/// let distinct_admitted = envelope.admits_distinct_key_from(pq_anchor);
/// let reuse_forbidden = envelope.forbids_key_reuse_with(pq_anchor);
///
/// // Assert
/// assert_eq!(account_custody, None);
/// assert_eq!(envelope_kind, Some(SecretMaterialKind::RecipientEnvelopeSecret));
/// assert_eq!(envelope_custody, Some(SecretCustodyClass::CustodyProtected));
/// assert!(distinct_admitted);
/// assert!(reuse_forbidden);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityCapabilityLayer {
    /// Public principal account layer (`"principal_account"`, wire code `1`).
    PrincipalAccount,
    /// Chain transaction signing layer (`"chain_signing"`, wire code `2`).
    ChainSigning,
    /// Handshake authentication signing layer (`"handshake_signing"`, wire code `3`).
    HandshakeSigning,
    /// Post-quantum `ML-DSA-87` anchor signing layer (`"post_quantum_anchor"`, wire code `4`).
    PostQuantumAnchor,
    /// Asymmetric recipient credential-envelope decryption layer (`"recipient_envelope_key"`, wire code `5`).
    RecipientEnvelopeKey,
    /// Encrypted at-rest key-custody wrapping layer (`"key_custody"`, wire code `6`).
    KeyCustody,
    /// Holder root account-recovery seed layer (`"account_recovery"`, wire code `7`).
    AccountRecovery,
}

/// Two-arm boundary admission return type for [`IdentityCapabilityLayer`].
pub type IdentityCapabilityLayerAdmissionReturn =
    Result<IdentityCapabilityLayer, IdentityDeclarationError>;

/// Closed input-slot identifier across `identity-port` operations (`1_u8..=9_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentitySlotIdentifier {
    /// Principal identifier slot (`"principal"`, wire code `1`).
    Principal,
    /// Handshake key-commitment slot (`"handshake_commitment"`, wire code `2`).
    HandshakeCommitment,
    /// Post-quantum `ML-DSA-87` anchor commitment slot (`"post_quantum_anchor"`, wire code `3`).
    PostQuantumAnchor,
    /// Recipient envelope public-key slot (`"envelope_public_key"`, wire code `4`).
    EnvelopePublicKey,
    /// Registration proof-of-possession statement slot (`"pop_statement"`, wire code `5`).
    PopStatement,
    /// Off-chain / on-chain DID document anchor slot (`"did_document"`, wire code `6`).
    DidDocument,
    /// Deployment identifier slot (`"deployment"`, wire code `7`).
    Deployment,
    /// Escrow parameter-set digest slot (`"escrow_parameter_set"`, wire code `8`).
    EscrowParameterSet,
    /// Upstream source-attestation slot (`"upstream_attestation"`, wire code `9`).
    UpstreamAttestation,
}

/// Two-arm boundary admission return type for [`IdentitySlotIdentifier`].
pub type IdentitySlotIdentifierAdmissionReturn =
    Result<IdentitySlotIdentifier, IdentityDeclarationError>;

/// Closed cross-slot relation identifier declared on [`super::IdentityMemberDeclaration`] (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentitySlotRelation {
    /// Chain-forms profile matches principal byte width (`"chain_forms_matches_principal_width"`, wire code `1`).
    ChainFormsMatchesPrincipalWidth,
    /// Envelope public-key algebra matches PoP statement algebra (`"envelope_key_matches_pop_algebra"`, wire code `2`).
    EnvelopeKeyMatchesPopAlgebra,
    /// Distinct `IW-01` capability layers are bound without prohibited key reuse (`"distinct_capability_layers_bound"`, wire code `3`).
    DistinctCapabilityLayersBound,
    /// `W3C CID v1.0` `RFC 9964` `AKP` DID profile forbids `priv` keys and mixed verification methods (`"did_profile_forbids_private_key_and_mixed_methods"`, wire code `4`).
    DidProfileForbidsPrivateKeyAndMixedMethods,
    /// Zero-maintainer escrow forbids maintainer commitments and finder publisher rights (`"escrow_forbids_maintainer_commitment_and_finder_rights"`, wire code `5`).
    EscrowForbidsMaintainerCommitmentAndFinderRights,
}

/// Two-arm boundary admission return type for [`IdentitySlotRelation`].
pub type IdentitySlotRelationAdmissionReturn =
    Result<IdentitySlotRelation, IdentityDeclarationError>;

/// Closed output-property identifier naming inherited output properties across `identity-port` operations (`1_u8..=8_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityOutputProperty {
    /// Bound principal identity (`"bound_principal"`, wire code `1`).
    BoundPrincipal,
    /// Handshake key-commitment binding (`"handshake_binding"`, wire code `2`).
    HandshakeBinding,
    /// Post-quantum `ML-DSA-87` anchor commitment (`"post_quantum_anchor"`, wire code `3`).
    PostQuantumAnchor,
    /// Verified or constructed DID anchor profile (`"did_profile"`, wire code `4`).
    DidProfile,
    /// Bound recipient envelope key form (`"recipient_envelope"`, wire code `5`).
    RecipientEnvelope,
    /// Committed escrow deployment identifier (`"escrow_deployment"`, wire code `6`).
    EscrowDeployment,
    /// Committed escrow parameter-set digest (`"escrow_parameter_set"`, wire code `7`).
    EscrowParameterSet,
    /// Recorded upstream source-attestation metadata (`"upstream_attestation"`, wire code `8`).
    UpstreamAttestation,
}

/// Two-arm boundary admission return type for [`IdentityOutputProperty`].
pub type IdentityOutputPropertyAdmissionReturn =
    Result<IdentityOutputProperty, IdentityDeclarationError>;

/// Closed single-variant finality mode enforcing that `identity-port` performs zero irreversible side effects and carries zero `reconcile` surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityFinalityMode {
    /// Pure in-process non-irreversible identity operation (`"non_irreversible"`, wire code `1`).
    NonIrreversible,
}

/// Two-arm boundary admission return type for [`IdentityFinalityMode`].
pub type IdentityFinalityModeAdmissionReturn =
    Result<IdentityFinalityMode, IdentityDeclarationError>;

/// Closed bounded form descriptor for [`super::PublisherAuthorityBindingProduct`] (`IW-01`, `IW-03`, `PC-01`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublisherAuthorityBindingFormDescriptor {
    /// Base EVM (`bytes20`) identity-binding form (`"base_evm_identity_binding"`, wire code `1`).
    BaseEvmIdentityBinding,
    /// Post-quantum `Chain_PQ` (`bytes64`) identity-binding form (`"chain_pq_identity_binding"`, wire code `2`).
    ChainPqIdentityBinding,
    /// Base EVM (`bytes20`) explicit-publisher authority form (`"base_evm_explicit_publisher"`, wire code `3`).
    BaseEvmExplicitPublisher,
    /// Post-quantum `Chain_PQ` (`bytes64`) explicit-publisher authority form (`"chain_pq_explicit_publisher"`, wire code `4`).
    ChainPqExplicitPublisher,
}

/// Two-arm boundary admission return type for [`PublisherAuthorityBindingFormDescriptor`].
pub type PublisherAuthorityBindingFormDescriptorAdmissionReturn =
    Result<PublisherAuthorityBindingFormDescriptor, IdentityDeclarationError>;

/// Closed bounded form descriptor for [`super::EscrowIdentityCommitmentProduct`] (`PC-02`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscrowIdentityCommitmentFormDescriptor {
    /// Initial zero-maintainer First Finder asset escrow commitment (`"initial_asset_escrow"`, wire code `1`).
    InitialAssetEscrow,
    /// Coexisting independent zero-maintainer escrow deployment commitment (`"coexisting_escrow_deployment"`, wire code `2`).
    CoexistingEscrowDeployment,
    /// Append-only replacement superseding a distinct non-zero dead root (`"append_only_dead_root_replacement"`, wire code `3`).
    AppendOnlyDeadRootReplacement,
}

/// Two-arm boundary admission return type for [`EscrowIdentityCommitmentFormDescriptor`].
pub type EscrowIdentityCommitmentFormDescriptorAdmissionReturn =
    Result<EscrowIdentityCommitmentFormDescriptor, IdentityDeclarationError>;

/// Closed bounded form descriptor for [`super::DidAnchorRecordProduct`] (`IW-03`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DidAnchorRecordFormDescriptor {
    /// Base EVM (`bytes20`) on-chain `bytes64` RFC 8785 JCS digest anchor (`"base_evm_on_chain_digest"`, wire code `1`).
    BaseEvmOnChainDigest,
    /// Post-quantum `Chain_PQ` (`bytes64`) on-chain `bytes64` RFC 8785 JCS digest anchor (`"chain_pq_on_chain_digest"`, wire code `2`).
    ChainPqOnChainDigest,
    /// Base EVM (`bytes20`) `W3C CID v1.0` `RFC 9964` `AKP` DID anchor (`"base_evm_rfc9964_akp"`, wire code `3`).
    BaseEvmRfc9964Akp,
    /// Post-quantum `Chain_PQ` (`bytes64`) `W3C CID v1.0` `RFC 9964` `AKP` DID anchor (`"chain_pq_rfc9964_akp"`, wire code `4`).
    ChainPqRfc9964Akp,
    /// Base EVM (`bytes20`) `W3C CID v1.0` `Multikey` DID anchor (`"base_evm_multikey"`, wire code `5`).
    BaseEvmMultikey,
    /// Post-quantum `Chain_PQ` (`bytes64`) `W3C CID v1.0` `Multikey` DID anchor (`"chain_pq_multikey"`, wire code `6`).
    ChainPqMultikey,
}

/// Two-arm boundary admission return type for [`DidAnchorRecordFormDescriptor`].
pub type DidAnchorRecordFormDescriptorAdmissionReturn =
    Result<DidAnchorRecordFormDescriptor, IdentityDeclarationError>;
