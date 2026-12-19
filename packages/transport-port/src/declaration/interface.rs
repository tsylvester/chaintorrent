//! Public constants, closed transport domain/member/operation/object-kind/relation/finality identifiers, boundary admission return aliases, and closed bounded form descriptors with input-slot inheritance projections for [`super`].

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use super::interface_declaration::TransportDeclarationError;

/// Maximum multi-homed compatible [`protocol_products::swarm_locators::SwarmLocatorProduct`] entries attached to one swarm object transfer envelope (`8`).
pub const MAX_TRANSPORT_LOCATOR_SET_COUNT: usize = 8;

/// Maximum source-tagged Layer-2 [`protocol_products::swarm_locators::CandidatePeerProduct`] endpoints injected into one transfer envelope (`256`).
pub const MAX_TRANSPORT_CANDIDATE_PEERS: usize = 256;

/// Maximum requested or verified pieces per transfer or translation batch (`1_024`).
pub const MAX_TRANSPORT_PIECE_BATCH_COUNT: usize = 1_024;

/// Maximum contiguous [`protocol_products::merkle_commitment::MerkleVerifiedSliceProduct`] frames composing one [`super::VerifiedTransportPiece`] (`16`).
pub const MAX_VERIFIED_SLICES_PER_PIECE: usize = 16;

/// Maximum single-piece verified payload byte length (`16_777_216`, `16 MiB`, `MAX_VERIFIED_SLICES_PER_PIECE * MAX_VERIFIED_SLICE_BYTES`).
pub const MAX_TRANSPORT_PIECE_PAYLOAD_BYTES: usize = 16_777_216;

/// Non-empty `39`-byte `NIST SP 800-185` `KMAC256` customization label isolating `transport-port` envelope fingerprints.
pub const TRANSPORT_DECLARATION_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.transport-port.envelope.v1";

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-name and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportDomain {
    /// Closed [`TransportDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`TransportIdentifier`] domain (`"member_identifier"`, wire code `2`).
    MemberIdentifier,
    /// Closed [`TransportObjectKind`] domain (`"object_kind"`, wire code `3`).
    ObjectKind,
    /// Closed [`TransportOperationKind`] domain (`"operation_kind"`, wire code `4`).
    OperationKind,
    /// Closed [`TransportInputSlot`] domain (`"input_slot"`, wire code `5`).
    InputSlot,
    /// Closed [`TransportSlotRelation`] domain (`"slot_relation"`, wire code `6`).
    SlotRelation,
    /// Closed [`TransportPieceVerificationAuthority`] domain (`"verification_authority"`, wire code `7`).
    VerificationAuthority,
    /// Closed [`TransportFinalityProfile`] domain (`"finality_profile"`, wire code `8`).
    FinalityProfile,
    /// Closed [`TransportCrashRepetitionPolicy`] domain (`"crash_repetition_policy"`, wire code `9`).
    CrashRepetitionPolicy,
    /// Closed [`TransportPostAdmissionRefusalCapability`] domain (`"post_admission_refusal_capability"`, wire code `10`).
    PostAdmissionRefusalCapability,
    /// Closed [`TransportCapabilityField`] domain (`"capability_field"`, wire code `11`).
    CapabilityField,
    /// Closed [`TransportPeerDialPolicy`] domain (`"peer_dial_policy"`, wire code `12`).
    PeerDialPolicy,
    /// Closed [`TransportDialingOperationKind`] domain (`"dialing_operation_kind"`, wire code `13`).
    DialingOperationKind,
}

/// Two-arm boundary admission return type for [`TransportDomain`].
pub type TransportDomainAdmissionReturn = Result<TransportDomain, TransportDeclarationError>;

/// Closed member identifier enumerating shipped `transport-port` adapter packages (`SW-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportIdentifier {
    /// Shipped `rqbit` swarm transport adapter (`"rqbit"`, wire code `1`).
    Rqbit,
}

/// Two-arm boundary admission return type for [`TransportIdentifier`].
pub type TransportIdentifierAdmissionReturn =
    Result<TransportIdentifier, TransportDeclarationError>;

/// Closed swarm object kind restricting transport to opaque ciphertexts and independent per-parameter-set header sidecars (`SW-01`, `EC-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, EC-02@v3, BRANCH-IDENTIFIER-SPELLING@v2, BRANCH-IDENTIFIER-WIRE-CODE@v2, BRANCH-IDENTIFIER-DOMAIN-PROJECTION@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2
/// // Contract: TransportObjectKind maps each variant to distinct canonical spellings, nonzero wire codes, Merkle roles, and locator scopes that round-trip boundary admission.
/// // Arrange: TransportObjectKind::DeploymentCiphertext, HeaderSidecar, and RootScopedCiphertext.
/// // Act: project name, wire_code, merkle_object_role, and locator_scope, and admit via try_from_name and try_from_wire_code.
/// // Assert: spellings, wire codes (1..=3), Merkle roles, and locator scopes match declarations and round-trip cleanly.
/// use protocol_products::merkle_commitment::MerkleObjectRole;
/// use protocol_products::swarm_locators::SwarmLocatorScope;
/// use transport_port::declaration::{TransportDeclarationError, TransportObjectKind};
///
/// // Arrange
/// let ciphertext = TransportObjectKind::DeploymentCiphertext;
/// let sidecar = TransportObjectKind::HeaderSidecar;
/// let root_only = TransportObjectKind::RootScopedCiphertext;
///
/// // Act
/// let admitted_by_name = TransportObjectKind::try_from_name(sidecar.name())?;
/// let admitted_by_code = TransportObjectKind::try_from_wire_code(root_only.wire_code())?;
///
/// // Assert
/// assert_eq!(ciphertext.name(), "deployment_ciphertext");
/// assert_eq!(ciphertext.wire_code(), 1_u8);
/// assert_eq!(ciphertext.merkle_object_role(), MerkleObjectRole::Ciphertext);
/// assert_eq!(ciphertext.locator_scope(), SwarmLocatorScope::DeploymentCiphertext);
/// assert_eq!(sidecar.merkle_object_role(), MerkleObjectRole::Sidecar);
/// assert_eq!(sidecar.locator_scope(), SwarmLocatorScope::DeploymentSidecar);
/// assert_eq!(root_only.locator_scope(), SwarmLocatorScope::RootOnly);
/// assert_eq!(admitted_by_name, TransportObjectKind::HeaderSidecar);
/// assert_eq!(admitted_by_code, TransportObjectKind::RootScopedCiphertext);
/// # Ok::<(), TransportDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportObjectKind {
    /// Registry-assigned `DeploymentId`-scoped ciphertext swarm object (`"deployment_ciphertext"`, wire code `1`).
    DeploymentCiphertext,
    /// Independent `(DeploymentId, ParameterSetDigest)`-scoped header-sidecar swarm object (`"header_sidecar"`, wire code `2`).
    HeaderSidecar,
    /// Content-root-only ciphertext swarm object (`"root_scoped_ciphertext"`, wire code `3`).
    RootScopedCiphertext,
}

/// Two-arm boundary admission return type for [`TransportObjectKind`].
pub type TransportObjectKindAdmissionReturn =
    Result<TransportObjectKind, TransportDeclarationError>;

/// Closed cohesive transport capability operation identifier (`SW-01`, `SW-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportOperationKind {
    /// Adapter-owned translation from authenticated `bytes64` object bytes into a `SwarmLocatorProduct` (`"translate_root_to_locator"`, wire code `1`).
    TranslateRootToLocator,
    /// Resumable swarm piece acquisition emitting streaming-Merkle-verified piece slices (`"acquire_verified_pieces"`, wire code `2`).
    AcquireVerifiedPieces,
    /// Verified swarm object staging for peer seeding (`"stage_verified_object_for_seeding"`, wire code `3`).
    StageVerifiedObjectForSeeding,
}

/// Two-arm boundary admission return type for [`TransportOperationKind`].
pub type TransportOperationKindAdmissionReturn =
    Result<TransportOperationKind, TransportDeclarationError>;

/// Closed input-slot identifier naming the slots from which output form descriptors inherit properties.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportInputSlot {
    /// Swarm object target slot (`"object_target"`, wire code `1`).
    ObjectTarget,
    /// Merkle outboard slot (`"outboard"`, wire code `2`).
    Outboard,
    /// Verified piece batch slot (`"verified_pieces"`, wire code `3`).
    VerifiedPieces,
    /// Swarm locators slot (`"swarm_locators"`, wire code `4`).
    SwarmLocators,
    /// Candidate peers slot (`"candidate_peers"`, wire code `5`).
    CandidatePeers,
}

/// Two-arm boundary admission return type for [`TransportInputSlot`].
pub type TransportInputSlotAdmissionReturn = Result<TransportInputSlot, TransportDeclarationError>;

/// Closed cross-slot invariant relation identifier enforced across fold provenance and receipt validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportSlotRelation {
    /// Object target and Merkle outboard share identical `CommitmentSchemeId` and `MerkleRoot` (`"target_and_outboard_share_scheme_and_root"`, wire code `1`).
    TargetAndOutboardShareSchemeAndRoot,
    /// Object target and verified slices share role, scheme, `MerkleRoot`, and byte extent (`"target_and_verified_slices_share_role_scheme_root_and_extent"`, wire code `2`).
    TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent,
    /// Object target and swarm locators share scope, identities, and `MerkleRoot` (`"target_and_locators_share_scope_identities_and_root"`, wire code `3`).
    TargetAndLocatorsShareScopeIdentitiesAndRoot,
    /// Object target and candidate peers share `CommitmentSchemeId` and `MerkleRoot` (`"target_and_candidate_peers_share_scheme_and_root"`, wire code `4`).
    TargetAndCandidatePeersShareSchemeAndRoot,
    /// Verified pieces cover the exact requested geometry spans (`"verified_pieces_cover_requested_geometry_spans"`, wire code `5`).
    VerifiedPiecesCoverRequestedGeometrySpans,
}

/// Two-arm boundary admission return type for [`TransportSlotRelation`].
pub type TransportSlotRelationAdmissionReturn =
    Result<TransportSlotRelation, TransportDeclarationError>;

/// Closed piece-verification authority identifier recording that legacy transport piece hashes are compatibility framing only (`SW-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportPieceVerificationAuthority {
    /// Every piece must verify against its authenticated `bytes64` `MerkleRoot` under `CommitmentSchemeId` (`"streaming_merkle_root_only"`, wire code `1`).
    StreamingMerkleRootOnly,
}

/// Two-arm boundary admission return type for [`TransportPieceVerificationAuthority`].
pub type TransportPieceVerificationAuthorityAdmissionReturn =
    Result<TransportPieceVerificationAuthority, TransportDeclarationError>;

/// Closed stage finality profile identifier for `transport-port` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportFinalityProfile {
    /// Non-irreversible swarm transfer and root-to-locator translation (`"non_irreversible"`, wire code `1`).
    NonIrreversible,
}

/// Two-arm boundary admission return type for [`TransportFinalityProfile`].
pub type TransportFinalityProfileAdmissionReturn =
    Result<TransportFinalityProfile, TransportDeclarationError>;

/// Closed crash-repetition policy identifier for `transport-port` operations (`SW-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportCrashRepetitionPolicy {
    /// Interrupted transfers repeat safely across bounded missing-piece windows (`"idempotent_retryable_by_piece_window"`, wire code `1`).
    IdempotentRetryableByPieceWindow,
}

/// Two-arm boundary admission return type for [`TransportCrashRepetitionPolicy`].
pub type TransportCrashRepetitionPolicyAdmissionReturn =
    Result<TransportCrashRepetitionPolicy, TransportDeclarationError>;

/// Closed post-admission refusal capability identifier for `transport-port` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportPostAdmissionRefusalCapability {
    /// Untrusted remote peers can serve corrupted pieces or disconnect after plan admission (`"can_raise_value_or_pre_effect_failure"`, wire code `1`).
    CanRaiseValueOrPreEffectFailure,
}

/// Two-arm boundary admission return type for [`TransportPostAdmissionRefusalCapability`].
pub type TransportPostAdmissionRefusalCapabilityAdmissionReturn =
    Result<TransportPostAdmissionRefusalCapability, TransportDeclarationError>;

/// Closed identifier naming every holder-scope and member-declaration capability-set field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportCapabilityField {
    /// [`super::TransportHolderScope`] `allowed_operations` field (`"allowed_operations"`, wire code `1`).
    AllowedOperations,
    /// [`super::TransportHolderScope`] `allowed_object_kinds` field (`"allowed_object_kinds"`, wire code `2`).
    AllowedObjectKinds,
    /// [`super::TransportHolderScope`] `allowed_locator_kinds` field (`"allowed_locator_kinds"`, wire code `3`).
    AllowedLocatorKinds,
    /// [`super::TransportHolderScope`] `allowed_peer_dial_policies` field (`"allowed_peer_dial_policies"`, wire code `4`).
    AllowedPeerDialPolicies,
    /// [`super::TransportDeclaration`] `supported_operations` field (`"supported_operations"`, wire code `5`).
    SupportedOperations,
    /// [`super::TransportDeclaration`] `accepted_object_kinds` field (`"accepted_object_kinds"`, wire code `6`).
    AcceptedObjectKinds,
    /// [`super::TransportDeclaration`] `accepted_commitment_schemes` field (`"accepted_commitment_schemes"`, wire code `7`).
    AcceptedCommitmentSchemes,
    /// [`super::TransportDeclaration`] `accepted_locator_kinds` field (`"accepted_locator_kinds"`, wire code `8`).
    AcceptedLocatorKinds,
    /// [`super::TransportDeclaration`] `accepted_merkle_codecs` field (`"accepted_merkle_codecs"`, wire code `9`).
    AcceptedMerkleCodecs,
    /// [`super::TransportDeclaration`] `accepted_swarm_codecs` field (`"accepted_swarm_codecs"`, wire code `10`).
    AcceptedSwarmCodecs,
    /// [`super::TransportDeclaration`] `accepted_geometry_forms` field (`"accepted_geometry_forms"`, wire code `11`).
    AcceptedGeometryForms,
    /// [`super::TransportDeclaration`] `accepted_peer_dial_policies` field (`"accepted_peer_dial_policies"`, wire code `12`).
    AcceptedPeerDialPolicies,
    /// [`super::TransportDeclaration`] `required_slot_relations` field (`"required_slot_relations"`, wire code `13`).
    RequiredSlotRelations,
}

/// Two-arm boundary admission return type for [`TransportCapabilityField`].
pub type TransportCapabilityFieldAdmissionReturn =
    Result<TransportCapabilityField, TransportDeclarationError>;

/// Closed bogon-filtered peer dial policy identifier making `CandidatePeerPolicy::ObservedUnfiltered` unrepresentable in typed transport constructors.
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECLARATION-INFALLIBLE
/// // Contract: TransportDeclaration::from_admitted constructs a cohesive bogon-filtered member declaration infallibly with zero runtime checks.
/// // Arrange: AdmittedTransportDeclarationParams for TransportIdentifier::Rqbit with GlobalUnicastAdmitted peer dial policy.
/// // Act: construct TransportDeclaration via TransportDeclaration::from_admitted.
/// // Assert: declaration covers all cohesive TransportOperationKind::ALL operations, all TransportSlotRelation::ALL relations, and GlobalUnicastAdmitted policy.
/// use std::collections::BTreeSet;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use protocol_products::swarm_locators::{
///     CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
/// };
/// use transport_port::declaration::{
///     AdmittedTransportDeclarationParams, TransportCrashRepetitionPolicy, TransportDeclaration,
///     TransportFinalityProfile, TransportIdentifier, TransportObjectKind, TransportOperationKind,
///     TransportPeerDialPolicy, TransportPieceVerificationAuthority,
///     TransportPostAdmissionRefusalCapability, TransportSlotRelation,
/// };
///
/// // Arrange
/// let geometry_form = PieceGeometryForm::FieldFrame {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     extent_width: ExtentWireWidth::SixtyFour,
/// };
///
/// // Act
/// let declaration = TransportDeclaration::from_admitted(AdmittedTransportDeclarationParams {
///     identifier: TransportIdentifier::Rqbit,
///     first_object_kind: TransportObjectKind::DeploymentCiphertext,
///     additional_object_kinds: BTreeSet::new(),
///     first_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     additional_commitment_schemes: BTreeSet::new(),
///     first_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     additional_locator_kinds: BTreeSet::new(),
///     first_merkle_codec: MerkleCodecKind::FieldFrame,
///     additional_merkle_codecs: BTreeSet::new(),
///     first_swarm_codec: SwarmCodecKind::FieldFrame,
///     additional_swarm_codecs: BTreeSet::new(),
///     first_geometry_form: geometry_form,
///     additional_geometry_forms: BTreeSet::new(),
///     first_peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
///     additional_peer_dial_policies: BTreeSet::new(),
///     verification_authority: TransportPieceVerificationAuthority::StreamingMerkleRootOnly,
///     finality_profile: TransportFinalityProfile::NonIrreversible,
///     crash_repetition_policy: TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow,
///     post_admission_refusal_capability:
///         TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure,
/// });
///
/// // Assert
/// assert_eq!(declaration.supported_operations().len(), TransportOperationKind::ALL.len());
/// assert_eq!(declaration.required_slot_relations().len(), TransportSlotRelation::ALL.len());
/// assert!(
///     declaration
///         .accepted_peer_dial_policies()
///         .contains(&CandidatePeerPolicy::GlobalUnicastAdmitted)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportPeerDialPolicy {
    /// Admits loopback, private/LAN, and global-unicast peers while blocking bogons (`"local_network_admitted"`, wire code `1`).
    LocalNetworkAdmitted,
    /// Admits strictly global-unicast peers and non-local DNS relay authorities (`"global_unicast_admitted"`, wire code `2`).
    GlobalUnicastAdmitted,
}

/// Two-arm boundary admission return type for [`TransportPeerDialPolicy`].
pub type TransportPeerDialPolicyAdmissionReturn =
    Result<TransportPeerDialPolicy, TransportDeclarationError>;

/// Closed network-peer dialing transport operation identifier excluding [`TransportOperationKind::TranslateRootToLocator`].
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, SW-06@v2, BRANCH-DIALING-OPERATION-NARROWING, BRANCH-IDENTIFIER-DOMAIN-PROJECTION@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2, BRANCH-CLOSED-SET-ORDER@v2
/// // Contract: TransportDialingOperationKind narrows TransportOperationKind without runtime re-checks, projects into bogon-filtered operations/policies, refuses unknown boundary names and zero wire codes, and orders strictly ascending across ALL.
/// // Arrange: TranslateRootToLocator and AcquireVerifiedPieces operations, GlobalUnicastAdmitted peer dial policy, and invalid name/wire-code boundary inputs.
/// // Act: invoke narrow, into_operation_kind, into_candidate_peer_policy, try_from_name, try_from_wire_code, and Ord comparisons.
/// // Assert: narrowing partitions translation from dialing, domain projections match, invalid boundary inputs return UnknownIdentifierName and UnknownWireCode, and ALL slices ascend strictly.
/// use protocol_products::swarm_locators::CandidatePeerPolicy;
/// use transport_port::declaration::{
///     TransportDeclarationError, TransportDialingOperationKind,
///     TransportDialingOperationNarrowing, TransportDomain, TransportOperationKind,
///     TransportPeerDialPolicy,
/// };
///
/// // Arrange
/// let translate = TransportOperationKind::TranslateRootToLocator;
/// let acquire = TransportOperationKind::AcquireVerifiedPieces;
/// let policy = TransportPeerDialPolicy::GlobalUnicastAdmitted;
///
/// // Act
/// let narrowed_translate = TransportDialingOperationKind::narrow(translate);
/// let narrowed_acquire = TransportDialingOperationKind::narrow(acquire);
/// let bad_name = TransportPeerDialPolicy::try_from_name("observed_unfiltered");
/// let bad_code = TransportDialingOperationKind::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(
///     narrowed_translate,
///     TransportDialingOperationNarrowing::TranslationOnly(
///         TransportOperationKind::TranslateRootToLocator
///     )
/// );
/// assert_eq!(
///     narrowed_acquire,
///     TransportDialingOperationNarrowing::Dialing(
///         TransportDialingOperationKind::AcquireVerifiedPieces
///     )
/// );
/// assert_eq!(
///     TransportDialingOperationKind::AcquireVerifiedPieces.into_operation_kind(),
///     TransportOperationKind::AcquireVerifiedPieces
/// );
/// assert_eq!(
///     policy.into_candidate_peer_policy(),
///     CandidatePeerPolicy::GlobalUnicastAdmitted
/// );
/// assert_eq!(
///     bad_name,
///     Err(TransportDeclarationError::UnknownIdentifierName {
///         domain: TransportDomain::PeerDialPolicy,
///         unrecognized_name: String::from("observed_unfiltered"),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(TransportDeclarationError::UnknownWireCode {
///         domain: TransportDomain::DialingOperationKind,
///         wire_code: 0_u8,
///     })
/// );
/// assert!(TransportPeerDialPolicy::ALL[0] < TransportPeerDialPolicy::ALL[1]);
/// assert!(TransportDialingOperationKind::ALL[0] < TransportDialingOperationKind::ALL[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportDialingOperationKind {
    /// Resumable swarm piece acquisition over network peers (`"acquire_verified_pieces"`, wire code `1`).
    AcquireVerifiedPieces,
    /// Verified swarm object staging for peer seeding (`"stage_verified_object_for_seeding"`, wire code `2`).
    StageVerifiedObjectForSeeding,
}

/// Two-arm boundary admission return type for [`TransportDialingOperationKind`].
pub type TransportDialingOperationKindAdmissionReturn =
    Result<TransportDialingOperationKind, TransportDeclarationError>;

/// Closed total narrowing outcome returned by [`TransportDialingOperationKind::narrow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportDialingOperationNarrowing {
    /// Non-dialing root-to-locator translation operation (`TransportOperationKind::TranslateRootToLocator`).
    TranslationOnly(TransportOperationKind),
    /// Network-peer dialing operation narrowed to [`TransportDialingOperationKind`].
    Dialing(TransportDialingOperationKind),
}

/// Closed field-origin descriptor recording whether an output form property is inherited from an input slot, fixed by stage plan parameters, or fixed by member declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportFieldOrigin {
    /// Inherited from the named [`TransportInputSlot`].
    InputSlot(TransportInputSlot),
    /// Fixed by [`super::TransportStagePlanParams`].
    StagePlanParams,
    /// Fixed by [`super::TransportDeclaration`].
    MemberDeclaration,
}

/// Explicit per-field inheritance projection for a `transport-port` output form descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportOutputFieldInheritance {
    /// Origin fixing `object_kind`.
    pub object_kind_origin: TransportFieldOrigin,
    /// Origin fixing `commitment_scheme_id`.
    pub commitment_scheme_origin: TransportFieldOrigin,
    /// Origin fixing `merkle_codec_kind`.
    pub merkle_codec_origin: TransportFieldOrigin,
    /// Origin fixing `geometry_form`.
    pub geometry_form_origin: TransportFieldOrigin,
    /// Origin fixing `locator_kind`.
    pub locator_kind_origin: TransportFieldOrigin,
    /// Origin fixing `swarm_codec_kind`.
    pub swarm_codec_origin: TransportFieldOrigin,
}

/// Closed bounded form descriptor for [`super::SwarmObjectTarget`] (`96` closed combinations).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, EC-02@v3, BRANCH-FORM-DESCRIPTOR-SLOT-PROJECTION, BRANCH-OUTPUT-FORM-INHERITANCE
/// // Contract: TransportObjectTargetForm and TransportLocatorTranslationForm deterministically project slot form descriptors and input-slot inheritance without runtime payload values.
/// // Arrange: a HeaderSidecar TransportObjectTargetForm and a BitTorrentV1 TransportLocatorTranslationForm.
/// // Act: project deployment_id_form, parameter_set_digest_form, merkle_root_form, swarm_locator_form, and field_inheritance.
/// // Assert: HeaderSidecar requires both identity products and Sidecar Merkle root form, and translation inherits target fields from ObjectTarget and locator fields from StagePlanParams.
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
/// };
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};
/// use transport_port::declaration::{
///     TransportFieldOrigin, TransportInputSlot, TransportLocatorTranslationForm,
///     TransportObjectKind, TransportObjectTargetForm,
/// };
///
/// // Arrange
/// let target_form = TransportObjectTargetForm {
///     object_kind: TransportObjectKind::HeaderSidecar,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     geometry_form: PieceGeometryForm::FieldFrame {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
/// };
/// let translation_form = TransportLocatorTranslationForm {
///     target_form,
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
/// };
///
/// // Act
/// let dep_form = target_form.deployment_id_form();
/// let param_form = target_form.parameter_set_digest_form();
/// let root_form = target_form.merkle_root_form();
/// let locator_form = translation_form.swarm_locator_form();
/// let inheritance = translation_form.field_inheritance();
///
/// // Assert
/// assert_eq!(dep_form, Some(DeploymentIdFormDescriptor::CanonicalBytes64));
/// assert_eq!(param_form, Some(ParameterSetDigestFormDescriptor::CanonicalBytes64));
/// assert_eq!(
///     root_form,
///     MerkleRootForm::Sidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }
/// );
/// assert_eq!(
///     locator_form,
///     SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     }
/// );
/// assert_eq!(
///     inheritance.object_kind_origin,
///     TransportFieldOrigin::InputSlot(TransportInputSlot::ObjectTarget)
/// );
/// assert_eq!(inheritance.locator_kind_origin, TransportFieldOrigin::StagePlanParams);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportObjectTargetForm {
    /// Swarm object classification (`DeploymentCiphertext`, `HeaderSidecar`, or `RootScopedCiphertext`).
    pub object_kind: TransportObjectKind,
    /// Active verified-streaming Merkle commitment scheme (`CtMerkle512_4kV1` or `Blake3Bao1k`).
    pub commitment_scheme_id: CommitmentSchemeId,
    /// Canonical wire framing codec for Merkle commitment products.
    pub merkle_codec_kind: MerkleCodecKind,
    /// Canonical piece geometry form descriptor.
    pub geometry_form: PieceGeometryForm,
}

/// Closed bounded form descriptor for [`super::TransportLocatorTranslationProduct`] (`384` closed combinations).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportLocatorTranslationForm {
    /// Expected target form descriptor inherited from `TransportInputSlot::ObjectTarget`.
    pub target_form: TransportObjectTargetForm,
    /// Emitted swarm locator addressing family fixed by stage plan parameters.
    pub locator_kind: SwarmLocatorKind,
    /// Canonical wire framing codec for the emitted `SwarmLocatorProduct`.
    pub swarm_codec_kind: SwarmCodecKind,
}

/// Closed bounded form descriptor for [`super::TransportTransferEnvelope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportTransferEnvelopeForm {
    /// Form descriptor for [`super::RootToLocatorTranslationEnvelope`].
    TranslateRootToLocator {
        /// Swarm object target form descriptor.
        target_form: TransportObjectTargetForm,
        /// Swarm locator family requested from translation.
        emitted_locator_kind: SwarmLocatorKind,
        /// Swarm codec kind requested for the translated locator product.
        emitted_swarm_codec_kind: SwarmCodecKind,
    },
    /// Form descriptor for [`super::PieceAcquisitionTransferEnvelope`].
    AcquireVerifiedPieces {
        /// Swarm object target form descriptor.
        target_form: TransportObjectTargetForm,
        /// Accepted swarm locator family on `locators`.
        accepted_locator_kind: SwarmLocatorKind,
        /// Canonical wire codec kind on `locators` and `candidate_peers`.
        swarm_codec_kind: SwarmCodecKind,
        /// Bogon-filtered peer dial policy on `candidate_peers`.
        candidate_peer_policy: CandidatePeerPolicy,
    },
    /// Form descriptor for [`super::ObjectSeedingTransferEnvelope`].
    StageVerifiedObjectForSeeding {
        /// Swarm object target form descriptor.
        target_form: TransportObjectTargetForm,
        /// Accepted swarm locator family on `locators`.
        locator_kind: SwarmLocatorKind,
        /// Canonical wire codec kind on `locators` and `candidate_peers`.
        swarm_codec_kind: SwarmCodecKind,
        /// Bogon-filtered peer dial policy on `candidate_peers`.
        candidate_peer_policy: CandidatePeerPolicy,
    },
}

/// Closed bounded form descriptor for [`super::TransportFamilyOutput`] (`1_152` closed combinations).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportVerifiedOutputForm {
    /// Output form descriptor for [`super::TransportLocatorTranslationProduct`].
    LocatorTranslation(TransportLocatorTranslationForm),
    /// Output form descriptor for [`super::VerifiedPieceAcquisitionOutput`].
    VerifiedPieceBatch {
        /// Inherited swarm object target form descriptor.
        target_form: TransportObjectTargetForm,
        /// Inherited swarm locator family from `TransportInputSlot::SwarmLocators`.
        locator_kind: SwarmLocatorKind,
        /// Inherited swarm wire codec kind from `TransportInputSlot::SwarmLocators`.
        swarm_codec_kind: SwarmCodecKind,
    },
    /// Output form descriptor for [`super::VerifiedSeedStagingOutput`].
    StagedSeedReceipt {
        /// Inherited swarm object target form descriptor.
        target_form: TransportObjectTargetForm,
        /// Inherited swarm locator family from `TransportInputSlot::SwarmLocators`.
        locator_kind: SwarmLocatorKind,
        /// Inherited swarm wire codec kind from `TransportInputSlot::SwarmLocators`.
        swarm_codec_kind: SwarmCodecKind,
    },
}
