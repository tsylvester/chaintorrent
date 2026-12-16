//! Stage plan parameters, input and output boundary envelopes, slot-inheritance rules, and static member declaration
//! types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleObjectRole, MerkleOutboardForm, MerkleOutboardProduct, MerkleRootForm, MerkleRootProduct,
    MerkleVerificationSecretForm, MerkleVerificationSecretProduct, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, PlaintextRootDisclosureMode,
};

use super::interface::{
    HashingByteInputRole, HashingCrashRepetition, HashingCrossSlotRelation,
    HashingCustomizationMode, HashingDeclarationError, HashingDomainTag, HashingEffectProfile,
    HashingIdentifier, HashingInheritedProperty, HashingInputSlot,
    HashingPostAdmissionRefusalBehavior, HashingSecurityTier,
};
use super::interface_products::{
    HashingByteInputForm, HashingByteInputProduct, HashingBytes64DigestForm,
    HashingBytes64DigestProduct, HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingSecretInputForm, HashingSecretInputProduct, HashingSecretXofOutputForm,
    HashingSecretXofOutputProduct, HashingSingleUseInputForm, HashingSingleUseInputProduct,
    HashingSliceRangeForm, HashingSliceRangeProduct, HashingVerifiedBytesForm,
    HashingVerifiedBytesProduct, HashingXofOutputForm, HashingXofOutputProduct,
};

/// Closed output target selector for `ExpandXof` stage plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingXofOutputTarget {
    /// Public non-secret extendable-output stream of `output_byte_length` bytes (`1..=MAX_HASHING_XOF_OUTPUT_BYTES`).
    PublicBytes {
        /// Fixed output stream length in bytes.
        output_byte_length: u32,
    },
    /// Secret-wrapped extendable-output stream governed by `output_secret_form`.
    SecretMaterial {
        /// Closed secret form descriptor (`1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`).
        output_secret_form: SecretFormDescriptor,
    },
}

/// Closed stage plan parameters fixing pre-run output forms across all [`super::HashingOperationKind`] arms.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingStagePlanParams {
    /// Merkle root commitment stage parameters.
    CommitMerkle {
        /// Target closed [`MerkleRootForm`] emitted by the commitment stage.
        target_root_form: MerkleRootForm,
        /// Whether pre-order Bao [`MerkleOutboardProduct`] emission is enabled alongside the root.
        emit_outboard: bool,
    },
    /// Verified Bao slice extraction stage parameters.
    ExtractVerifiedSlice {
        /// Static upper bound on extracted verified slice payload bytes (`<= MAX_VERIFIED_SLICE_BYTES`).
        max_slice_bytes: u32,
    },
    /// Candidate Bao slice proof verification stage parameters.
    VerifySliceProof {
        /// Static upper bound on verified slice payload bytes (`<= MAX_VERIFIED_SLICE_BYTES`).
        max_slice_bytes: u32,
    },
    /// Custody-challenge response generation stage parameters.
    AnswerCustodyChallenge {
        /// Canonical wire framing codec selected for the emitted `AuditPacket`.
        output_codec_kind: MerkleCodecKind,
    },
    /// Custody-challenge response auditing stage parameters.
    AuditCustodyResponse,
    /// Fixed `64`-byte non-scalar digest stage parameters.
    DigestBytes64 {
        /// Required hashing security tier checked by the DAG fold.
        expected_security_tier: HashingSecurityTier,
        /// Validated domain-separation customization tag.
        domain_tag: HashingDomainTag,
        /// Optional `64`-byte secret output form when confidential input requires secret output custody.
        secret_output_form: Option<SecretFormDescriptor>,
    },
    /// Extendable-output (`XOF`) derivation stage parameters.
    ExpandXof {
        /// Required hashing security tier checked by the DAG fold.
        expected_security_tier: HashingSecurityTier,
        /// Validated domain-separation customization tag.
        domain_tag: HashingDomainTag,
        /// Public byte-length or secret-form output target.
        output_target: HashingXofOutputTarget,
    },
}

/// Closed form descriptor for the primary digest/XOF source slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingDigestSourceForm {
    /// Public byte input form.
    PublicBytes(HashingByteInputForm),
    /// Multi-use secret input form.
    SecretMaterial(HashingSecretInputForm),
    /// Move-only single-use input form.
    SingleUseMaterial(HashingSingleUseInputForm),
}

/// Move-aware primary input envelope for `DigestBytes64` and `ExpandXof`.
#[derive(Debug)]
pub enum HashingDigestSourceInput {
    /// Public byte input product.
    PublicBytes(HashingByteInputProduct),
    /// Multi-use secret input product.
    SecretMaterial(HashingSecretInputProduct),
    /// Move-only single-use input product.
    SingleUseMaterial(HashingSingleUseInputProduct),
}

/// Closed input form descriptor spanning all [`super::HashingOperationKind`] arms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingInputForm {
    /// Input slot forms for `CommitMerkle`.
    CommitMerkle {
        /// Raw object payload byte input form.
        payload_bytes: HashingByteInputForm,
        /// Optional keyed-plaintext verification secret form.
        verification_secret: Option<MerkleVerificationSecretForm>,
    },
    /// Input slot forms for `ExtractVerifiedSlice`.
    ExtractVerifiedSlice {
        /// Committed object byte input form.
        object_bytes: HashingByteInputForm,
        /// Pre-order Bao outboard form.
        outboard: MerkleOutboardForm,
        /// Requested slice byte-range form.
        slice_range: HashingSliceRangeForm,
        /// Optional keyed-plaintext verification secret form.
        verification_secret: Option<MerkleVerificationSecretForm>,
    },
    /// Input slot forms for `VerifySliceProof`.
    VerifySliceProof {
        /// Expected Merkle root commitment form.
        expected_root: MerkleRootForm,
        /// Candidate verified slice proof form.
        candidate_slice: MerkleVerifiedSliceForm,
        /// Optional keyed-plaintext verification secret form.
        verification_secret: Option<MerkleVerificationSecretForm>,
    },
    /// Input slot forms for `AnswerCustodyChallenge`.
    AnswerCustodyChallenge {
        /// Committed object byte input form.
        object_bytes: HashingByteInputForm,
        /// Optional precomputed pre-order Bao outboard form.
        outboard: Option<MerkleOutboardForm>,
        /// Incoming `Request`-phase custody challenge form.
        challenge_request: MerkleCustodyChallengeForm,
        /// Optional keyed-plaintext verification secret form.
        verification_secret: Option<MerkleVerificationSecretForm>,
    },
    /// Input slot forms for `AuditCustodyResponse`.
    AuditCustodyResponse {
        /// Issued `Request`-phase custody challenge form.
        challenge_request: MerkleCustodyChallengeForm,
        /// Received `AuditPacket`-phase custody challenge response form.
        audit_packet: MerkleCustodyChallengeForm,
        /// Optional keyed-plaintext verification secret form.
        verification_secret: Option<MerkleVerificationSecretForm>,
    },
    /// Input slot forms for `DigestBytes64`.
    DigestBytes64 {
        /// Optional public transcript prefix byte input form.
        public_prefix: Option<HashingByteInputForm>,
        /// Primary public, secret, or single-use source form.
        source: HashingDigestSourceForm,
    },
    /// Input slot forms for `ExpandXof`.
    ExpandXof {
        /// Optional public transcript prefix byte input form.
        public_prefix: Option<HashingByteInputForm>,
        /// Primary public, secret, or single-use source form.
        source: HashingDigestSourceForm,
    },
}

/// Move-aware family input boundary envelope spanning all [`super::HashingOperationKind`] arms.
#[derive(Debug)]
pub enum HashingInput {
    /// Input products for `CommitMerkle`.
    CommitMerkle {
        /// Raw object payload byte input product.
        payload_bytes: HashingByteInputProduct,
        /// Optional keyed-plaintext verification secret product.
        verification_secret: Option<MerkleVerificationSecretProduct>,
    },
    /// Input products for `ExtractVerifiedSlice`.
    ExtractVerifiedSlice {
        /// Committed object byte input product.
        object_bytes: HashingByteInputProduct,
        /// Pre-order Bao outboard product.
        outboard: MerkleOutboardProduct,
        /// Requested slice byte-range product.
        slice_range: HashingSliceRangeProduct,
        /// Optional keyed-plaintext verification secret product.
        verification_secret: Option<MerkleVerificationSecretProduct>,
    },
    /// Input products for `VerifySliceProof`.
    VerifySliceProof {
        /// Expected Merkle root commitment product.
        expected_root: MerkleRootProduct,
        /// Candidate verified slice proof product.
        candidate_slice: MerkleVerifiedSliceProduct,
        /// Optional keyed-plaintext verification secret product.
        verification_secret: Option<MerkleVerificationSecretProduct>,
    },
    /// Input products for `AnswerCustodyChallenge`.
    AnswerCustodyChallenge {
        /// Committed object byte input product.
        object_bytes: HashingByteInputProduct,
        /// Optional precomputed pre-order Bao outboard product.
        outboard: Option<MerkleOutboardProduct>,
        /// Incoming `Request`-phase custody challenge product.
        challenge_request: MerkleCustodyChallengeProduct,
        /// Optional keyed-plaintext verification secret product.
        verification_secret: Option<MerkleVerificationSecretProduct>,
    },
    /// Input products for `AuditCustodyResponse`.
    AuditCustodyResponse {
        /// Issued `Request`-phase custody challenge product.
        challenge_request: MerkleCustodyChallengeProduct,
        /// Received `AuditPacket`-phase custody challenge response product.
        audit_packet: MerkleCustodyChallengeProduct,
        /// Optional keyed-plaintext verification secret product.
        verification_secret: Option<MerkleVerificationSecretProduct>,
    },
    /// Input products for `DigestBytes64`.
    DigestBytes64 {
        /// Optional public transcript prefix byte input product.
        public_prefix: Option<HashingByteInputProduct>,
        /// Primary public, secret, or single-use source product.
        source: HashingDigestSourceInput,
    },
    /// Input products for `ExpandXof`.
    ExpandXof {
        /// Optional public transcript prefix byte input product.
        public_prefix: Option<HashingByteInputProduct>,
        /// Primary public, secret, or single-use source product.
        source: HashingDigestSourceInput,
    },
}

/// Closed form descriptor for `DigestBytes64` output envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingDigestOutputForm {
    /// Public `64`-byte non-scalar digest form.
    PublicDigest(HashingBytes64DigestForm),
    /// Secret-wrapped `64`-byte non-scalar digest form (`declared_byte_length == BYTES64_DIGEST_BYTE_LENGTH`).
    SecretDigest(HashingSecretXofOutputForm),
}

/// Boundary output envelope for `DigestBytes64`.
#[derive(Clone, Debug)]
pub enum HashingDigestOutput {
    /// Public `64`-byte non-scalar digest product.
    PublicDigest(HashingBytes64DigestProduct),
    /// Secret-wrapped `64`-byte non-scalar digest product (`declared_byte_length == BYTES64_DIGEST_BYTE_LENGTH`).
    SecretDigest(HashingSecretXofOutputProduct),
}

/// Closed form descriptor for `ExpandXof` output envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingXofOutputEnvelopeForm {
    /// Public extendable-output stream form.
    PublicStream(HashingXofOutputForm),
    /// Secret-wrapped extendable-output stream form.
    SecretStream(HashingSecretXofOutputForm),
}

/// Boundary output envelope for `ExpandXof`.
#[derive(Clone, Debug)]
pub enum HashingXofOutputEnvelope {
    /// Public extendable-output stream product.
    PublicStream(HashingXofOutputProduct),
    /// Secret-wrapped extendable-output stream product.
    SecretStream(HashingSecretXofOutputProduct),
}

/// Closed provenance rule naming an output form property and the [`HashingInputSlot`] it inherits from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingFormInheritanceRule {
    /// Inherited output form property.
    pub property: HashingInheritedProperty,
    /// Input slot supplying `property`.
    pub source_slot: HashingInputSlot,
}

/// Closed output form descriptor spanning all [`super::HashingOperationKind`] arms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingOutputForm {
    /// Output forms for `CommitMerkle`.
    CommitMerkle {
        /// Emitted Merkle root commitment form.
        root: MerkleRootForm,
        /// Optional pre-order Bao outboard form when `emit_outboard` is enabled.
        outboard: Option<MerkleOutboardForm>,
    },
    /// Output form for `ExtractVerifiedSlice`.
    ExtractVerifiedSlice {
        /// Extracted verified Bao slice form.
        verified_slice: MerkleVerifiedSliceForm,
    },
    /// Output form for `VerifySliceProof`.
    VerifySliceProof {
        /// Verified slice payload bytes form.
        verified_bytes: HashingVerifiedBytesForm,
    },
    /// Output form for `AnswerCustodyChallenge`.
    AnswerCustodyChallenge {
        /// Emitted `AuditPacket`-phase custody challenge form.
        audit_packet: MerkleCustodyChallengeForm,
    },
    /// Output form for `AuditCustodyResponse`.
    AuditCustodyResponse {
        /// Verified custody-audit outcome form.
        outcome: HashingCustodyAuditOutcomeForm,
    },
    /// Output form for `DigestBytes64`.
    DigestBytes64 {
        /// Public or secret-wrapped `64`-byte digest form.
        digest: HashingDigestOutputForm,
    },
    /// Output form for `ExpandXof`.
    ExpandXof {
        /// Public or secret-wrapped extendable-output stream form.
        xof_output: HashingXofOutputEnvelopeForm,
    },
}

/// Boundary output envelope spanning all [`super::HashingOperationKind`] arms.
#[derive(Clone, Debug)]
pub enum HashingOutput {
    /// Output products for `CommitMerkle`.
    CommitMerkle {
        /// Emitted Merkle root commitment product.
        root: MerkleRootProduct,
        /// Optional pre-order Bao outboard product.
        outboard: Option<MerkleOutboardProduct>,
    },
    /// Output product for `ExtractVerifiedSlice`.
    ExtractVerifiedSlice {
        /// Extracted verified Bao slice product.
        verified_slice: MerkleVerifiedSliceProduct,
    },
    /// Output product for `VerifySliceProof`.
    VerifySliceProof {
        /// Verified slice payload bytes product.
        verified_bytes: HashingVerifiedBytesProduct,
    },
    /// Output product for `AnswerCustodyChallenge`.
    AnswerCustodyChallenge {
        /// Emitted `AuditPacket`-phase custody challenge product.
        audit_packet: MerkleCustodyChallengeProduct,
    },
    /// Output product for `AuditCustodyResponse`.
    AuditCustodyResponse {
        /// Verified custody-audit outcome product.
        outcome: HashingCustodyAuditOutcomeProduct,
    },
    /// Output product for `DigestBytes64`.
    DigestBytes64 {
        /// Public or secret-wrapped `64`-byte digest envelope.
        digest: HashingDigestOutput,
    },
    /// Output product for `ExpandXof`.
    ExpandXof {
        /// Public or secret-wrapped extendable-output stream envelope.
        xof_output: HashingXofOutputEnvelope,
    },
}

/// Uninhabited inner-selection identifier proving at the type level that leaf in-process hashing concretes declare zero
/// inner family calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingInnerSelection {}

/// Constructor parameters for [`HashingMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingMemberDeclarationConstructorParams {
    /// Closed member identifier (`CtMerkle` or `Blake3Bao`).
    pub identifier: HashingIdentifier,
    /// Verified-streaming Merkle commitment scheme implemented by this member.
    pub commitment_scheme_id: CommitmentSchemeId,
    /// Security tier provided by this member's digest and XOF operations.
    pub security_tier: HashingSecurityTier,
    /// Non-empty ordered set of accepted [`MerkleObjectRole`] variants.
    pub accepted_object_roles: BTreeSet<MerkleObjectRole>,
    /// Non-empty ordered set of accepted [`PlaintextRootDisclosureMode`] variants.
    pub accepted_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>,
    /// Non-empty ordered set of accepted [`MerkleCodecKind`] variants.
    pub accepted_codec_kinds: BTreeSet<MerkleCodecKind>,
    /// Non-empty ordered set of accepted [`HashingByteInputRole`] variants.
    pub accepted_byte_input_roles: BTreeSet<HashingByteInputRole>,
    /// Non-empty ordered set of accepted [`HashingCustomizationMode`] variants.
    pub accepted_customization_modes: BTreeSet<HashingCustomizationMode>,
    /// Non-empty ordered set of enforced [`HashingCrossSlotRelation`] rules.
    pub cross_slot_relations: BTreeSet<HashingCrossSlotRelation>,
    /// Member ceiling on public byte input payloads (`1..=MAX_HASHING_PUBLIC_INPUT_BYTES`).
    pub max_public_input_bytes: usize,
    /// Member ceiling on secret byte input payloads (`1..=MAX_HASHING_SECRET_INPUT_BYTES`).
    pub max_secret_input_bytes: usize,
    /// Member ceiling on single-use byte input payloads (`1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES`).
    pub max_single_use_input_bytes: usize,
    /// Member ceiling on verified slice byte payloads (`1..=MAX_VERIFIED_SLICE_BYTES`).
    pub max_verified_slice_bytes: usize,
    /// Member ceiling on domain-separation tag bytes (`1..=MAX_HASHING_DOMAIN_TAG_BYTES`).
    pub max_domain_tag_bytes: usize,
    /// Member ceiling on public extendable-output bytes (`1..=MAX_HASHING_XOF_OUTPUT_BYTES`).
    pub max_xof_output_bytes: usize,
    /// Member ceiling on secret extendable-output bytes (`1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`).
    pub max_secret_xof_output_bytes: usize,
}

/// Validated static capability declaration for a `hashing-port` concrete member.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, CR-11, PR-02, BRANCH-MEMBER-DECLARATION-VALID, BRANCH-OUTPUT-INHERITED-PROPERTIES-FROM-SLOTS
/// // Contract: HashingMemberDeclaration::try_new validates Option C1 capability sets and HashingOutputForm projects slot-inheritance provenance.
/// // Arrange: CtMerkle512_4kV1 member declaration parameters and a VerifySliceProof output form.
/// // Act: construct HashingMemberDeclaration via try_new and query VerifySliceProof inherited_properties.
/// // Assert: declaration fixes empty inner_selections and PureInProcessDeterministic profile, and VerifySliceProof inherits 3 properties from ExpectedRoot.
/// use std::collections::BTreeSet;
/// use hashing_port::declaration::{
///     HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode,
///     HashingDeclarationError, HashingEffectProfile, HashingFormInheritanceRule,
///     HashingIdentifier, HashingInheritedProperty, HashingInputSlot, HashingMemberDeclaration,
///     HashingMemberDeclarationConstructorParams, HashingOutputForm, HashingSecurityTier,
///     HashingVerifiedBytesForm, MAX_HASHING_DOMAIN_TAG_BYTES, MAX_HASHING_PUBLIC_INPUT_BYTES,
///     MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
///     MAX_HASHING_SINGLE_USE_INPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleObjectRole,
///     PlaintextRootDisclosureMode,
/// };
///
/// // Arrange
/// let params = HashingMemberDeclarationConstructorParams {
///     identifier: HashingIdentifier::CtMerkle,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     security_tier: HashingSecurityTier::PostQuantumCategory5,
///     accepted_object_roles: BTreeSet::from(MerkleObjectRole::ALL),
///     accepted_disclosure_modes: BTreeSet::from(PlaintextRootDisclosureMode::ALL),
///     accepted_codec_kinds: BTreeSet::from(MerkleCodecKind::ALL),
///     accepted_byte_input_roles: BTreeSet::from(HashingByteInputRole::ALL),
///     accepted_customization_modes: BTreeSet::from(HashingCustomizationMode::ALL),
///     cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
///     max_public_input_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
///     max_secret_input_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
///     max_single_use_input_bytes: MAX_HASHING_SINGLE_USE_INPUT_BYTES,
///     max_verified_slice_bytes: MAX_VERIFIED_SLICE_BYTES,
///     max_domain_tag_bytes: MAX_HASHING_DOMAIN_TAG_BYTES,
///     max_xof_output_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
///     max_secret_xof_output_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
/// };
/// let output_form = HashingOutputForm::VerifySliceProof {
///     verified_bytes: HashingVerifiedBytesForm::PlaintextPublic {
///         max_slice_bytes: 4_096,
///     },
/// };
///
/// // Act
/// let declaration = HashingMemberDeclaration::try_new(params)?;
/// let inherited = output_form.inherited_properties();
///
/// // Assert
/// assert!(declaration.inner_selections().is_empty());
/// assert_eq!(declaration.effect_profile(), HashingEffectProfile::PureInProcessDeterministic);
/// assert!(inherited.contains(&HashingFormInheritanceRule {
///     property: HashingInheritedProperty::CommitmentScheme,
///     source_slot: HashingInputSlot::ExpectedRoot,
/// }));
/// assert_eq!(inherited.len(), 3);
/// # Ok::<(), HashingDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingMemberDeclaration {
    pub(super) identifier: HashingIdentifier,
    pub(super) commitment_scheme_id: CommitmentSchemeId,
    pub(super) security_tier: HashingSecurityTier,
    pub(super) accepted_object_roles: BTreeSet<MerkleObjectRole>,
    pub(super) accepted_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>,
    pub(super) accepted_codec_kinds: BTreeSet<MerkleCodecKind>,
    pub(super) accepted_byte_input_roles: BTreeSet<HashingByteInputRole>,
    pub(super) accepted_customization_modes: BTreeSet<HashingCustomizationMode>,
    pub(super) cross_slot_relations: BTreeSet<HashingCrossSlotRelation>,
    pub(super) max_public_input_bytes: usize,
    pub(super) max_secret_input_bytes: usize,
    pub(super) max_single_use_input_bytes: usize,
    pub(super) max_verified_slice_bytes: usize,
    pub(super) max_domain_tag_bytes: usize,
    pub(super) max_xof_output_bytes: usize,
    pub(super) max_secret_xof_output_bytes: usize,
    pub(super) inner_selections: BTreeSet<HashingInnerSelection>,
    pub(super) effect_profile: HashingEffectProfile,
    pub(super) crash_repetition: HashingCrashRepetition,
    pub(super) post_admission_refusal_behavior: HashingPostAdmissionRefusalBehavior,
}

/// Two-arm outcome returned by [`HashingMemberDeclaration::try_new`].
pub type HashingMemberDeclarationTryNewReturn =
    Result<HashingMemberDeclaration, HashingDeclarationError>;
