//! Public constants, closed hashing identifiers, domain-separation tag, return type aliases, and secret-free error
//! types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, SingleUseWrapperError};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

/// Fixed `512`-bit (`64`-byte) raw non-scalar byte-digest width.
pub const BYTES64_DIGEST_BYTE_LENGTH: usize = 64;

/// Maximum byte length of an explicit domain-separation customization tag (`256`).
pub const MAX_HASHING_DOMAIN_TAG_BYTES: usize = 256;

/// Maximum pre-parse public byte payload length (`16_777_216`, `16 MiB`).
pub const MAX_HASHING_PUBLIC_INPUT_BYTES: usize = 16_777_216;

/// Maximum canonical encoded frame byte length for [`HashingByteInputProduct`] (`16_777_280`).
pub const MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES: usize = 16_777_280;

/// Maximum secret byte length carried by [`HashingSecretInputProduct`] (`65_536`, `64 KiB`).
pub const MAX_HASHING_SECRET_INPUT_BYTES: usize = 65_536;

/// Maximum canonical encoded frame byte length for [`HashingSecretInputProduct`] (`65_600`).
pub const MAX_HASHING_SECRET_INPUT_ENCODED_BYTES: usize = 65_600;

/// Fixed `V1` canonical header byte width for [`HashingSecretInputProduct`] (`7`).
pub const HASHING_SECRET_INPUT_HEADER_BYTES: usize = 7;

/// Maximum single-use payload byte length carried by [`HashingSingleUseInputProduct`] (`65_536`, `64 KiB`).
pub const MAX_HASHING_SINGLE_USE_INPUT_BYTES: usize = 65_536;

/// Maximum additive-versioned single-use header frame byte length (`64`).
pub const MAX_HASHING_SINGLE_USE_HEADER_ENCODED_BYTES: usize = 64;

/// Fixed `V1` canonical header byte width for [`HashingSingleUseInputProduct`] (`8`).
pub const HASHING_SINGLE_USE_HEADER_BYTES: usize = 8;

/// Maximum canonical encoded frame byte length for [`HashingSliceRangeProduct`] (`32`).
pub const MAX_HASHING_SLICE_RANGE_ENCODED_BYTES: usize = 32;

/// Maximum canonical encoded frame byte length for [`HashingVerifiedBytesProduct`] (`1_048_704`).
pub const MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES: usize = 1_048_704;

/// Maximum canonical encoded frame byte length for [`HashingCustodyAuditOutcomeProduct`] (`160`).
pub const MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES: usize = 160;

/// Maximum canonical encoded frame byte length for [`HashingBytes64DigestProduct`] (`96`).
pub const MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES: usize = 96;

/// Maximum public extendable-output byte length (`262_144`, `256 KiB`).
pub const MAX_HASHING_XOF_OUTPUT_BYTES: usize = 262_144;

/// Maximum canonical encoded frame byte length for [`HashingXofOutputProduct`] (`262_208`).
pub const MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES: usize = 262_208;

/// Maximum secret extendable-output byte length (`262_144`, `256 KiB`).
pub const MAX_HASHING_SECRET_XOF_OUTPUT_BYTES: usize = 262_144;

/// Maximum canonical encoded frame byte length for [`HashingSecretXofOutputProduct`] (`262_208`).
pub const MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES: usize = 262_208;

/// Fixed `V1` canonical header byte width for [`HashingSecretXofOutputProduct`] (`9`).
pub const HASHING_SECRET_XOF_HEADER_BYTES: usize = 9;

/// Closed selectable member identifier for `hashing-port` concretes.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, CR-11, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: HashingIdentifier maps CtMerkle and Blake3Bao to canonical spellings and nonzero wire codes and admits both at boundaries.
/// // Arrange: both closed HashingIdentifier variants.
/// // Act: project name and wire_code and admit via try_from_name and try_from_wire_code.
/// // Assert: CtMerkle yields ("ct_merkle", 1) and Blake3Bao yields ("blake3_bao", 2) with lossless boundary round-trips.
/// use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier};
///
/// // Arrange
/// let ct = HashingIdentifier::CtMerkle;
/// let bao = HashingIdentifier::Blake3Bao;
///
/// // Act
/// let ct_admitted = HashingIdentifier::try_from_name(ct.name())?;
/// let bao_admitted = HashingIdentifier::try_from_wire_code(bao.wire_code())?;
///
/// // Assert
/// assert_eq!((ct.name(), ct.wire_code()), ("ct_merkle", 1_u8));
/// assert_eq!((bao.name(), bao.wire_code()), ("blake3_bao", 2_u8));
/// assert_eq!(ct_admitted, ct);
/// assert_eq!(bao_admitted, bao);
/// # Ok::<(), HashingDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingIdentifier {
    /// Post-quantum `CT-MERKLE-512-4K-V1` and Category 5 digest/XOF concrete (`"ct_merkle"`, wire code `1`).
    CtMerkle,
    /// Classical `BLAKE3`/`Bao` `1 KiB` and `128`-bit classical digest/XOF concrete (`"blake3_bao"`, wire code `2`).
    Blake3Bao,
}

/// Closed concrete-independent hashing security tier checked by the DAG fold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingSecurityTier {
    /// Category 5 `256`-bit collision and `512`-bit preimage resistance (`"post_quantum_category_5"`, wire code `1`).
    PostQuantumCategory5,
    /// Classical `128`-bit `Base`-only strength (`"classical_128"`, wire code `2`).
    Classical128,
}

/// Closed domain-customization mode governing raw `bytes64` digest and `XOF` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingCustomizationMode {
    /// Uncustomized hashing carrying an empty domain tag (`"uncustomized"`, wire code `1`).
    Uncustomized,
    /// Explicitly domain-separated hashing carrying `1..=MAX_HASHING_DOMAIN_TAG_BYTES` (`"domain_separated"`, wire code `2`).
    DomainSeparated,
}

/// Closed byte-only payload role classification with zero name-derived identity variant (`PR-02`).
///
/// # Examples
///
/// ```
/// // Covers: PR-02, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: HashingByteInputRole classifies byte-only roles alone and refuses package-name or unknown role text.
/// // Arrange: HashingByteInputRole::ALL and unrecognized name "package_name_alias".
/// // Act: read canonical spellings across ALL and attempt try_from_name on "package_name_alias".
/// // Assert: ALL exposes five byte-only roles across wire codes 1..=5 and refuses "package_name_alias".
/// use hashing_port::declaration::{
///     HashingByteInputRole, HashingDeclarationError, HashingIdentifierCategory,
/// };
///
/// // Arrange
/// let all_roles = HashingByteInputRole::ALL;
///
/// // Act
/// let refusal = HashingByteInputRole::try_from_name("package_name_alias");
///
/// // Assert
/// assert_eq!(all_roles.len(), 5);
/// assert_eq!(all_roles[0].wire_code(), 1_u8);
/// assert_eq!(all_roles[4].wire_code(), 5_u8);
/// assert_eq!(
///     refusal,
///     Err(HashingDeclarationError::UnrecognizedIdentifierName {
///         category: HashingIdentifierCategory::ByteInputRole,
///         unrecognized_name: String::from("package_name_alias"),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingByteInputRole {
    /// Raw as-served plaintext content bytes (`"as_served_plaintext"`, wire code `1`).
    AsServedPlaintext,
    /// Encrypted ciphertext payload bytes (`"encrypted_payload"`, wire code `2`).
    EncryptedPayload,
    /// Verification or framing sidecar bytes (`"header_sidecar"`, wire code `3`).
    HeaderSidecar,
    /// Settlement or voucher claim-set transcript bytes (`"claim_set_transcript"`, wire code `4`).
    ClaimSetTranscript,
    /// Domain-framed protocol message bytes (`"domain_message"`, wire code `5`).
    DomainMessage,
}

/// Closed operation kind across the cohesive `hashing-port` family surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingOperationKind {
    /// Compute a verified-streaming Merkle root and optional pre-order Bao outboard (`"commit_merkle"`, wire code `1`).
    CommitMerkle,
    /// Extract a verified Bao slice proof and slice bytes from object bytes and outboard (`"extract_verified_slice"`, wire code `2`).
    ExtractVerifiedSlice,
    /// Verify a candidate Bao slice proof against an expected Merkle root (`"verify_slice_proof"`, wire code `3`).
    VerifySliceProof,
    /// Answer a single-leaf custody challenge with an audit packet (`"answer_custody_challenge"`, wire code `4`).
    AnswerCustodyChallenge,
    /// Audit a custody-challenge response audit packet against its challenge request (`"audit_custody_response"`, wire code `5`).
    AuditCustodyResponse,
    /// Compute a fixed `64`-byte non-scalar digest (`"digest_bytes64"`, wire code `6`).
    DigestBytes64,
    /// Derive a fixed-length extendable-output (`XOF`) byte stream (`"expand_xof"`, wire code `7`).
    ExpandXof,
}

/// Closed additive wire encoding version governing all nine single-family boundary product wrappers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingEncodingVersion {
    /// Initial `1`-byte additive wire version (`"v1"`, wire tag `1_u8`).
    V1,
}

/// Closed named input slot identifier across `hashing-port` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingInputSlot {
    /// Raw payload bytes slot on `CommitMerkle` (`"payload_bytes"`, wire code `1`).
    PayloadBytes,
    /// Committed object bytes slot on `ExtractVerifiedSlice` and `AnswerCustodyChallenge` (`"object_bytes"`, wire code `2`).
    ObjectBytes,
    /// Keyed-disclosure verification secret slot (`"verification_secret"`, wire code `3`).
    VerificationSecret,
    /// Pre-order Bao outboard slot (`"outboard"`, wire code `4`).
    Outboard,
    /// Requested byte slice range slot (`"slice_range"`, wire code `5`).
    SliceRange,
    /// Expected Merkle root commitment slot (`"expected_root"`, wire code `6`).
    ExpectedRoot,
    /// Candidate verified Bao slice proof slot (`"candidate_slice"`, wire code `7`).
    CandidateSlice,
    /// Custody-challenge request slot (`"challenge_request"`, wire code `8`).
    ChallengeRequest,
    /// Custody-challenge response audit-packet slot (`"audit_packet"`, wire code `9`).
    AuditPacket,
    /// Optional public transcript prefix slot on `DigestBytes64` and `ExpandXof` (`"public_prefix"`, wire code `10`).
    PublicPrefix,
    /// Primary digest or XOF source slot (`"digest_source"`, wire code `11`).
    DigestSource,
}

/// Closed form property inherited by an output product from a named [`HashingInputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingInheritedProperty {
    /// Committed object role (`"object_role"`, wire code `1`).
    ObjectRole,
    /// Active Merkle commitment scheme (`"commitment_scheme"`, wire code `2`).
    CommitmentScheme,
    /// Plaintext-root disclosure mode (`"disclosure_mode"`, wire code `3`).
    DisclosureMode,
    /// Canonical wire framing codec kind (`"codec_kind"`, wire code `4`).
    CodecKind,
}

/// Closed cross-slot relation checked by acceptance and concretes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingCrossSlotRelation {
    /// Keyed-plaintext commitment/verification requires a scheme-matching verification secret (`"keyed_plaintext_requires_matching_verification_secret"`, wire code `1`).
    KeyedPlaintextRequiresMatchingVerificationSecret,
    /// `VerifySliceProof` requires `expected_root` and `candidate_slice` to match in role, scheme, and disclosure mode (`"expected_root_matches_candidate_slice"`, wire code `2`).
    ExpectedRootMatchesCandidateSlice,
    /// Custody-challenge operations require request/audit-packet scheme agreement (`"custody_challenge_matches_scheme"`, wire code `3`).
    CustodyChallengeMatchesScheme,
    /// Secret or single-use confidential digest/XOF sources require secret-wrapped output custody (`"confidential_source_requires_secret_output"`, wire code `4`).
    ConfidentialSourceRequiresSecretOutput,
}

/// Closed side-effect profile declared by every `hashing-port` concrete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingEffectProfile {
    /// Pure in-process deterministic computation with zero external or irreversible side effects (`"pure_in_process_deterministic"`, wire code `1`).
    PureInProcessDeterministic,
}

/// Closed crash-repetition admission behavior declared by every `hashing-port` concrete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingCrashRepetition {
    /// Safe deterministic replay on retry or crash recovery (`"safe_deterministic_replay"`, wire code `1`).
    SafeDeterministicReplay,
}

/// Closed post-admission runtime refusal behavior declared by every `hashing-port` concrete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingPostAdmissionRefusalBehavior {
    /// Can raise pre-effect value refusals alone with zero post-effect failure state (`"can_raise_pre_effect_value_refusal_only"`, wire code `1`).
    CanRaisePreEffectValueRefusalOnly,
}

/// Closed refusal-target category naming which boundary-admitted identifier failed text or wire-code admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingIdentifierCategory {
    /// [`HashingIdentifier`] boundary admission (`"identifier"`, wire code `1`).
    Identifier,
    /// [`HashingSecurityTier`] boundary admission (`"security_tier"`, wire code `2`).
    SecurityTier,
    /// [`HashingCustomizationMode`] boundary admission (`"customization_mode"`, wire code `3`).
    CustomizationMode,
    /// [`HashingByteInputRole`] boundary admission (`"byte_input_role"`, wire code `4`).
    ByteInputRole,
    /// [`HashingOperationKind`] boundary admission (`"operation_kind"`, wire code `5`).
    OperationKind,
}

/// Closed refusal-target identifier naming which [`super::HashingMemberDeclaration`] capability `BTreeSet` was empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingDeclarationSetField {
    /// `accepted_object_roles` capability set (`"object_roles"`, wire code `1`).
    ObjectRoles,
    /// `accepted_disclosure_modes` capability set (`"disclosure_modes"`, wire code `2`).
    DisclosureModes,
    /// `accepted_codec_kinds` capability set (`"codec_kinds"`, wire code `3`).
    CodecKinds,
    /// `accepted_byte_input_roles` capability set (`"byte_input_roles"`, wire code `4`).
    ByteInputRoles,
    /// `accepted_customization_modes` capability set (`"customization_modes"`, wire code `5`).
    CustomizationModes,
    /// `cross_slot_relations` capability set (`"cross_slot_relations"`, wire code `6`).
    CrossSlotRelations,
}

/// Closed refusal-target identifier naming which capacity ceiling or product form bound violated its range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingBoundedField {
    /// Member declaration `max_public_input_bytes` ceiling (`"max_public_input_bytes"`, wire code `1`).
    MaxPublicInputBytes,
    /// Member declaration `max_secret_input_bytes` ceiling (`"max_secret_input_bytes"`, wire code `2`).
    MaxSecretInputBytes,
    /// Member declaration `max_single_use_input_bytes` ceiling (`"max_single_use_input_bytes"`, wire code `3`).
    MaxSingleUseInputBytes,
    /// Member declaration `max_verified_slice_bytes` ceiling (`"max_verified_slice_bytes"`, wire code `4`).
    MaxVerifiedSliceBytes,
    /// Member declaration `max_domain_tag_bytes` ceiling (`"max_domain_tag_bytes"`, wire code `5`).
    MaxDomainTagBytes,
    /// Member declaration `max_xof_output_bytes` ceiling (`"max_xof_output_bytes"`, wire code `6`).
    MaxXofOutputBytes,
    /// Member declaration `max_secret_xof_output_bytes` ceiling (`"max_secret_xof_output_bytes"`, wire code `7`).
    MaxSecretXofOutputBytes,
    /// [`super::HashingByteInputForm::max_payload_bytes`] ceiling (`"byte_input_max_payload_bytes"`, wire code `8`).
    ByteInputMaxPayloadBytes,
    /// [`super::HashingSliceRangeForm::max_slice_bytes`] or [`super::HashingVerifiedBytesForm`] `max_slice_bytes` ceiling (`"slice_max_bytes"`, wire code `9`).
    SliceMaxBytes,
    /// [`super::HashingXofOutputForm::output_byte_length`] bound (`"xof_output_byte_length"`, wire code `10`).
    XofOutputByteLength,
    /// [`super::HashingSecretInputForm`] `declared_byte_length` bound (`"secret_input_declared_bytes"`, wire code `11`).
    SecretInputDeclaredBytes,
    /// [`super::HashingSecretXofOutputForm`] `declared_byte_length` bound (`"secret_xof_declared_bytes"`, wire code `12`).
    SecretXofDeclaredBytes,
    /// [`super::HashingSingleUseInputForm`] `declared_byte_length` bound (`"single_use_declared_bytes"`, wire code `13`).
    SingleUseDeclaredBytes,
}

/// Constructor parameters for [`HashingDomainTag::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HashingDomainTagConstructorParams {
    /// Closed customization mode (`Uncustomized` requires `0` bytes; `DomainSeparated` requires `1..=MAX_HASHING_DOMAIN_TAG_BYTES`).
    pub customization_mode: HashingCustomizationMode,
    /// Explicit domain-separation customization byte tag.
    pub tag_bytes: Vec<u8>,
}

/// Validated domain-separation byte tag paired with its [`HashingCustomizationMode`].
///
/// # Examples
///
/// ```
/// // Covers: CR-11, BRANCH-DOMAIN-TAG-UNCUSTOMIZED, BRANCH-DOMAIN-TAG-SEPARATED-VALID
/// // Contract: HashingDomainTag::try_new admits empty bytes under Uncustomized and bounded non-empty bytes under DomainSeparated.
/// // Arrange: empty Uncustomized constructor params and non-empty DomainSeparated constructor params.
/// // Act: construct both HashingDomainTag values via try_new.
/// // Assert: customization_mode and as_bytes match the declared mode and tag payload.
/// use hashing_port::declaration::{
///     HashingCustomizationMode, HashingDeclarationError, HashingDomainTag,
///     HashingDomainTagConstructorParams,
/// };
///
/// // Arrange
/// let uncustomized_params = HashingDomainTagConstructorParams {
///     customization_mode: HashingCustomizationMode::Uncustomized,
///     tag_bytes: Vec::new(),
/// };
/// let separated_params = HashingDomainTagConstructorParams {
///     customization_mode: HashingCustomizationMode::DomainSeparated,
///     tag_bytes: b"ct.hashing.domain.v1".to_vec(),
/// };
///
/// // Act
/// let uncustomized = HashingDomainTag::try_new(uncustomized_params)?;
/// let separated = HashingDomainTag::try_new(separated_params)?;
///
/// // Assert
/// assert_eq!(uncustomized.customization_mode(), HashingCustomizationMode::Uncustomized);
/// assert!(uncustomized.as_bytes().is_empty());
/// assert_eq!(separated.customization_mode(), HashingCustomizationMode::DomainSeparated);
/// assert_eq!(separated.as_bytes(), b"ct.hashing.domain.v1");
/// # Ok::<(), HashingDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashingDomainTag {
    pub(super) customization_mode: HashingCustomizationMode,
    pub(super) tag_bytes: Vec<u8>,
}

/// Secret-free uniquely owned thread-safe error surface for `hashing-port` identifiers, domain tags, member
/// declarations, and single-family boundary products.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashingDeclarationError {
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] error.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] error.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`protocol_products::merkle_commitment`] error.
    MerkleCommitment(MerkleCommitmentError),
    /// Product wrapper carried a `0`-byte canonical encoding lacking the leading version wire tag.
    EmptyCanonicalEncoding,
    /// Leading wire tag matched no variant in [`HashingEncodingVersion::ALL`].
    UnsupportedEncodingVersion {
        /// Unrecognized or zero encoding-version wire tag.
        unsupported_wire_tag: u8,
    },
    /// Canonical encoded frame exceeded its declared `MAX_HASHING_*_ENCODED_BYTES` ceiling.
    EncodedFrameExceedsCeiling {
        /// Maximum admissible encoded byte length for the product wrapper.
        max_encoded_bytes: usize,
        /// Actual encoded byte length observed.
        actual_encoded_bytes: usize,
    },
    /// Canonical encoded frame was shorter than the minimum fixed `V1` header width.
    TruncatedCanonicalFrame {
        /// Minimum required canonical byte length.
        minimum_bytes: usize,
        /// Actual byte length observed.
        actual_bytes: usize,
    },
    /// Boundary text matched no closed identifier spelling in `category`.
    UnrecognizedIdentifierName {
        /// Closed identifier category whose admission failed.
        category: HashingIdentifierCategory,
        /// Rejected boundary text.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed nonzero wire code in `category`.
    UnrecognizedIdentifierWireCode {
        /// Closed identifier category whose admission failed.
        category: HashingIdentifierCategory,
        /// Rejected boundary wire code.
        unrecognized_wire_code: u8,
    },
    /// [`HashingCustomizationMode::DomainSeparated`] was supplied an empty domain-separation byte tag.
    EmptyDomainTagForSeparatedMode,
    /// Domain-separation byte tag exceeded [`MAX_HASHING_DOMAIN_TAG_BYTES`].
    DomainTagExceedsMaximum {
        /// Maximum admissible domain-tag byte length ([`MAX_HASHING_DOMAIN_TAG_BYTES`]).
        max_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Member declaration ceiling or product form bound violated `[min_bytes, max_bytes]`.
    FormBoundOutOfRange {
        /// Closed identifier naming the out-of-range field.
        field: HashingBoundedField,
        /// Minimum admissible byte count.
        min_bytes: usize,
        /// Maximum admissible byte count.
        max_bytes: usize,
        /// Rejected byte count.
        actual_bytes: usize,
    },
    /// Payload byte length exceeded the form descriptor's declared maximum byte bound.
    PayloadExceedsFormBound {
        /// Maximum admissible payload byte length declared by the form.
        max_bytes: usize,
        /// Actual payload byte length observed.
        actual_bytes: usize,
    },
    /// Payload or canonical frame byte length disagreed with the exact expected byte length.
    PayloadByteLengthMismatch {
        /// Exact expected byte length.
        expected_bytes: usize,
        /// Actual byte length observed.
        actual_bytes: usize,
    },
    /// Product wrapper form descriptor disagreed with `accepted_form` on `decode_receipt`.
    FormDescriptorMismatch,
    /// Typed view variant, metadata, or wrapper descriptor disagreed with `form` on `try_new`.
    ViewDoesNotMatchForm,
    /// Decoded canonical header metadata disagreed with `accepted_form`.
    EncodedHeaderTagMismatch,
    /// `slice_start + u64::from(slice_byte_length)` overflowed `u64`.
    SliceOffsetOverflow {
        /// Starting byte offset of the rejected slice range.
        slice_start: u64,
        /// Byte length of the rejected slice range.
        slice_byte_length: u32,
    },
    /// Verified slice bytes violated `0`-byte root-leaf or non-empty `[slice_start .. slice_end]` object bounds.
    VerifiedSliceOutOfObjectBounds {
        /// Total committed object byte length.
        total_byte_length: u64,
        /// Starting byte offset of the slice.
        slice_start: u64,
        /// Byte length of `verified_bytes`.
        slice_byte_length: usize,
    },
    /// Non-`CtMerkle512_4kV1` commitment scheme was supplied for an Option C1 `Public` plaintext or `ClaimSet` target.
    PublicOrClaimSetRequiresCtMerkle512 {
        /// Rejected non-`CtMerkle512_4kV1` commitment scheme.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// Degenerate all-zero `32`-byte custody-challenge nonce was supplied or decoded.
    AllZeroCustodyChallengeNonce,
    /// `challenged_leaf_index` was greater than or equal to `total_leaf_count`.
    CustodyChallengeLeafOutOfBounds {
        /// Total leaf count for `total_byte_length`.
        total_leaf_count: u64,
        /// Rejected `challenged_leaf_index`.
        challenged_leaf_index: u64,
    },
    /// `verified_leaf_byte_length` disagreed with [`CommitmentSchemeId::expected_leaf_byte_length`].
    CustodyChallengeLeafLengthMismatch {
        /// Expected leaf byte length at `challenged_leaf_index`.
        expected_leaf_bytes: u32,
        /// Actual `verified_leaf_byte_length` supplied or decoded.
        actual_leaf_bytes: u32,
    },
    /// Required capability `BTreeSet` on [`super::HashingMemberDeclarationConstructorParams`] was empty.
    EmptyMemberDeclarationSet {
        /// Closed identifier naming the empty capability set.
        field: HashingDeclarationSetField,
    },
}

/// Move-only pre-effect encoding refusal returned by [`HashingSingleUseInputProduct::try_new`], preserving the
/// unconsumed [`SingleUseWrapper`] for move recovery.
pub struct HashingSingleUseEncodeError {
    /// Secret-free typed refusal reason explaining why single-use product construction failed.
    pub reason: HashingDeclarationError,
    pub(super) unconsumed_input: SingleUseWrapper,
}

/// Two-arm outcome returned by [`HashingIdentifier::try_from_name`] and [`HashingIdentifier::try_from_wire_code`].
pub type HashingIdentifierAdmitReturn = Result<HashingIdentifier, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingSecurityTier::try_from_name`] and [`HashingSecurityTier::try_from_wire_code`].
pub type HashingSecurityTierAdmitReturn = Result<HashingSecurityTier, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingCustomizationMode::try_from_name`] and
/// [`HashingCustomizationMode::try_from_wire_code`].
pub type HashingCustomizationModeAdmitReturn =
    Result<HashingCustomizationMode, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingByteInputRole::try_from_name`] and [`HashingByteInputRole::try_from_wire_code`].
pub type HashingByteInputRoleAdmitReturn = Result<HashingByteInputRole, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingOperationKind::try_from_name`] and [`HashingOperationKind::try_from_wire_code`].
pub type HashingOperationKindAdmitReturn = Result<HashingOperationKind, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingEncodingVersion::try_from_wire_tag`] and `TryFrom<u8>`.
pub type HashingEncodingVersionAdmitReturn =
    Result<HashingEncodingVersion, HashingDeclarationError>;

/// Two-arm outcome returned by [`HashingDomainTag::try_new`].
pub type HashingDomainTagTryNewReturn = Result<HashingDomainTag, HashingDeclarationError>;

pub use super::interface_declarations::{
    HashingDigestOutput, HashingDigestOutputForm, HashingDigestSourceForm,
    HashingDigestSourceInput, HashingFormInheritanceRule, HashingInnerSelection, HashingInput,
    HashingInputForm, HashingMemberDeclaration, HashingMemberDeclarationConstructorParams,
    HashingMemberDeclarationTryNewReturn, HashingOutput, HashingOutputForm, HashingStagePlanParams,
    HashingXofOutputEnvelope, HashingXofOutputEnvelopeForm, HashingXofOutputTarget,
};
pub use super::interface_products::{
    DecodeHashingByteInputParams, DecodeHashingByteInputReturn,
    DecodeHashingByteInputSuccessReturn, DecodeHashingBytes64DigestParams,
    DecodeHashingBytes64DigestReturn, DecodeHashingBytes64DigestSuccessReturn,
    DecodeHashingCustodyAuditOutcomeParams, DecodeHashingCustodyAuditOutcomeReturn,
    DecodeHashingCustodyAuditOutcomeSuccessReturn, DecodeHashingSecretInputParams,
    DecodeHashingSecretInputReturn, DecodeHashingSecretInputSuccessReturn,
    DecodeHashingSecretXofOutputParams, DecodeHashingSecretXofOutputReturn,
    DecodeHashingSecretXofOutputSuccessReturn, DecodeHashingSingleUseInputParams,
    DecodeHashingSingleUseInputReturn, DecodeHashingSingleUseInputSuccessReturn,
    DecodeHashingSliceRangeParams, DecodeHashingSliceRangeReturn,
    DecodeHashingSliceRangeSuccessReturn, DecodeHashingVerifiedBytesParams,
    DecodeHashingVerifiedBytesReturn, DecodeHashingVerifiedBytesSuccessReturn,
    DecodeHashingXofOutputParams, DecodeHashingXofOutputReturn,
    DecodeHashingXofOutputSuccessReturn, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputProductTryNewReturn,
    HashingByteInputView, HashingBytes64DigestForm, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestProductTryNewReturn,
    HashingBytes64DigestView, HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingCustodyAuditOutcomeProductConstructorParams,
    HashingCustodyAuditOutcomeProductTryNewReturn, HashingCustodyAuditOutcomeView,
    HashingKeyedDigestReturn, HashingSecretInputForm, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParams, HashingSecretInputProductTryNewReturn,
    HashingSecretInputView, HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecretXofOutputProductTryNewReturn,
    HashingSecretXofOutputView, HashingSingleUseBorrowedView, HashingSingleUseInputForm,
    HashingSingleUseInputProduct, HashingSingleUseInputProductConstructorParams,
    HashingSingleUseInputProductTryNewReturn, HashingSingleUseInputView, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingSliceRangeProductTryNewReturn, HashingSliceRangeView, HashingVerifiedBytesForm,
    HashingVerifiedBytesProduct, HashingVerifiedBytesProductConstructorParams,
    HashingVerifiedBytesProductTryNewReturn, HashingVerifiedBytesView, HashingXofOutputForm,
    HashingXofOutputProduct, HashingXofOutputProductConstructorParams,
    HashingXofOutputProductTryNewReturn, HashingXofOutputView,
};
