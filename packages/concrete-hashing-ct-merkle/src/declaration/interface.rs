//! Public constants, closed tree-compression and sponge-mode descriptors, sealed member declaration, boundary-wrapper
//! slot-form admissions, secret-free error surface, and four-slot declaration signature types for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use hashing_port::declaration::{
    HashingBoundedField, HashingDeclarationError, HashingDeclarationSetField, HashingIdentifier,
    HashingMemberDeclaration, HashingMemberDeclarationConstructorParams, HashingOperationKind,
    HashingSecretInputForm, HashingSecretXofOutputForm, HashingSecurityTier,
    HashingSingleUseInputForm, MAX_HASHING_DOMAIN_TAG_BYTES, MAX_HASHING_PUBLIC_INPUT_BYTES,
    MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    MAX_HASHING_SINGLE_USE_INPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
};
use protocol_products::merkle_commitment::{
    CT_MERKLE_512_4K_LEAF_BYTES, CT_MERKLE_512_CHAINING_VALUE_BYTES,
    CT_MERKLE_512_PARENT_NODE_BYTES, CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId,
    MAX_CHALLENGE_LEAF_BYTES, MAX_CHALLENGE_PATH_BYTES, MAX_OUTBOARD_PAYLOAD_BYTES,
    MAX_SLICE_PROOF_BYTES, MAX_VERIFIED_SLICE_BYTES, MerkleObjectRole, PlaintextRootDisclosureMode,
    VERIFICATION_SECRET_BYTE_LENGTH,
};

use crate::settings::CtMerkleSettings;

/// Canonical verified-streaming Merkle commitment scheme identifier (`"ct_merkle_512_4k_v1"`, wire code `1_u8`).
pub const CT_MERKLE_COMMITMENT_SCHEME_ID: CommitmentSchemeId = CommitmentSchemeId::CtMerkle512_4kV1;

/// Protocol-fixed Category 5 post-quantum security tier (`"post_quantum_category_5"`, wire code `1_u8`, `256`-bit
/// collision and `512`-bit preimage strength).
pub const CT_MERKLE_SECURITY_TIER: HashingSecurityTier = HashingSecurityTier::PostQuantumCategory5;

/// Leaf chunk byte width (`4_096`) for `CT-MERKLE-512-4K-V1`.
pub const CT_MERKLE_LEAF_BYTES: usize = CT_MERKLE_512_4K_LEAF_BYTES;

/// Chaining-value and root digest byte width (`64`) for `CT-MERKLE-512-4K-V1`, matching
/// [`protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH`] and
/// [`hashing_port::declaration::BYTES64_DIGEST_BYTE_LENGTH`].
pub const CT_MERKLE_CHAINING_VALUE_BYTES: usize = CT_MERKLE_512_CHAINING_VALUE_BYTES;

/// Parent-node byte width (`128`, `3.125%` outboard overhead) for `CT-MERKLE-512-4K-V1`.
pub const CT_MERKLE_PARENT_NODE_BYTES: usize = CT_MERKLE_512_PARENT_NODE_BYTES;

/// Keyed-plaintext verification-secret byte width (`32`) for `CT-MERKLE-512-4K-V1`.
pub const CT_MERKLE_VERIFICATION_SECRET_BYTES: usize = VERIFICATION_SECRET_BYTE_LENGTH;

/// Option H1 `KMAC256` derived tree key byte width (`64`, `512` bits) under
/// [`PlaintextRootDisclosureMode::Keyed`].
pub const CT_MERKLE_DERIVED_TREE_KEY_BYTES: usize = 64;

/// Streaming custody-challenge nonce byte width (`32`) for `CT-MERKLE-512-4K-V1`.
pub const CT_MERKLE_CHALLENGE_NONCE_BYTES: usize = CUSTODY_CHALLENGE_NONCE_BYTES;

/// Leaf-node domain-separation framing byte (`0x00_u8`) prefixing `CV_leaf`.
pub const CT_MERKLE_LEAF_NODE_DOMAIN_BYTE: u8 = 0x00_u8;

/// Parent-node domain-separation framing byte (`0x01_u8`) prefixing `CV_parent`.
pub const CT_MERKLE_PARENT_NODE_DOMAIN_BYTE: u8 = 0x01_u8;

/// Non-root internal-node framing flag byte (`0x00_u8`) for `b_root`.
pub const CT_MERKLE_NON_ROOT_FLAG_BYTE: u8 = 0x00_u8;

/// Root-node framing flag byte (`0x01_u8`, followed by `u64le(total_byte_length)`) for `b_root`.
pub const CT_MERKLE_IS_ROOT_FLAG_BYTE: u8 = 0x01_u8;

/// Empty `NIST SP 800-185` `cSHAKE256` function-name `N` (`b""`).
pub const CT_MERKLE_CSHAKE_FUNCTION_NAME: &[u8] = b"";

/// Option H1 `NIST SP 800-185` customization string `S` (`b"CT-MERKLE-512-4K-V1"`) for unkeyed `cSHAKE256-512` and
/// keyed `KMAC256` tree node compression.
pub const CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION: &[u8] = b"CT-MERKLE-512-4K-V1";

/// Option H1 `NIST SP 800-185` `KMAC256` customization string `S` (`b"plaintext-root-v1"`) deriving the `512`-bit
/// keyed-plaintext tree key from `verification_secret`.
pub const CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION: &[u8] = b"plaintext-root-v1";

/// Declared maximum public byte-input payload ceiling (`16_777_216`, `16 MiB`).
pub const CT_MERKLE_MAX_PUBLIC_INPUT_BYTES: usize = MAX_HASHING_PUBLIC_INPUT_BYTES;

/// Declared maximum secret byte-input payload ceiling (`65_536`, `64 KiB`).
pub const CT_MERKLE_MAX_SECRET_INPUT_BYTES: usize = MAX_HASHING_SECRET_INPUT_BYTES;

/// Declared maximum single-use byte-input payload ceiling (`65_536`, `64 KiB`).
pub const CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES: usize = MAX_HASHING_SINGLE_USE_INPUT_BYTES;

/// Declared maximum verified-slice payload ceiling (`1_048_576`, `1 MiB`).
pub const CT_MERKLE_MAX_VERIFIED_SLICE_BYTES: usize = MAX_VERIFIED_SLICE_BYTES;

/// Declared maximum pre-order Bao outboard payload ceiling (`2_096_128`).
pub const CT_MERKLE_MAX_OUTBOARD_BYTES: usize = MAX_OUTBOARD_PAYLOAD_BYTES;

/// Declared maximum pre-order Bao slice-proof byte ceiling (`524_288`).
pub const CT_MERKLE_MAX_SLICE_PROOF_BYTES: usize = MAX_SLICE_PROOF_BYTES;

/// Declared maximum single-leaf custody-challenge payload ceiling (`4_096`).
pub const CT_MERKLE_MAX_CHALLENGE_LEAF_BYTES: usize = MAX_CHALLENGE_LEAF_BYTES;

/// Declared maximum single-leaf root-to-leaf Bao path ceiling (`16_384`).
pub const CT_MERKLE_MAX_CHALLENGE_PATH_BYTES: usize = MAX_CHALLENGE_PATH_BYTES;

/// Declared maximum domain-separation customization tag byte ceiling (`256`).
pub const CT_MERKLE_MAX_DOMAIN_TAG_BYTES: usize = MAX_HASHING_DOMAIN_TAG_BYTES;

/// Declared maximum public extendable-output byte ceiling (`262_144`, `256 KiB`).
pub const CT_MERKLE_MAX_XOF_OUTPUT_BYTES: usize = MAX_HASHING_XOF_OUTPUT_BYTES;

/// Declared maximum secret extendable-output byte ceiling (`262_144`, `256 KiB`).
pub const CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES: usize = MAX_HASHING_SECRET_XOF_OUTPUT_BYTES;

/// Closed refusal-target category naming which declaration identifier failed boundary text admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleDeclarationIdentifierCategory {
    /// [`CtMerkleTreeCompressionMode`] boundary spelling admission (`"tree_compression_mode"`).
    TreeCompressionMode,
    /// [`CtMerkleSpongeMode`] boundary spelling admission (`"sponge_mode"`).
    SpongeMode,
}

/// Closed tree-node compression mode resolved from [`MerkleObjectRole`] and Option C1
/// [`PlaintextRootDisclosureMode`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-CLOSED-SET-SPELLING-AND-ORDER, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: CtMerkleTreeCompressionMode maps all three modes to canonical spellings, flags verification-secret requirement strictly on KeyedKmac256_512, admits known names, and refuses unknown names.
/// // Arrange: CtMerkleTreeCompressionMode::ALL and unrecognized spelling "blake3_keyed".
/// // Act: project canonical spellings and secret flags across ALL, round-trip via try_from_name, and attempt try_from_name("blake3_keyed").
/// // Assert: spellings, secret flags, ascending Ord, and round-trips match ALL, and "blake3_keyed" returns UnrecognizedIdentifierName(TreeCompressionMode).
/// use concrete_hashing_ct_merkle::declaration::{
///     CtMerkleDeclarationError, CtMerkleDeclarationIdentifierCategory,
///     CtMerkleTreeCompressionMode,
/// };
///
/// // Arrange
/// let all_modes = CtMerkleTreeCompressionMode::ALL;
///
/// // Act
/// let spellings = all_modes.map(CtMerkleTreeCompressionMode::name);
/// let secret_flags = all_modes.map(CtMerkleTreeCompressionMode::requires_verification_secret);
/// let round_tripped = spellings
///     .into_iter()
///     .map(CtMerkleTreeCompressionMode::try_from_name)
///     .collect::<Result<Vec<CtMerkleTreeCompressionMode>, CtMerkleDeclarationError>>()?;
/// let refusal = CtMerkleTreeCompressionMode::try_from_name("blake3_keyed");
///
/// // Assert
/// assert_eq!(
///     spellings,
///     ["unkeyed_cshake256_512", "keyed_kmac256_512", "absent_sentinel"]
/// );
/// assert_eq!(secret_flags, [false, true, false]);
/// assert!(all_modes.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(round_tripped, all_modes);
/// assert_eq!(
///     refusal,
///     Err(CtMerkleDeclarationError::UnrecognizedIdentifierName {
///         category: CtMerkleDeclarationIdentifierCategory::TreeCompressionMode,
///         unrecognized_name: String::from("blake3_keyed"),
///     })
/// );
/// # Ok::<(), CtMerkleDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleTreeCompressionMode {
    /// Unkeyed `cSHAKE256-512` tree compression with customization `b"CT-MERKLE-512-4K-V1"` (`"unkeyed_cshake256_512"`).
    UnkeyedCshake256_512,
    /// Keyed Option H1 `KMAC256` tree compression requiring a `32`-byte verification secret (`"keyed_kmac256_512"`).
    KeyedKmac256_512,
    /// Zero-sentinel absent plaintext-root disclosure mode omitting tree hashing (`"absent_sentinel"`).
    AbsentSentinel,
}

/// Two-arm return alias for [`CtMerkleTreeCompressionMode::try_from_name`] and `TryFrom<&str>`.
pub type CtMerkleTreeCompressionModeAdmitReturn =
    Result<CtMerkleTreeCompressionMode, CtMerkleDeclarationError>;

/// Closed `Keccak-f[1600]` extendable-output sponge mode mapped from
/// [`hashing_port::declaration::HashingCustomizationMode`].
///
/// # Examples
///
/// ```
/// // Covers: CR-11, BRANCH-CLOSED-SET-SPELLING-AND-ORDER, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: CtMerkleSpongeMode maps HashingCustomizationMode onto SHAKE256 and cSHAKE256, admits canonical spellings, and refuses unknown names.
/// // Arrange: CtMerkleSpongeMode::ALL, both HashingCustomizationMode variants, and unrecognized spelling "shake128".
/// // Act: map customization modes, project canonical spellings, admit via try_from_name, and attempt try_from_name("shake128").
/// // Assert: Uncustomized maps to UncustomizedShake256, DomainSeparated maps to DomainSeparatedCshake256, ALL ascends under Ord, and "shake128" returns UnrecognizedIdentifierName(SpongeMode).
/// use concrete_hashing_ct_merkle::declaration::{
///     CtMerkleDeclarationError, CtMerkleDeclarationIdentifierCategory, CtMerkleSpongeMode,
/// };
/// use hashing_port::declaration::HashingCustomizationMode;
///
/// // Arrange
/// let all_modes = CtMerkleSpongeMode::ALL;
///
/// // Act
/// let uncustomized = CtMerkleSpongeMode::from_customization_mode(
///     HashingCustomizationMode::Uncustomized,
/// );
/// let separated = CtMerkleSpongeMode::from_customization_mode(
///     HashingCustomizationMode::DomainSeparated,
/// );
/// let spellings = all_modes.map(CtMerkleSpongeMode::name);
/// let admitted = CtMerkleSpongeMode::try_from_name("uncustomized_shake256")?;
/// let refusal = CtMerkleSpongeMode::try_from_name("shake128");
///
/// // Assert
/// assert_eq!(uncustomized, CtMerkleSpongeMode::UncustomizedShake256);
/// assert_eq!(separated, CtMerkleSpongeMode::DomainSeparatedCshake256);
/// assert_eq!(spellings, ["uncustomized_shake256", "domain_separated_cshake256"]);
/// assert!(all_modes[0] < all_modes[1]);
/// assert_eq!(admitted, CtMerkleSpongeMode::UncustomizedShake256);
/// assert_eq!(
///     refusal,
///     Err(CtMerkleDeclarationError::UnrecognizedIdentifierName {
///         category: CtMerkleDeclarationIdentifierCategory::SpongeMode,
///         unrecognized_name: String::from("shake128"),
///     })
/// );
/// # Ok::<(), CtMerkleDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleSpongeMode {
    /// Uncustomized `FIPS 202` `SHAKE256` sponge mode (`"uncustomized_shake256"`).
    UncustomizedShake256,
    /// Explicitly domain-separated `NIST SP 800-185` `cSHAKE256` sponge mode (`"domain_separated_cshake256"`).
    DomainSeparatedCshake256,
}

/// Two-arm return alias for [`CtMerkleSpongeMode::try_from_name`] and `TryFrom<&str>`.
pub type CtMerkleSpongeModeAdmitReturn = Result<CtMerkleSpongeMode, CtMerkleDeclarationError>;

/// Constructor parameters for [`CtMerkleDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleDeclarationConstructorParams {
    /// Candidate [`HashingMemberDeclarationConstructorParams`] validated against protocol-fixed `CT-MERKLE-512-4K-V1`
    /// identity, capability sets, and capacity ceilings.
    pub member_declaration_params: HashingMemberDeclarationConstructorParams,
    /// Optional validated zero-setting [`CtMerkleSettings`] token bound after configuration intake.
    pub admitted_settings: Option<CtMerkleSettings>,
}

/// Two-arm return alias for [`CtMerkleDeclaration::try_new`].
pub type CtMerkleDeclarationTryNewReturn = Result<CtMerkleDeclaration, CtMerkleDeclarationError>;

/// Sealed static `CT-MERKLE-512-4K-V1` member declaration pairing validated [`HashingMemberDeclaration`] metadata,
/// optional admitted [`CtMerkleSettings`], and the fixed `32`-byte `MemoryOnly` verification-secret form descriptor.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, CR-11, BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS, BRANCH-RESOLVE-TREE-COMPRESSION-PLAINTEXT-DISCLOSURE, BRANCH-ADMIT-VERIFICATION-SECRET-FORM-VALID, BRANCH-ADMIT-SECRET-OUTPUT-FORM-VALID
/// // Contract: CtMerkleDeclaration::try_new seals canonical CT-MERKLE-512-4K-V1 capabilities, resolves Option C1 tree compression, and admits Category 5 secret forms.
/// // Arrange: canonical member declaration params, Keyed plaintext compression params, 32-byte VerificationSecret descriptor, and 96-byte Category 5 ExpandXof secret output form.
/// // Act: construct CtMerkleDeclaration, resolve Keyed plaintext compression, and admit both secret forms.
/// // Assert: scheme is CtMerkle512_4kV1, compression mode is KeyedKmac256_512, verification secret form is 32-byte VerificationSecret, and ExpandXof secret output form is admitted.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use concrete_hashing_ct_merkle::declaration::{
///     AdmitCtMerkleSecretOutputFormParams, AdmitCtMerkleVerificationSecretFormParams,
///     CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_SECURITY_TIER,
///     CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleDeclaration,
///     CtMerkleDeclarationConstructorParams, CtMerkleDeclarationError,
///     CtMerkleTreeCompressionMode, ResolveCtMerkleTreeCompressionParams,
/// };
/// use hashing_port::declaration::{
///     HashingCustomizationMode, HashingOperationKind, HashingSecretXofOutputForm,
/// };
/// use protocol_products::merkle_commitment::{MerkleObjectRole, PlaintextRootDisclosureMode};
///
/// // Arrange
/// let params = CtMerkleDeclarationConstructorParams {
///     member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
///     admitted_settings: None,
/// };
/// let expected_secret_form = SecretFormDescriptor::VerificationSecret {
///     declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
/// };
/// let xof_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
///     declared_byte_length: 96,
/// };
///
/// // Act
/// let declaration = CtMerkleDeclaration::try_new(params)?;
/// let compression_mode = declaration.resolve_tree_compression_mode(
///     ResolveCtMerkleTreeCompressionParams {
///         object_role: MerkleObjectRole::Plaintext,
///         disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
///     },
/// )?;
/// let admitted_secret = declaration.admit_verification_secret_form(
///     AdmitCtMerkleVerificationSecretFormParams {
///         secret_form: expected_secret_form,
///     },
/// )?;
/// let admitted_xof = declaration.admit_secret_output_form(
///     AdmitCtMerkleSecretOutputFormParams {
///         operation_kind: HashingOperationKind::ExpandXof,
///         output_form: HashingSecretXofOutputForm {
///             security_tier: CT_MERKLE_SECURITY_TIER,
///             customization_mode: HashingCustomizationMode::DomainSeparated,
///             output_secret_form: xof_secret_form,
///         },
///     },
/// )?;
///
/// // Assert
/// assert_eq!(
///     declaration.member_declaration().commitment_scheme_id(),
///     CT_MERKLE_COMMITMENT_SCHEME_ID
/// );
/// assert_eq!(compression_mode, CtMerkleTreeCompressionMode::KeyedKmac256_512);
/// assert_eq!(admitted_secret, expected_secret_form);
/// assert_eq!(admitted_xof, xof_secret_form);
/// # Ok::<(), CtMerkleDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleDeclaration {
    pub(super) member_declaration: HashingMemberDeclaration,
    pub(super) admitted_settings: Option<CtMerkleSettings>,
    pub(super) verification_secret_form: SecretFormDescriptor,
}

/// Parameters for [`CtMerkleDeclaration::resolve_tree_compression_mode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolveCtMerkleTreeCompressionParams {
    /// Target [`MerkleObjectRole`] being committed or verified.
    pub object_role: MerkleObjectRole,
    /// Option C1 plaintext-root disclosure mode (`Some` strictly on [`MerkleObjectRole::Plaintext`], `None` on
    /// non-plaintext object roles).
    pub disclosure_mode: Option<PlaintextRootDisclosureMode>,
}

/// Two-arm return alias for [`CtMerkleDeclaration::resolve_tree_compression_mode`].
pub type CtMerkleTreeCompressionReturn =
    Result<CtMerkleTreeCompressionMode, CtMerkleDeclarationError>;

/// Parameters for [`CtMerkleDeclaration::admit_verification_secret_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitCtMerkleVerificationSecretFormParams {
    /// Candidate [`SecretFormDescriptor`] required to equal `VerificationSecret { declared_byte_length: 32 }`.
    pub secret_form: SecretFormDescriptor,
}

/// Two-arm return alias for [`CtMerkleDeclaration::admit_verification_secret_form`].
pub type CtMerkleVerificationSecretFormReturn =
    Result<SecretFormDescriptor, CtMerkleDeclarationError>;

/// Parameters for [`CtMerkleDeclaration::admit_secret_input_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitCtMerkleSecretInputFormParams {
    /// Candidate [`HashingSecretInputForm`] checked against `1..=CT_MERKLE_MAX_SECRET_INPUT_BYTES`.
    pub input_form: HashingSecretInputForm,
}

/// Two-arm return alias for [`CtMerkleDeclaration::admit_secret_input_form`].
pub type CtMerkleSecretInputFormReturn = Result<SecretFormDescriptor, CtMerkleDeclarationError>;

/// Parameters for [`CtMerkleDeclaration::admit_single_use_input_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitCtMerkleSingleUseInputFormParams {
    /// Candidate [`HashingSingleUseInputForm`] checked against `1..=CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES`.
    pub input_form: HashingSingleUseInputForm,
}

/// Admitted single-use input form pairing the validated [`SingleUseFormDescriptor`] with its projected
/// [`SingleUseScope`] and [`SingleUsePayloadKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleAdmittedSingleUseForm {
    /// Admitted [`SingleUseFormDescriptor`] within `1..=CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES`.
    pub single_use_form: SingleUseFormDescriptor,
    /// Projected [`SingleUseScope`] governing single-use custody and grant admission.
    pub scope: SingleUseScope,
    /// Projected [`SingleUsePayloadKind`] distinguishing secret-backed vs public single-use material.
    pub payload_kind: SingleUsePayloadKind,
}

/// Two-arm return alias for [`CtMerkleDeclaration::admit_single_use_input_form`].
pub type CtMerkleSingleUseInputFormReturn =
    Result<CtMerkleAdmittedSingleUseForm, CtMerkleDeclarationError>;

/// Parameters for [`CtMerkleDeclaration::admit_secret_output_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitCtMerkleSecretOutputFormParams {
    /// Target [`HashingOperationKind`] (`DigestBytes64` or `ExpandXof`).
    pub operation_kind: HashingOperationKind,
    /// Candidate [`HashingSecretXofOutputForm`] checked for Category 5 security tier and operation byte bounds.
    pub output_form: HashingSecretXofOutputForm,
}

/// Two-arm return alias for [`CtMerkleDeclaration::admit_secret_output_form`].
pub type CtMerkleSecretOutputFormReturn = Result<SecretFormDescriptor, CtMerkleDeclarationError>;

/// Secret-free uniquely owned thread-safe error surface for `CT-MERKLE-512-4K-V1` declaration, tree-compression
/// resolution, and boundary-wrapper slot-form admissions.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, CR-11, BRANCH-ADMIT-VERIFICATION-SECRET-FORM-REFUSED, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE
/// // Contract: CtMerkleDeclarationError refuses non-32-byte VerificationSecret forms and formats secret-free diagnostics with Error::source() == None on local variants.
/// // Arrange: valid CtMerkleDeclaration and a 16-byte WrappingKey SecretFormDescriptor.
/// // Act: refuse the mismatched descriptor via admit_verification_secret_form and inspect Display and Error::source().
/// // Assert: refusal equals InvalidVerificationSecretForm, Display renders form-descriptor summaries only, and source() is None.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use concrete_hashing_ct_merkle::declaration::{
///     AdmitCtMerkleVerificationSecretFormParams, CT_MERKLE_VERIFICATION_SECRET_BYTES,
///     CtMerkleDeclaration, CtMerkleDeclarationConstructorParams, CtMerkleDeclarationError,
/// };
///
/// // Arrange
/// let declaration = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
///     member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
///     admitted_settings: None,
/// })?;
/// let wrong_form = SecretFormDescriptor::WrappingKey {
///     declared_byte_length: 16,
/// };
/// let expected_form = SecretFormDescriptor::VerificationSecret {
///     declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
/// };
///
/// // Act
/// let refusal = declaration
///     .admit_verification_secret_form(AdmitCtMerkleVerificationSecretFormParams {
///         secret_form: wrong_form,
///     })
///     .expect_err("non-verification secret form must be refused");
/// let rendered = refusal.to_string();
///
/// // Assert
/// assert_eq!(
///     refusal,
///     CtMerkleDeclarationError::InvalidVerificationSecretForm {
///         expected: expected_form,
///         actual: wrong_form,
///     }
/// );
/// assert!(rendered.contains("verification_secret:memory_only:32B"));
/// assert!(rendered.contains("wrapping_key:custody_protected:16B"));
/// assert!(refusal.source().is_none());
/// # Ok::<(), CtMerkleDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtMerkleDeclarationError {
    /// Underlying family-level [`HashingDeclarationError`] surfaced unchanged from
    /// [`HashingMemberDeclaration::try_new`].
    HashingDeclaration(HashingDeclarationError),
    /// Boundary text matched no closed identifier spelling in `category`.
    UnrecognizedIdentifierName {
        /// Closed declaration identifier category whose admission failed.
        category: CtMerkleDeclarationIdentifierCategory,
        /// Rejected boundary text.
        unrecognized_name: String,
    },
    /// Supplied [`HashingIdentifier`] differed from [`crate::settings::CT_MERKLE_MEMBER_IDENTIFIER`].
    MemberIdentifierMismatch {
        /// Expected [`crate::settings::CT_MERKLE_MEMBER_IDENTIFIER`] (`HashingIdentifier::CtMerkle`).
        expected: HashingIdentifier,
        /// Actual mismatched [`HashingIdentifier`] observed.
        actual: HashingIdentifier,
    },
    /// Supplied [`CommitmentSchemeId`] differed from [`CT_MERKLE_COMMITMENT_SCHEME_ID`].
    CommitmentSchemeMismatch {
        /// Expected [`CT_MERKLE_COMMITMENT_SCHEME_ID`] (`CommitmentSchemeId::CtMerkle512_4kV1`).
        expected: CommitmentSchemeId,
        /// Actual mismatched [`CommitmentSchemeId`] observed.
        actual: CommitmentSchemeId,
    },
    /// Supplied [`HashingSecurityTier`] differed from [`CT_MERKLE_SECURITY_TIER`].
    SecurityTierMismatch {
        /// Expected [`CT_MERKLE_SECURITY_TIER`] (`HashingSecurityTier::PostQuantumCategory5`).
        expected: HashingSecurityTier,
        /// Actual mismatched [`HashingSecurityTier`] observed.
        actual: HashingSecurityTier,
    },
    /// Required `CT-MERKLE-512-4K-V1` capability `BTreeSet` omitted one or more closed variants.
    IncompleteCapabilitySet {
        /// Closed identifier naming which capability set was narrowed.
        field: HashingDeclarationSetField,
        /// Expected complete closed-set variant count.
        expected_count: usize,
        /// Actual variant count observed.
        actual_count: usize,
    },
    /// Declared byte capacity ceiling differed from its protocol-fixed `CT_MERKLE_MAX_*` bound.
    CapacityCeilingMismatch {
        /// Closed identifier naming which capacity ceiling mismatched.
        field: HashingBoundedField,
        /// Expected protocol-fixed byte ceiling.
        expected_bytes: usize,
        /// Actual byte ceiling supplied.
        actual_bytes: usize,
    },
    /// [`MerkleObjectRole::Plaintext`] was supplied with `disclosure_mode == None`.
    PlaintextRoleMissingDisclosureMode,
    /// Non-plaintext [`MerkleObjectRole`] carried an unexpected [`PlaintextRootDisclosureMode`].
    NonPlaintextRoleCarriesDisclosureMode {
        /// Non-plaintext object role (`Ciphertext`, `Sidecar`, or `ClaimSet`).
        object_role: MerkleObjectRole,
        /// Unexpected plaintext-root disclosure mode supplied alongside `object_role`.
        unexpected_disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Candidate verification-secret descriptor differed from `VerificationSecret { declared_byte_length: 32 }`.
    InvalidVerificationSecretForm {
        /// Expected `32`-byte `MemoryOnly` `VerificationSecret` descriptor.
        expected: SecretFormDescriptor,
        /// Actual rejected [`SecretFormDescriptor`].
        actual: SecretFormDescriptor,
    },
    /// Secret input descriptor `declared_byte_length` fell outside `[min_bytes, max_bytes]`.
    SecretInputBytesOutOfRange {
        /// Minimum admissible secret input byte length (`1`).
        min_bytes: usize,
        /// Maximum admissible secret input byte length (`65_536`).
        max_bytes: usize,
        /// Rejected `declared_byte_length`.
        actual_bytes: usize,
    },
    /// Single-use input descriptor `declared_byte_length` fell outside `[min_bytes, max_bytes]`.
    SingleUseInputBytesOutOfRange {
        /// Minimum admissible single-use input byte length (`1`).
        min_bytes: usize,
        /// Maximum admissible single-use input byte length (`65_536`).
        max_bytes: usize,
        /// Rejected `declared_byte_length`.
        actual_bytes: usize,
    },
    /// Merkle tree [`HashingOperationKind`] was supplied for secret digest/XOF output form admission.
    UnsupportedSecretOutputOperation {
        /// Rejected non-digest/non-XOF [`HashingOperationKind`].
        operation_kind: HashingOperationKind,
    },
    /// Secret digest or XOF output `declared_byte_length` fell outside `[min_bytes, max_bytes]` for `operation_kind`.
    SecretOutputBytesOutOfRange {
        /// Target [`HashingOperationKind`] (`DigestBytes64` or `ExpandXof`).
        operation_kind: HashingOperationKind,
        /// Minimum admissible secret output byte length for `operation_kind`.
        min_bytes: usize,
        /// Maximum admissible secret output byte length for `operation_kind`.
        max_bytes: usize,
        /// Rejected `declared_byte_length`.
        actual_bytes: usize,
    },
}

/// Fieldless collaborator struct for [`super::declare_ct_merkle_member`] holding zero port handles under least
/// authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareCtMerkleMemberDeps {}

/// Trusted parameters for [`super::declare_ct_merkle_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareCtMerkleMemberParams {
    /// Target hashing member identifier required to equal [`crate::settings::CT_MERKLE_MEMBER_IDENTIFIER`].
    pub member_identifier: HashingIdentifier,
}

/// Trusted payload for [`super::declare_ct_merkle_member`] carrying optional validated [`CtMerkleSettings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareCtMerkleMemberPayload {
    /// Optional validated zero-setting [`CtMerkleSettings`] token (`None` during pre-settings declaration-graph walks).
    pub admitted_settings: Option<CtMerkleSettings>,
}

/// Success arm returned by [`super::declare_ct_merkle_member`] carrying the sealed [`CtMerkleDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclareCtMerkleMemberSuccessReturn {
    /// Validated static `CT-MERKLE-512-4K-V1` [`CtMerkleDeclaration`].
    pub declaration: CtMerkleDeclaration,
}

/// Two-arm return alias for [`super::declare_ct_merkle_member`].
pub type DeclareCtMerkleMemberReturn =
    Result<DeclareCtMerkleMemberSuccessReturn, CtMerkleDeclarationError>;

/// Function-pointer signature alias for [`super::declare_ct_merkle_member`].
pub type DeclareCtMerkleMemberFn = fn(
    &DeclareCtMerkleMemberDeps,
    DeclareCtMerkleMemberParams,
    DeclareCtMerkleMemberPayload,
) -> DeclareCtMerkleMemberReturn;
