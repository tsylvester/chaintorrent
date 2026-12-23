//! Public width, ceiling, and `KMAC256` customization constants, `SignatureByteWidthBounds`, closed domain/member/policy/slot/inheritance identifiers, `SignatureReplayBinding`, and closed bounded `*FormDescriptor` types for [`super`].

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{IntentNonce, VoucherNonce};

use super::interface_error::SignatureDeclarationError;
use super::interface_products::CompositeComponentKeyCommitments;

/// `FIPS 204` `ML-DSA` `ξ` key-generation seed byte width (`32`).
pub const ML_DSA_SEED_SIGNING_KEY_BYTES: usize = 32;

/// `FIPS 204` Category 5 `ML-DSA-87` expanded signing-key (`sk`) byte width (`4_896`).
pub const ML_DSA_87_EXPANDED_SIGNING_KEY_BYTES: usize = 4_896;

/// `FIPS 204` Category 3 `ML-DSA-65` expanded signing-key (`sk`) byte width (`4_032`).
pub const ML_DSA_65_EXPANDED_SIGNING_KEY_BYTES: usize = 4_032;

/// `RFC 8032` `Ed25519` secret signing-key seed byte width (`32`).
pub const ED25519_SIGNING_KEY_BYTES: usize = 32;

/// `SEC1` `secp256k1` secret signing scalar byte width (`32`).
pub const SECP256K1_SIGNING_KEY_BYTES: usize = 32;

/// `SEC1` `ECDSA-P256` secret signing scalar byte width (`32`).
pub const ECDSA_P256_SIGNING_KEY_BYTES: usize = 32;

/// `SEC1` `ECDSA-P384` secret signing scalar byte width (`48`).
pub const ECDSA_P384_SIGNING_KEY_BYTES: usize = 48;

/// `RFC 10073` `P-384` composite seed signing-key byte width (`80`, `32`-byte `ML-DSA` seed concatenated with `48`-byte `P-384` scalar).
pub const COMPOSITE_P384_SEED_SIGNING_KEY_BYTES: usize = 80;

/// `RFC 10073` `ML-DSA-87 + ECDSA-P384-SHA512` expanded signing-key byte width (`4_944`, `4_896 + 48`).
pub const COMPOSITE_MLDSA87_P384_EXPANDED_SIGNING_KEY_BYTES: usize = 4_944;

/// `RFC 10073` `ML-DSA-65 + ECDSA-P384-SHA512` expanded signing-key byte width (`4_080`, `4_032 + 48`).
pub const COMPOSITE_MLDSA65_P384_EXPANDED_SIGNING_KEY_BYTES: usize = 4_080;

/// Inclusive minimum domain-context byte length on context-mandatory signature layers (`1`, `CR-03`).
pub const MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES: usize = 1;

/// Inclusive maximum domain-context byte length (`255`, exact `FIPS 204` and `RFC 10073` single-octet `|ctx|` ceiling).
pub const MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES: usize = 255;

/// Inclusive minimum unsigned message-transcript byte length across the nine non-`EIP-712` message forms (`1`).
pub const MIN_SIGNATURE_MESSAGE_BYTES: usize = 1;

/// Inclusive maximum unsigned message-transcript byte length across the nine non-`EIP-712` message forms (`2_097_152`, `2 MiB`).
pub const MAX_SIGNATURE_MESSAGE_BYTES: usize = 2_097_152;

/// Maximum number of per-stage `S40` excluded composite-component key commitments (`64`).
pub const MAX_DECLARED_COMPONENT_EXCLUSIONS: usize = 64;

/// Block size in bytes used to fold [`super::SignatureMessageProduct`] encodings under `KMAC256` (`32_768`).
pub const MESSAGE_DIGEST_CHUNK_BYTES: usize = 32_768;

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` for chunk-level message-transcript folding.
pub const SIGNATURE_DECLARATION_CHUNK_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.signature-port.chunk.v1";

/// Domain-separation `NIST SP 800-185` `KMAC256` customization string `S` for single-family signature product digests.
pub const SIGNATURE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.signature-port.digest.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU8Field {
    pub(super) value: u8,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU16Field {
    pub(super) value: u16,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU32Field {
    pub(super) value: u32,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedU64Field {
    pub(super) value: u64,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedFixed64Field {
    pub(super) bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedBytesField<'a> {
    pub(super) slice: &'a [u8],
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedComponentsField {
    pub(super) components: Option<CompositeComponentKeyCommitments>,
    pub(super) next_cursor: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedReplayBinding {
    pub(super) binding: SignatureReplayBinding,
    pub(super) next_cursor: usize,
}

pub(super) type InternalAdmissionReturn<T> = Result<T, SignatureDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, SignatureDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), SignatureDeclarationError>;
pub(super) type InternalUsizeReturn = Result<usize, SignatureDeclarationError>;
pub(super) type InternalU32Return = Result<u32, SignatureDeclarationError>;
pub(super) type InternalDecodedU8Return = Result<DecodedU8Field, SignatureDeclarationError>;
pub(super) type InternalDecodedU16Return = Result<DecodedU16Field, SignatureDeclarationError>;
pub(super) type InternalDecodedU32Return = Result<DecodedU32Field, SignatureDeclarationError>;
pub(super) type InternalDecodedU64Return = Result<DecodedU64Field, SignatureDeclarationError>;
pub(super) type InternalDecodedFixed64Return =
    Result<DecodedFixed64Field, SignatureDeclarationError>;
pub(super) type InternalDecodedBytesReturn<'a> =
    Result<DecodedBytesField<'a>, SignatureDeclarationError>;
pub(super) type InternalDecodedComponentsReturn =
    Result<DecodedComponentsField, SignatureDeclarationError>;
pub(super) type InternalDecodedReplayReturn =
    Result<DecodedReplayBinding, SignatureDeclarationError>;

/// Infallible equal-endpoint constructor parameters for [`SignatureByteWidthBounds::exact`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureExactByteWidthParams {
    /// Exact inclusive lower and upper byte-length bound (`min_bytes == max_bytes == exact_bytes`).
    pub exact_bytes: usize,
}

/// Constructor parameters for [`SignatureByteWidthBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureByteWidthBoundsConstructorParams {
    /// Inclusive lower byte-length bound.
    pub min_bytes: usize,
    /// Inclusive upper byte-length bound (`>= min_bytes`).
    pub max_bytes: usize,
}

/// Two-arm return type for [`SignatureByteWidthBounds::try_new`].
pub type SignatureByteWidthBoundsTryNewReturn =
    Result<SignatureByteWidthBounds, SignatureDeclarationError>;

/// Validated inclusive `[min_bytes, max_bytes]` byte-width interval descriptor.
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v4, BRANCH-BYTE-WIDTH-BOUNDS-EXACT, BRANCH-BYTE-WIDTH-BOUNDS-VALID-AND-CONTAINS
/// // Contract: SignatureByteWidthBounds::exact seals equal min_bytes and max_bytes infallibly and contains admits only that exact width.
/// // Arrange: SignatureExactByteWidthParams { exact_bytes: 32 }.
/// // Act: construct SignatureByteWidthBounds::exact and query min_bytes, max_bytes, and contains.
/// // Assert: min_bytes and max_bytes both equal 32, contains(32) is true, and contains(31) and contains(33) are false.
/// use signature_port::declaration::{SignatureByteWidthBounds, SignatureExactByteWidthParams};
///
/// // Arrange
/// let params = SignatureExactByteWidthParams { exact_bytes: 32 };
///
/// // Act
/// let bounds = SignatureByteWidthBounds::exact(params);
///
/// // Assert
/// assert_eq!(bounds.min_bytes(), 32);
/// assert_eq!(bounds.max_bytes(), 32);
/// assert!(!bounds.contains(31));
/// assert!(bounds.contains(32));
/// assert!(!bounds.contains(33));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureByteWidthBounds {
    pub(super) min_bytes: usize,
    pub(super) max_bytes: usize,
}

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureDeclarationDomain {
    /// Domain of [`SignatureDeclarationDomain`] itself (`"domain"`, `1`).
    Domain,
    /// Domain of [`SignatureEncodingVersion`] (`"encoding_version"`, `2`).
    EncodingVersion,
    /// Domain of [`SignatureIdentifier`] (`"member_identifier"`, `3`).
    MemberIdentifier,
    /// Domain of [`SignatureCollaboratorSet`] (`"collaborator_set"`, `4`).
    CollaboratorSet,
    /// Domain of [`SignatureKeyUsageIsolation`] (`"key_usage_isolation"`, `5`).
    KeyUsageIsolation,
    /// Domain of [`SignatureOperationKind`] (`"operation_kind"`, `6`).
    OperationKind,
    /// Domain of [`SignatureInputSlot`] (`"input_slot"`, `7`).
    InputSlot,
    /// Domain of [`SignatureLayerRole`] (`"layer_role"`, `8`).
    LayerRole,
    /// Domain of [`SignatureContextPolicy`] (`"context_policy"`, `9`).
    ContextPolicy,
    /// Domain of [`SignatureReplayBindingKind`] (`"replay_binding_kind"`, `10`).
    ReplayBindingKind,
    /// Domain of [`SignatureEffectProfile`] (`"effect_profile"`, `11`).
    EffectProfile,
    /// Domain of [`SignatureSlotRelation`] (`"slot_relation"`, `12`).
    SlotRelation,
    /// Domain of [`SignatureInheritedProperty`] (`"inherited_property"`, `13`).
    InheritedProperty,
    /// Domain of [`SigningKeyFormDescriptor`] (`"signing_key_form"`, `14`).
    SigningKeyForm,
    /// Domain of [`VerifyingKeyFormDescriptor`] (`"verifying_key_form"`, `15`).
    VerifyingKeyForm,
    /// Domain of [`SignatureMessageFormDescriptor`] (`"message_transcript_form"`, `16`).
    MessageTranscriptForm,
    /// Domain of [`DigitalSignatureFormDescriptor`] (`"digital_signature_form"`, `17`).
    DigitalSignatureForm,
    /// Domain of [`SignatureVerificationFormDescriptor`] (`"verification_receipt_form"`, `18`).
    VerificationReceiptForm,
}

/// Two-arm boundary admission return type for [`SignatureDeclarationDomain`].
pub type SignatureDeclarationDomainAdmissionReturn =
    Result<SignatureDeclarationDomain, SignatureDeclarationError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every single-family signature boundary product frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureEncodingVersion {
    /// Initial `1`-byte versioned big-endian length-prefixed encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`SignatureEncodingVersion`].
pub type SignatureEncodingVersionAdmissionReturn =
    Result<SignatureEncodingVersion, SignatureDeclarationError>;

/// Closed family member identifier across all eight declared `signature-port` concretes (`CR-03@v3`, `LC08`, `S40`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v4, S40, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-U8-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-U8-WIRE-CODE-ADMIT-KNOWN
/// // Contract: SignatureIdentifier maps all eight concretes to exact snake-case spellings and nonzero u8 wire codes 1..=8 and admits them round-trip.
/// // Arrange: SignatureIdentifier::MlDsa87 and SignatureIdentifier::CompositeMlDsa87P384.
/// // Act: inspect name() and wire_code(), then round-trip through try_from_name and try_from_wire_code.
/// // Assert: spellings equal "ml_dsa_87" and "composite_mldsa87_p384", wire codes equal 1 and 3, and admissions return the exact variants.
/// use signature_port::declaration::{SignatureDeclarationError, SignatureIdentifier};
///
/// // Arrange
/// let pq = SignatureIdentifier::MlDsa87;
/// let hybrid = SignatureIdentifier::CompositeMlDsa87P384;
///
/// // Act
/// let by_name = SignatureIdentifier::try_from_name("ml_dsa_87")?;
/// let by_code = SignatureIdentifier::try_from_wire_code(3_u8)?;
///
/// // Assert
/// assert_eq!(pq.name(), "ml_dsa_87");
/// assert_eq!(pq.wire_code(), 1_u8);
/// assert_eq!(hybrid.name(), "composite_mldsa87_p384");
/// assert_eq!(hybrid.wire_code(), 3_u8);
/// assert_eq!(by_name, pq);
/// assert_eq!(by_code, hybrid);
/// # Ok::<(), SignatureDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureIdentifier {
    /// `concrete-signature-ml-dsa-87` (`"ml_dsa_87"`, `1_u8`).
    MlDsa87,
    /// `concrete-signature-ml-dsa-65` (`"ml_dsa_65"`, `2_u8`).
    MlDsa65,
    /// `concrete-signature-composite-mldsa87-p384` (`"composite_mldsa87_p384"`, `3_u8`).
    CompositeMlDsa87P384,
    /// `concrete-signature-composite-mldsa65-p384` (`"composite_mldsa65_p384"`, `4_u8`).
    CompositeMlDsa65P384,
    /// `concrete-signature-ed25519` (`"ed25519"`, `5_u8`).
    Ed25519,
    /// `concrete-signature-secp256k1` (`"secp256k1"`, `6_u8`).
    Secp256k1,
    /// `concrete-signature-p256` (`"p256"`, `7_u8`).
    P256,
    /// `concrete-signature-p384` (`"p384"`, `8_u8`).
    P384,
}

/// Two-arm boundary admission return type for [`SignatureIdentifier`].
pub type SignatureIdentifierAdmissionReturn =
    Result<SignatureIdentifier, SignatureDeclarationError>;

/// Closed collaborator-dependency profile segregating deterministic classical schemes from hedged PQ/composite schemes (`CR-03`, `S40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureCollaboratorSet {
    /// Deterministic scheme requiring zero injected randomness collaborator (`"none"`, `1_u8`).
    None,
    /// Hedged scheme requiring fixed inner `entropy-port` selection in narrow `deps` (`"random_source"`, `2_u8`).
    RandomSource,
}

/// Two-arm boundary admission return type for [`SignatureCollaboratorSet`].
pub type SignatureCollaboratorSetAdmissionReturn =
    Result<SignatureCollaboratorSet, SignatureDeclarationError>;

/// Closed key-usage isolation rule enforcing `RFC 10073` component-key non-reuse (`S40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureKeyUsageIsolation {
    /// Standalone single-scheme signing/verifying key isolated to its own `SignatureSchemeId` (`"single_scheme_isolated"`, `1_u8`).
    SingleSchemeIsolated,
    /// `RFC 10073` `.49`/`.46` `P-384` composite key whose `ML-DSA` and `P-384` component keys are never reused standalone (`"composite_exclusive_no_component_reuse"`, `2_u8`).
    CompositeExclusiveNoComponentReuse,
}

/// Two-arm boundary admission return type for [`SignatureKeyUsageIsolation`].
pub type SignatureKeyUsageIsolationAdmissionReturn =
    Result<SignatureKeyUsageIsolation, SignatureDeclarationError>;

/// Closed cohesive port operation classification on `ISignaturePort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureOperationKind {
    /// Digital signature generation (`"sign"`, `1_u8`).
    Sign,
    /// Digital signature verification (`"verify"`, `2_u8`).
    Verify,
}

/// Two-arm boundary admission return type for [`SignatureOperationKind`].
pub type SignatureOperationKindAdmissionReturn =
    Result<SignatureOperationKind, SignatureDeclarationError>;

/// Closed named input-slot identifier across `sign` and `verify` calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureInputSlot {
    /// Secret or single-use signing-key input slot (`"signing_key"`, `1_u8`).
    SigningKey,
    /// Public verifying-key input slot (`"verifying_key"`, `2_u8`).
    VerifyingKey,
    /// Context- and replay-bound unsigned message-transcript input slot (`"message_transcript"`, `3_u8`).
    MessageTranscript,
    /// Digital-signature input slot consumed by `verify` (`"digital_signature"`, `4_u8`).
    DigitalSignature,
}

/// Two-arm boundary admission return type for [`SignatureInputSlot`].
pub type SignatureInputSlotAdmissionReturn = Result<SignatureInputSlot, SignatureDeclarationError>;

/// Closed narrowed input-slot identifier scoped strictly to [`SignatureOperationKind::Sign`] (`CR-03@v3`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v4, BRANCH-INPUT-SLOT-NARROW-FOR-SIGN, BRANCH-INPUT-SLOT-NARROW-FOR-VERIFY
/// // Contract: narrow_for_sign and narrow_for_verify partition SignatureInputSlot exhaustively into Admitted narrowed slots and Disallowed original slots, and into_input_slot and name round-trip spellings.
/// // Arrange: SignatureInputSlot::SigningKey and SignatureInputSlot::VerifyingKey.
/// // Act: evaluate narrow_for_sign and narrow_for_verify and inspect name() and into_input_slot().
/// // Assert: SigningKey narrows to Admitted(SignatureSignInputSlot::SigningKey) for sign and Disallowed(SigningKey) for verify; VerifyingKey narrows to Disallowed(VerifyingKey) for sign and Admitted(SignatureVerifyInputSlot::VerifyingKey) for verify; and name() and into_input_slot() return canonical spellings and widened SignatureInputSlot variants.
/// use signature_port::declaration::{
///     SignatureInputSlot, SignatureSignInputSlot, SignatureSignInputSlotNarrowing,
///     SignatureVerifyInputSlot, SignatureVerifyInputSlotNarrowing,
/// };
///
/// // Arrange
/// let signing_slot = SignatureInputSlot::SigningKey;
/// let verifying_slot = SignatureInputSlot::VerifyingKey;
///
/// // Act
/// let sign_admitted = signing_slot.narrow_for_sign();
/// let sign_disallowed = verifying_slot.narrow_for_sign();
/// let verify_disallowed = signing_slot.narrow_for_verify();
/// let verify_admitted = verifying_slot.narrow_for_verify();
///
/// // Assert
/// assert_eq!(
///     sign_admitted,
///     SignatureSignInputSlotNarrowing::Admitted(SignatureSignInputSlot::SigningKey)
/// );
/// assert_eq!(
///     sign_disallowed,
///     SignatureSignInputSlotNarrowing::Disallowed(SignatureInputSlot::VerifyingKey)
/// );
/// assert_eq!(
///     verify_disallowed,
///     SignatureVerifyInputSlotNarrowing::Disallowed(SignatureInputSlot::SigningKey)
/// );
/// assert_eq!(
///     verify_admitted,
///     SignatureVerifyInputSlotNarrowing::Admitted(SignatureVerifyInputSlot::VerifyingKey)
/// );
/// assert_eq!(SignatureSignInputSlot::SigningKey.name(), "signing_key");
/// assert_eq!(
///     SignatureSignInputSlot::SigningKey.into_input_slot(),
///     SignatureInputSlot::SigningKey
/// );
/// assert_eq!(SignatureVerifyInputSlot::VerifyingKey.name(), "verifying_key");
/// assert_eq!(
///     SignatureVerifyInputSlot::VerifyingKey.into_input_slot(),
///     SignatureInputSlot::VerifyingKey
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureSignInputSlot {
    /// Secret or single-use signing-key input slot (`"signing_key"`).
    SigningKey,
    /// Context- and replay-bound unsigned message-transcript input slot (`"message_transcript"`).
    MessageTranscript,
}

/// Closed consuming narrowing outcome returned by [`SignatureInputSlot::narrow_for_sign`] (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureSignInputSlotNarrowing {
    /// Input slot valid on [`SignatureOperationKind::Sign`].
    Admitted(SignatureSignInputSlot),
    /// Input slot invalid on [`SignatureOperationKind::Sign`], returned unchanged.
    Disallowed(SignatureInputSlot),
}

/// Closed narrowed input-slot identifier scoped strictly to [`SignatureOperationKind::Verify`] (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureVerifyInputSlot {
    /// Public verifying-key input slot (`"verifying_key"`).
    VerifyingKey,
    /// Context- and replay-bound unsigned message-transcript input slot (`"message_transcript"`).
    MessageTranscript,
    /// Digital-signature input slot consumed by `verify` (`"digital_signature"`).
    DigitalSignature,
}

/// Closed consuming narrowing outcome returned by [`SignatureInputSlot::narrow_for_verify`] (`CR-03@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureVerifyInputSlotNarrowing {
    /// Input slot valid on [`SignatureOperationKind::Verify`].
    Admitted(SignatureVerifyInputSlot),
    /// Input slot invalid on [`SignatureOperationKind::Verify`], returned unchanged.
    Disallowed(SignatureInputSlot),
}

/// Closed protocol, DID, claim-voucher, account-intent, contract-signer, PQ-rotation, and upstream-ingest layer role (`CR-03@v3`, `LC08`, `S40`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-LAYER-ROLE-SCHEME-ADMISSION, BRANCH-LAYER-CONTEXT-REPLAY-AND-SECRET-POLICY
/// // Contract: PqAnchorRotationAndMigration admits MlDsa87 alone under PostQuantumAnchorKey and RotationCounter with zero Secp256k1 authority, while UpstreamIngestAttestation isolates EcdsaP256/EcdsaP384.
/// // Arrange: PqAnchorRotationAndMigration and UpstreamIngestAttestation layer roles.
/// // Act: evaluate admits_scheme, required_replay_keying_mode, and required_secret_material_kind.
/// // Assert: MlDsa87 is admitted on rotation, Secp256k1 is refused on rotation, rotation requires RotationCounter and PostQuantumAnchorKey, and EcdsaP256 is admitted on upstream ingest but refused on handshake.
/// use boundary_wrappers::secret_wrapper::SecretMaterialKind;
/// use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
/// use signature_port::declaration::SignatureLayerRole;
///
/// // Arrange
/// let rotation = SignatureLayerRole::PqAnchorRotationAndMigration;
/// let ingest = SignatureLayerRole::UpstreamIngestAttestation;
/// let handshake = SignatureLayerRole::HandshakeAndContent;
///
/// // Act
/// let mldsa_rotates = rotation.admits_scheme(SignatureSchemeId::MlDsa87);
/// let secp_rotates = rotation.admits_scheme(SignatureSchemeId::Secp256k1);
/// let p256_ingests = ingest.admits_scheme(SignatureSchemeId::EcdsaP256);
/// let p256_handshakes = handshake.admits_scheme(SignatureSchemeId::EcdsaP256);
///
/// // Assert
/// assert!(mldsa_rotates);
/// assert!(!secp_rotates);
/// assert_eq!(rotation.required_replay_keying_mode(), Some(ReplayKeyingModeIdentifier::RotationCounter));
/// assert_eq!(rotation.required_secret_material_kind(), SecretMaterialKind::PostQuantumAnchorKey);
/// assert!(p256_ingests);
/// assert!(!p256_handshakes);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureLayerRole {
    /// P2P handshake and content signing layer (`"handshake_and_content"`, `1_u8`).
    HandshakeAndContent,
    /// `W3C CID v1.0` / `RFC 9964` DID verification-method profile (`"did_rfc9964_profile"`, `2_u8`).
    DidRfc9964Profile,
    /// Publisher claim-voucher attestation layer (`"claim_voucher_attestation"`, `3_u8`).
    ClaimVoucherAttestation,
    /// `Base` chain account and signed-intent layer (`"base_chain_account_and_intent"`, `4_u8`).
    BaseChainAccountAndIntent,
    /// `Chain_PQ` native `ML-DSA-87` signed-intent layer (`"chain_pq_native_intent"`, `5_u8`).
    ChainPqNativeIntent,
    /// `Chain_PQ` contract-signer PQ/hybrid intent layer (`"chain_pq_contract_signer"`, `6_u8`).
    ChainPqContractSigner,
    /// `pq_key_commitment` rotation and migration layer where solely `ML-DSA-87` holds authority and `secp256k1` holds zero authority (`"pq_anchor_rotation_and_migration"`, `7_u8`, `X33`).
    PqAnchorRotationAndMigration,
    /// External upstream release/provenance ingest attestation layer isolated strictly to `ECDSA-P256`/`ECDSA-P384` (`"upstream_ingest_attestation"`, `8_u8`, `LC08`).
    UpstreamIngestAttestation,
}

/// Two-arm boundary admission return type for [`SignatureLayerRole`].
pub type SignatureLayerRoleAdmissionReturn = Result<SignatureLayerRole, SignatureDeclarationError>;

/// Closed domain-context length policy (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureContextPolicy {
    /// Non-empty domain context string (`1..=255` bytes, `"required_non_empty"`, `1_u8`).
    RequiredNonEmpty,
    /// Empty domain context string permitted strictly on external-standard profiles (`0..=0` bytes, `"empty_external_standard"`, `2_u8`).
    EmptyExternalStandard,
}

/// Two-arm boundary admission return type for [`SignatureContextPolicy`].
pub type SignatureContextPolicyAdmissionReturn =
    Result<SignatureContextPolicy, SignatureDeclarationError>;

/// Closed replay-binding classification without signature-byte nullifiers (`X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureReplayBindingKind {
    /// Transcript-scoped non-counter layer binding (`"layer_scoped_no_counter"`, `1_u8`).
    LayerScopedNoCounter,
    /// Explicit monotonic signed account intent counter (`"explicit_intent_counter"`, `2_u8`).
    ExplicitIntentCounter,
    /// Explicit non-zero signed claim-voucher identifier (`"explicit_voucher_identifier"`, `3_u8`).
    ExplicitVoucherIdentifier,
    /// Explicit non-zero signed `pq_key_commitment` rotation counter (`"explicit_rotation_counter"`, `4_u8`).
    ExplicitRotationCounter,
}

/// Two-arm boundary admission return type for [`SignatureReplayBindingKind`].
pub type SignatureReplayBindingKindAdmissionReturn =
    Result<SignatureReplayBindingKind, SignatureDeclarationError>;

/// Signature-byte-independent replay binding carried by [`super::SignatureMessageView`] and [`super::SignatureVerificationView`] (`X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureReplayBinding {
    /// Non-counter transcript binding on handshake, DID, and upstream-ingest layers.
    LayerScopedNoCounter,
    /// Explicit monotonic signed account intent sequence counter (`0..=u64::MAX`).
    ExplicitIntentCounter(IntentNonce),
    /// Explicit non-zero signed claim-voucher replay identifier (`>= 1`).
    ExplicitVoucherIdentifier(VoucherNonce),
    /// Explicit non-zero signed `pq_key_commitment` rotation counter (`>= 1`).
    ExplicitRotationCounter(u64),
}

/// Two-arm layer validation return type for [`SignatureReplayBinding::validate_for_layer`].
pub type SignatureReplayBindingValidationReturn =
    Result<SignatureReplayBinding, SignatureDeclarationError>;

/// Closed effect-profile identifier for pure in-process digital signature transforms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureEffectProfile {
    /// Pure in-process transform with zero irreversible side effects, `None` finality mode, stateless crash-safe repetition, post-admission value refusal, and zero post-effect refusal (`"pure_in_process_transform"`, `1_u8`).
    PureInProcessTransform,
}

/// Two-arm boundary admission return type for [`SignatureEffectProfile`].
pub type SignatureEffectProfileAdmissionReturn =
    Result<SignatureEffectProfile, SignatureDeclarationError>;

/// Closed cross-slot relation identifier declared across `sign` and `verify` inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureSlotRelation {
    /// Signing key's scheme and secret material kind satisfy the message transcript's layer role and context policy (`"signing_key_matches_message_layer_and_scheme"`, `1_u8`).
    SigningKeyMatchesMessageLayerAndScheme,
    /// Verifying key's scheme matches the digital signature and satisfies the message transcript's layer role and context policy (`"verifying_key_matches_signature_and_message_layer"`, `2_u8`).
    VerifyingKeyMatchesSignatureAndMessageLayer,
    /// `RFC 10073` composite component keys remain disjoint from standalone keys and stage exclusion sets (`"composite_component_keys_disjoint_from_standalone_keys"`, `3_u8`, `S40`).
    CompositeComponentKeysDisjointFromStandaloneKeys,
}

/// Two-arm boundary admission return type for [`SignatureSlotRelation`].
pub type SignatureSlotRelationAdmissionReturn =
    Result<SignatureSlotRelation, SignatureDeclarationError>;

/// Closed property identifier typing output form-inheritance tables without holding property names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureInheritedProperty {
    /// Inherited `SignatureSchemeId` (`"scheme_id"`, `1_u8`).
    SchemeId,
    /// Inherited `SignatureKeyUsageIsolation` (`"usage_isolation"`, `2_u8`).
    UsageIsolation,
    /// Inherited `64`-byte `signer_key_commitment` (`"signer_key_commitment"`, `3_u8`).
    SignerKeyCommitment,
    /// Inherited `64`-byte `verified_key_commitment` (`"verified_key_commitment"`, `4_u8`).
    VerifiedKeyCommitment,
    /// Inherited `SignatureLayerRole` (`"layer_role"`, `5_u8`).
    LayerRole,
    /// Inherited `SignatureContextPolicy` (`"context_policy"`, `6_u8`).
    ContextPolicy,
    /// Inherited `SignatureReplayBinding` (`"replay_binding"`, `7_u8`).
    ReplayBinding,
}

/// Two-arm boundary admission return type for [`SignatureInheritedProperty`].
pub type SignatureInheritedPropertyAdmissionReturn =
    Result<SignatureInheritedProperty, SignatureDeclarationError>;

pub(super) use super::interface_descriptors::{
    DigitalSignatureFormDescriptor, SignatureMessageFormDescriptor,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    SigningKeyFormDescriptorAdmissionReturn, VerifyingKeyFormDescriptor,
    VerifyingKeyFormDescriptorAdmissionReturn,
};
