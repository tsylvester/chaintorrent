//! Composite-component commitment pairs, typed views, secret/single-use/public single-family boundary product wrappers, stage plan parameters, and static member declarations for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    DigitalSignatureFormDescriptor, SignatureByteWidthBounds, SignatureCollaboratorSet,
    SignatureContextPolicy, SignatureEffectProfile, SignatureIdentifier,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureReplayBinding, SignatureSlotRelation,
    SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};
use super::interface_error::SignatureDeclarationError;

/// Pair of `64`-byte component public-key commitments enforcing `RFC 10073` `P-384` composite component-key isolation (`S40`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompositeComponentKeyCommitments {
    /// Non-zero `64`-byte `ML-DSA` component public-key commitment distinct from `p384_component_commitment` and the outer composite commitment.
    pub mldsa_component_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte `ECDSA-P384` component public-key commitment distinct from `mldsa_component_commitment` and the outer composite commitment.
    pub p384_component_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Decoded typed view for [`SigningKeyProduct`] and [`SingleUseSigningMaterial`].
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SigningKeyView {
    /// Cryptographic signature scheme governing the private signing key.
    pub scheme_id: SignatureSchemeId,
    /// Single-scheme vs `RFC 10073` composite-exclusive key-usage isolation (`S40`).
    pub usage_isolation: SignatureKeyUsageIsolation,
    /// Non-zero `64`-byte commitment to the corresponding public verifying key.
    pub public_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Required (`Some`) distinct non-zero component commitments for composite schemes and forbidden (`None`) for single-scheme keys (`S40`).
    pub composite_component_commitments: Option<CompositeComponentKeyCommitments>,
    /// Zeroize-on-drop secret key material wrapped under `form_descriptor.raw_key_secret_form_descriptor()`.
    pub signing_key_material: SecretWrapper,
}

/// Form-encoder input parameters for [`SigningKeyProduct::try_new`] and [`SingleUseSigningMaterial::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SigningKeyConstructorParams {
    /// Closed signing-key form descriptor declaring scheme, secret material kind, and exact byte length.
    pub form_descriptor: SigningKeyFormDescriptor,
    /// Validated signing-key view encoded into private `SecretWrapper` or `SingleUseWrapper` custody.
    pub view: SigningKeyView,
}

/// Receipt-decoder conformance parameters for [`SigningKeyProduct::decode_receipt`], [`SingleUseSigningMaterial::decode_receipt`], and [`SigningMaterialSlot::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SigningKeyReceiptParams {
    /// Accepted [`SigningKeyFormDescriptor`] checked before secret frame decoding.
    pub accepted_form: SigningKeyFormDescriptor,
}

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting parameters for [`SigningKeyProduct::keyed_digest`] and [`SingleUseSigningMaterial::keyed_digest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SigningKeyDigestParams<'a> {
    /// `KMAC256` PRF key slice delegated to the inner wrapper's `keyed_digest`.
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm form-encoder return type for [`SigningKeyProduct::try_new`].
pub type SigningKeyProductTryNewReturn = Result<SigningKeyProduct, SignatureDeclarationError>;

/// Two-arm receipt-decoder return type for [`SigningKeyProduct::decode_receipt`], [`SingleUseSigningMaterial::decode_receipt`], and [`SigningMaterialSlot::decode_receipt`].
pub type SigningKeyDecodeReceiptReturn = Result<SigningKeyView, SignatureDeclarationError>;

/// Two-arm `64`-byte `KMAC256` digest outcome returned by single-family signature boundary products.
pub type SignatureProductKeyedDigestReturn = Result<KeyedDigest, SignatureDeclarationError>;

/// Secret-wrapped signing-key boundary product pairing [`SigningKeyFormDescriptor`] with a private `V1`-versioned canonical frame inside [`SecretWrapper`].
#[derive(Clone)]
pub struct SigningKeyProduct {
    pub(super) form_descriptor: SigningKeyFormDescriptor,
    pub(super) custody: SecretWrapper,
}

/// Two-arm form-encoder return type for [`SingleUseSigningMaterial::try_new`].
pub type SingleUseSigningMaterialTryNewReturn =
    Result<SingleUseSigningMaterial, SignatureDeclarationError>;

/// Two-arm consuming commit return type for [`SingleUseSigningMaterial::commit`].
pub type SingleUseSigningMaterialCommitReturn =
    Result<SingleUseCommitReceipt, SingleUseSigningMaterialCommitError>;

/// Move-only (`!Clone`, `!Copy`) single-use signing-key boundary product preserving unconsumed secret material across pre-effect refusals.
///
/// # Examples
///
/// ```
/// // Covers: S40, X33@v2, BRANCH-SIGNING-KEY-TRY-NEW-VALID, BRANCH-SIGNING-KEY-DECODE-VALID, BRANCH-SINGLE-USE-SIGNING-COMMIT-REFUSED, BRANCH-SINGLE-USE-SIGNING-COMMIT-ADMITTED
/// // Contract: SingleUseSigningMaterial supports non-consuming borrow-only decode_receipt, recovers unconsumed custody when HolderAssistedGrantEmission is refused, and commits once under OutputEmission.
/// // Arrange: valid 32-byte MlDsa87PqAnchorSeed SingleUseSigningMaterial.
/// // Act: decode receipt by shared reference, attempt refused HolderAssistedGrantEmission commit, recover via into_unconsumed, and commit under OutputEmission.
/// // Assert: decoded scheme is MlDsa87, refused commit returns unconsumed wrapper, and OutputEmission commit succeeds.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{
///     ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureKeyUsageIsolation, SigningKeyConstructorParams,
///     SigningKeyFormDescriptor, SigningKeyReceiptParams, SigningKeyView, SingleUseSigningMaterial,
/// };
///
/// // Arrange
/// let raw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::PostQuantumAnchorKey {
///         declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
///     },
///     secret_bytes: vec![0x7A_u8; ML_DSA_SEED_SIGNING_KEY_BYTES],
/// })?;
/// let single_use = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         signing_key_material: raw_secret,
///     },
/// })?;
///
/// // Act
/// let decoded = single_use.decode_receipt(SigningKeyReceiptParams {
///     accepted_form: SigningKeyFormDescriptor::MlDsa87PqAnchorSeed,
/// })?;
/// let refused = single_use
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::HolderAssistedGrantEmission,
///     })
///     .expect_err("unscoped signing material refuses holder-assisted grant commit");
/// let recovered = refused.into_unconsumed();
/// let receipt = recovered
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::OutputEmission,
///     })
///     .map_err(|err| err.reason().clone())?;
///
/// // Assert
/// assert_eq!(decoded.scheme_id, SignatureSchemeId::MlDsa87);
/// assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SingleUseSigningMaterial {
    pub(super) form_descriptor: SigningKeyFormDescriptor,
    pub(super) custody: SingleUseWrapper,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`SignatureDeclarationError`] reason with the intact unconsumed [`SingleUseSigningMaterial`].
pub struct SingleUseSigningMaterialCommitError {
    pub(super) reason: SignatureDeclarationError,
    pub(super) unconsumed: Box<SingleUseSigningMaterial>,
}

/// Signing-material input slot carrying either a persistent [`SigningKeyProduct`] or move-only [`SingleUseSigningMaterial`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum SigningMaterialSlot {
    /// Multi-use persistent signing-key wrapper.
    Persistent(SigningKeyProduct),
    /// Move-only single-use signing-key wrapper recoverable on pre-effect refusal.
    SingleUse(SingleUseSigningMaterial),
}

/// Decoded typed view for [`VerifyingKeyProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifyingKeyView {
    /// Cryptographic signature scheme governing `public_key_bytes`.
    pub scheme_id: SignatureSchemeId,
    /// Single-scheme vs `RFC 10073` composite-exclusive key-usage isolation (`S40`).
    pub usage_isolation: SignatureKeyUsageIsolation,
    /// Non-zero `64`-byte commitment to `public_key_bytes`.
    pub key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Required (`Some`) distinct non-zero component commitments for composite schemes and forbidden (`None`) for single-scheme keys (`S40`).
    pub composite_component_commitments: Option<CompositeComponentKeyCommitments>,
    /// Non-zero canonical public-key byte slice satisfying `VerifyingKeyFormDescriptor::admits_public_key_byte_length` and `SignatureSchemeId::frame_commitment_preimage`.
    pub public_key_bytes: Vec<u8>,
}

/// Form-encoder input parameters for [`VerifyingKeyProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifyingKeyConstructorParams {
    /// Closed verifying-key form descriptor.
    pub form_descriptor: VerifyingKeyFormDescriptor,
    /// Validated public verifying-key view.
    pub view: VerifyingKeyView,
}

/// Receipt-decoder conformance parameters for [`VerifyingKeyProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyingKeyReceiptParams {
    /// Accepted [`VerifyingKeyFormDescriptor`] checked before canonical frame decoding.
    pub accepted_form: VerifyingKeyFormDescriptor,
}

/// Two-arm form-encoder return type for [`VerifyingKeyProduct::try_new`].
pub type VerifyingKeyProductTryNewReturn = Result<VerifyingKeyProduct, SignatureDeclarationError>;

/// Two-arm receipt-decoder return type for [`VerifyingKeyProduct::decode_receipt`].
pub type VerifyingKeyDecodeReceiptReturn = Result<VerifyingKeyView, SignatureDeclarationError>;

/// Owned public verifying-key boundary product pairing [`VerifyingKeyFormDescriptor`] with a private `V1`-versioned canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifyingKeyProduct {
    pub(super) form_descriptor: VerifyingKeyFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`SignatureMessageProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureMessageView {
    /// Target signature layer role governing scheme and replay admission (`CR-03`, `LC08`, `S40`, `X33`).
    pub layer_role: SignatureLayerRole,
    /// Domain-context length policy (`RequiredNonEmpty` `1..=255` B or `EmptyExternalStandard` `0` B, `CR-03`).
    pub context_policy: SignatureContextPolicy,
    /// Domain-separation context string bounded by `context_policy.context_byte_bounds()`.
    pub domain_context: Vec<u8>,
    /// Signature-byte-independent replay binding validated against `layer_role` (`X33`).
    pub replay_binding: SignatureReplayBinding,
    /// Non-empty unsigned message-transcript payload bounded to `form_descriptor.message_byte_bounds()` (exact `32..=32` `EIP712_HASH_BYTES` on `BaseChainEip712DigestIntent`, and `MIN_SIGNATURE_MESSAGE_BYTES..=MAX_SIGNATURE_MESSAGE_BYTES` on the other nine message forms).
    pub message_bytes: Vec<u8>,
}

/// Form-encoder input parameters for [`SignatureMessageProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureMessageConstructorParams {
    /// Closed message-transcript form descriptor.
    pub form_descriptor: SignatureMessageFormDescriptor,
    /// Validated message-transcript view.
    pub view: SignatureMessageView,
}

/// Receipt-decoder conformance parameters for [`SignatureMessageProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureMessageReceiptParams {
    /// Accepted [`SignatureMessageFormDescriptor`] checked before canonical frame decoding.
    pub accepted_form: SignatureMessageFormDescriptor,
}

/// Two-arm form-encoder return type for [`SignatureMessageProduct::try_new`].
pub type SignatureMessageProductTryNewReturn =
    Result<SignatureMessageProduct, SignatureDeclarationError>;

/// Two-arm receipt-decoder return type for [`SignatureMessageProduct::decode_receipt`].
pub type SignatureMessageDecodeReceiptReturn =
    Result<SignatureMessageView, SignatureDeclarationError>;

/// Owned context- and replay-bound unsigned message-transcript boundary product pairing [`SignatureMessageFormDescriptor`] with a private `V1`-versioned canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureMessageProduct {
    pub(super) form_descriptor: SignatureMessageFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`DigitalSignatureProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DigitalSignatureView {
    /// Cryptographic signature scheme that produced `signature_bytes`.
    pub scheme_id: SignatureSchemeId,
    /// Single-scheme vs `RFC 10073` composite-exclusive key-usage isolation (`S40`).
    pub usage_isolation: SignatureKeyUsageIsolation,
    /// Layer role inherited from the signed message transcript.
    pub layer_role: SignatureLayerRole,
    /// Domain-context policy inherited from the signed message transcript.
    pub context_policy: SignatureContextPolicy,
    /// Non-zero `64`-byte key commitment of the signing key.
    pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero signature byte slice within `DigitalSignatureFormDescriptor::signature_byte_bounds`.
    pub signature_bytes: Vec<u8>,
}

/// Form-encoder input parameters for [`DigitalSignatureProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DigitalSignatureConstructorParams {
    /// Closed digital-signature form descriptor.
    pub form_descriptor: DigitalSignatureFormDescriptor,
    /// Validated digital-signature view.
    pub view: DigitalSignatureView,
}

/// Receipt-decoder conformance parameters for [`DigitalSignatureProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DigitalSignatureReceiptParams {
    /// Accepted [`DigitalSignatureFormDescriptor`] checked before canonical frame decoding.
    pub accepted_form: DigitalSignatureFormDescriptor,
}

/// Two-arm form-encoder return type for [`DigitalSignatureProduct::try_new`].
pub type DigitalSignatureProductTryNewReturn =
    Result<DigitalSignatureProduct, SignatureDeclarationError>;

/// Two-arm receipt-decoder return type for [`DigitalSignatureProduct::decode_receipt`].
pub type DigitalSignatureDecodeReceiptReturn =
    Result<DigitalSignatureView, SignatureDeclarationError>;

/// Owned digital-signature boundary product pairing [`DigitalSignatureFormDescriptor`] with a private `V1`-versioned canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DigitalSignatureProduct {
    pub(super) form_descriptor: DigitalSignatureFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`SignatureVerificationProduct`], intentionally omitting raw `signature_bytes` (`X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureVerificationView {
    /// Verified cryptographic signature scheme.
    pub scheme_id: SignatureSchemeId,
    /// Verified signature layer role.
    pub layer_role: SignatureLayerRole,
    /// Verified domain-context policy.
    pub context_policy: SignatureContextPolicy,
    /// Non-zero `64`-byte key commitment of the verified public key.
    pub verified_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Signature-byte-independent replay binding inherited from the verified message transcript (`X33`).
    pub replay_binding: SignatureReplayBinding,
}

/// Form-encoder input parameters for [`SignatureVerificationProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureVerificationConstructorParams {
    /// Closed verification-receipt form descriptor.
    pub form_descriptor: SignatureVerificationFormDescriptor,
    /// Validated verification-receipt view.
    pub view: SignatureVerificationView,
}

/// Receipt-decoder conformance parameters for [`SignatureVerificationProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureVerificationReceiptParams {
    /// Accepted [`SignatureVerificationFormDescriptor`] checked before canonical frame decoding.
    pub accepted_form: SignatureVerificationFormDescriptor,
}

/// Two-arm form-encoder return type for [`SignatureVerificationProduct::try_new`].
pub type SignatureVerificationProductTryNewReturn =
    Result<SignatureVerificationProduct, SignatureDeclarationError>;

/// Two-arm receipt-decoder return type for [`SignatureVerificationProduct::decode_receipt`].
pub type SignatureVerificationDecodeReceiptReturn =
    Result<SignatureVerificationView, SignatureDeclarationError>;

/// Owned verification-receipt boundary product pairing [`SignatureVerificationFormDescriptor`] with a private `V1`-versioned canonical encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureVerificationProduct {
    pub(super) form_descriptor: SignatureVerificationFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Constructor input parameters for [`SignatureStagePlanParams::try_new`] (`CR-03`, `S40`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureStagePlanParamsInput {
    /// Target port operation (`Sign` or `Verify`).
    pub operation: SignatureOperationKind,
    /// Target protocol, DID, voucher, chain-intent, PQ-rotation, or ingest layer role.
    pub layer_role: SignatureLayerRole,
    /// Target domain-context policy (`RequiredNonEmpty` or `EmptyExternalStandard`).
    pub context_policy: SignatureContextPolicy,
    /// Declared domain-context byte-width sub-interval within `context_policy.context_byte_bounds()`.
    pub declared_context_bounds: SignatureByteWidthBounds,
    /// Required explicit replay-keying mode matching `layer_role.required_replay_keying_mode()` (`X33`).
    pub required_replay_mode: Option<ReplayKeyingModeIdentifier>,
    /// Bounded (`<= MAX_DECLARED_COMPONENT_EXCLUSIONS`) ordered set of non-zero `64`-byte component commitments excluded from standalone reuse (`S40`).
    pub disallowed_component_commitments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Two-arm return type for [`SignatureStagePlanParams::try_new`].
pub type SignatureStagePlanParamsTryNewReturn =
    Result<SignatureStagePlanParams, SignatureDeclarationError>;

/// Validated stage plan parameters consumed by `signature-port/acceptance` and `signature-port/call` (`CR-03`, `S40`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureStagePlanParams {
    pub(super) operation: SignatureOperationKind,
    pub(super) layer_role: SignatureLayerRole,
    pub(super) context_policy: SignatureContextPolicy,
    pub(super) declared_context_bounds: SignatureByteWidthBounds,
    pub(super) required_replay_mode: Option<ReplayKeyingModeIdentifier>,
    pub(super) disallowed_component_commitments: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Constructor input parameters for [`SignatureMemberDeclaration::try_new`] (`CR-03`, `LC08`, `S40`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureMemberDeclarationParams {
    /// Closed concrete member identifier (stored without matching so each concrete package owns its declaration).
    pub member_identifier: SignatureIdentifier,
    /// Cryptographic `u16` signature scheme implemented by the member.
    pub scheme_id: SignatureSchemeId,
    /// Collaborator dependency set (`SignatureCollaboratorSet::for_scheme(scheme_id)`).
    pub collaborator_set: SignatureCollaboratorSet,
    /// Key-usage isolation mode (`SignatureKeyUsageIsolation::for_scheme(scheme_id)`, `S40`).
    pub key_usage_isolation: SignatureKeyUsageIsolation,
    /// Post-quantum rotation and migration authority (`true` solely for `MlDsa87`, `false` for `Secp256k1` and all others, `X33`).
    pub has_pq_rotation_and_migration_authority: bool,
    /// Address-derivation capability flag (must be `false` on `signature-port`, `CR-03`).
    pub exposes_address_derivation: bool,
    /// Subset-only public-key recovery capability flag (must be `false` on `signature-port`, `CR-03`).
    pub exposes_public_key_recovery: bool,
    /// Pure in-process transform effect profile (`SignatureEffectProfile::PureInProcessTransform`).
    pub effect_profile: SignatureEffectProfile,
    /// Non-empty ordered set of scheme-scoped [`SigningKeyFormDescriptor`] forms accepted by `sign`.
    pub accepted_signing_key_forms: BTreeSet<SigningKeyFormDescriptor>,
    /// Non-empty ordered set of scheme-scoped [`VerifyingKeyFormDescriptor`] forms accepted by `verify`.
    pub accepted_verifying_key_forms: BTreeSet<VerifyingKeyFormDescriptor>,
    /// Non-empty ordered set of scheme-admitted [`SignatureMessageFormDescriptor`] forms accepted by `sign` and `verify`.
    pub accepted_message_forms: BTreeSet<SignatureMessageFormDescriptor>,
    /// Non-empty ordered set of scheme-scoped [`DigitalSignatureFormDescriptor`] forms accepted by `verify`.
    pub accepted_signature_forms: BTreeSet<DigitalSignatureFormDescriptor>,
    /// Exact [`DigitalSignatureFormDescriptor`] emitted by `sign`.
    pub emitted_signature_form: DigitalSignatureFormDescriptor,
    /// Exact [`SignatureVerificationFormDescriptor`] emitted by `verify`.
    pub emitted_verification_form: SignatureVerificationFormDescriptor,
}

/// Two-arm return type for [`SignatureMemberDeclaration::try_new`].
pub type SignatureMemberDeclarationTryNewReturn =
    Result<SignatureMemberDeclaration, SignatureDeclarationError>;

/// Validated static member declaration exported by each `concrete-signature-*` package (`CR-03@v3`, `LC08`, `S40`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-MEMBER-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS
/// // Contract: SignatureMemberDeclaration::try_new admits a valid scheme-consistent declaration without address derivation or public-key recovery.
/// // Arrange: SignatureMemberDeclarationParams for SignatureIdentifier::Ed25519 over SignatureSchemeId::Ed25519.
/// // Act: construct SignatureMemberDeclaration::try_new and inspect declaration projections.
/// // Assert: collaborator_set is None, rotation authority is false, address derivation and recovery are false, and slot_relations equals SignatureSlotRelation::ALL.
/// use std::collections::BTreeSet;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{
///     DigitalSignatureFormDescriptor, SignatureCollaboratorSet, SignatureDeclarationError,
///     SignatureEffectProfile, SignatureIdentifier, SignatureKeyUsageIsolation,
///     SignatureMemberDeclaration, SignatureMemberDeclarationParams,
///     SignatureMessageFormDescriptor, SignatureSlotRelation,
///     SignatureVerificationFormDescriptor, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
/// };
///
/// // Arrange
/// let params = SignatureMemberDeclarationParams {
///     member_identifier: SignatureIdentifier::Ed25519,
///     scheme_id: SignatureSchemeId::Ed25519,
///     collaborator_set: SignatureCollaboratorSet::None,
///     key_usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///     has_pq_rotation_and_migration_authority: false,
///     exposes_address_derivation: false,
///     exposes_public_key_recovery: false,
///     effect_profile: SignatureEffectProfile::PureInProcessTransform,
///     accepted_signing_key_forms: BTreeSet::from([SigningKeyFormDescriptor::Ed25519IdentitySeed]),
///     accepted_verifying_key_forms: BTreeSet::from([VerifyingKeyFormDescriptor::Ed25519]),
///     accepted_message_forms: BTreeSet::from([
///         SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
///     ]),
///     accepted_signature_forms: BTreeSet::from([DigitalSignatureFormDescriptor::Ed25519]),
///     emitted_signature_form: DigitalSignatureFormDescriptor::Ed25519,
///     emitted_verification_form: SignatureVerificationFormDescriptor::Ed25519,
/// };
///
/// // Act
/// let declaration = SignatureMemberDeclaration::try_new(params)?;
///
/// // Assert
/// assert_eq!(declaration.collaborator_set(), SignatureCollaboratorSet::None);
/// assert!(!declaration.has_pq_rotation_and_migration_authority());
/// assert!(!declaration.exposes_address_derivation());
/// assert!(!declaration.exposes_public_key_recovery());
/// assert_eq!(declaration.slot_relations(), &BTreeSet::from(SignatureSlotRelation::ALL));
/// # Ok::<(), SignatureDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureMemberDeclaration {
    pub(super) member_identifier: SignatureIdentifier,
    pub(super) scheme_id: SignatureSchemeId,
    pub(super) collaborator_set: SignatureCollaboratorSet,
    pub(super) key_usage_isolation: SignatureKeyUsageIsolation,
    pub(super) has_pq_rotation_and_migration_authority: bool,
    pub(super) exposes_address_derivation: bool,
    pub(super) exposes_public_key_recovery: bool,
    pub(super) effect_profile: SignatureEffectProfile,
    pub(super) slot_relations: BTreeSet<SignatureSlotRelation>,
    pub(super) accepted_signing_key_forms: BTreeSet<SigningKeyFormDescriptor>,
    pub(super) accepted_verifying_key_forms: BTreeSet<VerifyingKeyFormDescriptor>,
    pub(super) accepted_message_forms: BTreeSet<SignatureMessageFormDescriptor>,
    pub(super) accepted_signature_forms: BTreeSet<DigitalSignatureFormDescriptor>,
    pub(super) emitted_signature_form: DigitalSignatureFormDescriptor,
    pub(super) emitted_verification_form: SignatureVerificationFormDescriptor,
}
