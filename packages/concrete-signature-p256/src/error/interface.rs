//! Public closed declaration-stage and reason-kind identifiers, operation-partitioned failure
//! reasons, typed constructor and lifting parameter objects, and uniquely owned move-only
//! [`P256Error`] for [`super`] (`CR-03`, `LC08`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    SignatureContextPolicy, SignatureDeclarationError, SignatureLayerRole, SingleUseSigningMaterial,
};
#[cfg(doc)]
use signature_port::declaration::{
    SignatureIdentifier, SignatureInputSlot, SignatureOperationKind, SignatureSignInputSlot,
    SignatureVerifyInputSlot, SigningKeyFormDescriptor,
};
#[cfg(doc)]
use signature_port::error::{SignatureDisposition, SignatureError, SignaturePreEffectDisposition};

/// Closed `Sign`-scoped origin stage typing `Sign`-side [`SignatureDeclarationError`] failures
/// without admitting `Verify`-only stages (`CR-03`, `LC08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, LC08, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: P256SignDeclarationStage::ALL enumerates all four Sign-scoped declaration stages in strictly ascending Ord order matching BTreeSet iteration and maps each variant to its distinct lowercase snake-case spelling.
/// // Arrange: P256SignDeclarationStage::ALL.
/// // Act: collect ALL into a BTreeSet, check adjacent Ord pairs, and map name() across ALL.
/// // Assert: BTreeSet iteration matches ALL, adjacent pairs satisfy left < right, and spellings match the four canonical snake-case names.
/// use std::collections::BTreeSet;
///
/// use concrete_signature_p256::error::P256SignDeclarationStage;
///
/// // Arrange
/// let all = P256SignDeclarationStage::ALL;
///
/// // Act
/// let ordered: Vec<P256SignDeclarationStage> = BTreeSet::from(all).into_iter().collect();
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let spellings = all.map(P256SignDeclarationStage::name);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &all);
/// assert!(strictly_ascending);
/// assert_eq!(
///     spellings,
///     [
///         "signing_key_receipt_decode",
///         "message_receipt_decode",
///         "digital_signature_output_encode",
///         "single_use_material_commit",
///     ],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum P256SignDeclarationStage {
    /// `Sign`-side signing-key receipt decoding (`"signing_key_receipt_decode"`).
    SigningKeyReceiptDecode,
    /// `Sign`-side message-transcript receipt decoding (`"message_receipt_decode"`).
    MessageReceiptDecode,
    /// `Sign`-side emitted `DigitalSignatureProduct` encoding (`"digital_signature_output_encode"`).
    DigitalSignatureOutputEncode,
    /// `Sign`-side `SingleUseSigningMaterial::commit` consumption (`"single_use_material_commit"`).
    SingleUseMaterialCommit,
}

/// Closed `Verify`-scoped origin stage typing `Verify`-side [`SignatureDeclarationError`] failures
/// without admitting `Sign`-only stages (`CR-03`, `LC08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, LC08, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: P256VerifyDeclarationStage::ALL enumerates all four Verify-scoped declaration stages in strictly ascending Ord order matching BTreeSet iteration and maps each variant to its distinct lowercase snake-case spelling.
/// // Arrange: P256VerifyDeclarationStage::ALL.
/// // Act: collect ALL into a BTreeSet, check adjacent Ord pairs, and map name() across ALL.
/// // Assert: BTreeSet iteration matches ALL, adjacent pairs satisfy left < right, and spellings match the four canonical snake-case names.
/// use std::collections::BTreeSet;
///
/// use concrete_signature_p256::error::P256VerifyDeclarationStage;
///
/// // Arrange
/// let all = P256VerifyDeclarationStage::ALL;
///
/// // Act
/// let ordered: Vec<P256VerifyDeclarationStage> = BTreeSet::from(all).into_iter().collect();
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let spellings = all.map(P256VerifyDeclarationStage::name);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &all);
/// assert!(strictly_ascending);
/// assert_eq!(
///     spellings,
///     [
///         "verifying_key_receipt_decode",
///         "message_receipt_decode",
///         "digital_signature_receipt_decode",
///         "verification_output_encode",
///     ],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum P256VerifyDeclarationStage {
    /// `Verify`-side verifying-key receipt decoding (`"verifying_key_receipt_decode"`).
    VerifyingKeyReceiptDecode,
    /// `Verify`-side message-transcript receipt decoding (`"message_receipt_decode"`).
    MessageReceiptDecode,
    /// `Verify`-side digital-signature receipt decoding (`"digital_signature_receipt_decode"`).
    DigitalSignatureReceiptDecode,
    /// `Verify`-side emitted `SignatureVerificationProduct` encoding (`"verification_output_encode"`).
    VerificationOutputEncode,
}

/// Compact secret-free closed failure kind for structured diagnostics and `tracing` fields over
/// deterministic `RFC 6979` `ECDSA P-256` (`CR-03`, `LC08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, LC08, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: P256ErrorKind::ALL enumerates all thirteen closed failure kinds in strictly ascending Ord order matching BTreeSet iteration with thirteen distinct lowercase snake-case spellings.
/// // Arrange: P256ErrorKind::ALL.
/// // Act: collect ALL into a BTreeSet, check adjacent Ord pairs, and map name() across ALL.
/// // Assert: BTreeSet iteration matches ALL, adjacent pairs satisfy left < right, and spellings match all thirteen canonical snake-case names.
/// use std::collections::BTreeSet;
///
/// use concrete_signature_p256::error::P256ErrorKind;
///
/// // Arrange
/// let all = P256ErrorKind::ALL;
///
/// // Act
/// let ordered: Vec<P256ErrorKind> = BTreeSet::from(all).into_iter().collect();
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let spellings = all.map(P256ErrorKind::name);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &all);
/// assert!(strictly_ascending);
/// assert_eq!(
///     spellings,
///     [
///         "signature_acceptance",
///         "signature_declaration",
///         "domain_context_outside_stage_bounds",
///         "excluded_key_commitment",
///         "invalid_signing_key_scalar",
///         "signing_key_commitment_mismatch",
///         "signing_failed",
///         "invalid_verifying_key_encoding",
///         "verifying_key_commitment_mismatch",
///         "signer_key_commitment_mismatch",
///         "signature_layer_or_context_mismatch",
///         "invalid_signature_encoding",
///         "verification_failed",
///     ],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum P256ErrorKind {
    /// Pre-decode `accept_signature_forms` composition refusal (`"signature_acceptance"`).
    SignatureAcceptance,
    /// `signature-port` receipt decode, output encode, or single-use commit failure (`"signature_declaration"`).
    SignatureDeclaration,
    /// Decoded domain-context byte length fell outside declared stage bounds (`"domain_context_outside_stage_bounds"`).
    DomainContextOutsideStageBounds,
    /// Decoded key commitment appeared in the stage plan's disallowed exclusions (`"excluded_key_commitment"`).
    ExcludedKeyCommitment,
    /// Confined RustCrypto `p256` `SEC1` `32`-byte signing scalar refusal (`"invalid_signing_key_scalar"`).
    InvalidSigningKeyScalar,
    /// Derived `P-256` public key failed `CT-KEY-COMMIT-V1` commitment agreement (`"signing_key_commitment_mismatch"`).
    SigningKeyCommitmentMismatch,
    /// Confined RustCrypto `p256` deterministic `RFC 6979` signing refusal (`"signing_failed"`).
    SigningFailed,
    /// Confined RustCrypto `p256` `SEC1` `33`-byte compressed or `65`-byte uncompressed point refusal (`"invalid_verifying_key_encoding"`).
    InvalidVerifyingKeyEncoding,
    /// Decoded verifying key failed `CT-KEY-COMMIT-V1` commitment agreement (`"verifying_key_commitment_mismatch"`).
    VerifyingKeyCommitmentMismatch,
    /// Cross-slot disagreement between verifying-key commitment and signature signer commitment (`"signer_key_commitment_mismatch"`).
    SignerKeyCommitmentMismatch,
    /// Cross-slot disagreement between message and signature layer role or context policy (`"signature_layer_or_context_mismatch"`).
    SignatureLayerOrContextMismatch,
    /// Confined RustCrypto `p256` fixed `64`-byte `r || s` or `ASN.1 DER` `64..=72`-byte signature decoding refusal (`"invalid_signature_encoding"`).
    InvalidSignatureEncoding,
    /// Confined RustCrypto `p256` cryptographic `ECDSA P-256` verification mismatch (`"verification_failed"`).
    VerificationFailed,
}

/// Closed `Sign`-scoped failure reason for deterministic `RFC 6979` `ECDSA P-256` carrying zero
/// vendor `p256` types and zero raw secret or commitment bytes (`CR-03`, `LC08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P256SignErrorReason {
    /// Pre-decode `accept_signature_forms` refusal from [`signature_port::acceptance`] carried
    /// unchanged ahead of receipt decoding.
    SignatureAcceptance(SignatureCompositionRefusal),
    /// `Sign`-side receipt decode, emitted `DigitalSignatureProduct` encode, or
    /// `SingleUseSigningMaterial::commit` failure from [`signature_port::declaration`] carried
    /// unchanged.
    SignatureDeclaration {
        /// Closed `Sign`-scoped declaration origin stage.
        stage: P256SignDeclarationStage,
        /// Upstream [`SignatureDeclarationError`] carried unchanged.
        source: SignatureDeclarationError,
    },
    /// Decoded `SignatureMessageView::domain_context` byte length fell outside the stage plan's
    /// narrowed `declared_context_bounds` (`CR-03`, `LC08`).
    DomainContextOutsideStageBounds {
        /// Inclusive lower byte-length bound declared by the stage plan.
        min_bytes: usize,
        /// Inclusive upper byte-length bound declared by the stage plan.
        max_bytes: usize,
        /// Actual decoded domain-context byte length.
        actual_bytes: usize,
    },
    /// Decoded `SigningKeyView::public_key_commitment` appeared in
    /// `SignatureStagePlanParams::disallowed_component_commitments` (`CR-03`).
    ExcludedKeyCommitment,
    /// Confined RustCrypto `p256` `SEC1` `32`-byte scalar refusal (such as scalar `>= n`,
    /// `CR-03`).
    InvalidSigningKeyScalar,
    /// Derived `P-256` public key failed `CT-KEY-COMMIT-V1` `cSHAKE256-512` commitment agreement
    /// against `SigningKeyView::public_key_commitment` (`CR-03`).
    SigningKeyCommitmentMismatch,
    /// Confined RustCrypto `p256` deterministic `RFC 6979` `ECDSA P-256` signing refusal
    /// (`CR-03`, `LC08`).
    SigningFailed,
}

/// Closed `Verify`-scoped failure reason for deterministic `RFC 6979` `ECDSA P-256` carrying zero
/// vendor `p256` types and zero raw key or commitment bytes (`CR-03`, `LC08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P256VerifyErrorReason {
    /// Pre-decode `accept_signature_forms` refusal from [`signature_port::acceptance`] carried
    /// unchanged ahead of receipt decoding.
    SignatureAcceptance(SignatureCompositionRefusal),
    /// `Verify`-side receipt decode or emitted `SignatureVerificationProduct` encode failure from
    /// [`signature_port::declaration`] carried unchanged.
    SignatureDeclaration {
        /// Closed `Verify`-scoped declaration origin stage.
        stage: P256VerifyDeclarationStage,
        /// Upstream [`SignatureDeclarationError`] carried unchanged.
        source: SignatureDeclarationError,
    },
    /// Decoded `SignatureMessageView::domain_context` byte length fell outside the stage plan's
    /// narrowed `declared_context_bounds` (`CR-03`, `LC08`).
    DomainContextOutsideStageBounds {
        /// Inclusive lower byte-length bound declared by the stage plan.
        min_bytes: usize,
        /// Inclusive upper byte-length bound declared by the stage plan.
        max_bytes: usize,
        /// Actual decoded domain-context byte length.
        actual_bytes: usize,
    },
    /// Decoded `VerifyingKeyView::key_commitment` appeared in
    /// `SignatureStagePlanParams::disallowed_component_commitments` (`CR-03`).
    ExcludedKeyCommitment,
    /// Confined RustCrypto `p256` `SEC1` `33`-byte compressed or `65`-byte uncompressed point
    /// decoding refusal (`CR-03`, `LC08`).
    InvalidVerifyingKeyEncoding,
    /// Decoded `VerifyingKeyView::public_key_bytes` failed `CT-KEY-COMMIT-V1` `cSHAKE256-512`
    /// commitment agreement against `VerifyingKeyView::key_commitment` (`CR-03`).
    VerifyingKeyCommitmentMismatch,
    /// Cross-slot disagreement between `VerifyingKeyView::key_commitment` and
    /// `DigitalSignatureView::signer_key_commitment` (`CR-03`).
    SignerKeyCommitmentMismatch,
    /// Cross-slot disagreement between `SignatureMessageView` and `DigitalSignatureView`
    /// rejecting cross-layer and cross-context substitutions (`CR-03`, `LC08`).
    SignatureLayerOrContextMismatch {
        /// Expected layer role from `SignatureMessageView`.
        expected_layer_role: SignatureLayerRole,
        /// Actual layer role observed on `DigitalSignatureView`.
        actual_layer_role: SignatureLayerRole,
        /// Expected domain-context policy from `SignatureMessageView`.
        expected_context_policy: SignatureContextPolicy,
        /// Actual domain-context policy observed on `DigitalSignatureView`.
        actual_context_policy: SignatureContextPolicy,
    },
    /// Confined RustCrypto `p256` fixed `64`-byte `r || s` or `ASN.1 DER` `64..=72`-byte
    /// signature decoding refusal (`CR-03`, `LC08`).
    InvalidSignatureEncoding,
    /// Confined RustCrypto `p256` cryptographic `ECDSA P-256` verification mismatch (`CR-03`,
    /// `LC08`).
    VerificationFailed,
}

/// Operation-partitioned closed failure reason for [`P256Error`], making cross-operation reason
/// mismatches unrepresentable by construction (`CR-03`, `LC08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, LC08, BRANCH-REASON-KIND-AND-OPERATION, BRANCH-ACCEPTANCE-REFUSAL-SIGN-SIGNING-KEY-SLOT, BRANCH-ACCEPTANCE-REFUSAL-SIGN-MESSAGE-SLOT, BRANCH-ACCEPTANCE-REFUSAL-VERIFY-VERIFYING-KEY-SLOT, BRANCH-ACCEPTANCE-REFUSAL-VERIFY-SIGNATURE-SLOT, BRANCH-ACCEPTANCE-REFUSAL-VERIFY-MESSAGE-SLOT, BRANCH-NON-ACCEPTANCE-REASON-NO-RECEIPT-SLOT
/// // Contract: P256ErrorReason projects exact SignatureOperationKind, P256ErrorKind, and widened Option<SignatureInputSlot> across Sign and Verify acceptance refusals and returns None on non-acceptance reasons.
/// // Arrange: Sign and Verify P256ErrorReason instances spanning key, message, signature acceptance refusals, and non-acceptance reasons.
/// // Act: inspect operation(), kind(), and receipt_refusal_slot() on each reason.
/// // Assert: operation(), kind(), and receipt_refusal_slot() match exact Sign/Verify slot classifications and None for confined leaves.
/// use concrete_signature_p256::error::{
///     P256ErrorKind, P256ErrorReason, P256SignErrorReason, P256VerifyErrorReason,
/// };
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::acceptance::SignatureCompositionRefusal;
/// use signature_port::declaration::{
///     DigitalSignatureFormDescriptor, SignatureIdentifier, SignatureInputSlot,
///     SignatureKeyUsageIsolation, SignatureLayerRole, SignatureOperationKind,
///     SigningKeyFormDescriptor,
/// };
///
/// // Arrange
/// let sign_key = P256ErrorReason::Sign(P256SignErrorReason::SignatureAcceptance(
///     SignatureCompositionRefusal::UnacceptedSigningKeyForm {
///         member_identifier: SignatureIdentifier::P256,
///         form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
///     },
/// ));
/// let sign_msg = P256ErrorReason::Sign(P256SignErrorReason::SignatureAcceptance(
///     SignatureCompositionRefusal::SchemeDisallowedForLayer {
///         member_identifier: SignatureIdentifier::P256,
///         scheme_id: SignatureSchemeId::EcdsaP256,
///         layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
///     },
/// ));
/// let verify_key = P256ErrorReason::Verify(P256VerifyErrorReason::SignatureAcceptance(
///     SignatureCompositionRefusal::ZeroProvenanceCommitment,
/// ));
/// let verify_sig = P256ErrorReason::Verify(P256VerifyErrorReason::SignatureAcceptance(
///     SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
///         member_identifier: SignatureIdentifier::P256,
///         expected_scheme: SignatureSchemeId::EcdsaP256,
///         expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
///     },
/// ));
/// let verify_msg = P256ErrorReason::Verify(P256VerifyErrorReason::SignatureAcceptance(
///     SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
///         member_identifier: SignatureIdentifier::P256,
///         scheme_id: SignatureSchemeId::EcdsaP256,
///         layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
///     },
/// ));
/// let leaf = P256ErrorReason::Verify(P256VerifyErrorReason::VerificationFailed);
///
/// // Act
/// let sign_key_op = sign_key.operation();
/// let sign_key_kind = sign_key.kind();
/// let sign_key_slot = sign_key.receipt_refusal_slot();
/// let sign_msg_slot = sign_msg.receipt_refusal_slot();
/// let verify_key_op = verify_key.operation();
/// let verify_key_slot = verify_key.receipt_refusal_slot();
/// let verify_sig_slot = verify_sig.receipt_refusal_slot();
/// let verify_msg_slot = verify_msg.receipt_refusal_slot();
/// let leaf_kind = leaf.kind();
/// let leaf_slot = leaf.receipt_refusal_slot();
///
/// // Assert
/// assert_eq!(sign_key_op, SignatureOperationKind::Sign);
/// assert_eq!(sign_key_kind, P256ErrorKind::SignatureAcceptance);
/// assert_eq!(sign_key_slot, Some(SignatureInputSlot::SigningKey));
/// assert_eq!(sign_msg_slot, Some(SignatureInputSlot::MessageTranscript));
/// assert_eq!(verify_key_op, SignatureOperationKind::Verify);
/// assert_eq!(verify_key_slot, Some(SignatureInputSlot::VerifyingKey));
/// assert_eq!(verify_sig_slot, Some(SignatureInputSlot::DigitalSignature));
/// assert_eq!(verify_msg_slot, Some(SignatureInputSlot::MessageTranscript));
/// assert_eq!(leaf_kind, P256ErrorKind::VerificationFailed);
/// assert_eq!(leaf_slot, None);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P256ErrorReason {
    /// `Sign`-side deterministic `ECDSA P-256` failure reason.
    Sign(P256SignErrorReason),
    /// `Verify`-side `ECDSA P-256` failure reason.
    Verify(P256VerifyErrorReason),
}

/// Move-only operation classification for [`P256Error::new`], making attachment of
/// [`SingleUseSigningMaterial`] to a `Verify` error unrepresentable by construction (`CR-03`,
/// `LC08`).
///
/// Intentionally omits [`Clone`], [`Copy`], and production [`Default`].
#[derive(Debug)]
pub enum P256ErrorClassification {
    /// `Sign` refusal optionally preserving unconsumed [`SingleUseSigningMaterial`] by move.
    Sign {
        /// Closed `Sign`-scoped failure reason.
        reason: P256SignErrorReason,
        /// Optional unconsumed move-only signing material returned on pre-effect `Sign` refusal.
        unconsumed_signing_material: Option<SingleUseSigningMaterial>,
    },
    /// `Verify` refusal carrying zero [`SingleUseSigningMaterial`].
    Verify {
        /// Closed `Verify`-scoped failure reason.
        reason: P256VerifyErrorReason,
    },
}

/// Move-only infallible constructor parameter object consumed by [`P256Error::new`], intentionally
/// omitting [`Clone`], [`Copy`], and production [`Default`] (`CR-03`, `LC08`).
#[derive(Debug)]
pub struct P256ErrorParams {
    /// Operation-partitioned failure reason and optional `Sign`-only single-use signing material.
    pub classification: P256ErrorClassification,
}

/// Typed lifting parameter object consumed by [`P256Error::into_signature_error`], intentionally
/// omitting production [`Default`] so callers explicitly pass stage idempotency context (`CR-03`,
/// `LC08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256IntoSignatureErrorParams {
    /// Optional stage or inner-call [`StageIdempotencyKey`] context propagated into
    /// [`SignatureError`].
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
}

/// Uniquely owned, move-only, thread-safe, secret-free concrete member error for deterministic
/// `RFC 6979` `ECDSA P-256` confining all RustCrypto `p256` refusals without vendor type leakage
/// and recovering unconsumed [`SingleUseSigningMaterial`] by move (`CR-03`, `LC08`).
///
/// Intentionally omits [`Clone`], [`Copy`], and production [`Default`], holds zero `Arc`/`Rc`
/// handles, classifies unconditionally as [`SignaturePreEffectDisposition::ValueRefusal`]
/// ([`SignatureDisposition::ValueRefusal`]), and exposes [`SignatureIdentifier::P256`],
/// [`SignatureOperationKind`], [`SignatureInputSlot`], and [`SigningKeyFormDescriptor`] projections.
///
/// # Examples
///
/// ```
/// // Covers: CR-03, LC08, BRANCH-NEW-SIGN-ERROR, BRANCH-NEW-VERIFY-ERROR, BRANCH-ERROR-METADATA-PROJECTIONS, BRANCH-SINGLE-USE-RECOVERY-PRESENT, BRANCH-SINGLE-USE-RECOVERY-ABSENT, BRANCH-ERROR-SOURCE-DECLARATION, BRANCH-ERROR-SOURCE-ACCEPTANCE, BRANCH-ERROR-SOURCE-CONFINED-LEAF, BRANCH-ERROR-EQUALITY-MATCH, BRANCH-ERROR-EQUALITY-MISMATCH, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: P256Error::new constructs Sign and Verify errors infallibly, projects metadata and Error::source chains without vendor leakage, preserves and extracts move-only SingleUseSigningMaterial once, compares equal/unequal cleanly, and renders secret-free Debug and Display output.
/// // Arrange: Sign error carrying 32-byte EcdsaP256IdentityScalar SingleUseSigningMaterial, Verify declaration/acceptance/leaf errors, and a matching Sign error for equality comparison.
/// // Act: inspect metadata projections, Error::source(), Display/Debug formatting, PartialEq, and take_unconsumed_signing_material().
/// // Assert: metadata matches SignatureIdentifier::P256 and ValueRefusal, declaration and acceptance return Some(source) while confined leaves return None, Display and Debug omit raw secret bytes, equality matches identical errors and distinguishes different errors, and taking SingleUseSigningMaterial succeeds once then reports absence.
/// use std::error::Error;
///
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use concrete_signature_p256::error::{
///     P256Error, P256ErrorClassification, P256ErrorKind, P256ErrorParams, P256ErrorReason,
///     P256SignErrorReason, P256VerifyDeclarationStage, P256VerifyErrorReason,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::acceptance::SignatureCompositionRefusal;
/// use signature_port::declaration::{
///     ECDSA_P256_SIGNING_KEY_BYTES, SignatureDeclarationError, SignatureIdentifier,
///     SignatureKeyUsageIsolation, SignatureOperationKind, SigningKeyConstructorParams,
///     SigningKeyFormDescriptor, SigningKeyView, SingleUseSigningMaterial,
/// };
/// use signature_port::error::SignaturePreEffectDisposition;
///
/// // Arrange
/// let make_material = || -> Result<SingleUseSigningMaterial, Box<dyn Error>> {
///     let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///             declared_byte_length: ECDSA_P256_SIGNING_KEY_BYTES,
///         },
///         secret_bytes: b"P256-SECRET-SCALAR-NEVER-IN-LOGS".to_vec(),
///     })?;
///     Ok(SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///         form_descriptor: SigningKeyFormDescriptor::EcdsaP256IdentityScalar,
///         view: SigningKeyView {
///             scheme_id: SignatureSchemeId::EcdsaP256,
///             usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///             public_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///             composite_component_commitments: None,
///             signing_key_material: secret,
///         },
///     })?)
/// };
/// let mut sign_err = P256Error::new(P256ErrorParams {
///     classification: P256ErrorClassification::Sign {
///         reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
///         unconsumed_signing_material: Some(make_material()?),
///     },
/// });
/// let same_sign_err = P256Error::new(P256ErrorParams {
///     classification: P256ErrorClassification::Sign {
///         reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
///         unconsumed_signing_material: Some(make_material()?),
///     },
/// });
/// let verify_decl = P256Error::new(P256ErrorParams {
///     classification: P256ErrorClassification::Verify {
///         reason: P256VerifyErrorReason::SignatureDeclaration {
///             stage: P256VerifyDeclarationStage::VerifyingKeyReceiptDecode,
///             source: SignatureDeclarationError::EmptyProductEncoding,
///         },
///     },
/// });
/// let verify_acc = P256Error::new(P256ErrorParams {
///     classification: P256ErrorClassification::Verify {
///         reason: P256VerifyErrorReason::SignatureAcceptance(
///             SignatureCompositionRefusal::ZeroProvenanceCommitment,
///         ),
///     },
/// });
///
/// // Act
/// let rendered_display = sign_err.to_string();
/// let rendered_debug = format!("{sign_err:?}");
/// let eq_same = sign_err == same_sign_err;
/// let ne_other = sign_err != verify_decl;
/// let form_before = sign_err.unconsumed_signing_key_form();
/// let recovered = sign_err.take_unconsumed_signing_material();
///
/// // Assert
/// assert!(eq_same);
/// assert!(ne_other);
/// assert_eq!(sign_err.member_identifier(), SignatureIdentifier::P256);
/// assert_eq!(sign_err.operation(), SignatureOperationKind::Sign);
/// assert_eq!(sign_err.disposition(), SignaturePreEffectDisposition::ValueRefusal);
/// assert_eq!(sign_err.reason(), &P256ErrorReason::Sign(P256SignErrorReason::SigningKeyCommitmentMismatch));
/// assert_eq!(sign_err.reason_kind(), P256ErrorKind::SigningKeyCommitmentMismatch);
/// assert_eq!(sign_err.receipt_refusal_slot(), None);
/// assert!(sign_err.source().is_none());
/// assert!(verify_decl.source().is_some());
/// assert!(verify_acc.source().is_some());
/// assert_eq!(form_before, Some(SigningKeyFormDescriptor::EcdsaP256IdentityScalar));
/// assert!(recovered.is_some());
/// assert!(!sign_err.has_unconsumed_signing_material());
/// assert!(sign_err.take_unconsumed_signing_material().is_none());
/// assert!(!verify_decl.has_unconsumed_signing_material());
/// assert!(rendered_display.contains("p256"));
/// assert!(rendered_display.contains("signing_key_commitment_mismatch"));
/// assert!(!rendered_display.contains("P256-SECRET-SCALAR-NEVER-IN-LOGS"));
/// assert!(!rendered_debug.contains("P256-SECRET-SCALAR-NEVER-IN-LOGS"));
/// # Ok::<(), Box<dyn Error>>(())
/// ```
pub struct P256Error {
    pub(super) reason: P256ErrorReason,
    pub(super) unconsumed_signing_material: Option<SingleUseSigningMaterial>,
}
