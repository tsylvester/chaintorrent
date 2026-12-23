//! Public operation-scoped refusal reasons, cause wrapper, move-only constructor and receipt-refusal parameters, family-lifting parameters, and uniquely owned thread-safe [`Secp256k1Error`] type for deterministic `RFC 6979` `secp256k1` (`CR-03`, `X33`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    SignatureByteWidthBounds, SignatureContextPolicy, SignatureDeclarationError,
    SignatureLayerRole, SingleUseSigningMaterial,
};

/// Closed `Sign`-scoped refusal reason taxonomy for deterministic `RFC 6979` `secp256k1` confining all `k256` signing-key and signing failures without vendor error handles or raw secret bytes (`CR-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Secp256k1SignReason {
    /// `SigningMaterialSlot::decode_receipt` failure on `SignatureInputSlot::SigningKey`, carrying [`SignatureDeclarationError`] unchanged.
    SigningKeyReceipt(SignatureDeclarationError),
    /// `SignatureMessageProduct::decode_receipt` failure on `SignatureInputSlot::MessageTranscript`, including non-`32`-byte (`EIP712_HASH_BYTES`) payloads on `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent` enforced by [`signature_port::declaration`], carrying [`SignatureDeclarationError`] unchanged.
    MessageReceipt(SignatureDeclarationError),
    /// Runtime defense-in-depth refusal denying [`SignatureLayerRole::PqAnchorRotationAndMigration`] on `secp256k1` (`X33`).
    PqRotationAndMigrationAuthorityDenied {
        /// Refused post-quantum rotation and migration layer role.
        layer_role: SignatureLayerRole,
    },
    /// Runtime refusal when a decoded message violates `secp256k1`'s `Base`/`ClaimVoucher` layer or context-policy scoping (`CR-03`, `X33`).
    DisallowedLayerOrContextPolicy {
        /// Decoded message layer role.
        layer_role: SignatureLayerRole,
        /// Decoded message domain-context policy.
        context_policy: SignatureContextPolicy,
    },
    /// Decoded `domain_context.len()` fell outside `SignatureStagePlanParams::declared_context_bounds()` (`CR-03`).
    DomainContextOutsideDeclaredBounds {
        /// Inclusive declared domain-context byte-width bounds from the stage plan.
        declared_bounds: SignatureByteWidthBounds,
        /// Actual decoded domain-context byte length.
        actual_bytes: usize,
    },
    /// Decoded signing-key commitment matched `SignatureStagePlanParams::disallowed_component_commitments()` (zero commitment bytes emitted, `CR-03`).
    DisallowedSignerKeyCommitment,
    /// Confines `k256` signing-key scalar construction refusal (length outside `SECP256K1_SIGNING_KEY_SCALAR_BYTES`, zero scalar, or scalar at or above curve order) with zero secret bytes and zero vendor type leakage (`CR-03`).
    InvalidSigningKeyScalar {
        /// Actual signing-key scalar byte length observed.
        actual_bytes: usize,
    },
    /// Public key derived from the `k256` signing scalar disagreed with `SigningKeyView::public_key_commitment` (zero key or commitment bytes emitted, `CR-03`).
    SigningKeyCommitmentMismatch,
    /// Confines deterministic `RFC 6979` `k256` signing invocation failure ahead of output emission with zero vendor type leakage and zero raw secret bytes (`CR-03`).
    DeterministicSigningRefused,
    /// `SingleUseSigningMaterial::commit` failure ahead of output emission, carrying [`SignatureDeclarationError`] unchanged (`CR-03`).
    SingleUseCustody(SignatureDeclarationError),
    /// `DigitalSignatureProduct::try_new` encoding failure ahead of output emission, carrying [`SignatureDeclarationError`] unchanged (`CR-03`).
    SignatureProduct(SignatureDeclarationError),
}

/// Closed `Verify`-scoped refusal reason taxonomy for deterministic `RFC 6979` `secp256k1` confining all `k256` verifying-key, signature-encoding, malleability, and verification failures without vendor error handles (`CR-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Secp256k1VerifyReason {
    /// `VerifyingKeyProduct::decode_receipt` failure on `SignatureInputSlot::VerifyingKey`, carrying [`SignatureDeclarationError`] unchanged.
    VerifyingKeyReceipt(SignatureDeclarationError),
    /// `SignatureMessageProduct::decode_receipt` failure on `SignatureInputSlot::MessageTranscript`, including non-`32`-byte (`EIP712_HASH_BYTES`) payloads on `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent` enforced by [`signature_port::declaration`], carrying [`SignatureDeclarationError`] unchanged.
    MessageReceipt(SignatureDeclarationError),
    /// `DigitalSignatureProduct::decode_receipt` failure on `SignatureInputSlot::DigitalSignature`, carrying [`SignatureDeclarationError`] unchanged.
    DigitalSignatureReceipt(SignatureDeclarationError),
    /// Runtime defense-in-depth refusal denying [`SignatureLayerRole::PqAnchorRotationAndMigration`] on `secp256k1` (`X33`).
    PqRotationAndMigrationAuthorityDenied {
        /// Refused post-quantum rotation and migration layer role.
        layer_role: SignatureLayerRole,
    },
    /// Runtime refusal when a decoded message or signature violates `secp256k1`'s `Base`/`ClaimVoucher` layer or context-policy scoping (`CR-03`, `X33`).
    DisallowedLayerOrContextPolicy {
        /// Decoded layer role.
        layer_role: SignatureLayerRole,
        /// Decoded domain-context policy.
        context_policy: SignatureContextPolicy,
    },
    /// Decoded `domain_context.len()` fell outside `SignatureStagePlanParams::declared_context_bounds()` (`CR-03`).
    DomainContextOutsideDeclaredBounds {
        /// Inclusive declared domain-context byte-width bounds from the stage plan.
        declared_bounds: SignatureByteWidthBounds,
        /// Actual decoded domain-context byte length.
        actual_bytes: usize,
    },
    /// Decoded verifying-key commitment matched `SignatureStagePlanParams::disallowed_component_commitments()` (`CR-03`).
    DisallowedSignerKeyCommitment,
    /// `DigitalSignatureView::signer_key_commitment` disagreed with `VerifyingKeyView::key_commitment` (`CR-03`).
    SignerKeyCommitmentMismatch,
    /// `DigitalSignatureView` disagreed with `SignatureMessageView` on layer role or context policy (`CR-03`).
    SignatureLayerOrContextMismatch {
        /// Layer role carried by the decoded message transcript.
        message_layer_role: SignatureLayerRole,
        /// Layer role carried by the decoded digital signature.
        signature_layer_role: SignatureLayerRole,
        /// Context policy carried by the decoded message transcript.
        message_context_policy: SignatureContextPolicy,
        /// Context policy carried by the decoded digital signature.
        signature_context_policy: SignatureContextPolicy,
    },
    /// Confines `k256` SEC1 verifying-key decoding refusal (length outside `SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS`, invalid prefix, off-curve point, or point at infinity) with zero vendor type leakage (`CR-03`).
    InvalidVerifyingKeyEncoding {
        /// Actual verifying-key byte length observed.
        actual_bytes: usize,
    },
    /// Decoded `VerifyingKeyView::public_key_bytes` disagreed with `VerifyingKeyView::key_commitment` (`CR-03`).
    VerifyingKeyCommitmentMismatch,
    /// Confines `k256` signature-byte parsing refusal (length outside `SECP256K1_SIGNATURE_BYTE_MIN..=SECP256K1_SIGNATURE_BYTE_MAX`, zero `r` or `s`, out-of-range scalar component, or malformed `65`-byte trailer) with zero vendor type leakage (`CR-03`).
    InvalidSignatureEncoding {
        /// Actual signature byte length observed.
        actual_bytes: usize,
    },
    /// Refuses malleable high-`s` ECDSA signatures (`s > n / 2`) fail-closed (`CR-03`, `X33`).
    NonCanonicalHighSSignature,
    /// Confines cryptographic verification failure over validly encoded `secp256k1` verifying key, domain-bound message transcript, and canonical low-`s` signature (`CR-03`).
    VerificationRejected,
    /// `SignatureVerificationProduct::try_new` encoding failure ahead of output emission, carrying [`SignatureDeclarationError`] unchanged (`CR-03`).
    VerificationProduct(SignatureDeclarationError),
}

/// Operation-scoped concrete error cause carried inside [`Secp256k1Error`] (`CR-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Secp256k1ErrorCause {
    /// Refusal raised during `SignatureOperationKind::Sign`.
    Sign(Secp256k1SignReason),
    /// Refusal raised during `SignatureOperationKind::Verify`.
    Verify(Secp256k1VerifyReason),
}

/// Move-only (`!Clone`, `!Copy`) operation-scoped classification consumed by [`Secp256k1Error::new`], making `Sign`/`Verify` reason cross-pairing and single-use attachment on `Verify` unrepresentable by type (`CR-03`, `X33`).
pub enum Secp256k1ErrorClassification {
    /// `Sign` refusal optionally returning unconsumed [`SingleUseSigningMaterial`] by move.
    Sign {
        /// Closed `Sign`-scoped refusal reason.
        reason: Secp256k1SignReason,
        /// Optional unconsumed move-only signing material returned on pre-effect `Sign` refusals.
        unconsumed_signing_material: Option<SingleUseSigningMaterial>,
    },
    /// `Verify` refusal carrying zero single-use signing material.
    Verify {
        /// Closed `Verify`-scoped refusal reason.
        reason: Secp256k1VerifyReason,
    },
}

/// Move-only (`!Clone`, `!Copy`) infallible constructor parameters consumed by [`Secp256k1Error::new`] (`CR-03`, `X33`).
pub struct Secp256k1ErrorParams {
    /// Operation-scoped refusal reason and optional `Sign` single-use recovery wrapper.
    pub classification: Secp256k1ErrorClassification,
}

/// Typed lifting parameters consumed by [`Secp256k1Error::into_signature_error`] (`CR-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, X33, BRANCH-FAMILY-ERROR-PARAMS-TOTAL-ORDER
/// // Contract: Secp256k1FamilyErrorParams orders None before Some(key) deterministically under Ord consistent with Eq and BTreeSet membership.
/// // Arrange: one None Secp256k1FamilyErrorParams and two equal Some(key) Secp256k1FamilyErrorParams values.
/// // Act: compare under Ord and collect all three into a BTreeSet.
/// // Assert: None orders strictly Less than Some(key), equal Some values compare Equal, and the BTreeSet preserves deterministic [None, Some(key)] iteration order.
/// use std::cmp::Ordering;
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use concrete_signature_secp256k1::error::Secp256k1FamilyErrorParams;
///
/// // Arrange
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let without_key = Secp256k1FamilyErrorParams {
///     stage_idempotency_key: None,
/// };
/// let with_key_a = Secp256k1FamilyErrorParams {
///     stage_idempotency_key: Some(key),
/// };
/// let with_key_b = Secp256k1FamilyErrorParams {
///     stage_idempotency_key: Some(key),
/// };
///
/// // Act
/// let none_vs_some = without_key.cmp(&with_key_a);
/// let ordered: Vec<Secp256k1FamilyErrorParams> =
///     BTreeSet::from([with_key_a, without_key, with_key_b])
///         .into_iter()
///         .collect();
///
/// // Assert
/// assert_eq!(none_vs_some, Ordering::Less);
/// assert_eq!(with_key_a, with_key_b);
/// assert_eq!(ordered, vec![without_key, with_key_a]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1FamilyErrorParams {
    /// Optional stage or inner-call idempotency key propagated onto the outer [`signature_port::error::SignatureError`].
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
}

/// Move-only (`!Clone`, `!Copy`) operation classification consumed by [`Secp256k1Error::receipt_refusal_signature_error`] (`CR-03`, `X33`).
pub enum Secp256k1ReceiptRefusalOperation {
    /// Pre-decode `Sign` receipt refusal optionally preserving unconsumed [`SingleUseSigningMaterial`] by move.
    Sign {
        /// Optional unconsumed move-only signing material returned ahead of receipt decoding.
        unconsumed_signing_material: Option<SingleUseSigningMaterial>,
    },
    /// Pre-decode `Verify` receipt refusal carrying zero single-use signing material.
    Verify,
}

/// Move-only (`!Clone`, `!Copy`) pre-decode receipt-refusal lifting parameters consumed by [`Secp256k1Error::receipt_refusal_signature_error`] (`CR-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, X33, BRANCH-MAP-SIGN-RECEIPT-REFUSAL-SLOT, BRANCH-MAP-VERIFY-RECEIPT-REFUSAL-SLOT, BRANCH-RECEIPT-REFUSAL-SIGN-TO-SIGNATURE-ERROR, BRANCH-RECEIPT-REFUSAL-VERIFY-TO-SIGNATURE-ERROR
/// // Contract: receipt_refusal_signature_error maps pre-decode Sign and Verify SignatureCompositionRefusal values into SignatureError ValueRefusal ReceiptFormRefusal without fabricating a live member source, preserving unconsumed SingleUseSigningMaterial by move on Sign.
/// // Arrange: an UnacceptedSigningKeyForm refusal with SingleUseSigningMaterial for Sign and an UnacceptedDigitalSignatureForm refusal for Verify.
/// // Act: inspect map_sign_receipt_refusal_slot, map_verify_receipt_refusal_slot, and lift both via receipt_refusal_signature_error.
/// // Assert: Sign maps to SigningKey with member_source None and moves SingleUseSigningMaterial out intact; Verify maps to DigitalSignature with member_source None and has_unconsumed_signing_material false.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use concrete_signature_secp256k1::declaration::{
///     SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SIGNING_KEY_SCALAR_BYTES,
/// };
/// use concrete_signature_secp256k1::error::{
///     Secp256k1Error, Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParams,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::acceptance::SignatureCompositionRefusal;
/// use signature_port::declaration::{
///     DigitalSignatureFormDescriptor, SignatureInputSlot, SignatureKeyUsageIsolation,
///     SignatureOperationKind, SignatureSignInputSlot, SignatureVerifyInputSlot,
///     SigningKeyConstructorParams, SigningKeyFormDescriptor, SigningKeyView,
///     SingleUseSigningMaterial,
/// };
/// use signature_port::error::{SignatureDisposition, SignatureRefusalDetail};
///
/// // Arrange
/// let raw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: SECP256K1_SIGNING_KEY_SCALAR_BYTES,
///     },
///     secret_bytes: vec![0x42_u8; SECP256K1_SIGNING_KEY_SCALAR_BYTES],
/// })?;
/// let material = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::Secp256k1,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: [0x19_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         signing_key_material: raw_secret,
///     },
/// })?;
/// let sign_refusal = SignatureCompositionRefusal::UnacceptedSigningKeyForm {
///     member_identifier: SECP256K1_MEMBER_IDENTIFIER,
///     form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
/// };
/// let verify_refusal = SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
///     member_identifier: SECP256K1_MEMBER_IDENTIFIER,
///     expected_scheme: SignatureSchemeId::Secp256k1,
///     expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///     form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
/// };
///
/// // Act
/// let sign_slot = Secp256k1Error::map_sign_receipt_refusal_slot(&sign_refusal);
/// let verify_slot = Secp256k1Error::map_verify_receipt_refusal_slot(&verify_refusal);
/// let sign_err = Secp256k1Error::receipt_refusal_signature_error(Secp256k1ReceiptRefusalParams {
///     refusal: sign_refusal,
///     stage_idempotency_key: None,
///     operation: Secp256k1ReceiptRefusalOperation::Sign {
///         unconsumed_signing_material: Some(material),
///     },
/// });
/// let verify_err =
///     Secp256k1Error::receipt_refusal_signature_error(Secp256k1ReceiptRefusalParams {
///         refusal: verify_refusal,
///         stage_idempotency_key: None,
///         operation: Secp256k1ReceiptRefusalOperation::Verify,
///     });
///
/// // Assert
/// assert_eq!(sign_slot, SignatureSignInputSlot::SigningKey);
/// assert_eq!(verify_slot, SignatureVerifyInputSlot::DigitalSignature);
/// assert_eq!(sign_err.disposition(), SignatureDisposition::ValueRefusal);
/// assert_eq!(sign_err.operation(), SignatureOperationKind::Sign);
/// assert_eq!(
///     sign_err.refusal_detail(),
///     Some(&SignatureRefusalDetail::ReceiptFormRefusal {
///         expected_slot: SignatureInputSlot::SigningKey,
///     }),
/// );
/// assert!(sign_err.member_source().is_none());
/// assert!(sign_err.into_unconsumed_signing_material().is_some());
/// assert_eq!(verify_err.disposition(), SignatureDisposition::ValueRefusal);
/// assert_eq!(verify_err.operation(), SignatureOperationKind::Verify);
/// assert_eq!(
///     verify_err.refusal_detail(),
///     Some(&SignatureRefusalDetail::ReceiptFormRefusal {
///         expected_slot: SignatureInputSlot::DigitalSignature,
///     }),
/// );
/// assert!(verify_err.member_source().is_none());
/// assert!(!verify_err.has_unconsumed_signing_material());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Secp256k1ReceiptRefusalParams {
    /// Pre-decode [`SignatureCompositionRefusal`] returned by `accept_signature_forms`.
    pub refusal: SignatureCompositionRefusal,
    /// Optional stage or inner-call idempotency key propagated onto the outer [`signature_port::error::SignatureError`].
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Operation scope (`Sign` with optional single-use material or `Verify`).
    pub operation: Secp256k1ReceiptRefusalOperation,
}

/// Uniquely owned thread-safe (`!Clone`, `!Copy`, `Send + Sync + 'static`) member error for deterministic `RFC 6979` `secp256k1`, confining `k256` failures and recovering unconsumed [`SingleUseSigningMaterial`] by move (`CR-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, X33, BRANCH-SIGN-REASON-VALUE-REFUSAL, BRANCH-SIGN-REASON-PRE-EFFECT-FAILURE, BRANCH-VERIFY-REASON-VALUE-REFUSAL, BRANCH-VERIFY-REASON-PRE-EFFECT-FAILURE, BRANCH-CAUSE-PROJECTIONS, BRANCH-NEW-SIGN-ERROR, BRANCH-NEW-VERIFY-ERROR, BRANCH-ERROR-METADATA-AND-REASON-PROJECTIONS, BRANCH-SINGLE-USE-RECOVERY-PRESENT, BRANCH-SINGLE-USE-RECOVERY-ABSENT, BRANCH-LIFT-SIGN-INTO-SIGNATURE-ERROR, BRANCH-LIFT-VERIFY-INTO-SIGNATURE-ERROR, BRANCH-ERROR-SOURCE-DECLARATION-DELEGATED, BRANCH-ERROR-SOURCE-CONFINED-LEAF, BRANCH-ERROR-EQUALITY-MATCH, BRANCH-ERROR-EQUALITY-MISMATCH, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: Secp256k1Error constructs Sign and Verify member errors infallibly, classifies ValueRefusal and PreEffectFailure dispositions, delegates Error::source solely to carried SignatureDeclarationError values, renders secret-free Display/Debug output, preserves PartialEq equality semantics, and lifts into SignatureError while moving unconsumed SingleUseSigningMaterial onto the outer error and keeping &Secp256k1Error recoverable by downcast.
/// // Arrange: a Sign error carrying SingleUseSigningMaterial with a distinct ASCII secret sentinel, a Verify ValueRefusal error, and a Verify PreEffectFailure error wrapping SignatureDeclarationError::EmptyProductEncoding.
/// // Act: inspect metadata, cause projections, Error::source, Display/Debug text, PartialEq, and lift Sign and Verify errors via into_signature_error.
/// // Assert: metadata and dispositions match, Display/Debug never emit the secret sentinel, Error::source returns None on confined leaves and Some on SignatureDeclarationError variants, downcast_member_source recovers &Secp256k1Error intact, and outer into_unconsumed_signing_material returns the moved SingleUseSigningMaterial.
/// use std::error::Error;
///
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use concrete_signature_secp256k1::declaration::SECP256K1_SIGNING_KEY_SCALAR_BYTES;
/// use concrete_signature_secp256k1::error::{
///     Secp256k1Error, Secp256k1ErrorCause, Secp256k1ErrorClassification, Secp256k1ErrorParams,
///     Secp256k1FamilyErrorParams, Secp256k1SignReason, Secp256k1VerifyReason,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{
///     SignatureDeclarationError, SignatureIdentifier, SignatureKeyUsageIsolation,
///     SignatureLayerRole, SignatureOperationKind, SigningKeyConstructorParams,
///     SigningKeyFormDescriptor, SigningKeyView, SingleUseSigningMaterial,
/// };
/// use signature_port::error::{SignatureDisposition, SignaturePreEffectDisposition};
///
/// // Arrange
/// let sentinel = b"SECP256K1-SECRET-SCALAR-SENTINEL";
/// let raw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: SECP256K1_SIGNING_KEY_SCALAR_BYTES,
///     },
///     secret_bytes: sentinel.to_vec(),
/// })?;
/// let material = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::Secp256k1,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         signing_key_material: raw_secret,
///     },
/// })?;
/// let sign_err = Secp256k1Error::new(Secp256k1ErrorParams {
///     classification: Secp256k1ErrorClassification::Sign {
///         reason: Secp256k1SignReason::DeterministicSigningRefused,
///         unconsumed_signing_material: Some(material),
///     },
/// });
/// let verify_leaf = Secp256k1Error::new(Secp256k1ErrorParams {
///     classification: Secp256k1ErrorClassification::Verify {
///         reason: Secp256k1VerifyReason::NonCanonicalHighSSignature,
///     },
/// });
/// let verify_leaf_clone = Secp256k1Error::new(Secp256k1ErrorParams {
///     classification: Secp256k1ErrorClassification::Verify {
///         reason: Secp256k1VerifyReason::NonCanonicalHighSSignature,
///     },
/// });
/// let verify_product = Secp256k1Error::new(Secp256k1ErrorParams {
///     classification: Secp256k1ErrorClassification::Verify {
///         reason: Secp256k1VerifyReason::VerificationProduct(
///             SignatureDeclarationError::EmptyProductEncoding,
///         ),
///     },
/// });
/// let rotation_denied = Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied {
///     layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
/// };
///
/// // Act
/// let sign_display = sign_err.to_string();
/// let sign_debug = format!("{sign_err:?}");
/// let sign_key_form = sign_err.unconsumed_signing_key_form();
/// let sign_single_use_form = sign_err.unconsumed_single_use_form();
/// let lifted_sign = sign_err.into_signature_error(Secp256k1FamilyErrorParams {
///     stage_idempotency_key: None,
/// });
/// let verify_product_has_source = verify_product.source().is_some();
/// let lifted_verify = verify_product.into_signature_error(Secp256k1FamilyErrorParams {
///     stage_idempotency_key: None,
/// });
///
/// // Assert
/// assert_eq!(rotation_denied.disposition(), SignaturePreEffectDisposition::ValueRefusal);
/// assert_eq!(verify_leaf, verify_leaf_clone);
/// assert_ne!(
///     verify_leaf,
///     Secp256k1Error::new(Secp256k1ErrorParams {
///         classification: Secp256k1ErrorClassification::Verify {
///             reason: Secp256k1VerifyReason::VerificationRejected,
///         },
///     }),
/// );
/// assert!(verify_leaf.source().is_none());
/// assert!(!verify_leaf.has_unconsumed_signing_material());
/// assert_eq!(verify_leaf.member_identifier(), SignatureIdentifier::Secp256k1);
/// assert_eq!(verify_leaf.operation(), SignatureOperationKind::Verify);
/// assert_eq!(
///     verify_leaf.pre_effect_disposition(),
///     SignaturePreEffectDisposition::ValueRefusal,
/// );
/// assert_eq!(verify_leaf.disposition(), SignatureDisposition::ValueRefusal);
/// assert_eq!(
///     verify_leaf.cause(),
///     &Secp256k1ErrorCause::Verify(Secp256k1VerifyReason::NonCanonicalHighSSignature),
/// );
/// assert_eq!(verify_leaf.cause().operation(), SignatureOperationKind::Verify);
/// assert_eq!(
///     verify_leaf.cause().disposition(),
///     SignaturePreEffectDisposition::ValueRefusal,
/// );
/// assert_eq!(verify_leaf.sign_reason(), None);
/// assert_eq!(
///     verify_leaf.verify_reason(),
///     Some(&Secp256k1VerifyReason::NonCanonicalHighSSignature),
/// );
/// assert!(verify_product_has_source);
/// assert_eq!(
///     sign_key_form,
///     Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
/// );
/// assert!(sign_single_use_form.is_some());
/// assert!(!sign_display.contains("SECP256K1-SECRET-SCALAR-SENTINEL"));
/// assert!(!sign_debug.contains("SECP256K1-SECRET-SCALAR-SENTINEL"));
/// assert_eq!(
///     lifted_sign.disposition(),
///     SignatureDisposition::PreEffectFailure,
/// );
/// assert_eq!(
///     lifted_sign.downcast_member_source::<Secp256k1Error>(),
///     Some(&Secp256k1Error::new(Secp256k1ErrorParams {
///         classification: Secp256k1ErrorClassification::Sign {
///             reason: Secp256k1SignReason::DeterministicSigningRefused,
///             unconsumed_signing_material: None,
///         },
///     })),
/// );
/// assert!(lifted_sign.into_unconsumed_signing_material().is_some());
/// assert_eq!(
///     lifted_verify.disposition(),
///     SignatureDisposition::PreEffectFailure,
/// );
/// assert_eq!(
///     lifted_verify.downcast_member_source::<Secp256k1Error>(),
///     Some(&Secp256k1Error::new(Secp256k1ErrorParams {
///         classification: Secp256k1ErrorClassification::Verify {
///             reason: Secp256k1VerifyReason::VerificationProduct(
///                 SignatureDeclarationError::EmptyProductEncoding,
///             ),
///         },
///     })),
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Secp256k1Error {
    pub(super) cause: Secp256k1ErrorCause,
    pub(super) unconsumed_signing_material: Option<SingleUseSigningMaterial>,
}
