//! Public domain-separation, signature-trailer, and instrumentation-target constants, typed constructor parameters, and stateless deterministic `RFC 6979` `secp256k1` concrete handle for [`super`] (`CR-03`, `IW-07`, `LC-13`, `X33`).

use signature_port::declaration::{DigitalSignatureProduct, SignatureVerificationProduct};
use signature_port::error::SignatureError;

use crate::declaration::Secp256k1Declaration;

pub(super) type InternalSignBoxedReturn = Result<DigitalSignatureProduct, Box<SignatureError>>;
pub(super) type InternalVerifyBoxedReturn =
    Result<SignatureVerificationProduct, Box<SignatureError>>;

/// `19`-byte ASCII domain-separation prefix (`b"CT-SECP256K1-CTX-V1"`) isolating explicit-context `SHA-256` signing and verification transcripts from raw `32`-byte `BaseChainEip712DigestIntent` digests and `CT-KEY-COMMIT-V1` key commitments (`CR-03`, `IW-07`, `X33`).
pub const SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG: &[u8] = b"CT-SECP256K1-CTX-V1";

/// Canonical `65`-byte `r || s || v` recovery-ID trailer bytes (`[0, 1, 27, 28]`) admitted on `verify` without enabling public-key recovery (`CR-03`, `IW-07`, `X33`).
pub const SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES: [u8; 4] = [0_u8, 1_u8, 27_u8, 28_u8];

/// Stable `tracing` target filter (`"concrete_signature_secp256k1::concrete"`) for direct spans and secret-free outcome events (`CR-03`, `X33`).
pub const SECP256K1_TRACING_TARGET: &str = "concrete_signature_secp256k1::concrete";

/// Typed constructor parameters for [`Secp256k1Concrete::new`], carrying the admitted static [`Secp256k1Declaration`] with zero `entropy-port` or other collaborator handles (`CR-03`, `IW-07`, `LC-13`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, IW-07, LC-13, X33, BRANCH-NEW-SECP256K1-CONCRETE, BRANCH-CONCRETE-DECLARATION-AND-SETTINGS-ACCESS, BRANCH-CONCRETE-PARAMS-TOTAL-ORDER
/// // Contract: Secp256k1ConcreteParams carries an admitted Secp256k1Declaration into Secp256k1Concrete::new and orders deterministically under Ord consistent with Eq and BTreeSet membership.
/// // Arrange: admitted Secp256k1Declaration built from empty JSON object {} wrapped into two equal Secp256k1ConcreteParams values.
/// // Act: compare both params under Ord/Eq, collect them into a BTreeSet, construct Secp256k1Concrete::new, and query settings(), declaration(), and member_declaration().
/// // Assert: both params compare Equal and collapse to one BTreeSet entry, and Secp256k1Concrete exposes the exact admitted Secp256k1Settings, Secp256k1Declaration, and SignatureMemberDeclaration.
/// use std::cmp::Ordering;
/// use std::collections::BTreeSet;
///
/// use concrete_signature_secp256k1::concrete::{Secp256k1Concrete, Secp256k1ConcreteParams};
/// use concrete_signature_secp256k1::declaration::{
///     Secp256k1Declaration, Secp256k1DeclarationParams,
/// };
/// use concrete_signature_secp256k1::settings::{
///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, Secp256k1SettingsError,
///     admit_secp256k1_settings,
/// };
/// use signature_port::declaration::{SignatureCollaboratorSet, SignatureIdentifier};
///
/// // Arrange
/// let admitted = admit_secp256k1_settings(
///     &AdmitSecp256k1SettingsDeps {},
///     AdmitSecp256k1SettingsParams {},
///     serde_json::json!({}),
/// )?;
/// let declaration = Secp256k1Declaration::new(Secp256k1DeclarationParams {
///     settings: admitted.settings,
/// });
/// let first = Secp256k1ConcreteParams {
///     declaration: declaration.clone(),
/// };
/// let second = Secp256k1ConcreteParams {
///     declaration: declaration.clone(),
/// };
///
/// // Act
/// let ordering = first.cmp(&second);
/// let unique = BTreeSet::from([first.clone(), second]);
/// let concrete = Secp256k1Concrete::new(first);
///
/// // Assert
/// assert_eq!(ordering, Ordering::Equal);
/// assert_eq!(unique.len(), 1);
/// assert_eq!(concrete.settings(), admitted.settings);
/// assert_eq!(concrete.declaration(), &declaration);
/// assert_eq!(
///     concrete.member_declaration().member_identifier(),
///     SignatureIdentifier::Secp256k1,
/// );
/// assert_eq!(
///     concrete.member_declaration().collaborator_set(),
///     SignatureCollaboratorSet::None,
/// );
/// # Ok::<(), Secp256k1SettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1ConcreteParams {
    /// Admitted static `secp256k1` member declaration from [`crate::declaration`].
    pub declaration: Secp256k1Declaration,
}

/// Stateless deterministic `RFC 6979` `secp256k1` [`signature_port::port::ISignaturePort`] concrete implementation holding zero mutable interior state, zero vendor fields, and zero `entropy-port` handles (`CR-03`, `IW-07`, `LC-13`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, IW-07, LC-13, X33, BRANCH-NEW-SECP256K1-CONCRETE, BRANCH-SIGN-RECEIPT-FORM-REFUSED, BRANCH-VERIFY-RECEIPT-FORM-REFUSED
/// // Contract: Secp256k1Concrete implements dyn-compatible ISignaturePort, refuses X33 PqAnchorRotationAndMigration pre-decode on both sign and verify with ReceiptFormRefusal and member_source None, and recovers unconsumed SingleUseSigningMaterial by move on sign.
/// // Arrange: Secp256k1Concrete behind &dyn ISignaturePort, a Secp256k1IdentityScalar SingleUseSigningMaterial, a VerifyingKeyProduct, a DigitalSignatureProduct, and PqAnchorRotationNonEmptyContext Sign and Verify plans.
/// // Act: dispatch sign and verify through &dyn ISignaturePort and poll both returned futures.
/// // Assert: both return Err(SignatureError) with ValueRefusal, ReceiptFormRefusal { expected_slot: MessageTranscript }, member_source None, and sign recovers Some(SingleUseSigningMaterial) intact.
/// use std::collections::BTreeSet;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use concrete_signature_secp256k1::concrete::{Secp256k1Concrete, Secp256k1ConcreteParams};
/// use concrete_signature_secp256k1::declaration::{
///     SECP256K1_SIGNATURE_BYTE_MIN, SECP256K1_SIGNING_KEY_SCALAR_BYTES, Secp256k1Declaration,
///     Secp256k1DeclarationParams,
/// };
/// use concrete_signature_secp256k1::settings::{
///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, admit_secp256k1_settings,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::{
///     SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId,
/// };
/// use signature_port::declaration::{
///     DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
///     DigitalSignatureView, SignatureContextPolicy, SignatureInputSlot, SignatureKeyUsageIsolation,
///     SignatureLayerRole, SignatureMessageConstructorParams, SignatureMessageFormDescriptor,
///     SignatureMessageProduct, SignatureMessageView, SignatureOperationKind,
///     SignatureReplayBinding, SignatureStagePlanParams, SignatureStagePlanParamsInput,
///     SigningKeyConstructorParams, SigningKeyFormDescriptor, SigningKeyView, SigningMaterialSlot,
///     SingleUseSigningMaterial, VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor,
///     VerifyingKeyProduct, VerifyingKeyView,
/// };
/// use signature_port::error::{SignatureDisposition, SignatureRefusalDetail};
/// use signature_port::port::{
///     ISignaturePort, SignatureSignInput, SignatureSignParams, SignatureSignPayload,
///     SignatureVerifyInput, SignatureVerifyParams, SignatureVerifyPayload,
/// };
///
/// // Arrange
/// let admitted = admit_secp256k1_settings(
///     &AdmitSecp256k1SettingsDeps {},
///     AdmitSecp256k1SettingsParams {},
///     serde_json::json!({}),
/// )?;
/// let concrete = Secp256k1Concrete::new(Secp256k1ConcreteParams {
///     declaration: Secp256k1Declaration::new(Secp256k1DeclarationParams {
///         settings: admitted.settings,
///     }),
/// });
/// let port: &dyn ISignaturePort = &concrete;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let raw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: SECP256K1_SIGNING_KEY_SCALAR_BYTES,
///     },
///     secret_bytes: vec![0x07_u8; SECP256K1_SIGNING_KEY_SCALAR_BYTES],
/// })?;
/// let single_use = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::Secp256k1,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         signing_key_material: raw_secret,
///     },
/// })?;
/// let verifying_key = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
///     form_descriptor: VerifyingKeyFormDescriptor::Secp256k1,
///     view: VerifyingKeyView {
///         scheme_id: SignatureSchemeId::Secp256k1,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         public_key_bytes: vec![0x02_u8; SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES],
///     },
/// })?;
/// let signature = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
///     form_descriptor: DigitalSignatureFormDescriptor::Secp256k1,
///     view: DigitalSignatureView {
///         scheme_id: SignatureSchemeId::Secp256k1,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         signer_key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
///         signature_bytes: vec![0x44_u8; SECP256K1_SIGNATURE_BYTE_MIN],
///     },
/// })?;
/// let rotation_msg = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
///     form_descriptor: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
///     view: SignatureMessageView {
///         layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         domain_context: b"chaintorrent.pq-rotation.v1".to_vec(),
///         replay_binding: SignatureReplayBinding::ExplicitRotationCounter(1),
///         message_bytes: b"rotate-anchor".to_vec(),
///     },
/// })?;
/// let sign_plan = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
///     operation: SignatureOperationKind::Sign,
///     layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
///     context_policy: SignatureContextPolicy::RequiredNonEmpty,
///     declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
///     required_replay_mode: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext
///         .required_replay_keying_mode(),
///     disallowed_component_commitments: BTreeSet::new(),
/// })?;
/// let verify_plan = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
///     operation: SignatureOperationKind::Verify,
///     layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
///     context_policy: SignatureContextPolicy::RequiredNonEmpty,
///     declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
///     required_replay_mode: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext
///         .required_replay_keying_mode(),
///     disallowed_component_commitments: BTreeSet::new(),
/// })?;
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut sign_fut = port.sign(
///     SignatureSignParams { plan_params: sign_plan },
///     SignatureSignPayload {
///         idempotency_key: stage_key,
///         input: SignatureSignInput {
///             signing_material: SigningMaterialSlot::SingleUse(single_use),
///             message: rotation_msg.clone(),
///         },
///     },
/// );
/// let Poll::Ready(Err(sign_err)) = sign_fut.as_mut().poll(&mut cx) else {
///     panic!("expected immediate X33 sign refusal");
/// };
/// let mut verify_fut = port.verify(
///     SignatureVerifyParams { plan_params: verify_plan },
///     SignatureVerifyPayload {
///         idempotency_key: stage_key,
///         input: SignatureVerifyInput {
///             verifying_key,
///             message: rotation_msg,
///             signature,
///         },
///     },
/// );
/// let Poll::Ready(Err(verify_err)) = verify_fut.as_mut().poll(&mut cx) else {
///     panic!("expected immediate X33 verify refusal");
/// };
///
/// // Assert
/// assert_eq!(sign_err.disposition(), SignatureDisposition::ValueRefusal);
/// assert_eq!(
///     sign_err.refusal_detail(),
///     Some(&SignatureRefusalDetail::ReceiptFormRefusal {
///         expected_slot: SignatureInputSlot::MessageTranscript,
///     }),
/// );
/// assert!(sign_err.member_source().is_none());
/// assert!(sign_err.into_unconsumed_signing_material().is_some());
/// assert_eq!(verify_err.disposition(), SignatureDisposition::ValueRefusal);
/// assert_eq!(
///     verify_err.refusal_detail(),
///     Some(&SignatureRefusalDetail::ReceiptFormRefusal {
///         expected_slot: SignatureInputSlot::MessageTranscript,
///     }),
/// );
/// assert!(verify_err.member_source().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secp256k1Concrete {
    pub(super) declaration: Secp256k1Declaration,
}
