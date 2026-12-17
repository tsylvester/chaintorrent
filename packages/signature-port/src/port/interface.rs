//! Parameter, input, payload, direct two-arm return, heap-allocated `Send` future, and dynamically dispatchable [`ISignaturePort`] trait definitions for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{
    DigitalSignatureProduct, SignatureMessageProduct, SignatureStagePlanParams,
    SignatureVerificationProduct, SigningMaterialSlot, VerifyingKeyProduct,
};
use crate::error::SignatureError;

/// Admitted stage parameters for [`ISignaturePort::sign`] checked on receipt ahead of payload decoding (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureSignParams {
    /// Validated stage plan parameters carrying `Sign` operation, layer role, context policy, context byte bounds, replay mode, and `S40` excluded component commitments.
    pub plan_params: SignatureStagePlanParams,
}

/// Move-only signing input pairing persistent or single-use signing-key custody with a domain-contextualized unsigned message transcript (`CR-03`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SignatureSignInput {
    /// Persistent [`crate::declaration::SigningKeyProduct`] or move-only [`crate::declaration::SingleUseSigningMaterial`] input slot rendering strictly by form descriptor in `Debug`.
    pub signing_material: SigningMaterialSlot,
    /// Context- and replay-bound unsigned message-transcript boundary product.
    pub message: SignatureMessageProduct,
}

/// Move-only invocation payload for [`ISignaturePort::sign`] pairing per-run stage execution correlation with [`SignatureSignInput`] (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03
/// // Contract: SignatureSignPayload pairs issue-time StageIdempotencyKey with move-only SignatureSignInput, renders zero raw secret bytes in Debug, and preserves SingleUseSigningMaterial for pre-effect move recovery.
/// // Arrange: 32-byte MlDsa87IdentitySeed SingleUseSigningMaterial carrying marker bytes, HandshakeAndContentNonEmptyContext SignatureMessageProduct, and StageIdempotencyKey.
/// // Act: construct SignatureSignInput and SignatureSignPayload via struct literals, render Debug output, and extract SingleUseSigningMaterial via into_single_use.
/// // Assert: Debug text names MlDsa87IdentitySeed and omits raw secret bytes, and into_single_use recovers Some(SingleUseSigningMaterial) with MlDsa87IdentitySeed form descriptor.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use signature_port::declaration::{
///     ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureContextPolicy, SignatureKeyUsageIsolation,
///     SignatureLayerRole, SignatureMessageConstructorParams, SignatureMessageFormDescriptor,
///     SignatureMessageProduct, SignatureMessageView, SignatureReplayBinding,
///     SigningKeyConstructorParams, SigningKeyFormDescriptor, SigningKeyView, SigningMaterialSlot,
///     SingleUseSigningMaterial,
/// };
/// use signature_port::port::{SignatureSignInput, SignatureSignPayload};
///
/// // Arrange
/// let raw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
///     },
///     secret_bytes: b"SIGN-PAYLOAD-SECRET-NEVER-SHOWN!".to_vec(),
/// })?;
/// let single_use = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
///         composite_component_commitments: None,
///         signing_key_material: raw_secret,
///     },
/// })?;
/// let message = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
///     form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
///     view: SignatureMessageView {
///         layer_role: SignatureLayerRole::HandshakeAndContent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         domain_context: b"chaintorrent.handshake.v1".to_vec(),
///         replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
///         message_bytes: b"unsigned-handshake-transcript".to_vec(),
///     },
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
///
/// // Act
/// let payload = SignatureSignPayload {
///     idempotency_key,
///     input: SignatureSignInput {
///         signing_material: SigningMaterialSlot::SingleUse(single_use),
///         message,
///     },
/// };
/// let debug_rendered = format!("{payload:?}");
/// let recovered = payload.input.signing_material.into_single_use();
///
/// // Assert
/// assert!(debug_rendered.contains("MlDsa87IdentitySeed"));
/// assert!(!debug_rendered.contains("SIGN-PAYLOAD-SECRET-NEVER-SHOWN!"));
/// assert_eq!(
///     recovered.as_ref().map(SingleUseSigningMaterial::form_descriptor),
///     Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SignatureSignPayload {
    /// Issue-time stage or inner-call idempotency key attributing failures and seeding deterministic `InnerFamilyCall` child keys.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only signing material and domain-contextualized unsigned message transcript.
    pub input: SignatureSignInput,
}

/// Admitted stage parameters for [`ISignaturePort::verify`] checked on receipt ahead of payload decoding (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureVerifyParams {
    /// Validated stage plan parameters carrying `Verify` operation, layer role, context policy, context byte bounds, replay mode, and `S40` excluded component commitments.
    pub plan_params: SignatureStagePlanParams,
}

/// Public verification input grouping the public verifying key, unsigned message transcript, and candidate digital signature across all eight declared signature schemes (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureVerifyInput {
    /// Public verifying-key boundary product.
    pub verifying_key: VerifyingKeyProduct,
    /// Context- and replay-bound unsigned message-transcript boundary product.
    pub message: SignatureMessageProduct,
    /// Candidate digital-signature boundary product verified against `verifying_key` and `message`.
    pub signature: DigitalSignatureProduct,
}

/// Public invocation payload for [`ISignaturePort::verify`] pairing per-run stage execution correlation with [`SignatureVerifyInput`] (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureVerifyPayload {
    /// Issue-time stage or inner-call idempotency key attributing any [`SignatureError`] to its invoking stage.
    pub idempotency_key: StageIdempotencyKey,
    /// Public verifying key, unsigned message transcript, and candidate digital signature.
    pub input: SignatureVerifyInput,
}

/// Direct two-arm signing outcome returning [`DigitalSignatureProduct`] or [`SignatureError`] without per-function return wrappers (`CR-03`).
pub type SignatureSignReturn = Result<DigitalSignatureProduct, SignatureError>;

/// Direct two-arm verification outcome returning signature-byte-free [`SignatureVerificationProduct`] or [`SignatureError`] without per-function return wrappers (`CR-03`).
pub type SignatureVerifyReturn = Result<SignatureVerificationProduct, SignatureError>;

/// Heap-allocated `Send` signing future returned by [`ISignaturePort::sign`] (`CR-03`).
pub type SignatureSignFuture<'a> = Pin<Box<dyn Future<Output = SignatureSignReturn> + Send + 'a>>;

/// Heap-allocated `Send` verification future returned by [`ISignaturePort::verify`] (`CR-03`).
pub type SignatureVerifyFuture<'a> =
    Pin<Box<dyn Future<Output = SignatureVerifyReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable signature family port (`sign` and `verify`) across all eight declared signature schemes without address derivation or subset-only public-key recovery (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03
/// // Contract: ISignaturePort is dyn-compatible across &dyn ISignaturePort, Box<dyn ISignaturePort>, and Arc<dyn ISignaturePort>, returning Send futures that emit DigitalSignatureProduct on sign (committing SingleUseSigningMaterial once) and signature-byte-free SignatureVerificationProduct on verify.
/// // Arrange: Ed25519 ISignaturePort implementer, admitted Sign and Verify SignatureStagePlanParams, SingleUseSigningMaterial, VerifyingKeyProduct, SignatureMessageProduct, and StageIdempotencyKey.
/// // Act: dispatch sign through &dyn ISignaturePort and verify through Box<dyn ISignaturePort> and Arc<dyn ISignaturePort>, polling the returned SignatureSignFuture and SignatureVerifyFuture and decoding the emitted receipts.
/// // Assert: sign emits an Ed25519 DigitalSignatureProduct matching the signer key commitment, and Box<dyn ISignaturePort> and Arc<dyn ISignaturePort> verify emit equal Ed25519 SignatureVerificationProduct receipts carrying verified_key_commitment and replay_binding.
/// use std::collections::BTreeSet;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::intent_and_voucher_forms::ED25519_SIGNATURE_BYTES;
/// use protocol_products::key_commitment::{ED25519_PUBLIC_KEY_BYTES, SignatureSchemeId};
/// use signature_port::declaration::{
///     DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
///     DigitalSignatureReceiptParams, DigitalSignatureView, ED25519_SIGNING_KEY_BYTES,
///     SignatureContextPolicy, SignatureIdentifier, SignatureInputSlot,
///     SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMessageConstructorParams,
///     SignatureMessageFormDescriptor, SignatureMessageProduct, SignatureMessageReceiptParams,
///     SignatureMessageView, SignatureOperationKind, SignatureReplayBinding,
///     SignatureStagePlanParams, SignatureStagePlanParamsInput,
///     SignatureVerificationConstructorParams, SignatureVerificationFormDescriptor,
///     SignatureVerificationProduct, SignatureVerificationReceiptParams,
///     SignatureVerificationView, SigningKeyConstructorParams, SigningKeyFormDescriptor,
///     SigningKeyReceiptParams, SigningKeyView, SigningMaterialSlot, SingleUseSigningMaterial,
///     VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor, VerifyingKeyProduct,
///     VerifyingKeyReceiptParams, VerifyingKeyView,
/// };
/// use signature_port::error::{
///     SignatureDisposition, SignatureError, SignatureErrorCause, SignatureErrorConstructorParams,
///     SignatureRefusalDetail,
/// };
/// use signature_port::port::{
///     ISignaturePort, SignatureSignFuture, SignatureSignInput, SignatureSignParams,
///     SignatureSignPayload, SignatureVerifyFuture, SignatureVerifyInput, SignatureVerifyParams,
///     SignatureVerifyPayload,
/// };
///
/// struct Ed25519PortExample;
///
/// impl ISignaturePort for Ed25519PortExample {
///     fn sign<'a>(
///         &'a self,
///         params: SignatureSignParams,
///         payload: SignatureSignPayload,
///     ) -> SignatureSignFuture<'a> {
///         Box::pin(async move {
///             let SignatureSignPayload {
///                 idempotency_key,
///                 input:
///                     SignatureSignInput {
///                         signing_material,
///                         message,
///                     },
///             } = payload;
///             if signing_material.form_descriptor()
///                 != SigningKeyFormDescriptor::Ed25519IdentitySeed
///             {
///                 let unconsumed = signing_material.into_single_use();
///                 return Err(SignatureError::try_new(SignatureErrorConstructorParams {
///                     disposition: SignatureDisposition::ValueRefusal,
///                     member_identifier: SignatureIdentifier::Ed25519,
///                     operation: SignatureOperationKind::Sign,
///                     stage_idempotency_key: Some(idempotency_key),
///                     cause: SignatureErrorCause::RefusalDetail(
///                         SignatureRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: SignatureInputSlot::SigningKey,
///                         },
///                     ),
///                     unconsumed_signing_material: unconsumed,
///                 })
///                 .expect("valid sign receipt refusal error"));
///             }
///             let key_view = signing_material
///                 .decode_receipt(SigningKeyReceiptParams {
///                     accepted_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
///                 })
///                 .expect("valid Ed25519 signing key receipt");
///             let msg_view = message
///                 .decode_receipt(SignatureMessageReceiptParams {
///                     accepted_form: message.form_descriptor(),
///                 })
///                 .expect("valid message receipt");
///             assert_eq!(params.plan_params.layer_role(), msg_view.layer_role);
///             if let Some(single_use) = signing_material.into_single_use() {
///                 let _receipt = single_use
///                     .commit(SingleUseCommitParams {
///                         mode: SingleUseCommitMode::OutputEmission,
///                     })
///                     .expect("single-use signing material commits on output emission");
///             }
///             Ok(DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
///                 form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
///                 view: DigitalSignatureView {
///                     scheme_id: key_view.scheme_id,
///                     usage_isolation: key_view.usage_isolation,
///                     layer_role: msg_view.layer_role,
///                     context_policy: msg_view.context_policy,
///                     signer_key_commitment: key_view.public_key_commitment,
///                     signature_bytes: vec![0xA5_u8; ED25519_SIGNATURE_BYTES],
///                 },
///             })
///             .expect("valid Ed25519 signature product"))
///         })
///     }
///
///     fn verify<'a>(
///         &'a self,
///         params: SignatureVerifyParams,
///         payload: SignatureVerifyPayload,
///     ) -> SignatureVerifyFuture<'a> {
///         Box::pin(async move {
///             let vk_view = payload
///                 .input
///                 .verifying_key
///                 .decode_receipt(VerifyingKeyReceiptParams {
///                     accepted_form: VerifyingKeyFormDescriptor::Ed25519,
///                 })
///                 .expect("valid Ed25519 verifying key receipt");
///             let msg_view = payload
///                 .input
///                 .message
///                 .decode_receipt(SignatureMessageReceiptParams {
///                     accepted_form: payload.input.message.form_descriptor(),
///                 })
///                 .expect("valid message receipt");
///             let sig_view = payload
///                 .input
///                 .signature
///                 .decode_receipt(DigitalSignatureReceiptParams {
///                     accepted_form: DigitalSignatureFormDescriptor::Ed25519,
///                 })
///                 .expect("valid signature receipt");
///             assert_eq!(params.plan_params.operation(), SignatureOperationKind::Verify);
///             assert_eq!(vk_view.key_commitment, sig_view.signer_key_commitment);
///             Ok(
///                 SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
///                     form_descriptor: SignatureVerificationFormDescriptor::Ed25519,
///                     view: SignatureVerificationView {
///                         scheme_id: vk_view.scheme_id,
///                         layer_role: msg_view.layer_role,
///                         context_policy: msg_view.context_policy,
///                         verified_key_commitment: vk_view.key_commitment,
///                         replay_binding: msg_view.replay_binding,
///                     },
///                 })
///                 .expect("valid Ed25519 verification receipt"),
///             )
///         })
///     }
/// }
///
/// // Arrange
/// let commitment = [0x44_u8; BYTES64_IDENTIFIER_BYTES];
/// let context_bounds = SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds();
/// let sign_params = SignatureSignParams {
///     plan_params: SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
///         operation: SignatureOperationKind::Sign,
///         layer_role: SignatureLayerRole::HandshakeAndContent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         declared_context_bounds: context_bounds,
///         required_replay_mode: None,
///         disallowed_component_commitments: BTreeSet::new(),
///     })?,
/// };
/// let verify_params = SignatureVerifyParams {
///     plan_params: SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
///         operation: SignatureOperationKind::Verify,
///         layer_role: SignatureLayerRole::HandshakeAndContent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         declared_context_bounds: context_bounds,
///         required_replay_mode: None,
///         disallowed_component_commitments: BTreeSet::new(),
///     })?,
/// };
/// let single_use_key = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
///     form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
///     view: SigningKeyView {
///         scheme_id: SignatureSchemeId::Ed25519,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         public_key_commitment: commitment,
///         composite_component_commitments: None,
///         signing_key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///                 declared_byte_length: ED25519_SIGNING_KEY_BYTES,
///             },
///             secret_bytes: vec![0x5A_u8; ED25519_SIGNING_KEY_BYTES],
///         })?,
///     },
/// })?;
/// let verifying_key = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
///     form_descriptor: VerifyingKeyFormDescriptor::Ed25519,
///     view: VerifyingKeyView {
///         scheme_id: SignatureSchemeId::Ed25519,
///         usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///         key_commitment: commitment,
///         composite_component_commitments: None,
///         public_key_bytes: vec![0x7B_u8; ED25519_PUBLIC_KEY_BYTES],
///     },
/// })?;
/// let message = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
///     form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
///     view: SignatureMessageView {
///         layer_role: SignatureLayerRole::HandshakeAndContent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         domain_context: b"chaintorrent.handshake.v1".to_vec(),
///         replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
///         message_bytes: b"handshake-transcript-bytes".to_vec(),
///     },
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x12_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_001,
/// })?;
/// let concrete = Ed25519PortExample;
/// let port_ref: &dyn ISignaturePort = &concrete;
/// let boxed_port: Box<dyn ISignaturePort> = Box::new(Ed25519PortExample);
/// let shared_port: Arc<dyn ISignaturePort> = Arc::new(Ed25519PortExample);
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut sign_fut = port_ref.sign(
///     sign_params,
///     SignatureSignPayload {
///         idempotency_key,
///         input: SignatureSignInput {
///             signing_material: SigningMaterialSlot::SingleUse(single_use_key),
///             message: message.clone(),
///         },
///     },
/// );
/// let Poll::Ready(Ok(signature)) = sign_fut.as_mut().poll(&mut cx) else {
///     panic!("synchronous example future resolves immediately");
/// };
/// let verify_payload = SignatureVerifyPayload {
///     idempotency_key,
///     input: SignatureVerifyInput {
///         verifying_key,
///         message,
///         signature: signature.clone(),
///     },
/// };
/// let mut boxed_verify_fut = boxed_port.verify(verify_params.clone(), verify_payload.clone());
/// let Poll::Ready(Ok(boxed_verification)) = boxed_verify_fut.as_mut().poll(&mut cx) else {
///     panic!("synchronous example future resolves immediately");
/// };
/// let mut verify_fut = shared_port.verify(verify_params, verify_payload);
/// let Poll::Ready(Ok(verification)) = verify_fut.as_mut().poll(&mut cx) else {
///     panic!("synchronous example future resolves immediately");
/// };
/// let decoded_signature = signature.decode_receipt(DigitalSignatureReceiptParams {
///     accepted_form: DigitalSignatureFormDescriptor::Ed25519,
/// })?;
/// let decoded_verification = verification.decode_receipt(SignatureVerificationReceiptParams {
///     accepted_form: SignatureVerificationFormDescriptor::Ed25519,
/// })?;
///
/// // Assert
/// assert_eq!(signature.form_descriptor(), DigitalSignatureFormDescriptor::Ed25519);
/// assert_eq!(decoded_signature.signer_key_commitment, commitment);
/// assert_eq!(boxed_verification, verification);
/// assert_eq!(verification.form_descriptor(), SignatureVerificationFormDescriptor::Ed25519);
/// assert_eq!(decoded_verification.verified_key_commitment, commitment);
/// assert_eq!(decoded_verification.replay_binding, SignatureReplayBinding::LayerScopedNoCounter);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait ISignaturePort: Send + Sync {
    /// Generates a scheme- and layer-scoped [`DigitalSignatureProduct`] over `payload`, failing closed with [`SignatureError`] and preserving unconsumed single-use signing material on pre-effect refusal.
    fn sign<'a>(
        &'a self,
        params: SignatureSignParams,
        payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a>;

    /// Verifies `payload.input.signature` against `payload.input.verifying_key` and `payload.input.message`, emitting signature-byte-free [`SignatureVerificationProduct`] or failing closed with [`SignatureError`].
    fn verify<'a>(
        &'a self,
        params: SignatureVerifyParams,
        payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a>;
}
