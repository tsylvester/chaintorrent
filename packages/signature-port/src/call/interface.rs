//! Production family-call dependency, parameter, input, payload, output, return, future, and function-pointer definitions for [`super`] (`CR-03`).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::declaration::{
    DigitalSignatureProduct, SignatureIdentifier, SignatureStagePlanParams,
    SignatureVerificationProduct,
};
use crate::error::SignatureError;
use crate::port::{ISignaturePort, SignatureSignInput, SignatureVerifyInput};

/// Constructed `signature-port` member table holding dynamically dispatchable [`ISignaturePort`] collaborators keyed deterministically by [`SignatureIdentifier`] (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v3, BRANCH-CALL-DEBUG-SECRET-FREE, BRANCH-CALL-SIGN-SUCCESS@v2, BRANCH-CALL-VERIFY-SUCCESS@v2, BRANCH-CALL-OUTPUT-PROJECTIONS
/// // Contract: call_signature dispatches Sign and Verify through SignatureCallDeps over &dyn ISignaturePort, renders secret-free Debug output on SignatureCallDeps/SignatureCallInput/SignatureCallPayload, and projects SignatureCallOutput metadata.
/// // Arrange: an Ed25519 ISignaturePort member registered in SignatureCallDeps, admitted Sign and Verify SignatureCallParams, SingleUseSigningMaterial carrying marker bytes, VerifyingKeyProduct, SignatureMessageProduct, and ExecutionStageIdempotencyKey.
/// // Act: inspect Debug formatting, invoke call_signature for Sign and Verify, and inspect SignatureCallOutput::operation, emitted_form, and scheme_id.
/// // Assert: Debug text omits raw secret bytes, Sign resolves to SignatureCallOutput::DigitalSignature(Ed25519), and Verify resolves to SignatureCallOutput::VerificationReceipt(Ed25519).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::intent_and_voucher_forms::ED25519_SIGNATURE_BYTES;
/// use protocol_products::key_commitment::{ED25519_PUBLIC_KEY_BYTES, SignatureSchemeId};
/// use signature_port::acceptance::SignatureEmittedOutputForm;
/// use signature_port::call::{
///     SignatureCallDeps, SignatureCallInput, SignatureCallOutput, SignatureCallParams,
///     SignatureCallPayload, call_signature,
/// };
/// use signature_port::declaration::{
///     DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
///     DigitalSignatureView, ED25519_SIGNING_KEY_BYTES, SignatureContextPolicy,
///     SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole,
///     SignatureMessageConstructorParams, SignatureMessageFormDescriptor, SignatureMessageProduct,
///     SignatureMessageReceiptParams, SignatureMessageView, SignatureOperationKind,
///     SignatureReplayBinding, SignatureStagePlanParams, SignatureStagePlanParamsInput,
///     SignatureVerificationConstructorParams, SignatureVerificationFormDescriptor,
///     SignatureVerificationProduct, SignatureVerificationView, SigningKeyConstructorParams,
///     SigningKeyFormDescriptor, SigningKeyReceiptParams, SigningKeyView, SigningMaterialSlot,
///     SingleUseSigningMaterial, VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor,
///     VerifyingKeyProduct, VerifyingKeyReceiptParams, VerifyingKeyView,
/// };
/// use signature_port::port::{
///     ISignaturePort, SignatureSignFuture, SignatureSignInput, SignatureSignParams,
///     SignatureSignPayload, SignatureVerifyFuture, SignatureVerifyInput, SignatureVerifyParams,
///     SignatureVerifyPayload,
/// };
///
/// struct DoctestEd25519Port;
///
/// impl ISignaturePort for DoctestEd25519Port {
///     fn sign<'a>(
///         &'a self,
///         _params: SignatureSignParams,
///         payload: SignatureSignPayload,
///     ) -> SignatureSignFuture<'a> {
///         Box::pin(async move {
///             let key_view = payload
///                 .input
///                 .signing_material
///                 .decode_receipt(SigningKeyReceiptParams {
///                     accepted_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
///                 })
///                 .expect("valid Ed25519 signing key");
///             let msg_view = payload
///                 .input
///                 .message
///                 .decode_receipt(SignatureMessageReceiptParams {
///                     accepted_form: payload.input.message.form_descriptor(),
///                 })
///                 .expect("valid message transcript");
///             if let Some(su) = payload.input.signing_material.into_single_use() {
///                 let _receipt = su
///                     .commit(SingleUseCommitParams {
///                         mode: SingleUseCommitMode::OutputEmission,
///                     })
///                     .expect("single-use material commits");
///             }
///             Ok(DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
///                 form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
///                 view: DigitalSignatureView {
///                     scheme_id: key_view.scheme_id,
///                     usage_isolation: key_view.usage_isolation,
///                     layer_role: msg_view.layer_role,
///                     context_policy: msg_view.context_policy,
///                     signer_key_commitment: key_view.public_key_commitment,
///                     signature_bytes: vec![0xB4_u8; ED25519_SIGNATURE_BYTES],
///                 },
///             })
///             .expect("valid digital signature"))
///         })
///     }
///
///     fn verify<'a>(
///         &'a self,
///         _params: SignatureVerifyParams,
///         payload: SignatureVerifyPayload,
///     ) -> SignatureVerifyFuture<'a> {
///         Box::pin(async move {
///             let vk_view = payload
///                 .input
///                 .verifying_key
///                 .decode_receipt(VerifyingKeyReceiptParams {
///                     accepted_form: VerifyingKeyFormDescriptor::Ed25519,
///                 })
///                 .expect("valid verifying key");
///             let msg_view = payload
///                 .input
///                 .message
///                 .decode_receipt(SignatureMessageReceiptParams {
///                     accepted_form: payload.input.message.form_descriptor(),
///                 })
///                 .expect("valid message transcript");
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
///                 .expect("valid verification receipt"),
///             )
///         })
///     }
/// }
///
/// // Arrange
/// let mut members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> = BTreeMap::new();
/// members.insert(SignatureIdentifier::Ed25519, Arc::new(DoctestEd25519Port));
/// let deps = SignatureCallDeps { members };
/// let commitment = [0x44_u8; BYTES64_IDENTIFIER_BYTES];
/// let bounds = SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds();
/// let sign_params = SignatureCallParams {
///     identifier: SignatureIdentifier::Ed25519,
///     plan_params: SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
///         operation: SignatureOperationKind::Sign,
///         layer_role: SignatureLayerRole::HandshakeAndContent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         declared_context_bounds: bounds,
///         required_replay_mode: None,
///         disallowed_component_commitments: BTreeSet::new(),
///     })?,
/// };
/// let verify_params = SignatureCallParams {
///     identifier: SignatureIdentifier::Ed25519,
///     plan_params: SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
///         operation: SignatureOperationKind::Verify,
///         layer_role: SignatureLayerRole::HandshakeAndContent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         declared_context_bounds: bounds,
///         required_replay_mode: None,
///         disallowed_component_commitments: BTreeSet::new(),
///     })?,
/// };
/// let single_use = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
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
///             secret_bytes: b"CALL-DOCTEST-SECRET-NEVER-SHOWN!".to_vec(),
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
///         message_bytes: b"handshake-transcript".to_vec(),
///     },
/// })?;
/// let exec_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let sign_payload = SignatureCallPayload {
///     idempotency_key: exec_key,
///     input: SignatureCallInput::Sign(SignatureSignInput {
///         signing_material: SigningMaterialSlot::SingleUse(single_use),
///         message: message.clone(),
///     }),
/// };
///
/// // Act
/// let deps_debug = format!("{deps:?}");
/// let payload_debug = format!("{sign_payload:?}");
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut sign_fut = call_signature(&deps, sign_params, sign_payload);
/// let Poll::Ready(Ok(sign_out)) = sign_fut.as_mut().poll(&mut cx) else {
///     return Err("sign future did not resolve immediately".into());
/// };
/// let SignatureCallOutput::DigitalSignature(ref sig_product) = sign_out else {
///     return Err("expected DigitalSignature output".into());
/// };
/// let verify_payload = SignatureCallPayload {
///     idempotency_key: exec_key,
///     input: SignatureCallInput::Verify(SignatureVerifyInput {
///         verifying_key,
///         message,
///         signature: sig_product.clone(),
///     }),
/// };
/// let mut verify_fut = call_signature(&deps, verify_params, verify_payload);
/// let Poll::Ready(Ok(verify_out)) = verify_fut.as_mut().poll(&mut cx) else {
///     return Err("verify future did not resolve immediately".into());
/// };
///
/// // Assert
/// assert!(deps_debug.contains("Ed25519"));
/// assert!(!payload_debug.contains("CALL-DOCTEST-SECRET-NEVER-SHOWN!"));
/// assert_eq!(sign_out.operation(), SignatureOperationKind::Sign);
/// assert_eq!(
///     sign_out.emitted_form(),
///     SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::Ed25519)
/// );
/// assert_eq!(sign_out.scheme_id(), SignatureSchemeId::Ed25519);
/// assert_eq!(verify_out.operation(), SignatureOperationKind::Verify);
/// assert_eq!(
///     verify_out.emitted_form(),
///     SignatureEmittedOutputForm::VerificationReceipt(
///         SignatureVerificationFormDescriptor::Ed25519
///     )
/// );
/// assert_eq!(verify_out.scheme_id(), SignatureSchemeId::Ed25519);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct SignatureCallDeps {
    /// Constructed `&dyn ISignaturePort` member handles keyed in deterministic [`BTreeMap`] order with zero concrete, vendor, or unused handles.
    pub members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>>,
}

/// Admitted family-call stage parameters pairing the selected [`SignatureIdentifier`] with [`SignatureStagePlanParams`] (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureCallParams {
    /// Selected `signature-port` member identifier dispatched in [`SignatureCallDeps::members`].
    pub identifier: SignatureIdentifier,
    /// Admitted stage plan parameters carrying operation, layer role, context policy, context byte bounds, replay mode, and `S40` component exclusions.
    pub plan_params: SignatureStagePlanParams,
}

/// Move-only closed family-call input envelope wrapping [`SignatureSignInput`] or [`SignatureVerifyInput`] with form-descriptor-only `Debug` (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v3, BRANCH-CALL-INPUT-SIGN-PROJECTIONS-AND-RECOVERY, BRANCH-CALL-INPUT-VERIFY-PROJECTIONS
/// // Contract: SignatureCallInput::operation, input_forms, and into_unconsumed_signing_material project Sign and Verify descriptors without decoding wire bytes and recover unconsumed SingleUseSigningMaterial solely on Sign(SingleUse).
/// // Arrange: SingleUseSigningMaterial Sign input, Persistent SigningKeyProduct Sign input, and Verify input over explicit VerifyingKeyProduct.
/// // Act: inspect operation() and input_forms() on each variant, then consume each via into_unconsumed_signing_material().
/// // Assert: Sign projects SignatureOperationKind::Sign and SignatureInputForms::Sign, Verify projects SignatureOperationKind::Verify and SignatureInputForms::Verify, and into_unconsumed_signing_material returns Some only on Sign(SingleUse).
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::intent_and_voucher_forms::ED25519_SIGNATURE_BYTES;
/// use protocol_products::key_commitment::{ED25519_PUBLIC_KEY_BYTES, SignatureSchemeId};
/// use signature_port::acceptance::{
///     SignatureInputForms, SignatureSignInputForms, SignatureSigningCustodyForm,
///     SignatureVerifyInputForms,
/// };
/// use signature_port::call::SignatureCallInput;
/// use signature_port::declaration::{
///     DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
///     DigitalSignatureView, ED25519_SIGNING_KEY_BYTES, SignatureContextPolicy,
///     SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMessageConstructorParams,
///     SignatureMessageFormDescriptor, SignatureMessageProduct, SignatureMessageView,
///     SignatureOperationKind, SignatureReplayBinding, SigningKeyConstructorParams,
///     SigningKeyFormDescriptor, SigningKeyProduct, SigningKeyView, SigningMaterialSlot,
///     SingleUseSigningMaterial, VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor,
///     VerifyingKeyProduct, VerifyingKeyView,
/// };
/// use signature_port::port::{SignatureSignInput, SignatureVerifyInput};
///
/// // Arrange
/// let commitment = [0x51_u8; BYTES64_IDENTIFIER_BYTES];
/// let make_key_params = || -> Result<SigningKeyConstructorParams, Box<dyn std::error::Error>> {
///     Ok(SigningKeyConstructorParams {
///         form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
///         view: SigningKeyView {
///             scheme_id: SignatureSchemeId::Ed25519,
///             usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///             public_key_commitment: commitment,
///             composite_component_commitments: None,
///             signing_key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
///                 form_descriptor: SecretFormDescriptor::IdentitySigningKey {
///                     declared_byte_length: ED25519_SIGNING_KEY_BYTES,
///                 },
///                 secret_bytes: vec![0x6A_u8; ED25519_SIGNING_KEY_BYTES],
///             })?,
///         },
///     })
/// };
/// let message = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
///     form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
///     view: SignatureMessageView {
///         layer_role: SignatureLayerRole::HandshakeAndContent,
///         context_policy: SignatureContextPolicy::RequiredNonEmpty,
///         domain_context: b"chaintorrent.handshake.v1".to_vec(),
///         replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
///         message_bytes: b"unsigned-transcript".to_vec(),
///     },
/// })?;
/// let sign_single_use = SignatureCallInput::Sign(SignatureSignInput {
///     signing_material: SigningMaterialSlot::SingleUse(SingleUseSigningMaterial::try_new(
///         make_key_params()?,
///     )?),
///     message: message.clone(),
/// });
/// let sign_persistent = SignatureCallInput::Sign(SignatureSignInput {
///     signing_material: SigningMaterialSlot::Persistent(SigningKeyProduct::try_new(
///         make_key_params()?,
///     )?),
///     message: message.clone(),
/// });
/// let verify_input = SignatureCallInput::Verify(SignatureVerifyInput {
///     verifying_key: VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
///         form_descriptor: VerifyingKeyFormDescriptor::Ed25519,
///         view: VerifyingKeyView {
///             scheme_id: SignatureSchemeId::Ed25519,
///             usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///             key_commitment: commitment,
///             composite_component_commitments: None,
///             public_key_bytes: vec![0x7C_u8; ED25519_PUBLIC_KEY_BYTES],
///         },
///     })?,
///     message,
///     signature: DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
///         form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
///         view: DigitalSignatureView {
///             scheme_id: SignatureSchemeId::Ed25519,
///             usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
///             layer_role: SignatureLayerRole::HandshakeAndContent,
///             context_policy: SignatureContextPolicy::RequiredNonEmpty,
///             signer_key_commitment: commitment,
///             signature_bytes: vec![0x8D_u8; ED25519_SIGNATURE_BYTES],
///         },
///     })?,
/// });
///
/// // Act
/// let su_op = sign_single_use.operation();
/// let su_forms = sign_single_use.input_forms();
/// let su_recovered = sign_single_use.into_unconsumed_signing_material();
/// let persistent_forms = sign_persistent.input_forms();
/// let persistent_recovered = sign_persistent.into_unconsumed_signing_material();
/// let ver_op = verify_input.operation();
/// let ver_forms = verify_input.input_forms();
/// let ver_recovered = verify_input.into_unconsumed_signing_material();
///
/// // Assert
/// assert_eq!(su_op, SignatureOperationKind::Sign);
/// assert_eq!(
///     su_forms,
///     SignatureInputForms::Sign(SignatureSignInputForms {
///         signing_key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
///         signing_custody_form: SignatureSigningCustodyForm::for_single_use_key(
///             SigningKeyFormDescriptor::Ed25519IdentitySeed
///         ),
///         message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
///     })
/// );
/// assert!(su_recovered.is_some());
/// assert_eq!(
///     persistent_forms,
///     SignatureInputForms::Sign(SignatureSignInputForms {
///         signing_key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
///         signing_custody_form: SignatureSigningCustodyForm::for_persistent_key(
///             SigningKeyFormDescriptor::Ed25519IdentitySeed
///         ),
///         message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
///     })
/// );
/// assert!(persistent_recovered.is_none());
/// assert_eq!(ver_op, SignatureOperationKind::Verify);
/// assert_eq!(
///     ver_forms,
///     SignatureInputForms::Verify(SignatureVerifyInputForms {
///         verifying_key_form: VerifyingKeyFormDescriptor::Ed25519,
///         message_form: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
///         signature_form: DigitalSignatureFormDescriptor::Ed25519,
///     })
/// );
/// assert!(ver_recovered.is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum SignatureCallInput {
    /// Digital signature generation input carrying persistent or move-only single-use signing material and an unsigned message transcript.
    Sign(SignatureSignInput),
    /// Digital signature verification input carrying an explicit public verifying key, unsigned message transcript, and candidate digital signature.
    Verify(SignatureVerifyInput),
}

/// Move-only family-call payload pairing narrowed [`ExecutionStageIdempotencyKey`] execution correlation with fresh [`SignatureCallInput`] (`CR-03`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SignatureCallPayload {
    /// Narrowed non-`SagaRun` stage or inner-call execution idempotency key widening infallibly into [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`].
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Fresh signing or verification call input with zero durable idempotency-store key-only resume arm.
    pub input: SignatureCallInput,
}

/// Closed family-call boundary output wrapping [`DigitalSignatureProduct`] on `Sign` or signature-byte-free [`SignatureVerificationProduct`] on `Verify` (`CR-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SignatureCallOutput {
    /// Emitted digital-signature boundary product returned by `SignatureOperationKind::Sign`.
    DigitalSignature(DigitalSignatureProduct),
    /// Emitted signature-byte-free verification-receipt boundary product returned by `SignatureOperationKind::Verify`.
    VerificationReceipt(SignatureVerificationProduct),
}

/// Direct two-arm family-call outcome returning [`SignatureCallOutput`] or [`SignatureError`] with zero per-function return wrappers (`CR-03`).
pub type SignatureCallReturn = Result<SignatureCallOutput, SignatureError>;

/// Sendable heap-allocated future returned by [`super::call_signature`] (`CR-03`).
pub type SignatureCallFuture<'a> = Pin<Box<dyn Future<Output = SignatureCallReturn> + Send + 'a>>;

/// Function-pointer signature for [`super::call_signature`] (`CR-03`).
pub type CallSignatureFn = for<'a> fn(
    &'a SignatureCallDeps,
    SignatureCallParams,
    SignatureCallPayload,
) -> SignatureCallFuture<'a>;
