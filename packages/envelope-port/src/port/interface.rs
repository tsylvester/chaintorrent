//! Cohesive dynamically dispatchable [`IEnvelopePort`] trait, direct two-arm return aliases, and named heap-allocated `Send` call-future aliases, re-exporting channel-partitioned boundary operation types for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::error::EnvelopeError;

pub use super::interface_keygen_and_pop::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysInvocation, EnvelopeGenerateKeysOutput,
    EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload, EnvelopeGenerateKeysPlanParams,
    EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation, EnvelopeVerifyPopOutput,
    EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload, EnvelopeVerifyPopPlanParams,
    PairwiseGenerateKeysInput, PairwiseGenerateKeysOutput, PairwiseVerifyPopInput,
    PairwiseVerifyPopOutput, RecipientGenerateKeysInput, RecipientGenerateKeysOutput,
    RecipientVerifyPopInput, RecipientVerifyPopOutput,
};
pub use super::interface_wrap_and_unwrap::{
    EnvelopeUnwrapInput, EnvelopeUnwrapInvocation, EnvelopeUnwrapOutput, EnvelopeUnwrapParams,
    EnvelopeUnwrapPayload, EnvelopeUnwrapPlanParams, EnvelopeWrapInput, EnvelopeWrapInvocation,
    EnvelopeWrapOutput, EnvelopeWrapParams, EnvelopeWrapPayload, EnvelopeWrapPlanParams,
    PairwiseUnwrapInput, PairwiseUnwrapOutput, PairwiseWrapInput, PairwiseWrapOutput,
    RecipientUnwrapInput, RecipientUnwrapOutput, RecipientWrapInput, RecipientWrapOutput,
};

/// Direct two-arm return alias for [`IEnvelopePort::generate_keys`] (`CR-04`, `LC-08`, `IW-05`).
pub type EnvelopeGenerateKeysReturn = Result<EnvelopeGenerateKeysOutput, EnvelopeError>;

/// Direct two-arm return alias for [`IEnvelopePort::verify_pop`] (`LC-08`, `IW-05`).
pub type EnvelopeVerifyPopReturn = Result<EnvelopeVerifyPopOutput, EnvelopeError>;

/// Direct two-arm return alias for [`IEnvelopePort::wrap`] (`CR-04`, `IW-05`).
pub type EnvelopeWrapReturn = Result<EnvelopeWrapOutput, EnvelopeError>;

/// Direct two-arm return alias for [`IEnvelopePort::unwrap`] (`CR-04`, `IW-05`).
pub type EnvelopeUnwrapReturn = Result<EnvelopeUnwrapOutput, EnvelopeError>;

/// Named heap-allocated `Send` call-future alias returned by [`IEnvelopePort::generate_keys`].
pub type EnvelopeGenerateKeysCallFuture<'a> =
    Pin<Box<dyn Future<Output = EnvelopeGenerateKeysReturn> + Send + 'a>>;

/// Named heap-allocated `Send` call-future alias returned by [`IEnvelopePort::verify_pop`].
pub type EnvelopeVerifyPopCallFuture<'a> =
    Pin<Box<dyn Future<Output = EnvelopeVerifyPopReturn> + Send + 'a>>;

/// Named heap-allocated `Send` call-future alias returned by [`IEnvelopePort::wrap`].
pub type EnvelopeWrapCallFuture<'a> = Pin<Box<dyn Future<Output = EnvelopeWrapReturn> + Send + 'a>>;

/// Named heap-allocated `Send` call-future alias returned by [`IEnvelopePort::unwrap`].
pub type EnvelopeUnwrapCallFuture<'a> =
    Pin<Box<dyn Future<Output = EnvelopeUnwrapReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable family port trait for recipient, dual, and `Q17g` pairwise envelope operations (`CR-04`, `LC-08`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, LC-08, IW-05
/// // Contract: IEnvelopePort dispatches dynamically through &dyn IEnvelopePort, Box<dyn IEnvelopePort>, and Arc<dyn IEnvelopePort> (Send + Sync), returning typed verified-binding witnesses on verify_pop, preserving unconsumed move-only WrapCoinsProduct with secret-free Debug on pre-effect wrap refusal, and recording SingleUseCommitReceipt on admitted wrap.
/// // Arrange: a Send + Sync IEnvelopePort implementer, InitialMlDsa87Anchor root and reader commitments, a canonical Q17g ML-KEM-1024 public key and device-binding PoP, a HolderSeed payload (disallowed on envelope channels) paired with move-only WrapCoinsProduct carrying ASCII secret marker "PAIRWISE_COIN_M_SECRET_32_BYTES!", and an admitted RecipientEnvelopeSecret bundle with move-only WrapCoinsProduct.
/// // Act: poll verify_pop through &dyn IEnvelopePort, poll wrap with disallowed HolderSeed through Box<dyn IEnvelopePort>, and poll wrap with the admitted RecipientEnvelopeSecret bundle through Arc<dyn IEnvelopePort>.
/// // Assert: verify_pop returns Ok(EnvelopeVerifyPopOutput::PairwiseDevicePairing) with PairwiseDeviceBinding, the HolderSeed wrap equals the expected ValueRefusal EnvelopeError omitting the secret marker from Debug and yielding unconsumed WrapCoinsProduct that commits cleanly under OutputEmission (Unscoped), and the admitted wrap emits MlKem1024PairwiseSecretSync and commits WrapCoinsProduct under OutputEmission (Unscoped).
/// use std::future::ready;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseScope,
/// };
/// use envelope_port::declaration::{
///     EnvelopeInputSlot, EnvelopeOperation, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
///     PairwiseHpkeKemId, PairwiseVerifyPopPlanParams, PairwiseWrapPlanParams,
///     VerifiedPopFormDescriptor,
/// };
/// use envelope_port::error::{
///     EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause, EnvelopeErrorConstructorParams,
///     EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail, EnvelopeSlotFormDescriptor,
///     EnvelopeUnconsumedSingleUseInputs,
/// };
/// use envelope_port::port::{
///     EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
///     EnvelopeUnwrapCallFuture, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
///     EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation,
///     EnvelopeVerifyPopOutput, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
///     EnvelopeVerifyPopPlanParams, EnvelopeWrapCallFuture, EnvelopeWrapInput,
///     EnvelopeWrapInvocation, EnvelopeWrapOutput, EnvelopeWrapParams, EnvelopeWrapPayload,
///     EnvelopeWrapPlanParams, IEnvelopePort, PairwiseVerifyPopInput, PairwiseVerifyPopOutput,
///     PairwiseWrapInput, PairwiseWrapOutput,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::envelope_and_pop_forms::{
///     AES_256_GCM_NONCE_BYTES, EnvelopeProduct, EnvelopeProductConstructorParams,
///     EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
///     EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView, EnvelopeView,
///     FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
///     FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
///     MlKem1024PairwiseEnvelopeView, MlKem1024PairwisePublicKeyView,
///     MlKem1024PairwiseWrapCoinsView, PairwiseDeviceBindingPopView, PopStatementFormDescriptor,
///     PopStatementProduct, PopStatementProductConstructorParams, PopStatementView,
///     WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParams,
///     WrapCoinsView,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
///     PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
///     SignatureSchemeId,
/// };
///
/// struct DocPairwisePort {
///     canned_envelope: EnvelopeProduct,
/// }
///
/// impl DocPairwisePort {
///     fn unsupported_err(operation: EnvelopeOperation) -> EnvelopeError {
///         match EnvelopeError::try_new(EnvelopeErrorConstructorParams {
///             disposition: EnvelopeDisposition::ValueRefusal,
///             cause: EnvelopeErrorCause::RefusalDetail(
///                 EnvelopeRefusalDetail::ReceiptFormRefusal {
///                     reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
///                         operation,
///                     },
///                 },
///             ),
///             unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
///         }) {
///             Ok(err) => err,
///             Err(construction_err) => {
///                 panic!("valid static refusal parameters: {construction_err}")
///             }
///         }
///     }
/// }
///
/// impl IEnvelopePort for DocPairwisePort {
///     fn generate_keys<'a>(
///         &'a self,
///         _params: EnvelopeGenerateKeysParams,
///         _payload: EnvelopeGenerateKeysPayload,
///     ) -> EnvelopeGenerateKeysCallFuture<'a> {
///         Box::pin(ready(Err(Self::unsupported_err(EnvelopeOperation::GenerateKeys))))
///     }
///
///     fn verify_pop<'a>(
///         &'a self,
///         params: EnvelopeVerifyPopParams,
///         payload: EnvelopeVerifyPopPayload,
///     ) -> EnvelopeVerifyPopCallFuture<'a> {
///         let result = match (params.plan_params, payload.invocation) {
///             (
///                 EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(plan),
///                 EnvelopeVerifyPopInvocation::Fresh(
///                     EnvelopeVerifyPopInput::PairwiseDevicePairing(input),
///                 ),
///             ) => Ok(EnvelopeVerifyPopOutput::PairwiseDevicePairing(
///                 PairwiseVerifyPopOutput {
///                     verified_pop_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
///                         hpke_kem_id: plan.hpke_kem_id,
///                         reader_anchor_form: input.reader_pq_anchor.form_descriptor(),
///                     },
///                     recipient_public_key: input.recipient_public_key,
///                     reader_pq_anchor: input.reader_pq_anchor,
///                 },
///             )),
///             (
///                 EnvelopeVerifyPopPlanParams::RecipientDelivery(_)
///                 | EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(_),
///                 EnvelopeVerifyPopInvocation::Fresh(_)
///                 | EnvelopeVerifyPopInvocation::ResumeByKey,
///             ) => Err(Self::unsupported_err(EnvelopeOperation::VerifyPop)),
///         };
///         Box::pin(ready(result))
///     }
///
///     fn wrap<'a>(
///         &'a self,
///         params: EnvelopeWrapParams,
///         payload: EnvelopeWrapPayload,
///     ) -> EnvelopeWrapCallFuture<'a> {
///         let wrapped_envelope = self.canned_envelope.clone();
///         let result = match payload.invocation {
///             EnvelopeWrapInvocation::Fresh(boxed_input) => {
///                 match (params.plan_params, *boxed_input) {
///                     (
///                         EnvelopeWrapPlanParams::PairwiseDevicePairing(plan),
///                         EnvelopeWrapInput::PairwiseDevicePairing(input),
///                     ) => {
///                         let secret_form = input.pairwise_secrets_payload.form_descriptor();
///                         if secret_form.material_kind()
///                             != SecretMaterialKind::RecipientEnvelopeSecret
///                         {
///                             Err(EnvelopeError::try_new(EnvelopeErrorConstructorParams {
///                                 disposition: EnvelopeDisposition::ValueRefusal,
///                                 cause: EnvelopeErrorCause::RefusalDetail(
///                                     EnvelopeRefusalDetail::ReceiptFormRefusal {
///                                         reason: EnvelopeReceiptRefusalReason::SlotFormMismatch {
///                                             expected_slot:
///                                                 EnvelopeInputSlot::PairwiseSecretsPayload,
///                                             received_form: EnvelopeSlotFormDescriptor::Secret(
///                                                 secret_form,
///                                             ),
///                                             violated_relation: None,
///                                         },
///                                     },
///                                 ),
///                                 unconsumed_single_use_inputs:
///                                     EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
///                                         input.wrap_coins,
///                                     ),
///                             })
///                             .expect("ValueRefusal with PairwiseSecretsPayload Secret form is valid"))
///                         } else {
///                             match input.wrap_coins.commit(SingleUseCommitParams {
///                                 mode: plan.commit_mode,
///                             }) {
///                                 Ok(receipt) => Ok(EnvelopeWrapOutput::PairwiseDevicePairing(
///                                     PairwiseWrapOutput {
///                                         wrapped_envelope,
///                                         wrap_coins_commit_receipt: receipt,
///                                     },
///                                 )),
///                                 Err(commit_err) => Err(
///                                     EnvelopeError::try_new(EnvelopeErrorConstructorParams {
///                                         disposition: EnvelopeDisposition::ValueRefusal,
///                                         cause: EnvelopeErrorCause::from_member_error(commit_err),
///                                         unconsumed_single_use_inputs:
///                                             EnvelopeUnconsumedSingleUseInputs::empty(),
///                                     })
///                                     .expect("ValueRefusal with opaque commit error is valid"),
///                                 ),
///                             }
///                         }
///                     }
///                     (
///                         EnvelopeWrapPlanParams::RecipientDelivery(_)
///                         | EnvelopeWrapPlanParams::PairwiseDevicePairing(_),
///                         EnvelopeWrapInput::RecipientDelivery(_)
///                         | EnvelopeWrapInput::PairwiseDevicePairing(_),
///                     ) => Err(Self::unsupported_err(EnvelopeOperation::Wrap)),
///                 }
///             }
///             EnvelopeWrapInvocation::ResumeByKey => {
///                 Err(Self::unsupported_err(EnvelopeOperation::Wrap))
///             }
///         };
///         Box::pin(ready(result))
///     }
///
///     fn unwrap<'a>(
///         &'a self,
///         _params: EnvelopeUnwrapParams,
///         _payload: EnvelopeUnwrapPayload,
///     ) -> EnvelopeUnwrapCallFuture<'a> {
///         Box::pin(ready(Err(Self::unsupported_err(EnvelopeOperation::Unwrap))))
///     }
/// }
///
/// // Arrange
/// let root_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0xBD_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let reader_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0xAC_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let pairwise_pk = EnvelopePublicKeyProduct::try_new(
///     EnvelopePublicKeyProductConstructorParams {
///         form_descriptor: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///         view: EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
///             MlKem1024PairwisePublicKeyView {
///                 reader_pq_key_commitment: reader_anchor.clone(),
///                 encapsulation_key_ek: vec![
///                     0x01_u8;
///                     FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES
///                 ],
///             },
///         ),
///     },
/// )?;
/// let pairwise_pop = PopStatementProduct::try_new(PopStatementProductConstructorParams {
///     form_descriptor: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
///     view: PopStatementView::MlKem1024PairwiseDeviceBinding(PairwiseDeviceBindingPopView {
///         reader_pq_key_commitment: reader_anchor.clone(),
///         ephemeral_public_key_digest: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
///         session_commitment_digest: [0x32_u8; BYTES64_IDENTIFIER_BYTES],
///         reader_mldsa87_signature: vec![0x43_u8; ML_DSA_87_SIGNATURE_BYTES],
///     }),
/// })?;
/// let canned_envelope = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
///     form_descriptor: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: EnvelopeView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseEnvelopeView {
///         root_pq_key_commitment: root_anchor.clone(),
///         reader_pq_key_commitment: reader_anchor.clone(),
///         transcript_digest: [0x54_u8; BYTES64_IDENTIFIER_BYTES],
///         mlkem_ciphertext_ct: vec![0x65_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
///         aes_gcm_nonce: [0x76_u8; AES_256_GCM_NONCE_BYTES],
///         wrapped_envelope_secrets_ciphertext: vec![
///             0x87_u8;
///             MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
///         ],
///     }),
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let wrap_coins = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///     form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///         transcript_digest: [0x98_u8; BYTES64_IDENTIFIER_BYTES],
///         hedged_mlkem_coin_m: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///                 declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///             },
///             secret_bytes: b"PAIRWISE_COIN_M_SECRET_32_BYTES!".to_vec(),
///         })?,
///     }),
/// })?;
/// let admitted_wrap_coins = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///     form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///         transcript_digest: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
///         hedged_mlkem_coin_m: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///                 declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///             },
///             secret_bytes: vec![0xCC_u8; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES],
///         })?,
///     }),
/// })?;
/// let expected_unconsumed_coins = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///     form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///         transcript_digest: [0x98_u8; BYTES64_IDENTIFIER_BYTES],
///         hedged_mlkem_coin_m: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///                 declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///             },
///             secret_bytes: b"PAIRWISE_COIN_M_SECRET_32_BYTES!".to_vec(),
///         })?,
///     }),
/// })?;
/// let disallowed_holder_seed_form = SecretFormDescriptor::HolderSeed {
///     declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
/// };
/// let disallowed_holder_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: disallowed_holder_seed_form,
///     secret_bytes: vec![0xAA_u8; MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES],
/// })?;
/// let expected_refusal_err = EnvelopeError::try_new(EnvelopeErrorConstructorParams {
///     disposition: EnvelopeDisposition::ValueRefusal,
///     cause: EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReceiptFormRefusal {
///         reason: EnvelopeReceiptRefusalReason::SlotFormMismatch {
///             expected_slot: EnvelopeInputSlot::PairwiseSecretsPayload,
///             received_form: EnvelopeSlotFormDescriptor::Secret(disallowed_holder_seed_form),
///             violated_relation: None,
///         },
///     }),
///     unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
///         expected_unconsumed_coins,
///     ),
/// })?;
/// let admitted_envelope_secrets = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
///         declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
///     },
///     secret_bytes: vec![0xBB_u8; MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES],
/// })?;
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let concrete = DocPairwisePort { canned_envelope: canned_envelope.clone() };
/// let dyn_ref: &dyn IEnvelopePort = &concrete;
/// let mut verify_fut = dyn_ref.verify_pop(
///     EnvelopeVerifyPopParams {
///         plan_params: EnvelopeVerifyPopPlanParams::PairwiseDevicePairing(
///             PairwiseVerifyPopPlanParams {
///                 hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///             },
///         ),
///     },
///     EnvelopeVerifyPopPayload {
///         idempotency_key,
///         invocation: EnvelopeVerifyPopInvocation::Fresh(
///             EnvelopeVerifyPopInput::PairwiseDevicePairing(PairwiseVerifyPopInput {
///                 recipient_public_key: pairwise_pk.clone(),
///                 pop_statement: pairwise_pop,
///                 reader_pq_anchor: reader_anchor.clone(),
///             }),
///         ),
///     },
/// );
/// let Poll::Ready(verify_res) = verify_fut.as_mut().poll(&mut cx) else {
///     return Err("expected ready verify_pop future".into());
/// };
///
/// let boxed_port: Box<dyn IEnvelopePort> = Box::new(DocPairwisePort {
///     canned_envelope: canned_envelope.clone(),
/// });
/// let refused_payload = EnvelopeWrapPayload {
///     idempotency_key,
///     invocation: EnvelopeWrapInvocation::Fresh(Box::new(
///         EnvelopeWrapInput::PairwiseDevicePairing(PairwiseWrapInput {
///             recipient_public_key: pairwise_pk.clone(),
///             root_pq_anchor: root_anchor.clone(),
///             reader_pq_anchor: reader_anchor.clone(),
///             pairwise_secrets_payload: disallowed_holder_seed,
///             wrap_coins,
///         }),
///     )),
/// };
/// let payload_debug = format!("{refused_payload:?}");
/// let mut refused_fut = boxed_port.wrap(
///     EnvelopeWrapParams {
///         plan_params: EnvelopeWrapPlanParams::PairwiseDevicePairing(PairwiseWrapPlanParams {
///             hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///             commit_mode: SingleUseCommitMode::OutputEmission,
///         }),
///     },
///     refused_payload,
/// );
/// let Poll::Ready(Err(refusal_err)) = refused_fut.as_mut().poll(&mut cx) else {
///     return Err("expected pre-effect HolderSeed refusal".into());
/// };
/// let error_debug = format!("{refusal_err:?}");
///
/// let arc_port: Arc<dyn IEnvelopePort> = Arc::new(DocPairwisePort { canned_envelope });
/// let mut admitted_fut = arc_port.wrap(
///     EnvelopeWrapParams {
///         plan_params: EnvelopeWrapPlanParams::PairwiseDevicePairing(PairwiseWrapPlanParams {
///             hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///             commit_mode: SingleUseCommitMode::OutputEmission,
///         }),
///     },
///     EnvelopeWrapPayload {
///         idempotency_key,
///         invocation: EnvelopeWrapInvocation::Fresh(Box::new(
///             EnvelopeWrapInput::PairwiseDevicePairing(PairwiseWrapInput {
///                 recipient_public_key: pairwise_pk,
///                 root_pq_anchor: root_anchor,
///                 reader_pq_anchor: reader_anchor.clone(),
///                 pairwise_secrets_payload: admitted_envelope_secrets,
///                 wrap_coins: admitted_wrap_coins,
///             }),
///         )),
///     },
/// );
/// let Poll::Ready(Ok(EnvelopeWrapOutput::PairwiseDevicePairing(wrap_out))) =
///     admitted_fut.as_mut().poll(&mut cx)
/// else {
///     return Err("expected admitted pairwise wrap output".into());
/// };
///
/// // Assert
/// let expected_verified_pk = EnvelopePublicKeyProduct::try_new(
///     EnvelopePublicKeyProductConstructorParams {
///         form_descriptor: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///         view: EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
///             MlKem1024PairwisePublicKeyView {
///                 reader_pq_key_commitment: reader_anchor.clone(),
///                 encapsulation_key_ek: vec![
///                     0x01_u8;
///                     FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES
///                 ],
///             },
///         ),
///     },
/// )?;
/// assert!(!payload_debug.contains("PAIRWISE_COIN_M_SECRET_32_BYTES!"));
/// assert!(!error_debug.contains("PAIRWISE_COIN_M_SECRET_32_BYTES!"));
/// assert_eq!(refusal_err, expected_refusal_err);
/// let recovered_coins = refusal_err
///     .into_unconsumed_wrap_coins()
///     .ok_or("expected unconsumed WrapCoinsProduct")?;
/// let recovered_receipt = recovered_coins.commit(SingleUseCommitParams {
///     mode: SingleUseCommitMode::OutputEmission,
/// })?;
/// assert_eq!(recovered_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// assert_eq!(recovered_receipt.form_descriptor.scope(), SingleUseScope::Unscoped);
/// assert_eq!(
///     verify_res?,
///     EnvelopeVerifyPopOutput::PairwiseDevicePairing(PairwiseVerifyPopOutput {
///         verified_pop_form: VerifiedPopFormDescriptor::PairwiseDeviceBinding {
///             hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///             reader_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         },
///         recipient_public_key: expected_verified_pk,
///         reader_pq_anchor: reader_anchor,
///     })
/// );
/// assert_eq!(
///     wrap_out.wrapped_envelope.form_descriptor(),
///     EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
/// );
/// assert_eq!(wrap_out.wrap_coins_commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// assert_eq!(wrap_out.wrap_coins_commit_receipt.form_descriptor.scope(), SingleUseScope::Unscoped);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IEnvelopePort: Send + Sync {
    /// Generates a recipient delivery key pair with algebraic registration PoP or a `Q17g` pairwise ephemeral key pair.
    fn generate_keys<'a>(
        &'a self,
        params: EnvelopeGenerateKeysParams,
        payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a>;

    /// Verifies a recipient registration proof-of-possession statement or `Q17g` pairwise `ML-DSA-87` device-binding statement.
    fn verify_pop<'a>(
        &'a self,
        params: EnvelopeVerifyPopParams,
        payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a>;

    /// Wraps a bearer credential for a recipient or syncs `CustodyProtected` recipient envelope secrets across a `Q17g` pairwise channel.
    fn wrap<'a>(
        &'a self,
        params: EnvelopeWrapParams,
        payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a>;

    /// Unwraps a bearer credential for a recipient or unwraps synced `CustodyProtected` recipient envelope secrets on a `Q17g` reader device.
    fn unwrap<'a>(
        &'a self,
        params: EnvelopeUnwrapParams,
        payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a>;
}
