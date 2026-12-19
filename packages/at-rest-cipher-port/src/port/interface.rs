//! Boundary request and response structs, closed operation sum types, stage invocation envelope, direct return and sendable future aliases, and cohesive `dyn`-compatible [`IAtRestCipherPort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;

use crate::declaration::{
    AtRestAssociatedDataContext, AtRestCipherPlanParams, AtRestCiphertextProduct,
    AtRestCustodySubject, AtRestErasureReason, AtRestErasureReceiptProduct, AtRestInputSlotForms,
};
use crate::error::AtRestCipherError;

/// Move-only `Seal` operation request pairing a custody-protected or policy-probed [`AtRestCustodySubject`] with its authenticating [`AtRestAssociatedDataContext`] and optional `Q17g` pairwise session key (`CR-07@v2`, `IW-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, IW-05@v2, BRANCH-PORT-INTO-RECOVERABLE-INPUT, BRANCH-PORT-DEBUG-AND-TEST-CONSTANT-TIME-EQ
/// // Contract: AtRestSealInput binds a Q17g PairwiseReaderSync RecipientEnvelopeSecret subject and 32-byte DerivedKeyMaterial pairwise_session_key, renders form descriptors alone in Debug with zero raw secret bytes, and converts infallibly into AtRestRecoverableInput::SubjectWithPairwise.
/// // Arrange: a PairwiseMlKem1024ReaderEvm AtRestAssociatedDataContext, a RecipientEnvelopeSecret custody subject carrying sentinel secret bytes, and a 32-byte DerivedKeyMaterial pairwise_session_key.
/// // Act: stage the AtRestSealInput's custody plaintext against its context form, format the input via Debug, and convert via into_recoverable_input.
/// // Assert: stage_custody_plaintext admits the RecipientEnvelopeSecret under PairwiseMlKem1024ReaderEvm, the Debug string reports form descriptors while omitting raw secret byte values, and into_recoverable_input preserves both wrappers.
/// use at_rest_cipher_port::declaration::{
///     AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherDeclarationError,
///     AtRestContextConstructorParams, AtRestContextFormDescriptor, AtRestContextView,
///     AtRestCustodySubject, AtRestPlaintextFormDescriptor, DeviceCustodyRole,
///     PairwiseReaderSyncContextView, StageCustodyPlaintextParams,
/// };
/// use at_rest_cipher_port::port::AtRestSealInput;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
///     build_principal_id,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
///     HandshakeKeyCommitmentViewOverrides, InitialPqKeyCommitmentViewOverrides,
///     PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
///     PqKeyCommitmentView, SignatureSchemeId, build_handshake_key_commitment,
///     build_handshake_key_commitment_view, build_initial_pq_key_commitment_view,
///     build_pq_key_commitment,
/// };
///
/// // Arrange
/// let context_form = AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm;
/// let context = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
///     form_descriptor: context_form,
///     view: AtRestContextView::PairwiseReaderSync(PairwiseReaderSyncContextView {
///         pairwise_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
///         holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
///             form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
///             view: None,
///         }),
///         target_role: DeviceCustodyRole::Reader,
///         root_pq_commitment: build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
///             form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
///             view: Some(PqKeyCommitmentView::InitialAnchor(
///                 build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
///                     scheme_id: Some(SignatureSchemeId::MlDsa87),
///                     commitment: Some([0x29_u8; BYTES64_IDENTIFIER_BYTES]),
///                 }),
///             )),
///         }),
///         reader_device_commitment: build_handshake_key_commitment(
///             HandshakeKeyCommitmentConstructorParamsOverrides {
///                 form_descriptor: Some(
///                     HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///                 ),
///                 view: Some(build_handshake_key_commitment_view(
///                     HandshakeKeyCommitmentViewOverrides {
///                         scheme_id: Some(SignatureSchemeId::MlDsa87),
///                         commitment: Some([0x3B_u8; BYTES64_IDENTIFIER_BYTES]),
///                     },
///                 )),
///             },
///         ),
///         pairing_transcript_digest: [0x74_u8; BYTES64_IDENTIFIER_BYTES],
///         admission_transaction_digest: [0x85_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let secret_form = SecretFormDescriptor::RecipientEnvelopeSecret {
///     declared_byte_length: AT_REST_AES_256_KEY_BYTES,
/// };
/// let envelope_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: vec![0xDE_u8; AT_REST_AES_256_KEY_BYTES],
/// })
/// .expect("32-byte recipient envelope secret satisfies bounds");
/// let session_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
///         declared_byte_length: AT_REST_AES_256_KEY_BYTES,
///     },
///     secret_bytes: vec![0xEF_u8; AT_REST_AES_256_KEY_BYTES],
/// })
/// .expect("32-byte pairwise session key satisfies bounds");
/// let seal_input = AtRestSealInput {
///     subject: AtRestCustodySubject::SecretBuffer(envelope_secret),
///     context,
///     pairwise_session_key: Some(session_key),
/// };
///
/// // Act
/// let staged = seal_input
///     .subject
///     .stage_custody_plaintext(StageCustodyPlaintextParams {
///         expected_plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer { secret_form },
///         context_form,
///     })?;
/// let rendered = format!("{seal_input:?}");
/// let recoverable = seal_input.into_recoverable_input();
///
/// // Assert
/// assert_eq!(staged.form_descriptor(), secret_form);
/// assert!(rendered.contains("RecipientEnvelopeSecret"));
/// assert!(rendered.contains("PairwiseMlKem1024ReaderEvm"));
/// assert!(rendered.contains("DerivedKeyMaterial"));
/// assert!(!rendered.contains("222"));
/// assert!(!rendered.contains("239"));
/// assert!(recoverable.subject().is_some());
/// assert!(recoverable.pairwise_session_key().is_some());
/// Ok::<(), AtRestCipherDeclarationError>(())
/// ```
pub struct AtRestSealInput {
    /// Staged custody-protected or policy-refused plaintext subject consumed only after authenticated encryption succeeds.
    pub subject: AtRestCustodySubject,
    /// Authenticated associated-data context binding holder principal, device role, key commitments, or saga lease tokens.
    pub context: AtRestAssociatedDataContext,
    /// Optional `32`-byte `Q17g` pairwise session key (`None` under `HolderManagedSlot`, `Some` solely under `PairwiseSessionDerived`).
    pub pairwise_session_key: Option<SecretWrapper>,
}

/// Cloneable `Open` operation request pairing an authenticated [`AtRestCiphertextProduct`] with its [`AtRestAssociatedDataContext`] and optional `Q17g` pairwise session key (`CR-07`, `IW-05`).
#[derive(Clone)]
pub struct AtRestOpenInput {
    /// Authenticated secret-custody ciphertext product to verify and decrypt.
    pub ciphertext: AtRestCiphertextProduct,
    /// Authenticating associated-data context whose domain-tagged transcript must match the sealed AEAD tag.
    pub context: AtRestAssociatedDataContext,
    /// Optional `32`-byte `Q17g` pairwise session key (`Clone` allocating an independent zeroize-on-drop buffer).
    pub pairwise_session_key: Option<SecretWrapper>,
}

/// Secret-free `Erase` operation request binding the target [`AtRestCiphertextProduct`], authenticating [`AtRestAssociatedDataContext`], and closed lifecycle [`AtRestErasureReason`] (`CR-07`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestEraseInput {
    /// Target ciphertext custody record whose key slot or encrypted entry is being retired.
    pub ciphertext: AtRestCiphertextProduct,
    /// Authenticating associated-data context governing purpose admission for `erasure_reason`.
    pub context: AtRestAssociatedDataContext,
    /// Closed lifecycle transition (`Claimed`, `LeaseExpired`, `DeviceRevoked`, `UpgradeRetired`, or `CompensationPurged`).
    pub erasure_reason: AtRestErasureReason,
}

/// Move-only closed operation-aligned request sum type across `Seal`, `Open`, and `Erase` (`CR-07`, `IW-05`).
pub enum AtRestCipherInput {
    /// Authenticated encryption request carrying an unconsumed custody subject.
    Seal(AtRestSealInput),
    /// Authenticated decryption and reconstruction request.
    Open(AtRestOpenInput),
    /// Deterministic key-slot or custody-entry erasure request.
    Erase(AtRestEraseInput),
}

/// Move-only closed stage invocation envelope distinguishing fresh input submission from key-only in-flight resumption (`CR-07`).
pub enum AtRestCipherInvocationEnvelope {
    /// Fresh invocation moving single-use custody inputs directly into [`IAtRestCipherPort::invoke`] without repackaging.
    Fresh(AtRestCipherInput),
    /// Key-only resumption reconciling an in-flight stage execution without re-supplying moved single-use inputs.
    ResumeByKey,
}

/// Admitted stage plan parameters and expected input slot descriptors verified ahead of payload decoding (`CR-07`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtRestCipherPortParams {
    /// Admitted stage plan parameters (`operation`, `purpose`, `suite`, `key_binding_mode`, `device_role`).
    pub plan_params: AtRestCipherPlanParams,
    /// Expected input slot form descriptors checked against received descriptors and `AtRestCipherDeclaration` before decode.
    pub expected_input_slots: AtRestInputSlotForms,
}

/// Move-only invocation payload shared by [`IAtRestCipherPort::invoke`] and the `at-rest-cipher-port` family call (`CR-07@v2`).
pub struct AtRestCipherPayload {
    /// Per-run stage or inner-call idempotency key governing replay and lease fencing.
    pub idempotency_key: StageIdempotencyKey,
    /// Caller-supplied `clock-port`-issued call start Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub call_started_at_unix_millis: u64,
    /// Stage invocation envelope carrying either a fresh request or key-only resumption.
    pub envelope: AtRestCipherInvocationEnvelope,
}

/// Secret-free `Seal` operation output pairing the emitted [`AtRestCiphertextProduct`] with an optional [`SingleUseCommitReceipt`] and completion timestamp (`CR-07@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestSealOutput {
    /// Authenticated ciphertext product whose closed form descriptor inherits `suite`, `context_form`, and `plaintext_form`.
    pub ciphertext: AtRestCiphertextProduct,
    /// Single-use commit receipt (`None` for multi-use subjects scrubbed on drop, `Some` under `DurableStoreCustody` once committed after encryption).
    pub single_use_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Adapter-supplied `clock-port`-issued completion Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub completed_at_unix_millis: u64,
}

/// Move-only `Open` operation output pairing the authenticated, reconstructed [`AtRestCustodySubject`] with its completion timestamp (`CR-07@v2`).
pub struct AtRestOpenOutput {
    /// Reconstructed custody subject placed directly into its owning upstream custody wrapper after temporary plaintext zeroization.
    pub subject: AtRestCustodySubject,
    /// Adapter-supplied `clock-port`-issued completion Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub completed_at_unix_millis: u64,
}

/// Secret-free `Erase` operation output pairing the authenticated [`AtRestErasureReceiptProduct`] with its completion timestamp (`CR-07@v2`, `IW-05@v2`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestEraseOutput {
    /// Validated erasure receipt confirming `key_material_zeroized == true` and purpose-admitted erasure reason.
    pub erasure_receipt: AtRestErasureReceiptProduct,
    /// Adapter-supplied `clock-port`-issued completion Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub completed_at_unix_millis: u64,
}

/// Move-only closed output sum type aligned variant-for-variant with `AtRestComputedOutputForms` in [`crate::declaration`] (`CR-07`, `IW-05`).
pub enum AtRestCipherOutput {
    /// Authenticated ciphertext and optional single-use commit receipt emitted by `Seal`.
    SealedCiphertext(AtRestSealOutput),
    /// Authenticated, reconstructed custody subject emitted by `Open`.
    OpenedPlaintext(AtRestOpenOutput),
    /// Deterministic material-erasure receipt emitted by `Erase`.
    ErasureConfirmed(AtRestEraseOutput),
}

/// Direct two-arm call outcome returned inside [`AtRestCipherCallFuture`] without a per-function return wrapper.
pub type AtRestCipherCallReturn = Result<AtRestCipherOutput, AtRestCipherError>;

/// Heap-allocated sendable future returned by [`IAtRestCipherPort::invoke`] so `dyn IAtRestCipherPort` dispatches safely across concurrent async tasks.
pub type AtRestCipherCallFuture<'a> =
    Pin<Box<dyn Future<Output = AtRestCipherCallReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable family port trait encrypting secret-custody encodings at rest, authenticating decryptions under associated data, and deterministically erasing material (`CR-07@v2`, `IW-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, IW-05@v2, BRANCH-PORT-INTO-RECOVERABLE-INPUT
/// // Contract: IAtRestCipherPort dispatches dynamically as &dyn IAtRestCipherPort and Box<dyn IAtRestCipherPort> and preserves unconsumed single-use subjects by move via into_recoverable_input and AtRestCipherError::new on pre-effect Reader role-isolation refusals.
/// // Arrange: a dyn-dispatched port refusing Root-confined HolderSeed material on a Reader HolderKeyring stage and a move-only SingleUseWrapper carrying HolderSeed staged in AtRestCipherPayload with a nonzero clock-port timestamp.
/// // Act: invoke the port through &dyn IAtRestCipherPort (via Box<dyn IAtRestCipherPort>), poll the returned AtRestCipherCallFuture to completion, assert the whole outer AtRestCipherError, and split out unconsumed pre-effect inputs.
/// // Assert: the call returns the whole expected outer AtRestCipherError (ValueRefusal, Seal, ReceiptFormRefusal(PlaintextSubject), and unconsumed HolderSeed SingleUseBuffer) and split_unconsumed_input yields the whole stripped error and the original single-use subject intact in constant time.
/// use std::future::{Future, ready};
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use at_rest_cipher_port::declaration::{
///     AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherOperation,
///     AtRestCipherPlanParams, AtRestCipherSuiteIdentifier, AtRestContextConstructorParams,
///     AtRestContextFormDescriptor, AtRestContextView, AtRestCustodyPurpose, AtRestCustodySubject,
///     AtRestInputSlotForms, AtRestKeyBindingMode, AtRestPlaintextFormDescriptor,
///     AtRestRecoverableInput, AtRestSealInputSlots, DeviceCustodyRole, HolderKeyringContextView,
///     MIN_ISSUED_AT_UNIX_MILLIS,
/// };
/// use at_rest_cipher_port::error::{
///     AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
///     AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
/// };
/// use at_rest_cipher_port::port::{
///     AtRestCipherCallFuture, AtRestCipherInput, AtRestCipherInvocationEnvelope,
///     AtRestCipherPayload, AtRestCipherPortParams, AtRestSealInput, IAtRestCipherPort,
/// };
/// use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
///     build_single_use_wrapper,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
///     build_principal_id,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
///     HandshakeKeyCommitmentViewOverrides, InitialPqKeyCommitmentViewOverrides,
///     PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
///     PqKeyCommitmentView, SignatureSchemeId, build_handshake_key_commitment,
///     build_handshake_key_commitment_view, build_initial_pq_key_commitment_view,
///     build_pq_key_commitment,
/// };
///
/// struct ReaderGuardPort;
///
/// impl IAtRestCipherPort for ReaderGuardPort {
///     fn invoke<'a>(
///         &'a self,
///         params: AtRestCipherPortParams,
///         payload: AtRestCipherPayload,
///     ) -> AtRestCipherCallFuture<'a> {
///         Box::pin(ready(if payload.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
///             Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
///                 operation: params.plan_params.operation,
///                 failure: AtRestCipherTypedFailure::PreEffectRefusal {
///                     disposition: AtRestPreEffectDisposition::ValueRefusal,
///                     detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: AtRestReceiptSlot::ClockTimestamp,
///                     },
///                     recoverable_input: payload.into_recoverable_input(),
///                 },
///             }))
///         } else {
///             match payload.envelope {
///                 AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(seal)) => {
///                     let valid = seal
///                         .subject
///                         .form_descriptor()
///                         .validate_for_context_form(seal.context.form_descriptor())
///                         .is_ok();
///                     assert!(!valid);
///                     Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
///                         operation: params.plan_params.operation,
///                         failure: AtRestCipherTypedFailure::PreEffectRefusal {
///                             disposition: AtRestPreEffectDisposition::ValueRefusal,
///                             detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
///                                 expected_slot: AtRestReceiptSlot::PlaintextSubject,
///                             },
///                             recoverable_input: Some(seal.into_recoverable_input()),
///                         },
///                     }))
///                 }
///                 AtRestCipherInvocationEnvelope::Fresh(
///                     AtRestCipherInput::Open(_) | AtRestCipherInput::Erase(_),
///                 )
///                 | AtRestCipherInvocationEnvelope::ResumeByKey => {
///                     unreachable!("example dispatches Fresh(Seal)")
///                 }
///             }
///         }))
///     }
/// }
///
/// // Arrange
/// let port: Box<dyn IAtRestCipherPort> = Box::new(ReaderGuardPort);
/// let context_form = AtRestContextFormDescriptor::HolderKeyringReaderEvm;
/// let context = AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
///     form_descriptor: context_form,
///     view: AtRestContextView::HolderKeyring(HolderKeyringContextView {
///         holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
///             form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
///             view: None,
///         }),
///         device_role: DeviceCustodyRole::Reader,
///         pq_anchor_commitment: build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
///             form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
///             view: Some(PqKeyCommitmentView::InitialAnchor(
///                 build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
///                     scheme_id: Some(SignatureSchemeId::MlDsa87),
///                     commitment: Some([0x29_u8; BYTES64_IDENTIFIER_BYTES]),
///                 }),
///             )),
///         }),
///         device_signer_commitment: build_handshake_key_commitment(
///             HandshakeKeyCommitmentConstructorParamsOverrides {
///                 form_descriptor: Some(
///                     HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///                 ),
///                 view: Some(build_handshake_key_commitment_view(
///                     HandshakeKeyCommitmentViewOverrides {
///                         scheme_id: Some(SignatureSchemeId::MlDsa87),
///                         commitment: Some([0x3B_u8; BYTES64_IDENTIFIER_BYTES]),
///                     },
///                 )),
///             },
///         ),
///         wrapping_key_slot_id: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
///         keyring_blob_version: 1,
///     }),
/// })
/// .expect("valid Reader keyring context");
/// let seed_form = SecretFormDescriptor::HolderSeed {
///     declared_byte_length: AT_REST_AES_256_KEY_BYTES,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: seed_form,
/// };
/// let single_use_seed = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///     form_descriptor: Some(single_use_form),
///     material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
///         SecretWrapperConstructorParamsOverrides {
///             form_descriptor: Some(seed_form),
///             secret_bytes: Some(vec![0x7A_u8; AT_REST_AES_256_KEY_BYTES]),
///         },
///     ))),
/// });
/// let params = AtRestCipherPortParams {
///     plan_params: AtRestCipherPlanParams {
///         operation: AtRestCipherOperation::Seal,
///         purpose: AtRestCustodyPurpose::HolderKeyring,
///         suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
///         key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
///         device_role: Some(DeviceCustodyRole::Reader),
///     },
///     expected_input_slots: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
///         plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
///             secret_form: SecretFormDescriptor::WrappingKey {
///                 declared_byte_length: AT_REST_AES_256_KEY_BYTES,
///             },
///         },
///         context_form,
///         pairwise_session_key_form: None,
///     }),
/// };
/// let payload = AtRestCipherPayload {
///     idempotency_key: build_stage_idempotency_key(Default::default()),
///     call_started_at_unix_millis: 1_700_000_000_500,
///     envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(AtRestSealInput {
///         subject: AtRestCustodySubject::SingleUseBuffer(single_use_seed),
///         context,
///         pairwise_session_key: None,
///     })),
/// };
///
/// // Act
/// let borrowed_port: &dyn IAtRestCipherPort = port.as_ref();
/// let mut fut = borrowed_port.invoke(params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(Err(err)) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     panic!("expected ready pre-effect ValueRefusal");
/// };
/// let expected_outer_seed = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///     form_descriptor: Some(single_use_form),
///     material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
///         SecretWrapperConstructorParamsOverrides {
///             form_descriptor: Some(seed_form),
///             secret_bytes: Some(vec![0x7A_u8; AT_REST_AES_256_KEY_BYTES]),
///         },
///     ))),
/// });
/// let expected_outer_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
///     operation: AtRestCipherOperation::Seal,
///     failure: AtRestCipherTypedFailure::PreEffectRefusal {
///         disposition: AtRestPreEffectDisposition::ValueRefusal,
///         detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
///             expected_slot: AtRestReceiptSlot::PlaintextSubject,
///         },
///         recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
///             AtRestCustodySubject::SingleUseBuffer(expected_outer_seed),
///         )),
///     },
/// });
/// assert_eq!(err, expected_outer_err);
/// let split = err.split_unconsumed_input();
///
/// // Assert
/// let expected_stripped_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
///     operation: AtRestCipherOperation::Seal,
///     failure: AtRestCipherTypedFailure::PreEffectRefusal {
///         disposition: AtRestPreEffectDisposition::ValueRefusal,
///         detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
///             expected_slot: AtRestReceiptSlot::PlaintextSubject,
///         },
///         recoverable_input: None,
///     },
/// });
/// let expected_recovered_seed = build_single_use_wrapper(
///     SingleUseWrapperConstructorParamsOverrides {
///         form_descriptor: Some(single_use_form),
///         material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
///             SecretWrapperConstructorParamsOverrides {
///                 form_descriptor: Some(seed_form),
///                 secret_bytes: Some(vec![0x7A_u8; AT_REST_AES_256_KEY_BYTES]),
///             },
///         ))),
///     },
/// );
/// assert_eq!(split.error, expected_stripped_err);
/// let recovered = split.unconsumed_input.expect("recovered pre-effect input");
/// let parts = recovered.into_parts();
/// assert_eq!(parts.pairwise_session_key, None);
/// let Some(AtRestCustodySubject::SingleUseBuffer(recovered_seed)) = parts.subject else {
///     panic!("expected unconsumed SingleUseBuffer subject");
/// };
/// assert_eq!(recovered_seed, expected_recovered_seed);
/// ```
pub trait IAtRestCipherPort: Send + Sync {
    /// Executes `Seal`, `Open`, or `Erase` against `params` and `payload`, returning [`AtRestCipherOutput`] or [`AtRestCipherError`] with unconsumed pre-effect wrappers preserved.
    fn invoke<'a>(
        &'a self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallFuture<'a>;
}
