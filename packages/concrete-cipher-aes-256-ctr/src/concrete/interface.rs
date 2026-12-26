//! Post-fold constructor parameter bundle, concrete [`cipher_port::port::ICipherPort`] struct,
//! and strictly private concrete transform boundary types for [`super`] (`CR-01`, `CR-07`).

use boundary_wrappers::secret_wrapper::SecretWrapper;
use cipher_port::declaration::{
    CipherCounterWindow, CipherIvView, CipherOperation, CipherSliceView,
};
use protocol_products::capsule_and_key_forms::PieceGroupKeyView;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::piece_geometry::{GroupIndex, PieceGeometry};
use zeroize::Zeroizing;

use crate::declaration::Aes256CtrDeclaration;
use crate::error::Aes256CtrErrorReason;

/// Post-fold composition-root constructor parameters for [`Aes256CtrConcrete::new`] (`CR-01`).
///
/// Holds exclusively the validated static [`Aes256CtrDeclaration`] from [`crate::declaration`],
/// with zero collaborator handles (`CipherInnerSelectionPolicy::None`,
/// `CipherEffectPosture::PureInProcessTransform`), zero `Default`, and zero `Arc`/`Rc` handles so
/// an unconfigured or `CounterLayout::NinetySixIvThirtyTwo` concrete is unrepresentable at compile
/// time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aes256CtrConcreteConstructorParams {
    /// Validated static `64/64` `AES-256-CTR` concrete declaration bound to pre-fold admitted
    /// [`crate::settings::Aes256CtrSettings`].
    pub declaration: Aes256CtrDeclaration,
}

/// Synchronous checked-overflow `AES-256-CTR` concrete implementation of
/// [`cipher_port::port::ICipherPort`] for [`cipher_port::declaration::CipherIdentifier::Aes256Ctr`]
/// over disjoint `64`-bit IV ‖ `64`-bit big-endian block counters (`CR-01`, `CR-07`).
///
/// Omits `Default`, holds zero mutable state, zero stored secret material, zero inner family
/// handles, and zero leaked RustCrypto `aes` or `ctr` vendor types.
///
/// # Examples
///
/// ```
/// // Covers: CR-01, CR-07@v3, E93, BRANCH-CONCRETE-CONSTRUCT, BRANCH-CONCRETE-ACCESSORS-AND-HANDLE, BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS@v2, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2
/// // Contract: Aes256CtrConcrete::new binds an admitted 64/64 Aes256CtrDeclaration, exposes settings/member/declaration/into_port_handle, encrypts and decrypts aligned 64/64 slices with post-encode single-use IV and key commits, and refuses ResumeByKey fail-closed.
/// // Arrange: admit empty JSON {} settings, declare Aes256CtrDeclaration, construct Aes256CtrConcrete, and build a 64/64 PieceGeometryProduct, SingleUseCipherIvProduct, memory-only PieceGroupKeyProduct, and 16-byte Plaintext CipherSliceProduct.
/// // Act: inspect settings/member/declaration, convert to CipherPortHandle, invoke Encrypt (SingleUseAllocation IV + MultiUseInMemory key), invoke Decrypt (committed_cipher_iv + SingleUseMoveOnly key), and invoke ResumeByKey.
/// // Assert: accessors match the bound declaration, Encrypt produces distinct ciphertext with committed_cipher_iv and OutputEmission IV receipt, Decrypt recovers original plaintext with OutputEmission key receipt and None committed_cipher_iv, and ResumeByKey returns whole CipherError(ValueRefusal, KeyPayloadMismatch, empty unconsumed inputs).
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use cipher_port::declaration::{
///     CipherIdentifier, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvView,
///     CipherKeyCustodyMode, CipherOperation, CipherPlanParams, CipherSliceFormDescriptor,
///     CipherSlicePayloadKind, CipherSliceProduct, CipherSliceProductConstructorParams,
///     CipherSliceReceiptParams, CipherSliceView, SingleUseCipherIvProduct,
///     SingleUseCipherIvProductConstructorParams,
/// };
/// use cipher_port::error::{
///     CipherError, CipherRecoveredSingleUseInputs, CipherValidErrorParams,
///     CipherValueRefusalCause,
/// };
/// use cipher_port::port::{
///     CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput,
///     CipherPortParams, CipherPortPayload,
/// };
/// use concrete_cipher_aes_256_ctr::concrete::{
///     Aes256CtrConcrete, Aes256CtrConcreteConstructorParams,
/// };
/// use concrete_cipher_aes_256_ctr::declaration::{
///     DeclareAes256CtrDeps, DeclareAes256CtrParams, DeclareAes256CtrPayload, declare_aes_256_ctr,
/// };
/// use concrete_cipher_aes_256_ctr::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
///     PieceGroupKeyProductConstructorParams, PieceGroupKeyView,
/// };
/// use protocol_products::compatibility_suite::{
///     PayloadCipherIv, PayloadCipherIvConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, GroupIndex, GroupIndexConstructorParams,
///     MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams, PieceGeometryForm,
///     PieceGeometryProduct, PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams,
///     PieceSize, PieceSizeConstructorParams,
/// };
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let declaration = declare_aes_256_ctr(
///     &DeclareAes256CtrDeps {},
///     DeclareAes256CtrParams {},
///     DeclareAes256CtrPayload { settings },
/// )?
/// .declaration;
/// let concrete = Aes256CtrConcrete::new(Aes256CtrConcreteConstructorParams {
///     declaration: declaration.clone(),
/// });
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams {
///         bytes: MIN_PIECE_SIZE_BYTES,
///     })?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
///         bytes: MIN_PIECE_SIZE_BYTES,
///     })?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: u128::from(MIN_PIECE_SIZE_BYTES),
///     })?,
/// })?;
/// let geometry_product = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: PieceGeometryForm::FieldFrame {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
///     view: PieceGeometryView { geometry },
/// })?;
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     bytes: &[0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7],
/// })?;
/// let single_use_iv = SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///     view: CipherIvView {
///         deployment_id: deployment_id.clone(),
///         initialization_vector: iv,
///     },
/// })?;
/// let group_zero = GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })?;
/// let key_product = PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
///     form_descriptor: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     view: PieceGroupKeyView {
///         deployment_id: deployment_id.clone(),
///         group_index: group_zero,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::PieceGroupKey {
///                 declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
///             },
///             secret_bytes: vec![0x60_u8; AES_256_PIECE_GROUP_KEY_BYTES],
///         })?,
///     },
/// })?;
/// let plaintext = b"0123456789abcdef".to_vec();
/// let plaintext_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
///     form_descriptor: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
///     view: CipherSliceView {
///         payload_kind: CipherSlicePayloadKind::Plaintext,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_id,
///         group_index: group_zero,
///         group_byte_offset: 0,
///         starting_block_index: 0,
///         is_final_deployment_slice: false,
///         slice_bytes: plaintext.clone(),
///     },
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x22_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
///
/// // Act
/// assert_eq!(concrete.settings(), settings);
/// assert_eq!(concrete.member(), CipherIdentifier::Aes256Ctr);
/// assert_eq!(concrete.declaration(), &declaration);
/// let port_handle = concrete.into_port_handle();
/// let encrypted = port_handle.invoke(
///     CipherPortParams {
///         plan_params: CipherPlanParams {
///             operation: CipherOperation::Encrypt,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
///             key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
///         },
///     },
///     CipherPortPayload {
///         idempotency_key,
///         envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
///             piece_geometry: geometry_product.clone(),
///             initialization_vector: CipherIvSlotInput::SingleUseAllocation(single_use_iv),
///             piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
///             input_slice: plaintext_slice,
///         })),
///     },
/// )?;
/// let committed_iv = encrypted
///     .committed_cipher_iv
///     .clone()
///     .ok_or("missing committed cipher IV")?;
/// let decrypted = port_handle.invoke(
///     CipherPortParams {
///         plan_params: CipherPlanParams {
///             operation: CipherOperation::Decrypt,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
///             key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
///         },
///     },
///     CipherPortPayload {
///         idempotency_key,
///         envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
///             piece_geometry: geometry_product,
///             initialization_vector: CipherIvSlotInput::MultiUseDeployment(committed_iv),
///             piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(key_product.into_single_use()?),
///             input_slice: encrypted.output_slice.clone(),
///         })),
///     },
/// )?;
/// let resume_refusal = port_handle.invoke(
///     CipherPortParams {
///         plan_params: CipherPlanParams {
///             operation: CipherOperation::Decrypt,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
///             key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
///         },
///     },
///     CipherPortPayload {
///         idempotency_key,
///         envelope: CipherInvocationEnvelope::ResumeByKey,
///     },
/// );
///
/// // Assert
/// let ciphertext_view = encrypted.output_slice.decode_receipt(CipherSliceReceiptParams {
///     accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
/// })?;
/// let decrypted_view = decrypted.output_slice.decode_receipt(CipherSliceReceiptParams {
///     accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
/// })?;
/// assert_ne!(ciphertext_view.slice_bytes, plaintext);
/// assert_eq!(
///     encrypted
///         .initialization_vector_commit_receipt
///         .map(|r| r.commit_mode),
///     Some(SingleUseCommitMode::OutputEmission)
/// );
/// assert!(encrypted.piece_group_key_commit_receipt.is_none());
/// assert_eq!(decrypted_view.slice_bytes, plaintext);
/// assert!(decrypted.committed_cipher_iv.is_none());
/// assert_eq!(
///     decrypted
///         .piece_group_key_commit_receipt
///         .map(|r| r.commit_mode),
///     Some(SingleUseCommitMode::OutputEmission)
/// );
/// assert_eq!(
///     resume_refusal,
///     Err(CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
///         cause: CipherValueRefusalCause::KeyPayloadMismatch,
///         unconsumed_inputs: CipherRecoveredSingleUseInputs {
///             piece_group_key: None,
///             initialization_vector: None,
///         },
///     }))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aes256CtrConcrete {
    pub(super) declaration: Aes256CtrDeclaration,
}

/// Strictly private decoded four-slot input views validated ahead of cross-slot and window checks.
pub(super) struct DecodedCipherInputs {
    pub(super) geometry: PieceGeometry,
    pub(super) iv_view: CipherIvView,
    pub(super) key_view: PieceGroupKeyView,
    pub(super) slice_view: CipherSliceView,
}

/// Strictly private concrete transform input crossing from boundary decoding into the private
/// `AES-256-CTR` keystream core (never exported).
pub(super) struct Aes256CtrTransformInput {
    pub(super) operation: CipherOperation,
    pub(super) deployment_id: DeploymentId,
    pub(super) group_index: GroupIndex,
    pub(super) counter_window: CipherCounterWindow,
    pub(super) key_material: SecretWrapper,
    pub(super) slice_bytes: Vec<u8>,
}

/// Strictly private concrete transform output carrying zeroized transformed slice bytes alongside
/// preserved deployment and group identity for
/// [`cipher_port::declaration::CipherSliceProduct::try_new`] encoding (never exported).
pub(super) struct Aes256CtrTransformOutput {
    pub(super) deployment_id: DeploymentId,
    pub(super) group_index: GroupIndex,
    pub(super) transformed_bytes: Zeroizing<Vec<u8>>,
}

/// Internal two-arm return alias for four-slot receipt decoding.
pub(super) type InternalDecodedInputsReturn = Result<DecodedCipherInputs, Aes256CtrErrorReason>;

/// Internal two-arm return alias for private `AES-256-CTR` keystream transformation.
pub(super) type InternalTransformReturn = Result<Aes256CtrTransformOutput, Aes256CtrErrorReason>;
