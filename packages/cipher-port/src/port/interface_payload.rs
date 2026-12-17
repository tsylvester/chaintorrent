//! Move-only slot-input, four-slot input, stage invocation-envelope, and execution-payload types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::piece_geometry::PieceGeometryProduct;

use crate::declaration::{CipherIvProduct, CipherSliceProduct, SingleUseCipherIvProduct};

/// Move-only initialization-vector slot input typing [`crate::declaration::CipherInputSlot::InitializationVector`] (`CR-01`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CipherIvSlotInput {
    /// Reusable deployment-wide initialization-vector product under [`crate::declaration::CipherIvCustodyMode::MultiUseDeployment`].
    MultiUseDeployment(CipherIvProduct),
    /// Move-only single-use encryption initialization-vector allocation under [`crate::declaration::CipherIvCustodyMode::SingleUseAllocation`].
    SingleUseAllocation(SingleUseCipherIvProduct),
}

/// Move-only piece-group key slot input typing [`crate::declaration::CipherInputSlot::PieceGroupKey`] (`CR-01`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CipherKeySlotInput {
    /// Multi-use in-memory `256`-bit piece-group key custody under [`crate::declaration::CipherKeyCustodyMode::MultiUseInMemory`].
    MultiUseInMemory(PieceGroupKeyProduct),
    /// Move-only single-consumption `256`-bit piece-group key custody under [`crate::declaration::CipherKeyCustodyMode::SingleUseMoveOnly`].
    SingleUseMoveOnly(SingleUsePieceGroupKeyProduct),
}

/// Move-only four-slot boundary input grouping the named input slots of [`crate::declaration::CipherInputSlot`] (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01
/// // Contract: CipherPortPayload and CipherInput format secret-free form-descriptor-only Debug output and allow pre-effect move recovery of unconsumed SingleUsePieceGroupKeyProduct and SingleUseCipherIvProduct wrappers through CipherPortReturn's Err(CipherError) arm.
/// // Arrange: CipherPortPayload carrying SingleUseCipherIvProduct (ASCII IV b"IV64ONCE") and SingleUsePieceGroupKeyProduct (ASCII secret b"RAW_32B_AES_PIECE_GROUP_SECRET!!") plus a pre-effect refusing ICipherPort on Decrypt + SingleUseAllocation.
/// // Act: format payload via Debug, invoke Decrypt through &dyn ICipherPort, and extract unconsumed single-use inputs by move from the returned Err(CipherError).
/// // Assert: Debug text names closed form descriptors while omitting raw IV and key bytes, returned refusal equals whole outer CipherError(ValueRefusal, OperationIvCustodyDisallowed, present unconsumed single-use inputs), and both recovered single-use wrappers borrow-decode intact to their original views.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use cipher_port::declaration::{
///     CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvReceiptParams,
///     CipherIvView, CipherKeyCustodyMode, CipherOperation, CipherPlanParams,
///     CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
///     CipherSliceProductConstructorParams, CipherSliceView, SingleUseCipherIvProduct,
///     SingleUseCipherIvProductConstructorParams,
/// };
/// use cipher_port::error::{
///     CipherCause, CipherDisposition, CipherError, CipherErrorConstructorParams,
///     CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs, CipherRefusalDetail,
/// };
/// use cipher_port::port::{
///     CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput,
///     CipherPortParams, CipherPortPayload, CipherPortReturn, ICipherPort,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyView,
///     SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams,
///     SingleUsePieceGroupKeyProductReceiptParams,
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
/// struct PreEffectRefusalPort;
///
/// impl ICipherPort for PreEffectRefusalPort {
///     fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
///         let CipherInvocationEnvelope::Fresh(boxed_input) = payload.envelope else {
///             return Err(CipherError::try_new(CipherErrorConstructorParams {
///                 disposition: CipherDisposition::ValueRefusal,
///                 cause: CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch),
///                 unconsumed_inputs: CipherRecoveredSingleUseInputs {
///                     piece_group_key: None,
///                     initialization_vector: None,
///                 },
///             })
///             .expect("valid refusal"));
///         };
///         let input = *boxed_input;
///         let unconsumed_iv = match input.initialization_vector {
///             CipherIvSlotInput::MultiUseDeployment(_) => None,
///             CipherIvSlotInput::SingleUseAllocation(iv) => Some(iv),
///         };
///         let unconsumed_key = match input.piece_group_key {
///             CipherKeySlotInput::MultiUseInMemory(_) => None,
///             CipherKeySlotInput::SingleUseMoveOnly(key) => Some(key),
///         };
///         Err(CipherError::try_new(CipherErrorConstructorParams {
///             disposition: CipherDisposition::ValueRefusal,
///             cause: CipherCause::FamilyRefusal(CipherRefusalDetail::ReceiptFormRefusal {
///                 slot: CipherInputSlot::InitializationVector,
///                 reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
///                     operation: params.plan_params.operation,
///                     received_mode: CipherIvCustodyMode::SingleUseAllocation,
///                 },
///             }),
///             unconsumed_inputs: CipherRecoveredSingleUseInputs {
///                 piece_group_key: unconsumed_key,
///                 initialization_vector: unconsumed_iv,
///             },
///         })
///         .expect("valid pre-effect refusal"))
///     }
/// }
///
/// // Arrange
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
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
/// let expected_iv_view = CipherIvView {
///     deployment_id: deployment_id.clone(),
///     initialization_vector: PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         bytes: b"IV64ONCE",
///     })?,
/// };
/// let single_use_iv = SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///     view: expected_iv_view.clone(),
/// })?;
/// let group_zero = GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })?;
/// let single_use_key =
///     SingleUsePieceGroupKeyProduct::try_new(SingleUsePieceGroupKeyProductConstructorParams {
///         form_descriptor: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         view: PieceGroupKeyView {
///             deployment_id: deployment_id.clone(),
///             group_index: group_zero,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
///                 form_descriptor: SecretFormDescriptor::PieceGroupKey {
///                     declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
///                 },
///                 secret_bytes: b"RAW_32B_AES_PIECE_GROUP_SECRET!!".to_vec(),
///             })?,
///         },
///     })?;
/// let ciphertext_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
///     form_descriptor: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
///     view: CipherSliceView {
///         payload_kind: CipherSlicePayloadKind::Ciphertext,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_id: deployment_id.clone(),
///         group_index: group_zero,
///         group_byte_offset: 0,
///         starting_block_index: 0,
///         is_final_deployment_slice: false,
///         slice_bytes: vec![0xEE_u8; 16],
///     },
/// })?;
/// let payload = CipherPortPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
///         piece_geometry: geometry_product,
///         initialization_vector: CipherIvSlotInput::SingleUseAllocation(single_use_iv),
///         piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(single_use_key),
///         input_slice: ciphertext_slice,
///     })),
/// };
/// let port: &dyn ICipherPort = &PreEffectRefusalPort;
///
/// // Act
/// let debug_text = format!("{payload:?}");
/// let err = port
///     .invoke(
///         CipherPortParams {
///             plan_params: CipherPlanParams {
///                 operation: CipherOperation::Decrypt,
///                 counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///                 iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
///                 key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
///             },
///         },
///         payload,
///     )
///     .expect_err("Decrypt refuses SingleUseAllocation IV pre-effect");
///
/// // Assert
/// assert!(!debug_text.contains("RAW_32B_AES_PIECE_GROUP_SECRET"));
/// assert!(!debug_text.contains("IV64ONCE"));
/// assert!(debug_text.contains("SixtyFourIvSixtyFour"));
/// assert!(debug_text.contains("SixtyFourBit"));
/// let expected_err = CipherError::try_new(CipherErrorConstructorParams {
///     disposition: CipherDisposition::ValueRefusal,
///     cause: CipherCause::FamilyRefusal(CipherRefusalDetail::ReceiptFormRefusal {
///         slot: CipherInputSlot::InitializationVector,
///         reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
///             operation: CipherOperation::Decrypt,
///             received_mode: CipherIvCustodyMode::SingleUseAllocation,
///         },
///     }),
///     unconsumed_inputs: CipherRecoveredSingleUseInputs {
///         piece_group_key: Some(SingleUsePieceGroupKeyProduct::try_new(
///             SingleUsePieceGroupKeyProductConstructorParams {
///                 form_descriptor: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///                 view: PieceGroupKeyView {
///                     deployment_id,
///                     group_index: group_zero,
///                     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///                     key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
///                         form_descriptor: SecretFormDescriptor::PieceGroupKey {
///                             declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
///                         },
///                         secret_bytes: b"RAW_32B_AES_PIECE_GROUP_SECRET!!".to_vec(),
///                     })?,
///                 },
///             },
///         )?),
///         initialization_vector: Some(SingleUseCipherIvProduct::try_new(
///             SingleUseCipherIvProductConstructorParams {
///                 form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///                 view: expected_iv_view.clone(),
///             },
///         )?),
///     },
/// })?;
/// assert_eq!(err, expected_err);
/// let recovered = err.into_unconsumed_single_use_inputs();
/// let recovered_iv = recovered
///     .initialization_vector
///     .ok_or("missing recovered single-use IV")?;
/// let recovered_key = recovered
///     .piece_group_key
///     .ok_or("missing recovered single-use key")?;
/// assert_eq!(
///     recovered_iv.decode_receipt(CipherIvReceiptParams {
///         accepted_form: CipherIvFormDescriptor::SixtyFourBit,
///     })?,
///     expected_iv_view
/// );
/// assert_eq!(
///     recovered_key
///         .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
///             accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         })?
///         .key_material
///         .expose_secret_bytes(),
///     b"RAW_32B_AES_PIECE_GROUP_SECRET!!"
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CipherInput {
    /// Manifest piece, piece-group, and addressable-extent geometry product ([`crate::declaration::CipherInputSlot::PieceGeometry`]).
    pub piece_geometry: PieceGeometryProduct,
    /// Multi-use or single-use deployment initialization-vector slot input ([`crate::declaration::CipherInputSlot::InitializationVector`]).
    pub initialization_vector: CipherIvSlotInput,
    /// Multi-use or move-only single-use `256`-bit piece-group key slot input ([`crate::declaration::CipherInputSlot::PieceGroupKey`]).
    pub piece_group_key: CipherKeySlotInput,
    /// Aligned piece-group plaintext or ciphertext slice product ([`crate::declaration::CipherInputSlot::InputSlice`]).
    pub input_slice: CipherSliceProduct,
}

/// Move-only stage invocation envelope passed inside [`CipherPortPayload`] (`CR-01`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CipherInvocationEnvelope {
    /// Fresh invocation carrying a uniquely owned four-slot [`CipherInput`].
    Fresh(Box<CipherInput>),
    /// Key-only resume envelope refused fail-closed by pure in-process cipher concretes as [`crate::error::CipherDisposition::ValueRefusal`] with [`crate::error::CipherRefusalDetail::KeyPayloadMismatch`].
    ResumeByKey,
}

/// Move-only execution payload pairing a per-invocation [`StageIdempotencyKey`] with a [`CipherInvocationEnvelope`] (`CR-01`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CipherPortPayload {
    /// Deterministic stage-execution correlation and idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh four-slot input or key-only resume invocation envelope.
    pub envelope: CipherInvocationEnvelope,
}
