//! Dynamically dispatchable [`ICipherPort`] trait and boundary parameter, output, and direct two-arm return types for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;

use crate::declaration::{CipherIvProduct, CipherPlanParams, CipherSliceProduct};
use crate::error::CipherError;

pub use super::interface_payload::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortPayload,
};

/// Direct synchronous two-arm return type for [`ICipherPort::invoke`] (`CR-01`).
pub type CipherPortReturn = Result<CipherOutput, CipherError>;

/// Fold-admitted stage control parameters passed to [`ICipherPort::invoke`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherPortParams {
    /// Fold-admitted stage plan parameters governing operation direction, counter layout, and IV/key custody expectations.
    pub plan_params: CipherPlanParams,
}

/// Cohesive dynamically dispatchable payload stream-cipher port encrypting and decrypting aligned piece-group slices under checked counter overflow (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01
/// // Contract: &dyn ICipherPort and Box<dyn ICipherPort> dynamically dispatch synchronous checked-overflow slice encryption (committing SingleUseAllocation IV into committed_cipher_iv) and decryption (committing SingleUseMoveOnly key) across Send + Sync bounds and refuse ResumeByKey fail-closed.
/// // Arrange: Send + Sync test ICipherPort concrete XORing slice bytes with counter-block and key bytes, 64/64 PieceGeometryProduct, SingleUseCipherIvProduct, memory-only PieceGroupKeyProduct, and 16-byte Plaintext CipherSliceProduct.
/// // Act: invoke Encrypt through &dyn ICipherPort with SingleUseAllocation IV, invoke Decrypt through Box<dyn ICipherPort> with the emitted committed_cipher_iv and SingleUseMoveOnly key, and invoke ResumeByKey.
/// // Assert: Encrypt emits distinct Ciphertext bytes, Some(committed_cipher_iv), Some(initialization_vector_commit_receipt), and None key receipt; Decrypt recovers the original 16-byte Plaintext, None committed_cipher_iv, and Some(piece_group_key_commit_receipt); ResumeByKey equals whole outer CipherError(ValueRefusal, KeyPayloadMismatch, empty unconsumed inputs).
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use cipher_port::declaration::{
///     CipherCounterBlock, CipherCounterBlockConstructorParams, CipherInputSlot,
///     CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvReceiptParams, CipherIvView,
///     CipherKeyCustodyMode, CipherOperation, CipherPlanParams, CipherSliceFormDescriptor,
///     CipherSlicePayloadKind, CipherSliceProduct, CipherSliceProductConstructorParams,
///     CipherSliceReceiptParams, CipherSliceView, SingleUseCipherIvProduct,
///     SingleUseCipherIvProductConstructorParams,
/// };
/// use cipher_port::error::{
///     CipherCause, CipherDisposition, CipherError, CipherErrorConstructorParams,
///     CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs, CipherRefusalDetail,
/// };
/// use cipher_port::port::{
///     CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput,
///     CipherOutput, CipherPortParams, CipherPortPayload, CipherPortReturn, ICipherPort,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
///     PieceGroupKeyProductConstructorParams, PieceGroupKeyProductReceiptParams,
///     PieceGroupKeyView, SingleUsePieceGroupKeyProductReceiptParams,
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
///     DecodePieceGeometryReceiptParams, EncodePieceGeometryParams, ExtentWireWidth, GroupIndex,
///     GroupIndexConstructorParams, MIN_PIECE_SIZE_BYTES, PieceGeometry,
///     PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct,
///     PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize,
///     PieceSizeConstructorParams,
/// };
///
/// struct SampleCtrPort;
///
/// impl ICipherPort for SampleCtrPort {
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
///             .expect("valid ValueRefusal KeyPayloadMismatch error"));
///         };
///         let input = *boxed_input;
///         let _geometry = input
///             .piece_geometry
///             .decode_receipt(DecodePieceGeometryReceiptParams {
///                 accepted_form: input.piece_geometry.form(),
///             })
///             .expect("valid piece geometry");
///         let iv_view = match &input.initialization_vector {
///             CipherIvSlotInput::MultiUseDeployment(iv) => iv
///                 .decode_receipt(CipherIvReceiptParams {
///                     accepted_form: CipherIvFormDescriptor::SixtyFourBit,
///                 })
///                 .expect("valid multi-use IV"),
///             CipherIvSlotInput::SingleUseAllocation(iv) => iv
///                 .decode_receipt(CipherIvReceiptParams {
///                     accepted_form: CipherIvFormDescriptor::SixtyFourBit,
///                 })
///                 .expect("valid single-use IV"),
///         };
///         let key_view = match &input.piece_group_key {
///             CipherKeySlotInput::MultiUseInMemory(key) => key
///                 .decode_receipt(PieceGroupKeyProductReceiptParams {
///                     accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///                 })
///                 .expect("valid multi-use key"),
///             CipherKeySlotInput::SingleUseMoveOnly(key) => key
///                 .decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
///                     accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///                 })
///                 .expect("valid single-use key"),
///         };
///         let expected_in_form = match params.plan_params.operation {
///             CipherOperation::Encrypt => CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
///             CipherOperation::Decrypt => CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
///         };
///         let slice_view = input
///             .input_slice
///             .decode_receipt(CipherSliceReceiptParams {
///                 accepted_form: expected_in_form,
///             })
///             .expect("valid slice");
///         let block = CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
///             initialization_vector: iv_view.initialization_vector,
///             block_counter: slice_view.starting_block_index,
///         })
///         .expect("valid counter block");
///         let key_bytes = key_view.key_material.expose_secret_bytes();
///         let transformed: Vec<u8> = slice_view
///             .slice_bytes
///             .iter()
///             .enumerate()
///             .map(|(idx, &byte)| byte ^ block.as_bytes()[idx % 16] ^ key_bytes[idx % 32])
///             .collect();
///         let out_kind = match params.plan_params.operation {
///             CipherOperation::Encrypt => CipherSlicePayloadKind::Ciphertext,
///             CipherOperation::Decrypt => CipherSlicePayloadKind::Plaintext,
///         };
///         let out_form = CipherSliceFormDescriptor::resolve(out_kind, slice_view.counter_layout);
///         let output_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
///             form_descriptor: out_form,
///             view: CipherSliceView {
///                 payload_kind: out_kind,
///                 slice_bytes: transformed,
///                 ..slice_view
///             },
///         })
///         .expect("valid output slice");
///         let (committed_cipher_iv, initialization_vector_commit_receipt) =
///             match input.initialization_vector {
///                 CipherIvSlotInput::MultiUseDeployment(_) => (None, None),
///                 CipherIvSlotInput::SingleUseAllocation(single_use_iv) => {
///                     if params.plan_params.operation == CipherOperation::Decrypt {
///                         let unconsumed_key = match input.piece_group_key {
///                             CipherKeySlotInput::MultiUseInMemory(_) => None,
///                             CipherKeySlotInput::SingleUseMoveOnly(k) => Some(k),
///                         };
///                         return Err(CipherError::try_new(CipherErrorConstructorParams {
///                             disposition: CipherDisposition::ValueRefusal,
///                             cause: CipherCause::FamilyRefusal(
///                                 CipherRefusalDetail::ReceiptFormRefusal {
///                                     slot: CipherInputSlot::InitializationVector,
///                                     reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
///                                         operation: CipherOperation::Decrypt,
///                                         received_mode: CipherIvCustodyMode::SingleUseAllocation,
///                                     },
///                                 },
///                             ),
///                             unconsumed_inputs: CipherRecoveredSingleUseInputs {
///                                 piece_group_key: unconsumed_key,
///                                 initialization_vector: Some(single_use_iv),
///                             },
///                         })
///                         .expect("valid refusal"));
///                     }
///                     let outcome = single_use_iv
///                         .commit(SingleUseCommitParams {
///                             mode: SingleUseCommitMode::OutputEmission,
///                         })
///                         .expect("single-use IV commits");
///                     (Some(outcome.cipher_iv), Some(outcome.commit_receipt))
///                 }
///             };
///         let piece_group_key_commit_receipt = match input.piece_group_key {
///             CipherKeySlotInput::MultiUseInMemory(_) => None,
///             CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => Some(
///                 single_use_key
///                     .commit(SingleUseCommitParams {
///                         mode: SingleUseCommitMode::OutputEmission,
///                     })
///                     .expect("single-use key commits"),
///             ),
///         };
///         Ok(CipherOutput {
///             output_slice,
///             committed_cipher_iv,
///             piece_group_key_commit_receipt,
///             initialization_vector_commit_receipt,
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
/// assert_send_sync::<dyn ICipherPort>();
///
/// // Arrange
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
///     bytes: &[0x5C_u8; 8],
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
///             secret_bytes: vec![0x81_u8; AES_256_PIECE_GROUP_KEY_BYTES],
///         })?,
///     },
/// })?;
/// let plaintext = b"0123456789abcdef".to_vec();
/// let plaintext_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
///     form_descriptor: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
///     view: CipherSliceView {
///         payload_kind: CipherSlicePayloadKind::Plaintext,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_id: deployment_id.clone(),
///         group_index: group_zero,
///         group_byte_offset: 0,
///         starting_block_index: 0,
///         is_final_deployment_slice: false,
///         slice_bytes: plaintext.clone(),
///     },
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let concrete = SampleCtrPort;
/// let borrowed_port: &dyn ICipherPort = &concrete;
///
/// // Act
/// let encrypted = borrowed_port.invoke(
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
/// let boxed_port: Box<dyn ICipherPort> = Box::new(SampleCtrPort);
/// let decrypted = boxed_port.invoke(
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
///             piece_group_key: CipherKeySlotInput::SingleUseMoveOnly(
///                 key_product.into_single_use()?,
///             ),
///             input_slice: encrypted.output_slice.clone(),
///         })),
///     },
/// )?;
/// let resume_refusal = boxed_port.invoke(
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
/// assert!(encrypted.initialization_vector_commit_receipt.is_some());
/// assert!(encrypted.piece_group_key_commit_receipt.is_none());
/// assert_eq!(decrypted_view.slice_bytes, plaintext);
/// assert!(decrypted.committed_cipher_iv.is_none());
/// assert!(decrypted.piece_group_key_commit_receipt.is_some());
/// assert_eq!(
///     resume_refusal,
///     Err(CipherError::try_new(CipherErrorConstructorParams {
///         disposition: CipherDisposition::ValueRefusal,
///         cause: CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch),
///         unconsumed_inputs: CipherRecoveredSingleUseInputs {
///             piece_group_key: None,
///             initialization_vector: None,
///         },
///     })?)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait ICipherPort: Send + Sync {
    /// Transforms an aligned piece-group slice under `params.plan_params` (`Encrypt` or `Decrypt`) and checked block-counter bounds.
    fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn;
}

/// Boundary output returned on the success arm of [`CipherPortReturn`] (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherOutput {
    /// Transformed aligned piece-group slice ([`crate::declaration::CipherOutputSlot::OutputSlice`]) carrying `Ciphertext` on `Encrypt` and `Plaintext` on `Decrypt`.
    pub output_slice: CipherSliceProduct,
    /// Reusable [`CipherIvProduct`] ([`crate::declaration::CipherOutputSlot::CommittedInitializationVector`]) emitted when a single-use encryption IV allocation is committed under [`boundary_wrappers::single_use_wrapper::SingleUseCommitMode::OutputEmission`]; `None` under [`crate::declaration::CipherIvCustodyMode::MultiUseDeployment`].
    pub committed_cipher_iv: Option<CipherIvProduct>,
    /// Consumption receipt proving an input [`CipherKeySlotInput::SingleUseMoveOnly`] wrapper was explicitly committed under [`boundary_wrappers::single_use_wrapper::SingleUseCommitMode::OutputEmission`]; `None` under [`crate::declaration::CipherKeyCustodyMode::MultiUseInMemory`].
    pub piece_group_key_commit_receipt: Option<SingleUseCommitReceipt>,
    /// Consumption receipt proving an input [`CipherIvSlotInput::SingleUseAllocation`] wrapper was explicitly committed on `Encrypt` under [`boundary_wrappers::single_use_wrapper::SingleUseCommitMode::OutputEmission`]; `None` under [`crate::declaration::CipherIvCustodyMode::MultiUseDeployment`].
    pub initialization_vector_commit_receipt: Option<SingleUseCommitReceipt>,
}
