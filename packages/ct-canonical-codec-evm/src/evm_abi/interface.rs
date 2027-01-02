//! Public word-alignment constant, constructor parameter type, and 32-byte word EVM canonical ABI codec type.

/// Byte width of a single canonical EVM ABI 32-byte word (`32`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, LC-13, BRANCH-EVM-ABI-CODEC-NEW
/// // Contract: EVM_ABI_WORD_BYTES equals 32 and EvmAbiCodec::new constructs a deterministic stateless EvmAbiCodec.
/// // Arrange: EvmAbiCodecConstructorParams value.
/// // Act: construct two EvmAbiCodec instances via EvmAbiCodec::new.
/// // Assert: EVM_ABI_WORD_BYTES is 32 and both constructed EvmAbiCodec instances compare equal.
/// use ct_canonical_codec_evm::evm_abi::{
///     EVM_ABI_WORD_BYTES, EvmAbiCodec, EvmAbiCodecConstructorParams,
/// };
///
/// // Arrange
/// let params = EvmAbiCodecConstructorParams;
///
/// // Act
/// let first = EvmAbiCodec::new(params);
/// let second = EvmAbiCodec::new(params);
///
/// // Assert
/// assert_eq!(EVM_ABI_WORD_BYTES, 32);
/// assert_eq!(first, second);
/// ```
pub const EVM_ABI_WORD_BYTES: usize = 32;

/// Typed constructor parameters for `EvmAbiCodec::new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmAbiCodecConstructorParams;

/// Stateless schema-driven 32-byte word EVM canonical ABI implementation of
/// [`ct_canonical_frame::field_frame::ICanonicalWordCodec`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-CODEC-NEW, BRANCH-EVM-ABI-ENCODE-SUCCESS, BRANCH-EVM-ABI-DECODE-SUCCESS
/// // Contract: EvmAbiCodec canonically encodes and decodes left-aligned Bytes20, static two-word Bytes64, and dynamic Bytes round-trip.
/// // Arrange: 3-field schema [Bytes20, Bytes64, Bytes(1..=8)], matching FieldFrame, and EvmAbiCodec.
/// // Act: encode the frame with encode_frame and decode the resulting 192-byte ABI wire vector with decode_frame.
/// // Assert: encoded layout is 6 * 32 bytes with left-aligned zero-padded Bytes20, static 64B Bytes64, canonical offset 128, and round-trip equality.
/// use ct_canonical_codec_evm::evm_abi::{
///     EVM_ABI_WORD_BYTES, EvmAbiCodec, EvmAbiCodecConstructorParams,
/// };
/// use ct_canonical_frame::field_frame::{
///     ByteLengthBounds, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
///     EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameConstructorParams,
///     FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
/// };
///
/// // Arrange
/// let bounds = ByteLengthBounds { min_bytes: 1, max_bytes: 8 };
/// let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
///     descriptors: vec![
///         FieldDescriptor::Bytes20,
///         FieldDescriptor::Bytes64,
///         FieldDescriptor::Bytes(bounds),
///     ],
///     max_encoded_bytes: 256,
/// })?;
/// let frame = FieldFrame::try_new(FieldFrameConstructorParams {
///     fields: vec![
///         FieldValue::Bytes20([0x11_u8; 20]),
///         FieldValue::Bytes64([0x22_u8; 64]),
///         FieldValue::Bytes(vec![0xAA, 0xBB, 0xCC]),
///     ],
/// })?;
/// let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
///
/// // Act
/// let encoded = codec.encode_frame(
///     EncodeFrameParams { schema: schema.clone() },
///     EncodeFramePayload { frame: &frame },
/// )?;
/// let decoded = codec.decode_frame(
///     DecodeFrameParams { schema },
///     DecodeFramePayload { bytes: &encoded.bytes },
/// )?;
///
/// // Assert
/// assert_eq!(encoded.bytes.len(), 6 * EVM_ABI_WORD_BYTES);
/// assert_eq!(&encoded.bytes[..20], &[0x11_u8; 20]);
/// assert_eq!(&encoded.bytes[20..32], &[0_u8; 12]);
/// assert_eq!(&encoded.bytes[32..96], &[0x22_u8; 64]);
/// assert_eq!(encoded.bytes[127], 128);
/// assert_eq!(decoded.frame, frame);
/// # Ok::<(), ct_canonical_frame::field_frame::CanonicalCodecError>(())
/// ```
///
/// ```
/// // Covers: CR-09, LC-13, BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD
/// // Contract: EvmAbiCodec::decode_frame refuses non-zero trailing right-padding in a left-aligned Bytes20 static word at the lowest offending index.
/// // Arrange: 2-field schema [Bool, Bytes20] and 64-byte wire slice with canonical Bool(true) at index 0 and dirty trailing byte in Bytes20 at index 1.
/// // Act: invoke decode_frame on the 64-byte slice.
/// // Assert: returns Err(CanonicalCodecError::NonCanonicalEncoding { index: 1, kind: FieldKind::Bytes20 }).
/// use ct_canonical_codec_evm::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
/// use ct_canonical_frame::field_frame::{
///     CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, FieldDescriptor,
///     FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldKind, ICanonicalWordCodec,
/// };
///
/// // Arrange
/// let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
///     descriptors: vec![FieldDescriptor::Bool, FieldDescriptor::Bytes20],
///     max_encoded_bytes: 128,
/// })?;
/// let mut wire = [0_u8; 64];
/// wire[31] = 0x01;
/// wire[32..52].copy_from_slice(&[0xAB_u8; 20]);
/// wire[63] = 0x01;
/// let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
///
/// // Act
/// let outcome = codec.decode_frame(
///     DecodeFrameParams { schema },
///     DecodeFramePayload { bytes: &wire },
/// );
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(CanonicalCodecError::NonCanonicalEncoding {
///         index: 1,
///         kind: FieldKind::Bytes20,
///     })
/// );
/// # Ok::<(), CanonicalCodecError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmAbiCodec {
    /// Private unit field enforcing construction via `EvmAbiCodec::new`.
    pub(super) _private: (),
}
