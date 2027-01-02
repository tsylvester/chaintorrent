//! Public `512`-bit `Canonical512WordCodec` and `BS33` big-endian versus little-endian boundary value types and error surface.

/// Byte width of a single canonical `512`-bit `QRVM` stack/ABI word (`64`).
pub const QRVM_WORD_BYTES: usize = 64;

/// Byte width of a `CT-MERKLE-512-4K-V1` `u64le` length or index field (`8`).
pub const MERKLE_U64LE_BYTES: usize = 8;

/// Typed constructor parameters for `Canonical512WordCodec::new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Canonical512WordCodecConstructorParams;

/// Stateless schema-driven `512`-bit (`QRVM_WORD_BYTES = 64`) canonical word implementation of [`super::ICanonicalWordCodec`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, CR-09@v2, BS33, BRANCH-WORD512-CODEC-NEW, BRANCH-WORD512-ENCODE-SUCCESS, BRANCH-WORD512-DECODE-SUCCESS
/// // Contract: Canonical512WordCodec canonically encodes and decodes 64-byte head words and dynamic Bytes tails round-trip.
/// // Arrange: 3-field schema [Uint64, Bytes20, Bytes(1..=8)], matching FieldFrame, and Canonical512WordCodec.
/// // Act: encode the frame with encode_frame and decode the resulting 320-byte 512-bit word vector with decode_frame.
/// // Assert: encoded output spans 5 * QRVM_WORD_BYTES (320 bytes) with right-aligned Uint64, left-aligned Bytes20, sequential offset 192, and round-trip equality.
/// use ct_canonical_frame::field_frame::{
///     ByteLengthBounds, Canonical512WordCodec, Canonical512WordCodecConstructorParams,
///     DecodeFrameParams, DecodeFramePayload, EncodeFrameParams, EncodeFramePayload,
///     FieldDescriptor, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema,
///     FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec, QRVM_WORD_BYTES,
/// };
///
/// // Arrange
/// let bounds = ByteLengthBounds { min_bytes: 1, max_bytes: 8 };
/// let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
///     descriptors: vec![
///         FieldDescriptor::Uint64,
///         FieldDescriptor::Bytes20,
///         FieldDescriptor::Bytes(bounds),
///     ],
///     max_encoded_bytes: 512,
/// })?;
/// let frame = FieldFrame::try_new(FieldFrameConstructorParams {
///     fields: vec![
///         FieldValue::Uint64(0x0102_0304_0506_0708),
///         FieldValue::Bytes20([0xAA_u8; 20]),
///         FieldValue::Bytes(vec![0xDE, 0xAD, 0xBE]),
///     ],
/// })?;
/// let codec = Canonical512WordCodec::new(Canonical512WordCodecConstructorParams);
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
/// assert_eq!(encoded.bytes.len(), 5 * QRVM_WORD_BYTES);
/// assert_eq!(&encoded.bytes[0..56], &[0_u8; 56]);
/// assert_eq!(&encoded.bytes[56..64], &0x0102_0304_0506_0708_u64.to_be_bytes());
/// assert_eq!(&encoded.bytes[64..84], &[0xAA_u8; 20]);
/// assert_eq!(&encoded.bytes[84..128], &[0_u8; 44]);
/// assert_eq!(encoded.bytes[191], 192);
/// assert_eq!(decoded.frame, frame);
/// # Ok::<(), ct_canonical_frame::field_frame::CanonicalCodecError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Canonical512WordCodec {
    /// Private unit field enforcing construction via `Canonical512WordCodec::new`.
    pub(super) _private: (),
}

/// Typed constructor parameters for `QrvmUint512Word::try_new`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrvmUint512WordConstructorParams {
    /// Raw `64`-byte big-endian `uint512` `QRVM` word buffer.
    pub big_endian_bytes: Vec<u8>,
    /// Whether high bytes `0..56` must equal `0x00` so the word fits losslessly in a big-endian `u64`.
    pub require_u64_range: bool,
}

/// Two-arm return type for `QrvmUint512Word::try_new`.
pub type QrvmUint512WordTryNewReturn = Result<QrvmUint512Word, EndianBoundaryError>;

/// Success return value of `QrvmUint512Word::try_to_u64_be`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QrvmUint512U64SuccessReturn {
    /// Narrowed big-endian `u64` value extracted from `be_bytes()[56..64]`.
    pub value: u64,
}

/// Two-arm return type for `QrvmUint512Word::try_to_u64_be`.
pub type QrvmUint512TryToU64Return = Result<QrvmUint512U64SuccessReturn, EndianBoundaryError>;

/// Validated `64`-byte (`512`-bit) big-endian `uint512` `QRVM` word (`BS33`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BS33, BRANCH-UINT512-VALID, BRANCH-UINT512-TO-U64-VALID
/// // Contract: QrvmUint512Word::try_new admits canonical 64-byte big-endian words and narrows zero-high-padded words to u64.
/// // Arrange: 64-byte buffer with leading 56 zero bytes and low big-endian u64 0x0102_0304_0506_0708.
/// // Act: construct QrvmUint512Word with require_u64_range true, project to_field_value, and call try_to_u64_be.
/// // Assert: be_bytes matches input, to_field_value yields FieldValue::Bytes64, and try_to_u64_be returns value 0x0102_0304_0506_0708.
/// use ct_canonical_frame::field_frame::{
///     FieldValue, QRVM_WORD_BYTES, QrvmUint512U64SuccessReturn, QrvmUint512Word,
///     QrvmUint512WordConstructorParams,
/// };
///
/// // Arrange
/// let mut raw = [0_u8; QRVM_WORD_BYTES];
/// raw[56..64].copy_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
///
/// // Act
/// let word = QrvmUint512Word::try_new(QrvmUint512WordConstructorParams {
///     big_endian_bytes: raw.to_vec(),
///     require_u64_range: true,
/// })?;
/// let field_val = word.to_field_value();
/// let narrowed = word.try_to_u64_be()?;
///
/// // Assert
/// assert_eq!(word.be_bytes(), &raw);
/// assert_eq!(field_val, FieldValue::Bytes64(raw));
/// assert_eq!(narrowed, QrvmUint512U64SuccessReturn { value: 0x0102_0304_0506_0708 });
/// # Ok::<(), ct_canonical_frame::field_frame::EndianBoundaryError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QrvmUint512Word {
    /// Canonical `64`-byte big-endian `uint512` `QRVM` word bytes.
    pub(super) be_bytes: [u8; QRVM_WORD_BYTES],
}

/// Typed constructor parameters for `MerkleU64LeLength::try_new`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleU64LeLengthConstructorParams {
    /// Raw `8`-byte little-endian `CT-MERKLE-512-4K-V1` `u64le` buffer.
    pub little_endian_bytes: Vec<u8>,
}

/// Two-arm return type for `MerkleU64LeLength::try_new`.
pub type MerkleU64LeLengthTryNewReturn = Result<MerkleU64LeLength, EndianBoundaryError>;

/// Validated `8`-byte little-endian `CT-MERKLE-512-4K-V1` `u64le` length or index (`BS33`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BS33, BRANCH-MERKLE-U64LE-VALID
/// // Contract: MerkleU64LeLength::try_new decodes exact 8-byte little-endian u64le buffers with index 0 as least-significant byte.
/// // Arrange: 8-byte little-endian buffer [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01].
/// // Act: construct MerkleU64LeLength via MerkleU64LeLength::try_new.
/// // Assert: value() equals 0x0102_0304_0506_0708 and le_bytes() preserves the exact 8-byte buffer.
/// use ct_canonical_frame::field_frame::{
///     MERKLE_U64LE_BYTES, MerkleU64LeLength, MerkleU64LeLengthConstructorParams,
/// };
///
/// // Arrange
/// let raw: [u8; MERKLE_U64LE_BYTES] = [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01];
///
/// // Act
/// let length = MerkleU64LeLength::try_new(MerkleU64LeLengthConstructorParams {
///     little_endian_bytes: raw.to_vec(),
/// })?;
///
/// // Assert
/// assert_eq!(length.value(), 0x0102_0304_0506_0708);
/// assert_eq!(length.le_bytes(), &raw);
/// # Ok::<(), ct_canonical_frame::field_frame::EndianBoundaryError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleU64LeLength {
    /// Decoded `u64` value (`u64::from_le_bytes`).
    pub(super) value: u64,
    /// Canonical `8`-byte little-endian `u64le` bytes.
    pub(super) le_bytes: [u8; MERKLE_U64LE_BYTES],
}

/// Typed constructor parameters for `LittleEndianU64Coeffs::try_new`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LittleEndianU64CoeffsConstructorParams {
    /// Strict exclusive upper modulus bound (`modulus >= 2`) for each decoded `u64` coefficient.
    pub modulus: u64,
    /// Raw little-endian `u64le` lattice polynomial coefficient byte buffer.
    pub little_endian_bytes: Vec<u8>,
}

/// Two-arm return type for `LittleEndianU64Coeffs::try_new`.
pub type LittleEndianU64CoeffsTryNewReturn = Result<LittleEndianU64Coeffs, EndianBoundaryError>;

/// Validated little-endian `u64le` lattice polynomial coefficient vector bounded by `modulus` (`BS33`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BS33, BRANCH-LATTICE-LE-VALID
/// // Contract: LittleEndianU64Coeffs::try_new decodes aligned 8-byte little-endian chunks strictly below modulus.
/// // Arrange: modulus 8_380_417 and two 8-byte little-endian coefficients (17 and 8_380_416).
/// // Act: construct LittleEndianU64Coeffs via LittleEndianU64Coeffs::try_new.
/// // Assert: modulus(), coefficients(), and le_bytes() match the expected values.
/// use ct_canonical_frame::field_frame::{
///     LittleEndianU64Coeffs, LittleEndianU64CoeffsConstructorParams,
/// };
///
/// // Arrange
/// let mut raw = Vec::with_capacity(16);
/// raw.extend_from_slice(&17_u64.to_le_bytes());
/// raw.extend_from_slice(&8_380_416_u64.to_le_bytes());
///
/// // Act
/// let coeffs = LittleEndianU64Coeffs::try_new(LittleEndianU64CoeffsConstructorParams {
///     modulus: 8_380_417,
///     little_endian_bytes: raw.clone(),
/// })?;
///
/// // Assert
/// assert_eq!(coeffs.modulus(), 8_380_417);
/// assert_eq!(coeffs.coefficients(), &[17, 8_380_416]);
/// assert_eq!(coeffs.le_bytes(), raw.as_slice());
/// # Ok::<(), ct_canonical_frame::field_frame::EndianBoundaryError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LittleEndianU64Coeffs {
    /// Exclusive upper modulus bound (`>= 2`).
    pub(super) modulus: u64,
    /// Decoded canonical little-endian `u64` lattice coefficients (`< modulus`).
    pub(super) coefficients: Vec<u64>,
    /// Canonical `8`-byte-aligned `u64le` byte buffer.
    pub(super) le_bytes: Vec<u8>,
}

/// Uniquely owned thread-safe error for `512`-bit big-endian versus little-endian boundary checks (`BS33`).
///
/// Captures only expected/actual byte widths, byte or coefficient indices, and moduli, carrying zero raw payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndianBoundaryError {
    /// Supplied byte slice length did not equal the exact required fixed word width (`64` or `8`).
    WrongByteWidth {
        /// Expected fixed byte width (`QRVM_WORD_BYTES` or `MERKLE_U64LE_BYTES`).
        expected_bytes: usize,
        /// Actual byte slice length supplied.
        actual_bytes: usize,
    },
    /// Big-endian `uint512` `QRVM` word carried a non-zero byte in high padding indices `0..56`.
    NonCanonicalHighPadding {
        /// Lowest zero-based byte index in `0..56` carrying a non-zero byte.
        lowest_nonzero_byte_index: usize,
    },
    /// Lattice polynomial modulus was smaller than `2`.
    InvalidModulus {
        /// Degenerate modulus (`0` or `1`) supplied to `LittleEndianU64Coeffs::try_new`.
        modulus: u64,
    },
    /// Little-endian coefficient byte buffer was empty or exceeded `MAX_FIELD_FRAME_BYTES`.
    CoefficientByteLengthOutOfBounds {
        /// Minimum allowed byte length (`MERKLE_U64LE_BYTES`).
        min_bytes: usize,
        /// Maximum allowed byte length (`MAX_FIELD_FRAME_BYTES`).
        max_bytes: usize,
        /// Actual byte buffer length supplied.
        actual_bytes: usize,
    },
    /// Little-endian coefficient byte buffer length was not an exact multiple of `MERKLE_U64LE_BYTES`.
    UnalignedCoefficientBytes {
        /// Required per-coefficient byte alignment (`MERKLE_U64LE_BYTES`).
        element_bytes: usize,
        /// Actual unaligned byte buffer length supplied.
        actual_bytes: usize,
    },
    /// Lowest-index decoded `u64le` lattice coefficient was greater than or equal to `modulus`.
    CoefficientExceedsModulus {
        /// Lowest zero-based offending coefficient index.
        index: usize,
        /// Exclusive upper modulus bound.
        modulus: u64,
        /// Decoded coefficient value (`>= modulus`) at `index`.
        actual_coefficient: u64,
    },
}
