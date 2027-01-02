//! Public types, bounds constants, validator signature types, algebraic-capability trait, and error surface for
//! deterministic field-count and per-index field-kind framing.

/// Inclusive upper bound on the number of fields in a `FieldFrameSchema` or `FieldFrame` (`256`).
pub const MAX_FIELD_FRAME_FIELDS: usize = 256;

/// Inclusive upper bound on the byte length of an encoded frame or dynamic `Bytes` field (`2_097_152`).
pub const MAX_FIELD_FRAME_BYTES: usize = 2_097_152;

/// Closed identifier for every canonical field kind supported by `FieldFrameSchema` and `FieldFrame`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, CR-03, BRANCH-FIELD-KIND-NAME
/// // Contract: every closed FieldKind variant maps to its unique canonical lowercase ASCII spelling.
/// // Arrange: select FieldKind::Uint256 and FieldKind::Bytes alongside FieldKind::ALL.
/// // Act: query FieldKind::name on the selected variants.
/// // Assert: FieldKind::ALL exposes all 10 variants and name returns "uint256" and "bytes".
/// use ct_canonical_frame::field_frame::FieldKind;
///
/// // Arrange
/// let uint_kind = FieldKind::Uint256;
/// let bytes_kind = FieldKind::Bytes;
///
/// // Act
/// let uint_spelling = uint_kind.name();
/// let bytes_spelling = bytes_kind.name();
///
/// // Assert
/// assert_eq!(FieldKind::ALL.len(), 10);
/// assert_eq!(uint_spelling, "uint256");
/// assert_eq!(bytes_spelling, "bytes");
/// ```
///
/// ```
/// // Covers: CR-03, BRANCH-FIELD-KIND-ADMIT-KNOWN
/// // Contract: boundary text matching a closed FieldKind::ALL spelling admits the corresponding FieldKind.
/// // Arrange: boundary identifier string "bytes32".
/// // Act: call FieldKind::try_from_name and TryFrom<&str> on "bytes32".
/// // Assert: both calls return Ok(FieldKind::Bytes32).
/// use ct_canonical_frame::field_frame::FieldKind;
///
/// // Arrange
/// let raw_name = "bytes32";
///
/// // Act
/// let admitted = FieldKind::try_from_name(raw_name);
/// let converted = FieldKind::try_from(raw_name);
///
/// // Assert
/// assert_eq!(admitted, Ok(FieldKind::Bytes32));
/// assert_eq!(converted, Ok(FieldKind::Bytes32));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FieldKind {
    /// Canonical single-bit boolean (`"bool"`).
    Bool,
    /// Canonical unsigned 8-bit integer (`"uint8"`).
    Uint8,
    /// Canonical big-endian unsigned 16-bit integer (`"uint16"`).
    Uint16,
    /// Canonical big-endian unsigned 32-bit integer (`"uint32"`).
    Uint32,
    /// Canonical big-endian unsigned 64-bit integer (`"uint64"`).
    Uint64,
    /// Canonical 32-byte big-endian unsigned 256-bit integer (`"uint256"`).
    Uint256,
    /// Fixed 20-byte array (`"bytes20"`).
    Bytes20,
    /// Fixed 32-byte array (`"bytes32"`).
    Bytes32,
    /// Fixed 64-byte array (`"bytes64"`).
    Bytes64,
    /// Variable-length byte slice bounded by `ByteLengthBounds` (`"bytes"`).
    Bytes,
}

impl FieldKind {
    /// Complete ordered array of all ten closed `FieldKind` variants.
    pub const ALL: [Self; 10] = [
        Self::Bool,
        Self::Uint8,
        Self::Uint16,
        Self::Uint32,
        Self::Uint64,
        Self::Uint256,
        Self::Bytes20,
        Self::Bytes32,
        Self::Bytes64,
        Self::Bytes,
    ];
}

/// Two-arm return type for `FieldKind::try_from_name` and `TryFrom<&str> for FieldKind`.
pub type FieldKindTryFromNameReturn = Result<FieldKind, CanonicalCodecError>;

/// Inclusive minimum and maximum byte-length bounds for a variable-length `FieldDescriptor::Bytes` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteLengthBounds {
    /// Minimum permitted byte length (`min_bytes <= max_bytes`).
    pub min_bytes: usize,
    /// Maximum permitted byte length (`max_bytes <= MAX_FIELD_FRAME_BYTES`).
    pub max_bytes: usize,
}

/// Per-index schema descriptor specifying the expected `FieldKind` and any variable-length bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldDescriptor {
    /// Boolean slot.
    Bool,
    /// Unsigned 8-bit integer slot.
    Uint8,
    /// Unsigned 16-bit integer slot.
    Uint16,
    /// Unsigned 32-bit integer slot.
    Uint32,
    /// Unsigned 64-bit integer slot.
    Uint64,
    /// Unsigned 256-bit big-endian integer slot.
    Uint256,
    /// Fixed 20-byte slot.
    Bytes20,
    /// Fixed 32-byte slot.
    Bytes32,
    /// Fixed 64-byte slot.
    Bytes64,
    /// Variable-length byte-slice slot constrained by `ByteLengthBounds`.
    Bytes(ByteLengthBounds),
}

/// Typed field value carried at one index of a `FieldFrame`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FieldValue {
    /// Boolean payload.
    Bool(bool),
    /// Unsigned 8-bit integer payload.
    Uint8(u8),
    /// Unsigned 16-bit integer payload.
    Uint16(u16),
    /// Unsigned 32-bit integer payload.
    Uint32(u32),
    /// Unsigned 64-bit integer payload.
    Uint64(u64),
    /// Unsigned 256-bit big-endian byte array payload.
    Uint256([u8; 32]),
    /// Fixed 20-byte array payload.
    Bytes20([u8; 20]),
    /// Fixed 32-byte array payload.
    Bytes32([u8; 32]),
    /// Fixed 64-byte array payload.
    Bytes64([u8; 64]),
    /// Variable-length byte vector payload.
    Bytes(Vec<u8>),
}

/// Typed constructor parameters for `FieldFrameSchema::try_new`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldFrameSchemaConstructorParams {
    /// Ordered per-index field descriptors (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub descriptors: Vec<FieldDescriptor>,
    /// Maximum permitted encoded frame byte length (`1..=MAX_FIELD_FRAME_BYTES`).
    pub max_encoded_bytes: usize,
}

/// Two-arm return type for `FieldFrameSchema::try_new`.
pub type FieldFrameSchemaTryNewReturn = Result<FieldFrameSchema, CanonicalCodecError>;

/// Validated deterministic field-frame schema with private descriptor list and encoded byte ceiling.
///
/// # Examples
///
/// ```
/// // Covers: CR-03, BRANCH-SCHEMA-VALID
/// // Contract: FieldFrameSchema::try_new accepts bounded non-empty descriptors and in-bounds ByteLengthBounds.
/// // Arrange: two descriptors (Uint64 and Bytes bounded to 2..=16) with max_encoded_bytes 128.
/// // Act: construct FieldFrameSchema via FieldFrameSchema::try_new.
/// // Assert: construction returns Ok preserving descriptors, field_count 2, and max_encoded_bytes 128.
/// use ct_canonical_frame::field_frame::{
///     ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
/// };
///
/// // Arrange
/// let bounds = ByteLengthBounds { min_bytes: 2, max_bytes: 16 };
/// let params = FieldFrameSchemaConstructorParams {
///     descriptors: vec![FieldDescriptor::Uint64, FieldDescriptor::Bytes(bounds)],
///     max_encoded_bytes: 128,
/// };
///
/// // Act
/// let schema = FieldFrameSchema::try_new(params)?;
///
/// // Assert
/// assert_eq!(schema.field_count(), 2);
/// assert_eq!(schema.max_encoded_bytes(), 128);
/// assert_eq!(schema.descriptors(), &[FieldDescriptor::Uint64, FieldDescriptor::Bytes(bounds)]);
/// # Ok::<(), ct_canonical_frame::field_frame::CanonicalCodecError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldFrameSchema {
    /// Validated per-index field descriptors (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub(super) descriptors: Vec<FieldDescriptor>,
    /// Validated encoded byte ceiling (`1..=MAX_FIELD_FRAME_BYTES`).
    pub(super) max_encoded_bytes: usize,
}

/// Typed constructor parameters for `FieldFrame::try_new`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldFrameConstructorParams {
    /// Ordered per-index field payloads (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub fields: Vec<FieldValue>,
}

/// Two-arm return type for `FieldFrame::try_new`.
pub type FieldFrameTryNewReturn = Result<FieldFrame, CanonicalCodecError>;

/// Validated field frame holding private typed `FieldValue` entries within structural bounds.
///
/// # Examples
///
/// ```
/// // Covers: CR-03, BRANCH-FRAME-VALID
/// // Contract: FieldFrame::try_new accepts non-empty field lists whose variable Bytes payloads fit MAX_FIELD_FRAME_BYTES.
/// // Arrange: FieldFrameConstructorParams carrying Bool(true) and Bytes(vec![0xAA, 0xBB]).
/// // Act: construct FieldFrame via FieldFrame::try_new.
/// // Assert: construction succeeds with field_count 2 and matching fields slice.
/// use ct_canonical_frame::field_frame::{FieldFrame, FieldFrameConstructorParams, FieldValue};
///
/// // Arrange
/// let params = FieldFrameConstructorParams {
///     fields: vec![FieldValue::Bool(true), FieldValue::Bytes(vec![0xAA, 0xBB])],
/// };
///
/// // Act
/// let frame = FieldFrame::try_new(params)?;
///
/// // Assert
/// assert_eq!(frame.field_count(), 2);
/// assert_eq!(frame.fields(), &[FieldValue::Bool(true), FieldValue::Bytes(vec![0xAA, 0xBB])]);
/// # Ok::<(), ct_canonical_frame::field_frame::CanonicalCodecError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldFrame {
    /// Validated per-index field payloads.
    pub(super) fields: Vec<FieldValue>,
}

/// Collaborator dependencies slot for `validate_field_frame` (stateless algebraic validation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateFieldFrameDeps;

/// Fixed schema parameters slot for `validate_field_frame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateFieldFrameParams {
    /// Validated target schema against which `payload.frame` is checked.
    pub schema: FieldFrameSchema,
}

/// Borrowed runtime payload slot for `validate_field_frame`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateFieldFramePayload<'a> {
    /// Candidate field frame to validate against `params.schema`.
    pub frame: &'a FieldFrame,
}

/// Success return value of `validate_field_frame`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateFieldFrameSuccessReturn {
    /// Confirmed field count shared by the schema and validated frame.
    pub validated_field_count: usize,
}

/// Two-arm return type for `validate_field_frame`.
pub type ValidateFieldFrameReturn = Result<ValidateFieldFrameSuccessReturn, CanonicalCodecError>;

/// Four-slot standalone function type for `validate_field_frame`.
pub type ValidateFieldFrameFn = fn(
    &ValidateFieldFrameDeps,
    ValidateFieldFrameParams,
    ValidateFieldFramePayload<'_>,
) -> ValidateFieldFrameReturn;

/// Fixed schema parameters slot for `ICanonicalWordCodec::encode_frame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeFrameParams {
    /// Validated schema governing frame conformance and encoded byte ceiling.
    pub schema: FieldFrameSchema,
}

/// Borrowed runtime payload slot for `ICanonicalWordCodec::encode_frame`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeFramePayload<'a> {
    /// Validated field frame to serialize canonically.
    pub frame: &'a FieldFrame,
}

/// Success return value of `ICanonicalWordCodec::encode_frame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeFrameSuccessReturn {
    /// Canonical serialized frame bytes (`bytes.len() <= schema.max_encoded_bytes()`).
    pub bytes: Vec<u8>,
}

/// Two-arm return type for `ICanonicalWordCodec::encode_frame`.
pub type EncodeFrameReturn = Result<EncodeFrameSuccessReturn, CanonicalCodecError>;

/// Fixed schema parameters slot for `ICanonicalWordCodec::decode_frame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeFrameParams {
    /// Validated schema governing expected field count, per-index kinds/bounds, and byte ceiling.
    pub schema: FieldFrameSchema,
}

/// Borrowed untrusted wire-byte payload slot for `ICanonicalWordCodec::decode_frame`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeFramePayload<'a> {
    /// Untrusted wire byte slice to validate and decode canonically.
    pub bytes: &'a [u8],
}

/// Success return value of `ICanonicalWordCodec::decode_frame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeFrameSuccessReturn {
    /// Decoded canonical `FieldFrame` conforming to `params.schema`.
    pub frame: FieldFrame,
}

/// Two-arm return type for `ICanonicalWordCodec::decode_frame`.
pub type DecodeFrameReturn = Result<DecodeFrameSuccessReturn, CanonicalCodecError>;

/// Thread-safe algebraic-capability trait for canonical deterministic frame encoding and decoding.
pub trait ICanonicalWordCodec: Send + Sync {
    /// Validates `payload.frame` against `params.schema` and emits its unique canonical byte representation.
    fn encode_frame(
        &self,
        params: EncodeFrameParams,
        payload: EncodeFramePayload<'_>,
    ) -> EncodeFrameReturn;

    /// Validates untrusted `payload.bytes` against `params.schema` and decodes its canonical `FieldFrame`.
    fn decode_frame(
        &self,
        params: DecodeFrameParams,
        payload: DecodeFramePayload<'_>,
    ) -> DecodeFrameReturn;
}

/// Typed constructor parameters for `FieldFrameCodec::new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldFrameCodecConstructorParams;

/// Stateless deterministic self-tagged byte-frame implementation of `ICanonicalWordCodec`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, CR-09@v2, BRANCH-ENCODE-SUCCESS, BRANCH-DECODE-SUCCESS
/// // Contract: FieldFrameCodec canonically encodes and decodes a valid FieldFrame round-trip with exact self-tagged bytes.
/// // Arrange: a 2-field schema (Bool, Uint16), a matching FieldFrame (true, 0x1234), and FieldFrameCodec.
/// // Act: encode the frame with encode_frame and decode the resulting wire bytes with decode_frame.
/// // Assert: encoded bytes equal [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34] and decoded frame equals the input frame.
/// use ct_canonical_frame::field_frame::{
///     DecodeFrameParams, DecodeFramePayload, EncodeFrameParams, EncodeFramePayload,
///     FieldDescriptor, FieldFrame, FieldFrameCodec, FieldFrameCodecConstructorParams,
///     FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams,
///     FieldValue, ICanonicalWordCodec,
/// };
///
/// // Arrange
/// let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
///     descriptors: vec![FieldDescriptor::Bool, FieldDescriptor::Uint16],
///     max_encoded_bytes: 64,
/// })?;
/// let frame = FieldFrame::try_new(FieldFrameConstructorParams {
///     fields: vec![FieldValue::Bool(true), FieldValue::Uint16(0x1234)],
/// })?;
/// let codec = FieldFrameCodec::new(FieldFrameCodecConstructorParams);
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
/// assert_eq!(encoded.bytes, vec![0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34]);
/// assert_eq!(decoded.frame, frame);
/// # Ok::<(), ct_canonical_frame::field_frame::CanonicalCodecError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldFrameCodec {
    /// Private unit field enforcing construction via `FieldFrameCodec::new`.
    pub(super) _private: (),
}

/// Uniquely owned thread-safe structural error for schema construction, frame validation, and canonical codecs.
///
/// Captures only structural indices, closed `FieldKind` identifiers, 1-byte wire tags, and byte/field counts,
/// carrying zero raw field payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: CR-04, BRANCH-VALIDATE-LOWEST-INDEX-KIND-MISMATCH
/// // Contract: validate_field_frame halts at the lowest offending index when per-index FieldKind mismatches occur.
/// // Arrange: 3-field schema [Bool, Uint32, Uint64] and 3-field frame [Bool(false), Bool(true), Bool(false)] mismatching at indices 1 and 2.
/// // Act: call validate_field_frame on the schema and frame.
/// // Assert: returns Err(CanonicalCodecError::FieldKindMismatch) reporting lowest index 1, expected Uint32, actual Bool.
/// use ct_canonical_frame::field_frame::{
///     CanonicalCodecError, FieldDescriptor, FieldFrame, FieldFrameConstructorParams,
///     FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldKind, FieldValue,
///     ValidateFieldFrameDeps, ValidateFieldFrameParams, ValidateFieldFramePayload,
///     validate_field_frame,
/// };
///
/// // Arrange
/// let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
///     descriptors: vec![FieldDescriptor::Bool, FieldDescriptor::Uint32, FieldDescriptor::Uint64],
///     max_encoded_bytes: 128,
/// })?;
/// let frame = FieldFrame::try_new(FieldFrameConstructorParams {
///     fields: vec![FieldValue::Bool(false), FieldValue::Bool(true), FieldValue::Bool(false)],
/// })?;
///
/// // Act
/// let outcome = validate_field_frame(
///     &ValidateFieldFrameDeps,
///     ValidateFieldFrameParams { schema },
///     ValidateFieldFramePayload { frame: &frame },
/// );
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(CanonicalCodecError::FieldKindMismatch {
///         index: 1,
///         expected_kind: FieldKind::Uint32,
///         actual_kind: FieldKind::Bool,
///     })
/// );
/// # Ok::<(), CanonicalCodecError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalCodecError {
    /// Boundary text matched no closed spelling in `FieldKind::ALL`.
    UnknownFieldKindName {
        /// Unrecognized boundary text supplied to `FieldKind::try_from_name`.
        unrecognized_name: String,
    },
    /// `FieldFrameSchema` descriptor count fell outside `1..=MAX_FIELD_FRAME_FIELDS`.
    SchemaFieldCountOutOfBounds {
        /// Minimum allowed descriptor count (`1`).
        min_fields: usize,
        /// Maximum allowed descriptor count (`MAX_FIELD_FRAME_FIELDS`).
        max_fields: usize,
        /// Actual descriptor count supplied.
        actual_fields: usize,
    },
    /// `FieldFrameSchema` `max_encoded_bytes` fell outside `1..=MAX_FIELD_FRAME_BYTES`.
    SchemaByteLimitOutOfBounds {
        /// Minimum allowed byte limit (`1`).
        min_bytes: usize,
        /// Maximum allowed byte limit (`MAX_FIELD_FRAME_BYTES`).
        max_bytes: usize,
        /// Actual byte limit supplied.
        actual_bytes: usize,
    },
    /// Lowest-index `FieldDescriptor::Bytes` entry violated `min_bytes <= max_bytes <= MAX_FIELD_FRAME_BYTES`.
    SchemaDescriptorBounds {
        /// Lowest zero-based descriptor index with invalid byte bounds.
        index: usize,
        /// Declared minimum byte length at `index`.
        min_bytes: usize,
        /// Declared maximum byte length at `index`.
        max_bytes: usize,
        /// Global byte ceiling (`MAX_FIELD_FRAME_BYTES`).
        max_allowed_bytes: usize,
    },
    /// `FieldFrame` field count fell outside `1..=MAX_FIELD_FRAME_FIELDS`.
    FrameFieldCountOutOfBounds {
        /// Minimum allowed field count (`1`).
        min_fields: usize,
        /// Maximum allowed field count (`MAX_FIELD_FRAME_FIELDS`).
        max_fields: usize,
        /// Actual field count supplied.
        actual_fields: usize,
    },
    /// Lowest-index `FieldValue::Bytes` entry exceeded `MAX_FIELD_FRAME_BYTES`.
    FrameFieldBytesExceedMax {
        /// Lowest zero-based field index exceeding `MAX_FIELD_FRAME_BYTES`.
        index: usize,
        /// Global per-field byte ceiling (`MAX_FIELD_FRAME_BYTES`).
        max_bytes: usize,
        /// Actual byte slice length at `index`.
        actual_bytes: usize,
    },
    /// Frame or header field count did not match `schema.field_count()`.
    FieldCountMismatch {
        /// Expected field count from `FieldFrameSchema`.
        expected_fields: usize,
        /// Actual field count observed in frame or wire header.
        actual_fields: usize,
    },
    /// Lowest-index field or wire tag did not match `schema.descriptors()[index].kind()`.
    FieldKindMismatch {
        /// Lowest zero-based offending field index.
        index: usize,
        /// Expected `FieldKind` declared by the schema at `index`.
        expected_kind: FieldKind,
        /// Actual `FieldKind` observed at `index`.
        actual_kind: FieldKind,
    },
    /// Lowest-index `Bytes` field length fell outside `ByteLengthBounds`.
    FieldLengthOutOfBounds {
        /// Lowest zero-based offending `Bytes` field index.
        index: usize,
        /// Schema minimum byte length at `index`.
        min_bytes: usize,
        /// Schema maximum byte length at `index`.
        max_bytes: usize,
        /// Actual or declared byte length at `index`.
        actual_bytes: usize,
    },
    /// Encoded frame or untrusted wire byte slice exceeded `schema.max_encoded_bytes()`.
    EncodedFrameExceedsLimit {
        /// Maximum encoded byte length permitted by `FieldFrameSchema`.
        max_encoded_bytes: usize,
        /// Actual encoded or wire byte length.
        actual_bytes: usize,
    },
    /// Untrusted wire input was shorter than the required frame header.
    TruncatedHeader {
        /// Minimum header bytes required.
        needed_bytes: usize,
        /// Actual wire byte length supplied.
        actual_bytes: usize,
    },
    /// Lowest-index 1-byte self-tagged wire tag fell outside `0x01..=0x0A`.
    UnknownFieldTag {
        /// Lowest zero-based offending field index.
        index: usize,
        /// Unrecognized 1-byte wire tag.
        wire_tag: u8,
    },
    /// Lowest-index field lacked sufficient remaining bytes for its tag, length prefix, or payload.
    TruncatedField {
        /// Lowest zero-based offending field index.
        index: usize,
        /// Bytes required for the current field sub-element at `index`.
        needed_bytes: usize,
        /// Unparsed bytes remaining at that cursor position.
        remaining_bytes: usize,
    },
    /// Lowest-index field violated canonical byte representation for its `FieldKind`.
    NonCanonicalEncoding {
        /// Lowest zero-based offending field index.
        index: usize,
        /// `FieldKind` whose canonical wire representation was violated.
        kind: FieldKind,
    },
    /// Unconsumed trailing bytes remained after decoding all `schema.field_count()` fields.
    TrailingBytes {
        /// Number of unconsumed trailing bytes at the end of the frame.
        trailing_bytes: usize,
    },
}
