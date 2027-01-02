//! Public `BS33` canonical wire header (`4`-B magic + `1`-B `@v1` + `u16be` `FIELD_COUNT`),
//! `<= 2 MiB` pre-parse byte ceiling, `OptionSlot<T>` (`0x00`/`0x01`), `ClosedEnumTagU8`, strict
//! ascending duplicate-free byte sets, zero trailing-byte check, and lowest-index refusal error
//! surface.

use super::interface::{
    ByteLengthBounds, CanonicalCodecError, EncodeFrameSuccessReturn, FieldFrame, FieldFrameSchema,
    FieldKind, MAX_FIELD_FRAME_BYTES,
};

/// Exact byte width of a `BS33` protocol/product magic prefix (`4`).
pub const BS33_MAGIC_BYTES: usize = 4;

/// Exact byte width of a `BS33` canonical wire header (`4`-B magic + `1`-B `@v1` + `2`-B `u16be` `FIELD_COUNT` = `7`).
pub const BS33_HEADER_BYTES: usize = 7;

/// Global inclusive upper ceiling on untrusted `BS33` wire frames (`2_097_152`, `2 MiB`).
pub const MAX_WIRE_FRAME_BYTES: usize = MAX_FIELD_FRAME_BYTES;

/// Inclusive upper ceiling on element count in a [`CanonicalSortedByteSet`] (`65_535`, `u16::MAX`).
pub const MAX_SORTED_SET_ITEMS: usize = 65_535;

/// Canonical `OptionSlot::None` wire tag byte (`0x00`).
pub const OPTION_SLOT_NONE_TAG: u8 = 0x00;

/// Canonical `OptionSlot::Some` wire tag byte (`0x01`).
pub const OPTION_SLOT_SOME_TAG: u8 = 0x01;

/// Closed additive encoding-version identifier for `BS33` canonical wire headers.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BS33, BRANCH-BS33-VERSION-NAME, BRANCH-BS33-VERSION-TAG, BRANCH-BS33-VERSION-FROM-TAG-VALID
/// // Contract: Bs33EncodingVersion::V1 maps to canonical spelling "v1" and wire tag 0x01 and round-trips via from_tag.
/// // Arrange: Bs33EncodingVersion::V1.
/// // Act: read name(), read tag(), and decode via Bs33EncodingVersion::from_tag.
/// // Assert: name equals "v1", tag equals 0x01, and from_tag(0x01) returns Ok(Bs33EncodingVersion::V1).
/// use ct_canonical_frame::field_frame::{Bs33EncodingVersion, Bs33FrameError};
///
/// // Arrange
/// let version = Bs33EncodingVersion::V1;
///
/// // Act
/// let spelling = version.name();
/// let wire_tag = version.tag();
/// let decoded = Bs33EncodingVersion::from_tag(wire_tag)?;
///
/// // Assert
/// assert_eq!(spelling, "v1");
/// assert_eq!(wire_tag, 0x01);
/// assert_eq!(decoded, Bs33EncodingVersion::V1);
/// # Ok::<(), Bs33FrameError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bs33EncodingVersion {
    /// Initial `BS33` canonical wire format version (`"v1"`, tag `0x01`).
    V1,
}

/// Two-arm return type for [`Bs33EncodingVersion::from_tag`].
pub type Bs33EncodingVersionFromTagReturn = Result<Bs33EncodingVersion, Bs33FrameError>;

/// Constructor parameters for [`Bs33FrameHeader::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bs33FrameHeaderConstructorParams {
    /// Non-zero `4`-byte protocol or product magic prefix.
    pub magic: [u8; BS33_MAGIC_BYTES],
    /// Closed additive `BS33` encoding version.
    pub version: Bs33EncodingVersion,
    /// Big-endian `u16` positional field count (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub field_count: u16,
}

/// Two-arm return type for [`Bs33FrameHeader::try_new`].
pub type Bs33FrameHeaderTryNewReturn = Result<Bs33FrameHeader, Bs33FrameError>;

/// Validated `7`-byte `BS33` canonical header (`4`-B magic + `1`-B `@v1` + `u16be` `FIELD_COUNT`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BS33, BRANCH-BS33-HEADER-VALID, BRANCH-BS33-HEADER-DECODE-VALID
/// // Contract: Bs33FrameHeader::try_new encodes a 7-byte header and decode_bs33_header admits matching magic, @v1, and u16be FIELD_COUNT within max_frame_bytes.
/// // Arrange: magic *b"CT01", Bs33EncodingVersion::V1, field_count 3, and 2 payload bytes [0xAA, 0xBB].
/// // Act: construct Bs33FrameHeader, encode its 7 bytes, append [0xAA, 0xBB], and decode via decode_bs33_header.
/// // Assert: encoded header equals [b'C', b'T', b'0', b'1', 0x01, 0x00, 0x03] and decode_bs33_header returns the header and remaining [0xAA, 0xBB].
/// use ct_canonical_frame::field_frame::{
///     Bs33EncodingVersion, Bs33FrameError, Bs33FrameHeader, Bs33FrameHeaderConstructorParams,
///     DecodeBs33HeaderParams, DecodeBs33HeaderPayload, decode_bs33_header,
/// };
///
/// // Arrange
/// let header = Bs33FrameHeader::try_new(Bs33FrameHeaderConstructorParams {
///     magic: *b"CT01",
///     version: Bs33EncodingVersion::V1,
///     field_count: 3,
/// })?;
/// let mut wire = header.encode().to_vec();
/// wire.extend_from_slice(&[0xAA, 0xBB]);
///
/// // Act
/// let decoded = decode_bs33_header(
///     DecodeBs33HeaderParams {
///         expected_magic: *b"CT01",
///         expected_field_count: 3,
///         max_frame_bytes: 64,
///     },
///     DecodeBs33HeaderPayload { bytes: &wire },
/// )?;
///
/// // Assert
/// assert_eq!(header.encode(), [b'C', b'T', b'0', b'1', 0x01, 0x00, 0x03]);
/// assert_eq!(decoded.header, header);
/// assert_eq!(decoded.remaining, &[0xAA, 0xBB]);
/// # Ok::<(), Bs33FrameError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bs33FrameHeader {
    pub(super) magic: [u8; BS33_MAGIC_BYTES],
    pub(super) version: Bs33EncodingVersion,
    pub(super) field_count: u16,
}

/// Parameters governing pre-parse ceiling, expected `4`-B magic, and expected `u16be` `FIELD_COUNT` in [`super::decode_bs33_header`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecodeBs33HeaderParams {
    /// Expected non-zero `4`-byte magic prefix.
    pub expected_magic: [u8; BS33_MAGIC_BYTES],
    /// Expected `u16be` positional field count (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub expected_field_count: u16,
    /// Pre-parse maximum frame byte ceiling (`1..=MAX_WIRE_FRAME_BYTES`).
    pub max_frame_bytes: usize,
}

/// Borrowed untrusted wire slice for [`super::decode_bs33_header`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeBs33HeaderPayload<'a> {
    /// Untrusted wire byte slice to validate against `max_frame_bytes` and `BS33` header rules.
    pub bytes: &'a [u8],
}

/// Success return value of [`super::decode_bs33_header`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeBs33HeaderSuccessReturn<'a> {
    /// Validated `7`-byte `BS33` header.
    pub header: Bs33FrameHeader,
    /// Remaining unparsed positional slot bytes immediately following the `7`-byte header.
    pub remaining: &'a [u8],
}

/// Two-arm return type for [`super::decode_bs33_header`].
pub type DecodeBs33HeaderReturn<'a> = Result<DecodeBs33HeaderSuccessReturn<'a>, Bs33FrameError>;

/// Parameters for [`super::encode_bs33_headed_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeBs33HeadedFrameParams {
    /// Non-zero `4`-byte magic prefix written into the `BS33` header.
    pub magic: [u8; BS33_MAGIC_BYTES],
    /// Closed `BS33` encoding version written into byte `4` of the header.
    pub version: Bs33EncodingVersion,
    /// Validated schema governing `FIELD_COUNT`, positional slot types, and `max_encoded_bytes` (`<= 2 MiB`).
    pub schema: FieldFrameSchema,
}

/// Borrowed `FieldFrame` payload for [`super::encode_bs33_headed_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeBs33HeadedFramePayload<'a> {
    /// Validated field frame to serialize after the `7`-byte `BS33` header.
    pub frame: &'a FieldFrame,
}

/// Two-arm return type for [`super::encode_bs33_headed_frame`].
pub type EncodeBs33HeadedFrameReturn = Result<EncodeFrameSuccessReturn, Bs33FrameError>;

/// Parameters for [`super::decode_bs33_headed_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeBs33HeadedFrameParams {
    /// Expected non-zero `4`-byte magic prefix.
    pub expected_magic: [u8; BS33_MAGIC_BYTES],
    /// Validated schema governing expected `FIELD_COUNT`, positional slot descriptors, and `max_encoded_bytes` (`<= 2 MiB`).
    pub schema: FieldFrameSchema,
}

/// Borrowed untrusted wire slice for [`super::decode_bs33_headed_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeBs33HeadedFramePayload<'a> {
    /// Untrusted wire byte slice carrying a `7`-byte `BS33` header and positional slots.
    pub bytes: &'a [u8],
}

/// Success return value of [`super::decode_bs33_headed_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeBs33HeadedFrameSuccessReturn {
    /// Decoded `7`-byte `BS33` canonical header.
    pub header: Bs33FrameHeader,
    /// Decoded canonical positional `FieldFrame` with zero trailing bytes.
    pub frame: FieldFrame,
}

/// Two-arm return type for [`super::decode_bs33_headed_frame`].
pub type DecodeBs33HeadedFrameReturn = Result<DecodeBs33HeadedFrameSuccessReturn, Bs33FrameError>;

/// Two-arm return type for [`super::ensure_zero_trailing_bytes`].
pub type EnsureZeroTrailingBytesReturn = Result<(), Bs33FrameError>;

/// Canonical `BS33` option slot encoded as `0x00` (`None`, `0` payload bytes) or `0x01` + `T` (`Some(T)`),
/// refusing `0x02..=0xFF` fail-closed.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BS33, BRANCH-OPTION-SLOT-ENCODE, BRANCH-OPTION-SLOT-DECODE-NONE, BRANCH-OPTION-SLOT-DECODE-SOME, BRANCH-OPTION-SLOT-INVALID-TAG
/// // Contract: OptionSlot encodes None as [0x00] and Some(T) as [0x01, ..] and refuses tag bytes 0x02..=0xFF at the reported slot index.
/// // Arrange: OptionSlot::None and OptionSlot::Some(0x1234_u16), plus malformed slice [0x02, 0x00, 0x00] at slot_index 4.
/// // Act: encode and decode both valid OptionSlot values and attempt to decode the malformed 0x02 tag.
/// // Assert: None round-trips from [0x00], Some(0x1234) round-trips from [0x01, 0x12, 0x34], and 0x02 fails with InvalidOptionSlotTag { index: 4, tag: 0x02 }.
/// use ct_canonical_frame::field_frame::{Bs33FrameError, OptionSlot};
///
/// // Arrange
/// let none_slot: OptionSlot<u16> = OptionSlot::None;
/// let some_slot: OptionSlot<u16> = OptionSlot::Some(0x1234);
/// let mut buf = Vec::new();
/// none_slot.encode_into(&mut buf, |v, out| out.extend_from_slice(&v.to_be_bytes()));
/// some_slot.encode_into(&mut buf, |v, out| out.extend_from_slice(&v.to_be_bytes()));
///
/// // Act
/// let mut cursor = buf.as_slice();
/// let decode_u16 = |idx: usize, rem: &mut &[u8]| -> Result<u16, Bs33FrameError> {
///     let Some((chunk, rest)) = rem.split_first_chunk::<2>() else {
///         return Err(Bs33FrameError::TruncatedSlot {
///             index: idx,
///             needed_bytes: 2,
///             remaining_bytes: rem.len(),
///         });
///     };
///     *rem = rest;
///     Ok(u16::from_be_bytes(*chunk))
/// };
/// let decoded_none = OptionSlot::decode_from(0, &mut cursor, decode_u16)?;
/// let decoded_some = OptionSlot::decode_from(1, &mut cursor, decode_u16)?;
/// let mut bad_cursor: &[u8] = &[0x02, 0x00, 0x00];
/// let bad_outcome = OptionSlot::decode_from(4, &mut bad_cursor, decode_u16);
///
/// // Assert
/// assert_eq!(buf, vec![0x00, 0x01, 0x12, 0x34]);
/// assert_eq!(decoded_none, OptionSlot::None);
/// assert_eq!(decoded_some, OptionSlot::Some(0x1234));
/// assert!(cursor.is_empty());
/// assert_eq!(
///     bad_outcome,
///     Err(Bs33FrameError::InvalidOptionSlotTag { index: 4, tag: 0x02 })
/// );
/// # Ok::<(), Bs33FrameError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OptionSlot<T> {
    /// Absent optional slot (`0x00` wire tag, zero payload bytes).
    None,
    /// Present optional slot (`0x01` wire tag followed immediately by canonical `T` bytes).
    Some(T),
}

/// Validated `1`-byte closed-enum discriminant tag admitting only explicitly assigned `u8` tags
/// without `#[non_exhaustive]`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BS33, BRANCH-CLOSED-ENUM-TAG-VALID, BRANCH-CLOSED-ENUM-TAG-UNASSIGNED
/// // Contract: ClosedEnumTagU8::admit accepts assigned u8 tags and refuses unassigned u8 tags with UnassignedEnumTag naming the slot index.
/// // Arrange: allowed_tags &[1_u8, 2_u8, 3_u8] at slot_index 2.
/// // Act: admit assigned tag 2_u8 and unassigned tag 9_u8.
/// // Assert: tag 2_u8 succeeds with get() == 2_u8 and tag 9_u8 fails with UnassignedEnumTag { index: 2, tag: 9 }.
/// use ct_canonical_frame::field_frame::{Bs33FrameError, ClosedEnumTagU8};
///
/// // Arrange
/// let allowed = &[1_u8, 2_u8, 3_u8];
///
/// // Act
/// let valid = ClosedEnumTagU8::admit(2, 2_u8, allowed)?;
/// let invalid = ClosedEnumTagU8::admit(2, 9_u8, allowed);
///
/// // Assert
/// assert_eq!(valid.get(), 2_u8);
/// assert_eq!(invalid, Err(Bs33FrameError::UnassignedEnumTag { index: 2, tag: 9 }));
/// # Ok::<(), Bs33FrameError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClosedEnumTagU8 {
    pub(super) tag: u8,
}

/// Two-arm return type for [`ClosedEnumTagU8::admit`] and [`ClosedEnumTagU8::decode_from`].
pub type ClosedEnumTagU8AdmitReturn = Result<ClosedEnumTagU8, Bs33FrameError>;

/// Constructor parameters for [`CanonicalSortedByteSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalSortedByteSetConstructorParams {
    /// Zero-based enclosing `BS33` slot index reported on any refusal.
    pub slot_index: usize,
    /// Minimum required set cardinality (`min_items <= max_items`).
    pub min_items: usize,
    /// Maximum permitted set cardinality (`max_items <= MAX_SORTED_SET_ITEMS`).
    pub max_items: usize,
    /// Per-element inclusive byte-length bounds (`min_bytes <= max_bytes <= MAX_WIRE_FRAME_BYTES`).
    pub item_bounds: ByteLengthBounds,
    /// Candidate byte elements required to be duplicate-free and in strictly ascending lexicographic order (`a < b`).
    pub items: Vec<Vec<u8>>,
}

/// Parameters for [`CanonicalSortedByteSet::decode_from`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeCanonicalSortedByteSetParams {
    /// Zero-based enclosing `BS33` slot index reported on any refusal.
    pub slot_index: usize,
    /// Minimum required set cardinality (`min_items <= max_items`).
    pub min_items: usize,
    /// Maximum permitted set cardinality (`max_items <= MAX_SORTED_SET_ITEMS`).
    pub max_items: usize,
    /// Per-element inclusive byte-length bounds (`min_bytes <= max_bytes <= MAX_WIRE_FRAME_BYTES`).
    pub item_bounds: ByteLengthBounds,
}

/// Two-arm return type for [`CanonicalSortedByteSet::try_new`] and [`CanonicalSortedByteSet::decode_from`].
pub type CanonicalSortedByteSetTryNewReturn = Result<CanonicalSortedByteSet, Bs33FrameError>;

/// Validated strict-ascending duplicate-free canonical byte set (`BS33`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BS33, BRANCH-SORTED-SET-VALID, BRANCH-SORTED-SET-DUPLICATE, BRANCH-SORTED-SET-UNSORTED
/// // Contract: CanonicalSortedByteSet::try_new admits strictly ascending duplicate-free elements and halts at the lowest offending element index on duplicates or descending pairs.
/// // Arrange: ByteLengthBounds 2..=4 at slot_index 3 with strictly ascending [0x01, 0x02] < [0x01, 0x03], duplicate pair, and descending pair.
/// // Act: call CanonicalSortedByteSet::try_new on all three candidate vectors.
/// // Assert: ascending succeeds with len 2, duplicate fails with DuplicateSetElement at element_index 1, and descending fails with UnsortedSetElement at element_index 1.
/// use ct_canonical_frame::field_frame::{
///     Bs33FrameError, ByteLengthBounds, CanonicalSortedByteSet,
///     CanonicalSortedByteSetConstructorParams,
/// };
///
/// // Arrange
/// let bounds = ByteLengthBounds { min_bytes: 2, max_bytes: 4 };
///
/// // Act
/// let valid = CanonicalSortedByteSet::try_new(CanonicalSortedByteSetConstructorParams {
///     slot_index: 3,
///     min_items: 1,
///     max_items: 8,
///     item_bounds: bounds,
///     items: vec![vec![0x01, 0x02], vec![0x01, 0x03]],
/// })?;
/// let dup = CanonicalSortedByteSet::try_new(CanonicalSortedByteSetConstructorParams {
///     slot_index: 3,
///     min_items: 1,
///     max_items: 8,
///     item_bounds: bounds,
///     items: vec![vec![0x05, 0x05], vec![0x05, 0x05], vec![0x01, 0x00]],
/// });
/// let unsorted = CanonicalSortedByteSet::try_new(CanonicalSortedByteSetConstructorParams {
///     slot_index: 3,
///     min_items: 1,
///     max_items: 8,
///     item_bounds: bounds,
///     items: vec![vec![0x05, 0x06], vec![0x05, 0x05], vec![0x05, 0x05]],
/// });
///
/// // Assert
/// assert_eq!(valid.len(), 2);
/// assert_eq!(dup, Err(Bs33FrameError::DuplicateSetElement { index: 3, element_index: 1 }));
/// assert_eq!(unsorted, Err(Bs33FrameError::UnsortedSetElement { index: 3, element_index: 1 }));
/// # Ok::<(), Bs33FrameError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalSortedByteSet {
    pub(super) items: Vec<Vec<u8>>,
}

/// Uniquely owned thread-safe `BS33` framing error reporting structural byte limits, header magic/version/count
/// mismatches, and lowest-index slot or set element refusals with zero raw payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bs33FrameError {
    /// Configured `max_frame_bytes` fell outside `1..=MAX_WIRE_FRAME_BYTES` (`2 MiB`).
    FrameByteLimitOutOfBounds {
        /// Minimum permitted byte ceiling (`1`).
        min_bytes: usize,
        /// Global `BS33` wire ceiling (`MAX_WIRE_FRAME_BYTES`).
        max_bytes: usize,
        /// Actual configured ceiling supplied.
        actual_bytes: usize,
    },
    /// Encoded frame or untrusted wire slice exceeded `max_frame_bytes` (`<= 2 MiB`).
    FrameExceedsByteLimit {
        /// Configured byte ceiling (`<= MAX_WIRE_FRAME_BYTES`).
        max_frame_bytes: usize,
        /// Actual encoded or untrusted wire byte length.
        actual_bytes: usize,
    },
    /// Header `4`-byte magic was all zeros `[0x00; 4]`.
    ZeroHeaderMagic,
    /// Header `field_count` fell outside `1..=MAX_FIELD_FRAME_FIELDS`.
    HeaderFieldCountOutOfBounds {
        /// Minimum permitted field count (`1`).
        min_fields: usize,
        /// Maximum permitted field count (`MAX_FIELD_FRAME_FIELDS`).
        max_fields: usize,
        /// Actual field count supplied.
        actual_fields: usize,
    },
    /// Untrusted wire slice was shorter than `BS33_HEADER_BYTES` (`7` bytes).
    TruncatedBs33Header {
        /// Required `BS33` header byte width (`7`).
        needed_bytes: usize,
        /// Actual wire byte length supplied.
        actual_bytes: usize,
    },
    /// Untrusted `4`-byte magic prefix did not match `expected_magic`.
    HeaderMagicMismatch {
        /// Expected `4`-byte magic prefix.
        expected_magic: [u8; BS33_MAGIC_BYTES],
        /// Observed `4`-byte magic prefix.
        actual_magic: [u8; BS33_MAGIC_BYTES],
    },
    /// Untrusted `1`-byte encoding version tag did not match a retained [`Bs33EncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized `1`-byte version tag.
        version_tag: u8,
    },
    /// Decoded `u16be` header `FIELD_COUNT` did not match `expected_field_count`.
    HeaderFieldCountMismatch {
        /// Expected `u16be` field count.
        expected_fields: u16,
        /// Observed `u16be` field count in the `BS33` header.
        actual_fields: u16,
    },
    /// Lowest-index positional slot lacked sufficient remaining bytes.
    TruncatedSlot {
        /// Lowest zero-based offending slot index.
        index: usize,
        /// Bytes needed for the current slot sub-element.
        needed_bytes: usize,
        /// Unparsed bytes remaining at that cursor position.
        remaining_bytes: usize,
    },
    /// Lowest-index `OptionSlot` carried a tag byte outside `{0x00, 0x01}`.
    InvalidOptionSlotTag {
        /// Lowest zero-based offending slot index.
        index: usize,
        /// Rejected option-slot tag byte (`0x02..=0xFF`).
        tag: u8,
    },
    /// Lowest-index `ClosedEnumTagU8` carried an unassigned `u8` discriminant tag.
    UnassignedEnumTag {
        /// Lowest zero-based offending slot index.
        index: usize,
        /// Unassigned `u8` enum tag byte.
        tag: u8,
    },
    /// Lowest-index positional slot violated canonical byte encoding for its [`FieldKind`] (e.g. `Bool` outside `{0x00, 0x01}`).
    NonCanonicalSlotEncoding {
        /// Lowest zero-based offending slot index.
        index: usize,
        /// [`FieldKind`] whose canonical wire encoding was violated.
        kind: FieldKind,
    },
    /// Lowest-index dynamic `Bytes` slot length fell outside its [`ByteLengthBounds`].
    SlotLengthOutOfBounds {
        /// Lowest zero-based offending slot index.
        index: usize,
        /// Minimum allowed byte length at `index`.
        min_bytes: usize,
        /// Maximum allowed byte length at `index`.
        max_bytes: usize,
        /// Actual or declared byte length at `index`.
        actual_bytes: usize,
    },
    /// [`CanonicalSortedByteSet`] `min_items..=max_items` bounds were inverted or exceeded [`MAX_SORTED_SET_ITEMS`].
    InvalidSetItemCountBounds {
        /// Zero-based enclosing slot index.
        index: usize,
        /// Declared minimum item count.
        min_items: usize,
        /// Declared maximum item count.
        max_items: usize,
        /// Global set cardinality ceiling (`MAX_SORTED_SET_ITEMS`).
        max_allowed_items: usize,
    },
    /// [`CanonicalSortedByteSet`] per-element [`ByteLengthBounds`] were inverted or exceeded [`MAX_WIRE_FRAME_BYTES`].
    InvalidSetElementByteBounds {
        /// Zero-based enclosing slot index.
        index: usize,
        /// Declared minimum per-element byte length.
        min_bytes: usize,
        /// Declared maximum per-element byte length.
        max_bytes: usize,
        /// Global per-element byte ceiling (`MAX_WIRE_FRAME_BYTES`).
        max_allowed_bytes: usize,
    },
    /// [`CanonicalSortedByteSet`] item count fell outside `min_items..=max_items`.
    SetItemCountOutOfBounds {
        /// Zero-based enclosing slot index.
        index: usize,
        /// Minimum permitted item count.
        min_items: usize,
        /// Maximum permitted item count.
        max_items: usize,
        /// Actual or declared item count.
        actual_items: usize,
    },
    /// Lowest-index element in [`CanonicalSortedByteSet`] had a byte length outside `item_bounds`.
    SetElementLengthOutOfBounds {
        /// Zero-based enclosing slot index.
        index: usize,
        /// Lowest zero-based offending element index within the set.
        element_index: usize,
        /// Minimum permitted element byte length.
        min_bytes: usize,
        /// Maximum permitted element byte length.
        max_bytes: usize,
        /// Actual or declared element byte length.
        actual_bytes: usize,
    },
    /// Lowest-index adjacent element pair in [`CanonicalSortedByteSet`] was equal (`prev == curr`).
    DuplicateSetElement {
        /// Zero-based enclosing slot index.
        index: usize,
        /// Lowest zero-based duplicate element index (`>= 1`).
        element_index: usize,
    },
    /// Lowest-index adjacent element pair in [`CanonicalSortedByteSet`] was descending (`prev > curr`).
    UnsortedSetElement {
        /// Zero-based enclosing slot index.
        index: usize,
        /// Lowest zero-based out-of-order element index (`>= 1`).
        element_index: usize,
    },
    /// Unconsumed trailing bytes remained at the end of a `BS33` frame.
    TrailingBytes {
        /// Number of unconsumed trailing bytes.
        trailing_bytes: usize,
    },
    /// Underlying [`FieldFrame`] or [`FieldFrameSchema`] validation refusal carried unchanged.
    FrameValidation(CanonicalCodecError),
}
