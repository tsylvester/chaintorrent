//! `Display` and `std::error::Error` implementations for `PieceGeometryError`.

use std::error::Error;
use std::fmt::{Display, Formatter};

use canonical_codec::field_frame::CanonicalCodecError;

use super::interface::{CounterLayout, GroupIndexForm, PieceGeometryForm};

/// Uniquely owned thread-safe error for piece-geometry identifiers, value objects, encoders, and receipt decoders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PieceGeometryError {
    /// Boundary text matched no closed spelling in `PieceGeometryEncodingVersion::ALL`.
    UnknownEncodingVersionName {
        /// Unrecognized boundary text supplied to `PieceGeometryEncodingVersion::try_from_name`.
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in `PieceGeometryWireEncoding::ALL`.
    UnknownWireEncodingName {
        /// Unrecognized boundary text supplied to `PieceGeometryWireEncoding::try_from_name`.
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in `CounterLayout::ALL`.
    UnknownCounterLayoutName {
        /// Unrecognized boundary text supplied to `CounterLayout::try_from_name`.
        unrecognized_name: String,
    },
    /// Wire byte code matched no variant in `CounterLayout::ALL`.
    UnknownCounterLayoutWireCode {
        /// Unrecognized `1`-byte wire code (`0` or `3..=u8::MAX`).
        wire_code: u8,
    },
    /// Boundary text matched no closed spelling in `ExtentWireWidth::ALL`.
    UnknownExtentWireWidthName {
        /// Unrecognized boundary text supplied to `ExtentWireWidth::try_from_name`.
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in `GroupIndexForm::ALL`.
    UnknownGroupIndexFormName {
        /// Unrecognized boundary text supplied to `GroupIndexForm::try_from_name`.
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in `PieceGeometryForm::ALL`.
    UnknownPieceGeometryFormName {
        /// Unrecognized boundary text supplied to `PieceGeometryForm::try_from_name`.
        unrecognized_name: String,
    },
    /// Product wrapper carried a `0`-byte encoding lacking the leading `PieceGeometryEncodingVersion` wire tag.
    EmptyProductEncoding,
    /// Product wrapper or boundary wire tag matched no variant in `PieceGeometryEncodingVersion::ALL`.
    UnsupportedEncodingVersion {
        /// Unrecognized or zero `1`-byte encoding-version wire tag.
        wire_tag: u8,
    },
    /// Checked integer arithmetic or `TryFrom` narrowing detected an overflow.
    ArithmeticOverflow,
    /// Candidate `PieceSize` fell below `MIN_PIECE_SIZE_BYTES` (`16 KiB`).
    PieceSizeBelowMinimum {
        /// Minimum allowed piece size (`MIN_PIECE_SIZE_BYTES`).
        min_bytes: u32,
        /// Actual piece size supplied.
        actual_bytes: u32,
    },
    /// Candidate `PieceSize` (`>= MIN_PIECE_SIZE_BYTES`) was not a power of two.
    PieceSizeNotPowerOfTwo {
        /// Non-power-of-two piece size supplied.
        actual_bytes: u32,
    },
    /// Candidate `PieceGroupSize` fell below `MIN_PIECE_SIZE_BYTES` (`16 KiB`).
    PieceGroupSizeBelowMinimum {
        /// Minimum allowed piece-group size (`MIN_PIECE_SIZE_BYTES`).
        min_bytes: u32,
        /// Actual piece-group size supplied.
        actual_bytes: u32,
    },
    /// Candidate `PieceGroupSize` (`>= MIN_PIECE_SIZE_BYTES`) was not divisible by `AES_CTR_BLOCK_BYTES` (`16`).
    PieceGroupSizeNotBlockAligned {
        /// Required AES-CTR block alignment (`AES_CTR_BLOCK_BYTES`).
        block_bytes: u32,
        /// Unaligned piece-group size supplied.
        actual_bytes: u32,
    },
    /// Candidate `PieceGroupSize` was not an exact positive integer multiple of `PieceSize`.
    PieceGroupNotPieceMultiple {
        /// Piece width in bytes.
        piece_size_bytes: u32,
        /// Non-multiple piece-group width in bytes.
        piece_group_size_bytes: u32,
    },
    /// Candidate `total_bytes` exceeded `counter_layout.max_addressable_bytes()`.
    ExtentExceedsMaxAddressableBytes {
        /// Cipher counter layout whose ceiling was exceeded.
        counter_layout: CounterLayout,
        /// Maximum addressable byte extent under `counter_layout`.
        max_addressable_bytes: u128,
        /// Actual byte extent supplied.
        actual_bytes: u128,
    },
    /// Wire `TwoFiftySix` extent carried non-zero upper `128` bits (`> u128::MAX`).
    Uint256ExtentOverflow {
        /// Non-zero big-endian upper `16` bytes (`raw_be_bytes[0..16]`).
        upper_be_bytes: [u8; 16],
    },
    /// `AddressableExtent` exceeded `u64::MAX` when encoding under `ExtentWireWidth::SixtyFour`.
    ExtentExceedsUint64WireWidth {
        /// Total addressable byte extent (`> u128::from(u64::MAX)`).
        total_bytes: u128,
    },
    /// Candidate `PieceIndex` exceeded `MAX_PIECE_INDEX`.
    PieceIndexExceedsAddressableCeiling {
        /// Inclusive protocol piece-index ceiling (`MAX_PIECE_INDEX`).
        max_index: u64,
        /// Actual piece index supplied.
        actual_index: u64,
    },
    /// Candidate `GroupIndex` exceeded `MAX_GROUP_INDEX`.
    GroupIndexExceedsAddressableCeiling {
        /// Inclusive protocol group-index ceiling (`MAX_GROUP_INDEX`).
        max_index: u64,
        /// Actual group index supplied.
        actual_index: u64,
    },
    /// Piece index was out of range for manifest `piece_count` (`index >= piece_count`).
    PieceIndexOutOfRange {
        /// Requested zero-based piece index.
        index: u64,
        /// Manifest total piece count.
        piece_count: u64,
    },
    /// Piece-group index was out of range for manifest `group_count` (`index >= group_count`).
    GroupIndexOutOfRange {
        /// Requested zero-based piece-group index.
        index: u64,
        /// Manifest total piece-group count.
        group_count: u64,
    },
    /// `GroupIndexProduct` form descriptor did not match `accepted_form` on receipt decode.
    GroupIndexFormMismatch {
        /// Form descriptor required by the caller.
        expected_form: GroupIndexForm,
        /// Actual form descriptor carried by `GroupIndexProduct`.
        actual_form: GroupIndexForm,
    },
    /// `PieceGeometryProduct` form descriptor did not match `accepted_form` on receipt decode.
    PieceGeometryFormMismatch {
        /// Form descriptor required by the caller.
        expected_form: PieceGeometryForm,
        /// Actual form descriptor carried by `PieceGeometryProduct`.
        actual_form: PieceGeometryForm,
    },
    /// `CounterLayout` disagreed between `PieceGeometryForm` and `PieceGeometry` or wire slot `0`.
    CounterLayoutMismatch {
        /// Counter layout declared by `PieceGeometryForm`.
        expected_layout: CounterLayout,
        /// Actual counter layout observed on the view or wire slot `0`.
        actual_layout: CounterLayout,
    },
    /// Wire slot `4` `piece_count` disagreed with `PieceGeometry::piece_count()`.
    PieceCountMismatch {
        /// Derived piece count from `(piece_size, total_bytes)`.
        expected_piece_count: u64,
        /// Declared piece count decoded from wire slot `4`.
        actual_piece_count: u64,
    },
    /// Wire slot `5` `group_count` disagreed with `PieceGeometry::group_count()`.
    GroupCountMismatch {
        /// Derived piece-group count from `(piece_group_size, total_bytes)`.
        expected_group_count: u64,
        /// Declared piece-group count decoded from wire slot `5`.
        actual_group_count: u64,
    },
    /// Underlying canonical `FieldFrame` or `EvmAbi` codec refusal carried unchanged.
    CanonicalCodec(CanonicalCodecError),
}

impl Display for PieceGeometryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownEncodingVersionName { unrecognized_name } => {
                write!(
                    f,
                    "unknown piece-geometry encoding version name: {unrecognized_name:?}"
                )
            }
            Self::UnknownWireEncodingName { unrecognized_name } => {
                write!(
                    f,
                    "unknown piece-geometry wire encoding name: {unrecognized_name:?}"
                )
            }
            Self::UnknownCounterLayoutName { unrecognized_name } => {
                write!(f, "unknown counter layout name: {unrecognized_name:?}")
            }
            Self::UnknownCounterLayoutWireCode { wire_code } => {
                write!(f, "unknown counter layout wire code: {wire_code:#04x}")
            }
            Self::UnknownExtentWireWidthName { unrecognized_name } => {
                write!(f, "unknown extent wire width name: {unrecognized_name:?}")
            }
            Self::UnknownGroupIndexFormName { unrecognized_name } => {
                write!(f, "unknown group-index form name: {unrecognized_name:?}")
            }
            Self::UnknownPieceGeometryFormName { unrecognized_name } => {
                write!(f, "unknown piece-geometry form name: {unrecognized_name:?}")
            }
            Self::EmptyProductEncoding => {
                write!(
                    f,
                    "empty piece-geometry product encoding lacks version wire tag"
                )
            }
            Self::UnsupportedEncodingVersion { wire_tag } => {
                write!(
                    f,
                    "unsupported piece-geometry encoding version wire tag: {wire_tag:#04x}"
                )
            }
            Self::ArithmeticOverflow => {
                write!(f, "checked integer arithmetic overflow in piece geometry")
            }
            Self::PieceSizeBelowMinimum {
                min_bytes,
                actual_bytes,
            } => write!(
                f,
                "piece size {actual_bytes} bytes is below minimum {min_bytes} bytes"
            ),
            Self::PieceSizeNotPowerOfTwo { actual_bytes } => {
                write!(f, "piece size {actual_bytes} bytes is not a power of two")
            }
            Self::PieceGroupSizeBelowMinimum {
                min_bytes,
                actual_bytes,
            } => write!(
                f,
                "piece-group size {actual_bytes} bytes is below minimum {min_bytes} bytes"
            ),
            Self::PieceGroupSizeNotBlockAligned {
                block_bytes,
                actual_bytes,
            } => write!(
                f,
                "piece-group size {actual_bytes} bytes is not aligned to {block_bytes}-byte blocks"
            ),
            Self::PieceGroupNotPieceMultiple {
                piece_size_bytes,
                piece_group_size_bytes,
            } => write!(
                f,
                "piece-group size {piece_group_size_bytes} bytes is not a multiple of piece size {piece_size_bytes} bytes"
            ),
            Self::ExtentExceedsMaxAddressableBytes {
                counter_layout,
                max_addressable_bytes,
                actual_bytes,
            } => write!(
                f,
                "extent {actual_bytes} bytes exceeds {} ceiling {max_addressable_bytes} bytes",
                counter_layout.name()
            ),
            Self::Uint256ExtentOverflow { upper_be_bytes } => {
                write!(
                    f,
                    "uint256 extent upper 128 bits are non-zero: {upper_be_bytes:02x?}"
                )
            }
            Self::ExtentExceedsUint64WireWidth { total_bytes } => {
                write!(f, "extent {total_bytes} bytes exceeds uint64 wire width")
            }
            Self::PieceIndexExceedsAddressableCeiling {
                max_index,
                actual_index,
            } => write!(
                f,
                "piece index {actual_index} exceeds addressable ceiling {max_index}"
            ),
            Self::GroupIndexExceedsAddressableCeiling {
                max_index,
                actual_index,
            } => write!(
                f,
                "group index {actual_index} exceeds addressable ceiling {max_index}"
            ),
            Self::PieceIndexOutOfRange { index, piece_count } => {
                write!(
                    f,
                    "piece index {index} out of range for piece_count {piece_count}"
                )
            }
            Self::GroupIndexOutOfRange { index, group_count } => {
                write!(
                    f,
                    "group index {index} out of range for group_count {group_count}"
                )
            }
            Self::GroupIndexFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "group-index form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PieceGeometryFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "piece-geometry form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "counter layout mismatch: expected {}, got {}",
                expected_layout.name(),
                actual_layout.name()
            ),
            Self::PieceCountMismatch {
                expected_piece_count,
                actual_piece_count,
            } => write!(
                f,
                "piece count mismatch: expected {expected_piece_count}, got {actual_piece_count}"
            ),
            Self::GroupCountMismatch {
                expected_group_count,
                actual_group_count,
            } => write!(
                f,
                "group count mismatch: expected {expected_group_count}, got {actual_group_count}"
            ),
            Self::CanonicalCodec(error) => write!(f, "canonical codec error: {error}"),
        }
    }
}

impl Error for PieceGeometryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(error) => Some(error),
            Self::UnknownEncodingVersionName { .. }
            | Self::UnknownWireEncodingName { .. }
            | Self::UnknownCounterLayoutName { .. }
            | Self::UnknownCounterLayoutWireCode { .. }
            | Self::UnknownExtentWireWidthName { .. }
            | Self::UnknownGroupIndexFormName { .. }
            | Self::UnknownPieceGeometryFormName { .. }
            | Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::ArithmeticOverflow
            | Self::PieceSizeBelowMinimum { .. }
            | Self::PieceSizeNotPowerOfTwo { .. }
            | Self::PieceGroupSizeBelowMinimum { .. }
            | Self::PieceGroupSizeNotBlockAligned { .. }
            | Self::PieceGroupNotPieceMultiple { .. }
            | Self::ExtentExceedsMaxAddressableBytes { .. }
            | Self::Uint256ExtentOverflow { .. }
            | Self::ExtentExceedsUint64WireWidth { .. }
            | Self::PieceIndexExceedsAddressableCeiling { .. }
            | Self::GroupIndexExceedsAddressableCeiling { .. }
            | Self::PieceIndexOutOfRange { .. }
            | Self::GroupIndexOutOfRange { .. }
            | Self::GroupIndexFormMismatch { .. }
            | Self::PieceGeometryFormMismatch { .. }
            | Self::CounterLayoutMismatch { .. }
            | Self::PieceCountMismatch { .. }
            | Self::GroupCountMismatch { .. } => None,
        }
    }
}
