//! `Display` and `std::error::Error` implementations for `PieceGeometryError`.

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::PieceGeometryError;

impl Display for PieceGeometryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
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
            _ => None,
        }
    }
}
