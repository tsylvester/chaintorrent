//! Self-tagged byte-frame `FieldFrameCodec` implementation of `ICanonicalWordCodec` and `CanonicalCodecError` formatting.

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, DecodeFrameReturn,
    DecodeFrameSuccessReturn, EncodeFrameParams, EncodeFramePayload, EncodeFrameReturn,
    EncodeFrameSuccessReturn, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldKind, FieldValue,
    ICanonicalWordCodec, MAX_FIELD_FRAME_BYTES, MAX_FIELD_FRAME_FIELDS, ValidateFieldFrameDeps,
    ValidateFieldFrameParams, ValidateFieldFramePayload,
};
use super::validate_field_frame;

impl FieldFrameCodec {
    /// Constructs a stateless deterministic self-tagged byte-frame implementation of `ICanonicalWordCodec`.
    pub const fn new(_params: FieldFrameCodecConstructorParams) -> Self {
        Self { _private: () }
    }
}

const fn wire_tag_to_kind(wire_tag: u8) -> Option<FieldKind> {
    match wire_tag {
        0x01 => Some(FieldKind::Bool),
        0x02 => Some(FieldKind::Uint8),
        0x03 => Some(FieldKind::Uint16),
        0x04 => Some(FieldKind::Uint32),
        0x05 => Some(FieldKind::Uint64),
        0x06 => Some(FieldKind::Uint256),
        0x07 => Some(FieldKind::Bytes20),
        0x08 => Some(FieldKind::Bytes32),
        0x09 => Some(FieldKind::Bytes64),
        0x0A => Some(FieldKind::Bytes),
        _ => None,
    }
}

fn encoded_field_byte_len(value: &FieldValue) -> usize {
    match value {
        FieldValue::Bool(_) | FieldValue::Uint8(_) => 2,
        FieldValue::Uint16(_) => 3,
        FieldValue::Uint32(_) => 5,
        FieldValue::Uint64(_) => 9,
        FieldValue::Bytes20(_) => 21,
        FieldValue::Uint256(_) | FieldValue::Bytes32(_) => 33,
        FieldValue::Bytes64(_) => 65,
        FieldValue::Bytes(bytes) => 5_usize.saturating_add(bytes.len()),
    }
}

impl ICanonicalWordCodec for FieldFrameCodec {
    fn encode_frame(
        &self,
        params: EncodeFrameParams,
        payload: EncodeFramePayload<'_>,
    ) -> EncodeFrameReturn {
        let max_encoded_bytes = params.schema.max_encoded_bytes();
        validate_field_frame(
            &ValidateFieldFrameDeps,
            ValidateFieldFrameParams {
                schema: params.schema,
            },
            ValidateFieldFramePayload {
                frame: payload.frame,
            },
        )?;
        let actual_bytes = payload.frame.fields().iter().fold(2_usize, |acc, field| {
            acc.saturating_add(encoded_field_byte_len(field))
        });
        if actual_bytes > max_encoded_bytes {
            return Err(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes,
            });
        }
        let count_u16 = u16::try_from(payload.frame.field_count()).map_err(|_| {
            CanonicalCodecError::FrameFieldCountOutOfBounds {
                min_fields: 1,
                max_fields: MAX_FIELD_FRAME_FIELDS,
                actual_fields: payload.frame.field_count(),
            }
        })?;
        let mut bytes = Vec::with_capacity(actual_bytes);
        bytes.extend_from_slice(&count_u16.to_be_bytes());
        for (index, field) in payload.frame.fields().iter().enumerate() {
            match field {
                FieldValue::Bool(flag) => {
                    bytes.push(0x01);
                    bytes.push(u8::from(*flag));
                }
                FieldValue::Uint8(v) => {
                    bytes.push(0x02);
                    bytes.push(*v);
                }
                FieldValue::Uint16(v) => {
                    bytes.push(0x03);
                    bytes.extend_from_slice(&v.to_be_bytes());
                }
                FieldValue::Uint32(v) => {
                    bytes.push(0x04);
                    bytes.extend_from_slice(&v.to_be_bytes());
                }
                FieldValue::Uint64(v) => {
                    bytes.push(0x05);
                    bytes.extend_from_slice(&v.to_be_bytes());
                }
                FieldValue::Uint256(v) => {
                    bytes.push(0x06);
                    bytes.extend_from_slice(v);
                }
                FieldValue::Bytes20(v) => {
                    bytes.push(0x07);
                    bytes.extend_from_slice(v);
                }
                FieldValue::Bytes32(v) => {
                    bytes.push(0x08);
                    bytes.extend_from_slice(v);
                }
                FieldValue::Bytes64(v) => {
                    bytes.push(0x09);
                    bytes.extend_from_slice(v);
                }
                FieldValue::Bytes(slice) => {
                    let len_u32 = u32::try_from(slice.len()).map_err(|_| {
                        CanonicalCodecError::FrameFieldBytesExceedMax {
                            index,
                            max_bytes: MAX_FIELD_FRAME_BYTES,
                            actual_bytes: slice.len(),
                        }
                    })?;
                    bytes.push(0x0A);
                    bytes.extend_from_slice(&len_u32.to_be_bytes());
                    bytes.extend_from_slice(slice);
                }
            }
        }
        Ok(EncodeFrameSuccessReturn { bytes })
    }

    fn decode_frame(
        &self,
        params: DecodeFrameParams,
        payload: DecodeFramePayload<'_>,
    ) -> DecodeFrameReturn {
        let max_encoded_bytes = params.schema.max_encoded_bytes();
        if payload.bytes.len() > max_encoded_bytes {
            return Err(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes: payload.bytes.len(),
            });
        }
        let Some((header, mut remaining)) = payload.bytes.split_first_chunk::<2>() else {
            return Err(CanonicalCodecError::TruncatedHeader {
                needed_bytes: 2,
                actual_bytes: payload.bytes.len(),
            });
        };
        let actual_fields = usize::from(u16::from_be_bytes(*header));
        let expected_fields = params.schema.field_count();
        if actual_fields != expected_fields {
            return Err(CanonicalCodecError::FieldCountMismatch {
                expected_fields,
                actual_fields,
            });
        }
        let mut fields = Vec::with_capacity(expected_fields);
        for (index, descriptor) in params.schema.descriptors().iter().enumerate() {
            let Some((&wire_tag, after_tag)) = remaining.split_first() else {
                return Err(CanonicalCodecError::TruncatedField {
                    index,
                    needed_bytes: 1,
                    remaining_bytes: 0,
                });
            };
            let Some(actual_kind) = wire_tag_to_kind(wire_tag) else {
                return Err(CanonicalCodecError::UnknownFieldTag { index, wire_tag });
            };
            let expected_kind = descriptor.kind();
            if actual_kind != expected_kind {
                return Err(CanonicalCodecError::FieldKindMismatch {
                    index,
                    expected_kind,
                    actual_kind,
                });
            }
            remaining = after_tag;
            let value = decode_single_field(index, *descriptor, &mut remaining)?;
            fields.push(value);
        }
        if !remaining.is_empty() {
            return Err(CanonicalCodecError::TrailingBytes {
                trailing_bytes: remaining.len(),
            });
        }
        let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })?;
        Ok(DecodeFrameSuccessReturn { frame })
    }
}

fn take_fixed<const N: usize>(
    index: usize,
    remaining: &mut &[u8],
) -> Result<[u8; N], CanonicalCodecError> {
    let Some((chunk, rest)) = remaining.split_first_chunk::<N>() else {
        return Err(CanonicalCodecError::TruncatedField {
            index,
            needed_bytes: N,
            remaining_bytes: remaining.len(),
        });
    };
    *remaining = rest;
    Ok(*chunk)
}

fn decode_single_field(
    index: usize,
    descriptor: FieldDescriptor,
    remaining: &mut &[u8],
) -> Result<FieldValue, CanonicalCodecError> {
    match descriptor {
        FieldDescriptor::Bool => match take_fixed::<1>(index, remaining)?[0] {
            0x00 => Ok(FieldValue::Bool(false)),
            0x01 => Ok(FieldValue::Bool(true)),
            _ => Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bool,
            }),
        },
        FieldDescriptor::Uint8 => Ok(FieldValue::Uint8(take_fixed::<1>(index, remaining)?[0])),
        FieldDescriptor::Uint16 => Ok(FieldValue::Uint16(u16::from_be_bytes(take_fixed::<2>(
            index, remaining,
        )?))),
        FieldDescriptor::Uint32 => Ok(FieldValue::Uint32(u32::from_be_bytes(take_fixed::<4>(
            index, remaining,
        )?))),
        FieldDescriptor::Uint64 => Ok(FieldValue::Uint64(u64::from_be_bytes(take_fixed::<8>(
            index, remaining,
        )?))),
        FieldDescriptor::Uint256 => Ok(FieldValue::Uint256(take_fixed::<32>(index, remaining)?)),
        FieldDescriptor::Bytes20 => Ok(FieldValue::Bytes20(take_fixed::<20>(index, remaining)?)),
        FieldDescriptor::Bytes32 => Ok(FieldValue::Bytes32(take_fixed::<32>(index, remaining)?)),
        FieldDescriptor::Bytes64 => Ok(FieldValue::Bytes64(take_fixed::<64>(index, remaining)?)),
        FieldDescriptor::Bytes(bounds) => {
            let raw_len = u32::from_be_bytes(take_fixed::<4>(index, remaining)?);
            let actual_bytes = usize::try_from(raw_len).unwrap_or(usize::MAX);
            if actual_bytes < bounds.min_bytes || actual_bytes > bounds.max_bytes {
                return Err(CanonicalCodecError::FieldLengthOutOfBounds {
                    index,
                    min_bytes: bounds.min_bytes,
                    max_bytes: bounds.max_bytes,
                    actual_bytes,
                });
            }
            let Some((slice, rest)) = remaining.split_at_checked(actual_bytes) else {
                return Err(CanonicalCodecError::TruncatedField {
                    index,
                    needed_bytes: actual_bytes,
                    remaining_bytes: remaining.len(),
                });
            };
            *remaining = rest;
            Ok(FieldValue::Bytes(slice.to_vec()))
        }
    }
}

impl Display for CanonicalCodecError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownFieldKindName { unrecognized_name } => {
                write!(f, "unknown field kind name: {unrecognized_name:?}")
            }
            Self::SchemaFieldCountOutOfBounds {
                min_fields,
                max_fields,
                actual_fields,
            } => write!(
                f,
                "schema field count {actual_fields} outside {min_fields}..={max_fields}"
            ),
            Self::SchemaByteLimitOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "schema byte limit {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::SchemaDescriptorBounds {
                index,
                min_bytes,
                max_bytes,
                max_allowed_bytes,
            } => write!(
                f,
                "schema descriptor {index} byte bounds {min_bytes}..={max_bytes} invalid (max {max_allowed_bytes})"
            ),
            Self::FrameFieldCountOutOfBounds {
                min_fields,
                max_fields,
                actual_fields,
            } => write!(
                f,
                "frame field count {actual_fields} outside {min_fields}..={max_fields}"
            ),
            Self::FrameFieldBytesExceedMax {
                index,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "frame field {index} byte length {actual_bytes} exceeds {max_bytes}"
            ),
            Self::FieldCountMismatch {
                expected_fields,
                actual_fields,
            } => write!(
                f,
                "field count mismatch: expected {expected_fields}, got {actual_fields}"
            ),
            Self::FieldKindMismatch {
                index,
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "field {index} kind mismatch: expected {}, got {}",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::FieldLengthOutOfBounds {
                index,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "field {index} byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes,
            } => write!(
                f,
                "encoded frame {actual_bytes} bytes exceeds limit {max_encoded_bytes}"
            ),
            Self::TruncatedHeader {
                needed_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated frame header: needed {needed_bytes} bytes, got {actual_bytes}"
            ),
            Self::UnknownFieldTag { index, wire_tag } => {
                write!(f, "field {index} carries unknown wire tag 0x{wire_tag:02x}")
            }
            Self::TruncatedField {
                index,
                needed_bytes,
                remaining_bytes,
            } => write!(
                f,
                "truncated field {index}: needed {needed_bytes} bytes, {remaining_bytes} remaining"
            ),
            Self::NonCanonicalEncoding { index, kind } => {
                write!(
                    f,
                    "field {index} violates canonical {} encoding",
                    kind.name()
                )
            }
            Self::TrailingBytes { trailing_bytes } => {
                write!(
                    f,
                    "unconsumed trailing bytes at end of frame: {trailing_bytes}"
                )
            }
        }
    }
}

impl Error for CanonicalCodecError {}
