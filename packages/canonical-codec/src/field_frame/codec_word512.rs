//! Schema-driven `512`-bit (`QRVM_WORD_BYTES = 64`) canonical word codec `Canonical512WordCodec` implementing
//! `ICanonicalWordCodec`.

use super::interface::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    DecodeFrameReturn, DecodeFrameSuccessReturn, EncodeFrameParams, EncodeFramePayload,
    EncodeFrameReturn, EncodeFrameSuccessReturn, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldKind, FieldValue, ICanonicalWordCodec, MAX_FIELD_FRAME_BYTES,
    ValidateFieldFrameDeps, ValidateFieldFrameParams, ValidateFieldFramePayload,
};
use super::interface_bs33::{
    Canonical512WordCodec, Canonical512WordCodecConstructorParams, QRVM_WORD_BYTES,
};
use super::validate_field_frame;

impl Canonical512WordCodec {
    /// Constructs a stateless deterministic `64`-byte (`512`-bit) canonical word implementation of `ICanonicalWordCodec`.
    pub const fn new(_params: Canonical512WordCodecConstructorParams) -> Self {
        Self { _private: () }
    }
}

fn word512_dynamic_tail_bytes(payload_len: usize) -> Option<usize> {
    let padded_data = payload_len
        .div_ceil(QRVM_WORD_BYTES)
        .checked_mul(QRVM_WORD_BYTES)?;
    QRVM_WORD_BYTES.checked_add(padded_data)
}

fn word512_encoded_byte_len(field_count: usize, frame: &FieldFrame) -> Option<usize> {
    let head_bytes = field_count.checked_mul(QRVM_WORD_BYTES)?;
    frame.fields().iter().try_fold(head_bytes, |acc, field| {
        let extra = match field {
            FieldValue::Bool(_)
            | FieldValue::Uint8(_)
            | FieldValue::Uint16(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bytes20(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes64(_) => 0_usize,
            FieldValue::Bytes(slice) => word512_dynamic_tail_bytes(slice.len())?,
        };
        acc.checked_add(extra)
    })
}

fn encode_word512_head_slot(
    index: usize,
    field: &FieldValue,
    tail_offset: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), CanonicalCodecError> {
    let mut word = [0_u8; QRVM_WORD_BYTES];
    match field {
        FieldValue::Bool(flag) => {
            word[63] = u8::from(*flag);
        }
        FieldValue::Uint8(v) => {
            word[63] = *v;
        }
        FieldValue::Uint16(v) => {
            word[62..64].copy_from_slice(&v.to_be_bytes());
        }
        FieldValue::Uint32(v) => {
            word[60..64].copy_from_slice(&v.to_be_bytes());
        }
        FieldValue::Uint64(v) => {
            word[56..64].copy_from_slice(&v.to_be_bytes());
        }
        FieldValue::Uint256(v) => {
            word[32..64].copy_from_slice(v);
        }
        FieldValue::Bytes20(v) => {
            word[..20].copy_from_slice(v);
        }
        FieldValue::Bytes32(v) => {
            word[..32].copy_from_slice(v);
        }
        FieldValue::Bytes64(v) => {
            word.copy_from_slice(v);
        }
        FieldValue::Bytes(slice) => {
            let offset_u64 = u64::try_from(*tail_offset).map_err(|_| {
                CanonicalCodecError::FrameFieldBytesExceedMax {
                    index,
                    max_bytes: MAX_FIELD_FRAME_BYTES,
                    actual_bytes: slice.len(),
                }
            })?;
            word[56..64].copy_from_slice(&offset_u64.to_be_bytes());
            let tail_seg = word512_dynamic_tail_bytes(slice.len()).ok_or(
                CanonicalCodecError::FrameFieldBytesExceedMax {
                    index,
                    max_bytes: MAX_FIELD_FRAME_BYTES,
                    actual_bytes: slice.len(),
                },
            )?;
            *tail_offset = tail_offset.checked_add(tail_seg).ok_or(
                CanonicalCodecError::FrameFieldBytesExceedMax {
                    index,
                    max_bytes: MAX_FIELD_FRAME_BYTES,
                    actual_bytes: slice.len(),
                },
            )?;
        }
    }
    out.extend_from_slice(&word);
    Ok(())
}

fn encode_word512_dynamic_tail(
    index: usize,
    slice: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), CanonicalCodecError> {
    let len_u64 =
        u64::try_from(slice.len()).map_err(|_| CanonicalCodecError::FrameFieldBytesExceedMax {
            index,
            max_bytes: MAX_FIELD_FRAME_BYTES,
            actual_bytes: slice.len(),
        })?;
    let mut len_word = [0_u8; QRVM_WORD_BYTES];
    len_word[56..64].copy_from_slice(&len_u64.to_be_bytes());
    out.extend_from_slice(&len_word);

    let padded_bytes = slice
        .len()
        .div_ceil(QRVM_WORD_BYTES)
        .checked_mul(QRVM_WORD_BYTES)
        .ok_or(CanonicalCodecError::FrameFieldBytesExceedMax {
            index,
            max_bytes: MAX_FIELD_FRAME_BYTES,
            actual_bytes: slice.len(),
        })?;
    out.extend_from_slice(slice);
    if let Some(pad_zeros) = padded_bytes.checked_sub(slice.len())
        && pad_zeros > 0
    {
        out.resize(out.len().saturating_add(pad_zeros), 0_u8);
    }
    Ok(())
}

struct Word512DecodeCursor<'a> {
    full_wire: &'a [u8],
    head_cursor: usize,
    tail_cursor: usize,
}

impl Word512DecodeCursor<'_> {
    fn take_head_word(
        &mut self,
        index: usize,
    ) -> Result<[u8; QRVM_WORD_BYTES], CanonicalCodecError> {
        let Some(remaining_bytes) = self.full_wire.len().checked_sub(self.head_cursor) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: QRVM_WORD_BYTES,
                remaining_bytes: 0,
            });
        };
        let Some(head_end) = self.head_cursor.checked_add(QRVM_WORD_BYTES) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: QRVM_WORD_BYTES,
                remaining_bytes,
            });
        };
        let Some(slice) = self.full_wire.get(self.head_cursor..head_end) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: QRVM_WORD_BYTES,
                remaining_bytes,
            });
        };
        let word: [u8; QRVM_WORD_BYTES] =
            slice
                .try_into()
                .map_err(|_| CanonicalCodecError::TruncatedField {
                    index,
                    needed_bytes: QRVM_WORD_BYTES,
                    remaining_bytes,
                })?;
        self.head_cursor = head_end;
        Ok(word)
    }

    fn decode_field(
        &mut self,
        index: usize,
        descriptor: FieldDescriptor,
    ) -> Result<FieldValue, CanonicalCodecError> {
        let word = self.take_head_word(index)?;
        let kind = descriptor.kind();
        let non_canonical = || CanonicalCodecError::NonCanonicalEncoding { index, kind };
        match descriptor {
            FieldDescriptor::Bool => {
                if !word.starts_with(&[0_u8; 63]) {
                    return Err(non_canonical());
                }
                match word[63] {
                    0x00 => Ok(FieldValue::Bool(false)),
                    0x01 => Ok(FieldValue::Bool(true)),
                    _ => Err(non_canonical()),
                }
            }
            FieldDescriptor::Uint8 => {
                if !word.starts_with(&[0_u8; 63]) {
                    return Err(non_canonical());
                }
                Ok(FieldValue::Uint8(word[63]))
            }
            FieldDescriptor::Uint16 => {
                if !word.starts_with(&[0_u8; 62]) {
                    return Err(non_canonical());
                }
                let [.., b0, b1] = word;
                Ok(FieldValue::Uint16(u16::from_be_bytes([b0, b1])))
            }
            FieldDescriptor::Uint32 => {
                if !word.starts_with(&[0_u8; 60]) {
                    return Err(non_canonical());
                }
                let [.., b0, b1, b2, b3] = word;
                Ok(FieldValue::Uint32(u32::from_be_bytes([b0, b1, b2, b3])))
            }
            FieldDescriptor::Uint64 => {
                if !word.starts_with(&[0_u8; 56]) {
                    return Err(non_canonical());
                }
                let [.., b0, b1, b2, b3, b4, b5, b6, b7] = word;
                Ok(FieldValue::Uint64(u64::from_be_bytes([
                    b0, b1, b2, b3, b4, b5, b6, b7,
                ])))
            }
            FieldDescriptor::Uint256 => {
                if !word.starts_with(&[0_u8; 32]) {
                    return Err(non_canonical());
                }
                let low_slice = word.get(32..64).ok_or_else(non_canonical)?;
                let arr: [u8; 32] = low_slice.try_into().map_err(|_| non_canonical())?;
                Ok(FieldValue::Uint256(arr))
            }
            FieldDescriptor::Bytes20 => {
                if !word.ends_with(&[0_u8; 44]) {
                    return Err(non_canonical());
                }
                let prefix = word.get(..20).ok_or_else(non_canonical)?;
                let arr: [u8; 20] = prefix.try_into().map_err(|_| non_canonical())?;
                Ok(FieldValue::Bytes20(arr))
            }
            FieldDescriptor::Bytes32 => {
                if !word.ends_with(&[0_u8; 32]) {
                    return Err(non_canonical());
                }
                let prefix = word.get(..32).ok_or_else(non_canonical)?;
                let arr: [u8; 32] = prefix.try_into().map_err(|_| non_canonical())?;
                Ok(FieldValue::Bytes32(arr))
            }
            FieldDescriptor::Bytes64 => Ok(FieldValue::Bytes64(word)),
            FieldDescriptor::Bytes(bounds) => self.decode_dynamic_bytes(index, word, bounds),
        }
    }

    fn decode_dynamic_bytes(
        &mut self,
        index: usize,
        offset_word: [u8; QRVM_WORD_BYTES],
        bounds: ByteLengthBounds,
    ) -> Result<FieldValue, CanonicalCodecError> {
        if !offset_word.starts_with(&[0_u8; 56]) {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        }
        let [.., o0, o1, o2, o3, o4, o5, o6, o7] = offset_word;
        let offset_u64 = u64::from_be_bytes([o0, o1, o2, o3, o4, o5, o6, o7]);
        if usize::try_from(offset_u64).ok() != Some(self.tail_cursor) {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        }
        let Some(remaining_at_len) = self.full_wire.len().checked_sub(self.tail_cursor) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: QRVM_WORD_BYTES,
                remaining_bytes: 0,
            });
        };
        let Some(len_end) = self.tail_cursor.checked_add(QRVM_WORD_BYTES) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: QRVM_WORD_BYTES,
                remaining_bytes: remaining_at_len,
            });
        };
        let Some(len_slice) = self.full_wire.get(self.tail_cursor..len_end) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: QRVM_WORD_BYTES,
                remaining_bytes: remaining_at_len,
            });
        };
        let len_word: [u8; QRVM_WORD_BYTES] =
            len_slice
                .try_into()
                .map_err(|_| CanonicalCodecError::TruncatedField {
                    index,
                    needed_bytes: QRVM_WORD_BYTES,
                    remaining_bytes: remaining_at_len,
                })?;
        if !len_word.starts_with(&[0_u8; 56]) {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        }
        let [.., l0, l1, l2, l3, l4, l5, l6, l7] = len_word;
        let len_u64 = u64::from_be_bytes([l0, l1, l2, l3, l4, l5, l6, l7]);
        let actual_bytes = usize::try_from(len_u64).unwrap_or(usize::MAX);
        if actual_bytes < bounds.min_bytes || actual_bytes > bounds.max_bytes {
            return Err(CanonicalCodecError::FieldLengthOutOfBounds {
                index,
                min_bytes: bounds.min_bytes,
                max_bytes: bounds.max_bytes,
                actual_bytes,
            });
        }
        let Some(remaining_after_len) = self.full_wire.len().checked_sub(len_end) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: QRVM_WORD_BYTES,
                remaining_bytes: 0,
            });
        };
        let Some(padded_bytes) = actual_bytes
            .div_ceil(QRVM_WORD_BYTES)
            .checked_mul(QRVM_WORD_BYTES)
        else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: usize::MAX,
                remaining_bytes: remaining_after_len,
            });
        };
        let Some(data_end) = len_end.checked_add(padded_bytes) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: remaining_after_len,
            });
        };
        let Some(padded_slice) = self.full_wire.get(len_end..data_end) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: remaining_after_len,
            });
        };
        let Some((data_slice, padding_slice)) = padded_slice.split_at_checked(actual_bytes) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: remaining_after_len,
            });
        };
        if padding_slice.iter().any(|&byte| byte != 0) {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        }
        self.tail_cursor = data_end;
        Ok(FieldValue::Bytes(data_slice.to_vec()))
    }
}

impl ICanonicalWordCodec for Canonical512WordCodec {
    fn encode_frame(
        &self,
        params: EncodeFrameParams,
        payload: EncodeFramePayload<'_>,
    ) -> EncodeFrameReturn {
        let max_encoded_bytes = params.schema.max_encoded_bytes();
        let field_count = params.schema.field_count();
        validate_field_frame(
            &ValidateFieldFrameDeps,
            ValidateFieldFrameParams {
                schema: params.schema,
            },
            ValidateFieldFramePayload {
                frame: payload.frame,
            },
        )?;
        let Some(actual_bytes) = word512_encoded_byte_len(field_count, payload.frame) else {
            return Err(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes: usize::MAX,
            });
        };
        if actual_bytes > max_encoded_bytes {
            return Err(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes,
            });
        }
        let Some(mut tail_offset) = field_count.checked_mul(QRVM_WORD_BYTES) else {
            return Err(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes: usize::MAX,
            });
        };
        let mut bytes = Vec::with_capacity(actual_bytes);
        for (index, field) in payload.frame.fields().iter().enumerate() {
            encode_word512_head_slot(index, field, &mut tail_offset, &mut bytes)?;
        }
        for (index, field) in payload.frame.fields().iter().enumerate() {
            if let FieldValue::Bytes(slice) = field {
                encode_word512_dynamic_tail(index, slice, &mut bytes)?;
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
        if payload.bytes.len() < QRVM_WORD_BYTES {
            return Err(CanonicalCodecError::TruncatedHeader {
                needed_bytes: QRVM_WORD_BYTES,
                actual_bytes: payload.bytes.len(),
            });
        }
        let Some(static_head_bytes) = params.schema.field_count().checked_mul(QRVM_WORD_BYTES)
        else {
            return Err(CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: QRVM_WORD_BYTES,
                remaining_bytes: payload.bytes.len(),
            });
        };
        let mut cursor = Word512DecodeCursor {
            full_wire: payload.bytes,
            head_cursor: 0,
            tail_cursor: static_head_bytes,
        };
        let mut fields = Vec::with_capacity(params.schema.field_count());
        for (index, descriptor) in params.schema.descriptors().iter().copied().enumerate() {
            let value = cursor.decode_field(index, descriptor)?;
            fields.push(value);
        }
        if let Some(trailing_bytes) = payload.bytes.len().checked_sub(cursor.tail_cursor)
            && trailing_bytes > 0
        {
            return Err(CanonicalCodecError::TrailingBytes { trailing_bytes });
        }
        let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })?;
        Ok(DecodeFrameSuccessReturn { frame })
    }
}
