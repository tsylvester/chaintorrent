//! Canonical 32-byte word EVM ABI encoder and decoder implementation of `ICanonicalWordCodec` for `EvmAbiCodec`.

use alloy_primitives::{Bytes, FixedBytes, U256};
use alloy_sol_types::{SolType, sol_data};
use ct_canonical_frame::field_frame::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    DecodeFrameReturn, DecodeFrameSuccessReturn, EncodeFrameParams, EncodeFramePayload,
    EncodeFrameReturn, EncodeFrameSuccessReturn, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldKind, FieldValue, ICanonicalWordCodec,
    ValidateFieldFrameDeps, ValidateFieldFrameParams, ValidateFieldFramePayload,
    validate_field_frame,
};

use super::interface::{EVM_ABI_WORD_BYTES, EvmAbiCodec, EvmAbiCodecConstructorParams};

const EVM_ABI_TWO_WORDS_BYTES: usize = 64;

impl EvmAbiCodec {
    /// Constructs a stateless deterministic 32-byte word EVM canonical ABI implementation of `ICanonicalWordCodec`.
    pub const fn new(_params: EvmAbiCodecConstructorParams) -> Self {
        Self { _private: () }
    }
}

const fn descriptor_head_bytes(descriptor: FieldDescriptor) -> usize {
    match descriptor {
        FieldDescriptor::Bytes64 => EVM_ABI_TWO_WORDS_BYTES,
        FieldDescriptor::Bool
        | FieldDescriptor::Uint8
        | FieldDescriptor::Uint16
        | FieldDescriptor::Uint32
        | FieldDescriptor::Uint64
        | FieldDescriptor::Uint256
        | FieldDescriptor::Bytes20
        | FieldDescriptor::Bytes32
        | FieldDescriptor::Bytes(_) => EVM_ABI_WORD_BYTES,
    }
}

const fn field_head_bytes(field: &FieldValue) -> usize {
    match field {
        FieldValue::Bytes64(_) => EVM_ABI_TWO_WORDS_BYTES,
        FieldValue::Bool(_)
        | FieldValue::Uint8(_)
        | FieldValue::Uint16(_)
        | FieldValue::Uint32(_)
        | FieldValue::Uint64(_)
        | FieldValue::Uint256(_)
        | FieldValue::Bytes20(_)
        | FieldValue::Bytes32(_)
        | FieldValue::Bytes(_) => EVM_ABI_WORD_BYTES,
    }
}

fn schema_static_head_bytes(schema: &FieldFrameSchema) -> Option<usize> {
    schema
        .descriptors()
        .iter()
        .copied()
        .try_fold(0_usize, |acc, descriptor| {
            acc.checked_add(descriptor_head_bytes(descriptor))
        })
}

fn dynamic_tail_segment_bytes(payload_len: usize) -> Option<usize> {
    let padded_payload = payload_len
        .div_ceil(EVM_ABI_WORD_BYTES)
        .checked_mul(EVM_ABI_WORD_BYTES)?;
    EVM_ABI_WORD_BYTES.checked_add(padded_payload)
}

fn frame_static_head_bytes(frame: &FieldFrame) -> Option<usize> {
    frame.fields().iter().try_fold(0_usize, |acc, field| {
        acc.checked_add(field_head_bytes(field))
    })
}

fn encoded_frame_byte_len(frame: &FieldFrame) -> Option<usize> {
    let static_head_bytes = frame_static_head_bytes(frame)?;
    frame
        .fields()
        .iter()
        .try_fold(static_head_bytes, |acc, field| match field {
            FieldValue::Bytes(bytes) => {
                let tail_bytes = dynamic_tail_segment_bytes(bytes.len())?;
                acc.checked_add(tail_bytes)
            }
            FieldValue::Bool(_)
            | FieldValue::Uint8(_)
            | FieldValue::Uint16(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bytes20(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes64(_) => Some(acc),
        })
}

fn encode_head_slot(
    field: &FieldValue,
    max_encoded_bytes: usize,
    tail_offset: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), CanonicalCodecError> {
    match field {
        FieldValue::Bool(flag) => {
            out.extend_from_slice(&<sol_data::Bool as SolType>::abi_encode(flag));
        }
        FieldValue::Uint8(value) => {
            out.extend_from_slice(&<sol_data::Uint<8> as SolType>::abi_encode(value));
        }
        FieldValue::Uint16(value) => {
            out.extend_from_slice(&<sol_data::Uint<16> as SolType>::abi_encode(value));
        }
        FieldValue::Uint32(value) => {
            out.extend_from_slice(&<sol_data::Uint<32> as SolType>::abi_encode(value));
        }
        FieldValue::Uint64(value) => {
            out.extend_from_slice(&<sol_data::Uint<64> as SolType>::abi_encode(value));
        }
        FieldValue::Uint256(raw) => {
            let word = U256::from_be_bytes(*raw);
            out.extend_from_slice(&<sol_data::Uint<256> as SolType>::abi_encode(&word));
        }
        FieldValue::Bytes20(raw) => {
            let fixed = FixedBytes::<20>::from(*raw);
            out.extend_from_slice(&<sol_data::FixedBytes<20> as SolType>::abi_encode(&fixed));
        }
        FieldValue::Bytes32(raw) => {
            let fixed = FixedBytes::<32>::from(*raw);
            out.extend_from_slice(&<sol_data::FixedBytes<32> as SolType>::abi_encode(&fixed));
        }
        FieldValue::Bytes64(raw) => {
            let mut left = [0_u8; EVM_ABI_WORD_BYTES];
            let mut right = [0_u8; EVM_ABI_WORD_BYTES];
            if let Some(first_half) = raw.get(..EVM_ABI_WORD_BYTES) {
                left.copy_from_slice(first_half);
            }
            if let Some(second_half) = raw.get(EVM_ABI_WORD_BYTES..) {
                right.copy_from_slice(second_half);
            }
            let pair = [FixedBytes::<32>::from(left), FixedBytes::<32>::from(right)];
            let encoded =
                <sol_data::FixedArray<sol_data::FixedBytes<32>, 2> as SolType>::abi_encode(&pair);
            out.extend_from_slice(&encoded);
        }
        FieldValue::Bytes(slice) => {
            let offset_word = U256::from(*tail_offset);
            out.extend_from_slice(&<sol_data::Uint<256> as SolType>::abi_encode(&offset_word));
            let tail_seg = dynamic_tail_segment_bytes(slice.len()).ok_or(
                CanonicalCodecError::EncodedFrameExceedsLimit {
                    max_encoded_bytes,
                    actual_bytes: usize::MAX,
                },
            )?;
            *tail_offset = tail_offset.checked_add(tail_seg).ok_or(
                CanonicalCodecError::EncodedFrameExceedsLimit {
                    max_encoded_bytes,
                    actual_bytes: usize::MAX,
                },
            )?;
        }
    }
    Ok(())
}

fn encode_dynamic_tail_slot(slice: &[u8], out: &mut Vec<u8>) {
    let alloy_bytes = Bytes::copy_from_slice(slice);
    let encoded_tuple = <sol_data::Bytes as SolType>::abi_encode(&alloy_bytes);
    if let Some(tail_segment) = encoded_tuple.get(EVM_ABI_WORD_BYTES..) {
        out.extend_from_slice(tail_segment);
    }
}

struct DecodeCursor<'a> {
    full_wire: &'a [u8],
    head_cursor: usize,
    tail_cursor: usize,
}

impl DecodeCursor<'_> {
    fn take_head_chunk<const N: usize>(
        &mut self,
        index: usize,
    ) -> Result<[u8; N], CanonicalCodecError> {
        let Some(remaining_bytes) = self.full_wire.len().checked_sub(self.head_cursor) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: N,
                remaining_bytes: 0,
            });
        };
        let Some(head_end) = self.head_cursor.checked_add(N) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: N,
                remaining_bytes,
            });
        };
        let Some(slice) = self.full_wire.get(self.head_cursor..head_end) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: N,
                remaining_bytes,
            });
        };
        let chunk: [u8; N] = slice
            .try_into()
            .map_err(|_| CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: N,
                remaining_bytes,
            })?;
        self.head_cursor = head_end;
        Ok(chunk)
    }

    fn take_head_word(
        &mut self,
        index: usize,
    ) -> Result<[u8; EVM_ABI_WORD_BYTES], CanonicalCodecError> {
        self.take_head_chunk::<EVM_ABI_WORD_BYTES>(index)
    }

    fn take_head_two_words(
        &mut self,
        index: usize,
    ) -> Result<[u8; EVM_ABI_TWO_WORDS_BYTES], CanonicalCodecError> {
        self.take_head_chunk::<EVM_ABI_TWO_WORDS_BYTES>(index)
    }

    fn decode_field(
        &mut self,
        index: usize,
        descriptor: FieldDescriptor,
    ) -> Result<FieldValue, CanonicalCodecError> {
        match descriptor {
            FieldDescriptor::Bytes64 => {
                let two_words = self.take_head_two_words(index)?;
                decode_bytes64_two_words(index, &two_words)
            }
            FieldDescriptor::Bytes(bounds) => self.decode_dynamic_bytes(index, bounds),
            FieldDescriptor::Bool
            | FieldDescriptor::Uint8
            | FieldDescriptor::Uint16
            | FieldDescriptor::Uint32
            | FieldDescriptor::Uint64
            | FieldDescriptor::Uint256
            | FieldDescriptor::Bytes20
            | FieldDescriptor::Bytes32 => {
                let word = self.take_head_word(index)?;
                decode_static_single_word(index, descriptor, &word)
            }
        }
    }

    fn decode_dynamic_bytes(
        &mut self,
        index: usize,
        bounds: ByteLengthBounds,
    ) -> Result<FieldValue, CanonicalCodecError> {
        let offset_word = self.take_head_word(index)?;
        let offset_u256 = U256::from_be_bytes(offset_word);
        if offset_u256 != U256::from(self.tail_cursor) {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        }
        let remaining_at_len = self.full_wire.len().saturating_sub(self.tail_cursor);
        let Some(len_end) = self.tail_cursor.checked_add(EVM_ABI_WORD_BYTES) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: remaining_at_len,
            });
        };
        let Some(len_slice) = self.full_wire.get(self.tail_cursor..len_end) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: remaining_at_len,
            });
        };
        let len_word: [u8; EVM_ABI_WORD_BYTES] =
            len_slice
                .try_into()
                .map_err(|_| CanonicalCodecError::TruncatedField {
                    index,
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    remaining_bytes: remaining_at_len,
                })?;
        if !len_word.starts_with(&[0_u8; 28]) {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        }
        let len_u256 = U256::from_be_bytes(len_word);
        let Ok(len_u32) = u32::try_from(len_u256) else {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        };
        let Ok(actual_bytes) = usize::try_from(len_u32) else {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        };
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
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: 0,
            });
        };
        let Some(padded_bytes) = actual_bytes
            .div_ceil(EVM_ABI_WORD_BYTES)
            .checked_mul(EVM_ABI_WORD_BYTES)
        else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: usize::MAX,
                remaining_bytes: remaining_after_len,
            });
        };
        let Some(tail_end) = len_end.checked_add(padded_bytes) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: remaining_after_len,
            });
        };
        let Some(padded_tail) = self.full_wire.get(len_end..tail_end) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: remaining_after_len,
            });
        };
        let Some(pad_start) = len_end.checked_add(actual_bytes) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: remaining_after_len,
            });
        };
        let Some(padding_slice) = self.full_wire.get(pad_start..tail_end) else {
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
        let tuple_cap = EVM_ABI_TWO_WORDS_BYTES.checked_add(padded_bytes).ok_or(
            CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: remaining_after_len,
            },
        )?;
        let mut single_tuple_wire = Vec::with_capacity(tuple_cap);
        let head_ptr =
            <sol_data::Uint<256> as SolType>::abi_encode(&U256::from(EVM_ABI_WORD_BYTES));
        single_tuple_wire.extend_from_slice(&head_ptr);
        single_tuple_wire.extend_from_slice(&len_word);
        single_tuple_wire.extend_from_slice(padded_tail);
        let decoded_bytes: Bytes = <sol_data::Bytes as SolType>::abi_decode_validate(
            &single_tuple_wire,
        )
        .map_err(|_| CanonicalCodecError::NonCanonicalEncoding {
            index,
            kind: FieldKind::Bytes,
        })?;
        self.tail_cursor = tail_end;
        Ok(FieldValue::Bytes(Vec::from(decoded_bytes)))
    }
}

fn decode_bytes64_two_words(
    index: usize,
    two_words: &[u8; EVM_ABI_TWO_WORDS_BYTES],
) -> Result<FieldValue, CanonicalCodecError> {
    let [left, right]: [FixedBytes<32>; 2] =
        <sol_data::FixedArray<sol_data::FixedBytes<32>, 2> as SolType>::abi_decode_validate(
            two_words,
        )
        .map_err(|_| CanonicalCodecError::NonCanonicalEncoding {
            index,
            kind: FieldKind::Bytes64,
        })?;
    let mut combined = [0_u8; EVM_ABI_TWO_WORDS_BYTES];
    if let Some(first_half) = combined.get_mut(..EVM_ABI_WORD_BYTES) {
        first_half.copy_from_slice(&left.0);
    }
    if let Some(second_half) = combined.get_mut(EVM_ABI_WORD_BYTES..) {
        second_half.copy_from_slice(&right.0);
    }
    Ok(FieldValue::Bytes64(combined))
}

fn decode_static_single_word(
    index: usize,
    descriptor: FieldDescriptor,
    word: &[u8; EVM_ABI_WORD_BYTES],
) -> Result<FieldValue, CanonicalCodecError> {
    let kind = descriptor.kind();
    let non_canonical = || CanonicalCodecError::NonCanonicalEncoding { index, kind };
    match descriptor {
        FieldDescriptor::Bool => {
            let [.., low_byte] = *word;
            if !word.starts_with(&[0_u8; 31]) || low_byte > 0x01 {
                return Err(non_canonical());
            }
            <sol_data::Bool as SolType>::abi_decode_validate(word)
                .map(FieldValue::Bool)
                .map_err(|_| non_canonical())
        }
        FieldDescriptor::Uint8 => {
            if !word.starts_with(&[0_u8; 31]) {
                return Err(non_canonical());
            }
            <sol_data::Uint<8> as SolType>::abi_decode_validate(word)
                .map(FieldValue::Uint8)
                .map_err(|_| non_canonical())
        }
        FieldDescriptor::Uint16 => {
            if !word.starts_with(&[0_u8; 30]) {
                return Err(non_canonical());
            }
            <sol_data::Uint<16> as SolType>::abi_decode_validate(word)
                .map(FieldValue::Uint16)
                .map_err(|_| non_canonical())
        }
        FieldDescriptor::Uint32 => {
            if !word.starts_with(&[0_u8; 28]) {
                return Err(non_canonical());
            }
            <sol_data::Uint<32> as SolType>::abi_decode_validate(word)
                .map(FieldValue::Uint32)
                .map_err(|_| non_canonical())
        }
        FieldDescriptor::Uint64 => {
            if !word.starts_with(&[0_u8; 24]) {
                return Err(non_canonical());
            }
            <sol_data::Uint<64> as SolType>::abi_decode_validate(word)
                .map(FieldValue::Uint64)
                .map_err(|_| non_canonical())
        }
        FieldDescriptor::Uint256 => <sol_data::Uint<256> as SolType>::abi_decode_validate(word)
            .map(|val| FieldValue::Uint256(val.to_be_bytes::<EVM_ABI_WORD_BYTES>()))
            .map_err(|_| non_canonical()),
        FieldDescriptor::Bytes20 => {
            if !word.ends_with(&[0_u8; 12]) {
                return Err(non_canonical());
            }
            <sol_data::FixedBytes<20> as SolType>::abi_decode_validate(word)
                .map(|val| FieldValue::Bytes20(val.0))
                .map_err(|_| non_canonical())
        }
        FieldDescriptor::Bytes32 => {
            <sol_data::FixedBytes<32> as SolType>::abi_decode_validate(word)
                .map(|val| FieldValue::Bytes32(val.0))
                .map_err(|_| non_canonical())
        }
        FieldDescriptor::Bytes64 | FieldDescriptor::Bytes(_) => Err(non_canonical()),
    }
}

impl ICanonicalWordCodec for EvmAbiCodec {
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
        let Some(actual_bytes) = encoded_frame_byte_len(payload.frame) else {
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
        let Some(mut tail_offset) = frame_static_head_bytes(payload.frame) else {
            return Err(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes: usize::MAX,
            });
        };
        let mut bytes = Vec::with_capacity(actual_bytes);
        for field in payload.frame.fields() {
            encode_head_slot(field, max_encoded_bytes, &mut tail_offset, &mut bytes)?;
        }
        for field in payload.frame.fields() {
            if let FieldValue::Bytes(slice) = field {
                encode_dynamic_tail_slot(slice, &mut bytes);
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
        let Some(static_head_bytes) = schema_static_head_bytes(&params.schema) else {
            return Err(CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: payload.bytes.len(),
            });
        };
        if payload.bytes.is_empty() {
            return Err(CanonicalCodecError::TruncatedHeader {
                needed_bytes: static_head_bytes,
                actual_bytes: 0,
            });
        }
        let mut cursor = DecodeCursor {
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
