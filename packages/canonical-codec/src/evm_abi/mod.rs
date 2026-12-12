//! Canonical 32-byte word EVM ABI encoding and decoding algebraic capability over [`crate::field_frame`].
//!
//! This folder sits in the upstream algebraic-capability package `canonical-codec`, depends solely on
//! [`crate::field_frame`], and operates strictly over owned value types below concrete, adapter, and shared-product
//! packages (never as a bounded product-transform family). Pure-data `alloy-primitives` and `alloy-sol-types` word
//! representations remain private to this folder with zero leaked vendor types or RPC/transport handles, and raw
//! `FieldFrame` values never cross family boundaries outside an owning product wrapper's private canonical encoding.
//!
//! Requirements:
//! - `XA-01`
//! - `CR-09`
//! - `LC-13`
//!
//! Architectural surface and owned types:
//! - Word-alignment constant: `EVM_ABI_WORD_BYTES` (`32`).
//! - Stateless schema-driven 32-byte word EVM canonical ABI codec `EvmAbiCodec` (`Clone`, `Copy`, `Debug`, `PartialEq`,
//!   `Eq`), constructed via `EvmAbiCodec::new(params: EvmAbiCodecConstructorParams) -> EvmAbiCodec` from typed
//!   `EvmAbiCodecConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), implementing
//!   `ICanonicalWordCodec` (`Send + Sync`) from [`crate::field_frame`] with fixed 3-arity methods
//!   `encode_frame(&self, params: EncodeFrameParams, payload: EncodeFramePayload<'_>) -> EncodeFrameReturn` and
//!   `decode_frame(&self, params: DecodeFrameParams, payload: DecodeFramePayload<'_>) -> DecodeFrameReturn` over
//!   `FieldFrameSchema`, `FieldFrame`, and `CanonicalCodecError` from [`crate::field_frame`].
//! - Canonical 32-byte word EVM ABI tuple-sequence layout via private pure-data `alloy-primitives` (`U256`,
//!   `FixedBytes<20>`, `FixedBytes<32>`, `Bytes`) and `alloy-sol-types` (`sol_data::Bool`, `sol_data::Uint`,
//!   `sol_data::FixedBytes`, `sol_data::FixedArray`, `sol_data::Bytes`, `SolType`):
//!   - `FieldDescriptor::Bool`, `Uint8`, `Uint16`, `Uint32`, `Uint64`, and `Uint256`: single `32`-byte static head word
//!     big-endian right-aligned and left-zero-padded (`Bool` restricted to `0x00` or `0x01` in `word[31]` with
//!     `word[0..31] == [0_u8; 31]`; `Uint8` `word[0..31] == [0_u8; 31]`; `Uint16` `word[0..30] == [0_u8; 30]`; `Uint32`
//!     `word[0..28] == [0_u8; 28]`; `Uint64` `word[0..24] == [0_u8; 24]`; `Uint256` full `32`-byte big-endian `U256`).
//!   - `FieldDescriptor::Bytes20`: single `32`-byte static head word encoding `FixedBytes<20>` as EVM `bytes20`,
//!     left-aligned in `word[0..20]` and right-zero-padded with `word[20..32] == [0_u8; 12]`.
//!   - `FieldDescriptor::Bytes32`: single `32`-byte static head word encoding `FixedBytes<32>` as EVM `bytes32`.
//!   - `FieldDescriptor::Bytes64`: two-word `64`-byte static head entry encoding `[FixedBytes<32>; 2]` as EVM `bytes64`
//!     in-place (`bytes[0..32]` in the leading `32`-byte word and `bytes[32..64]` in the adjacent `32`-byte word, with
//!     zero dynamic offset or length indirection).
//!   - `FieldDescriptor::Bytes(ByteLengthBounds)`: single `32`-byte static head word holding the canonical big-endian
//!     `U256` byte offset from byte `0` of the frame to that field's dynamic tail segment, paired in ascending
//!     dynamic-field index order after the `static_head_bytes` static head region with a `32`-byte big-endian `U256`
//!     byte-length word (`word[0..28] == [0_u8; 28]` and `word[28..32]` within `ByteLengthBounds`) followed by
//!     `actual_bytes.div_ceil(32) * 32` right-zero-padded `32`-byte tail payload bytes.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: `EvmAbiCodecConstructorParamsOverrides`,
//!   `build_evm_abi_codec_constructor_params`, `build_evm_abi_codec`, `MalformedEvmAbiStrategyParams` (carrying
//!   `schema: FieldFrameSchema` and `canonical_bytes: Vec<u8>`), `MalformedEvmAbiStrategyParamsOverrides`,
//!   `build_malformed_evm_abi_strategy_params`, and shrinking malformed EVM ABI wire-byte `proptest` generator
//!   `arb_malformed_evm_abi_bytes` (exercised with persisted regression replay alongside
//!   `arb_field_frame_for_schema` and `run_canonical_word_codec_conformance` from [`crate::field_frame`]).
//!
//! Branches (`EvmAbiCodec::new`):
//! - `BRANCH-EVM-ABI-CODEC-NEW`: Condition: caller supplies `EvmAbiCodecConstructorParams`.
//!   Decision: constructs stateless deterministic 32-byte word EVM canonical ABI implementation of `ICanonicalWordCodec`.
//!   Dependency: none.
//!   Outcome: returns `EvmAbiCodec`.
//!
//! Branches (`EvmAbiCodec::encode_frame`):
//! - `BRANCH-EVM-ABI-ENCODE-VALIDATION-REFUSAL`: Condition: `payload.frame` violates `params.schema` by field-count mismatch, per-index `FieldKind` mismatch, or per-index `ByteLengthBounds` violation.
//!   Decision: delegates schema conformance validation to `validate_field_frame` ahead of 32-byte word ABI serialization.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError)` carrying the exact `FieldCountMismatch`, lowest-index `FieldKindMismatch`, or lowest-index `FieldLengthOutOfBounds` unchanged.
//! - `BRANCH-EVM-ABI-ENCODE-EXCEEDS-BYTE-LIMIT`: Condition: `payload.frame` passes `validate_field_frame` against `params.schema`, and the canonical 32-byte word EVM ABI encoded byte length (`static_head_bytes` plus `32 + bytes.len().div_ceil(32) * 32` for each dynamic `FieldValue::Bytes(bytes)` slot) exceeds `params.schema.max_encoded_bytes()`.
//!   Decision: encoded frame byte-ceiling check refuses oversized ABI output ahead of buffer allocation.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-EVM-ABI-ENCODE-SUCCESS`: Condition: `payload.frame` passes `validate_field_frame` against `params.schema` and its canonical 32-byte word EVM ABI encoded byte length is at most `params.schema.max_encoded_bytes()`.
//!   Decision: serializes static head words in ascending index order via pure-data `alloy-primitives` and `alloy-sol-types` (`Bool` and `Uint8`–`Uint256` big-endian right-aligned zero-padded `32`-byte words, `Bytes20` left-aligned right-zero-padded `32`-byte `bytes20` word, `Bytes32` single `32`-byte word, `Bytes64` static `64`-byte two-word `bytes64` slice, and dynamic `Bytes` canonical `32`-byte big-endian `U256` tail byte offset), followed in ascending dynamic-field index order by each `Bytes` slot's `32`-byte big-endian `U256` length word and `32`-byte right-zero-padded tail words.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Ok(EncodeFrameSuccessReturn { bytes })`.
//!
//! Branches (`EvmAbiCodec::decode_frame`):
//! - `BRANCH-EVM-ABI-DECODE-EXCEEDS-BYTE-LIMIT`: Condition: `payload.bytes.len() > params.schema.max_encoded_bytes()`.
//!   Decision: outer untrusted byte-length guard refuses oversized wire input ahead of head or tail parsing and allocation.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-TRUNCATED-HEADER`: Condition: `payload.bytes.len() <= params.schema.max_encoded_bytes()` and `payload.bytes.is_empty()`.
//!   Decision: empty-frame header guard refuses `0`-byte wire input lacking the schema's `static_head_bytes` static head region.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedHeader { needed_bytes: static_head_bytes, actual_bytes: 0 })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-HEAD`: Condition: `payload.bytes` is non-empty with `payload.bytes.len() <= params.schema.max_encoded_bytes()`, every field below `index` decodes validly, and at the lowest offending `index` in `0..params.schema.field_count()` remaining static head bytes `payload.bytes.len() - head_cursor` are fewer than the slot's required head byte width `needed_bytes` (`64` for `FieldDescriptor::Bytes64`; `32` for every other `FieldDescriptor`), including non-`32`-byte-word-aligned partial head slices.
//!   Decision: ascending per-index static-head slice guard refuses truncated or word-misaligned head input at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedField { index, needed_bytes, remaining_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD`: Condition: every field below `index` decodes validly, the static head slot at the lowest offending `index` in `0..params.schema.field_count()` is present for a static `FieldDescriptor`, and its `32`-byte ABI word violates canonical padding or domain representation (`Bool` with `word[0..31] != [0_u8; 31]` or `word[31] > 0x01`; `Uint8` with `word[0..31] != [0_u8; 31]`; `Uint16` with `word[0..30] != [0_u8; 30]`; `Uint32` with `word[0..28] != [0_u8; 28]`; `Uint64` with `word[0..24] != [0_u8; 24]`; or left-aligned `Bytes20` `FixedBytes<20>` with `word[20..32] != [0_u8; 12]`).
//!   Decision: ascending per-index canonical static-word check via pure-data `alloy-primitives` and `alloy-sol-types` refuses non-canonical upper or trailing padding or non-boolean byte at that lowest offending `index`.
//!   Dependency: `FieldDescriptor::kind`.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET`: Condition: every field below `index` decodes validly, the `32`-byte head slot at the lowest offending `index` in `0..params.schema.field_count()` is present for `FieldDescriptor::Bytes(bounds)`, and its big-endian `U256` offset word does not equal `U256::from(tail_cursor)` (refusing overflowing `U256` offsets, offsets into `0..static_head_bytes`, non-`32`-byte-word-aligned offsets, backward or overlapping offsets, out-of-order dynamic offsets, and forward-gap offsets).
//!   Decision: ascending per-index canonical dynamic-offset check compares the `32`-byte `U256` head pointer against the exact expected `tail_cursor` byte offset and halts at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind: FieldKind::Bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-LENGTH`: Condition: every field below `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index` carries the canonical `U256::from(tail_cursor)` head offset, and `payload.bytes.len().saturating_sub(tail_cursor) < 32` so fewer than `32` bytes remain at `tail_cursor` for the `32`-byte dynamic length word.
//!   Decision: ascending per-index dynamic-length slice guard refuses truncated or word-misaligned tail length word at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedField { index, needed_bytes: 32, remaining_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-LENGTH`: Condition: every field below `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index` carries the canonical head offset and a `32`-byte dynamic length word at `tail_cursor..tail_cursor + 32`, and that big-endian `U256` length word has non-zero upper bytes in `word[0..28]` (exceeding `u32::MAX`).
//!   Decision: ascending per-index canonical length-word check refuses unrepresentable `U256` byte-length words uniformly across `32`-bit and `64`-bit targets ahead of bounds comparison or allocation.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind: FieldKind::Bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: every field below `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index` carries the canonical head offset and a canonical `32`-byte length word encoding `actual_bytes` (`0..=u32::MAX`), and `actual_bytes < bounds.min_bytes` or `actual_bytes > bounds.max_bytes`.
//!   Decision: ascending per-index `ByteLengthBounds` check refuses out-of-bounds dynamic payload length ahead of reading or allocating `actual_bytes`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::FieldLengthOutOfBounds { index, min_bytes: bounds.min_bytes, max_bytes: bounds.max_bytes, actual_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-TAIL`: Condition: every field below `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index` carries the canonical head offset and an in-bounds `actual_bytes`, and remaining bytes after the length word `payload.bytes.len() - (tail_cursor + 32)` are fewer than the `32`-byte-word-padded tail byte length `needed_bytes = actual_bytes.div_ceil(32) * 32` (including unpadded or non-`32`-byte-word-aligned tail slices).
//!   Decision: ascending per-index `32`-byte-word-aligned dynamic-tail slice guard refuses truncated or word-misaligned tail data words at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedField { index, needed_bytes, remaining_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-PADDING`: Condition: every field below `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index` carries the canonical head offset, an in-bounds `actual_bytes`, and all `padded_bytes = actual_bytes.div_ceil(32) * 32` tail data bytes, and any trailing right-padding byte in `payload.bytes[tail_cursor + 32 + actual_bytes .. tail_cursor + 32 + padded_bytes]` is non-zero.
//!   Decision: ascending per-index dynamic-tail padding check refuses non-zero trailing right-padding bytes in the final `32`-byte tail word at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind: FieldKind::Bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-TRAILING-BYTES`: Condition: `payload.bytes.len() <= params.schema.max_encoded_bytes()`, all `params.schema.field_count()` fields decode validly and canonically in ascending index order consuming `tail_cursor` bytes (`head_cursor == static_head_bytes`), and `trailing_bytes = payload.bytes.len() - tail_cursor > 0` unconsumed bytes remain (covering both non-`32`-byte-aligned trailing byte fragments and extra trailing `32`-byte words).
//!   Decision: end-of-frame completeness and word-alignment guard refuses unconsumed trailing bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TrailingBytes { trailing_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-SUCCESS`: Condition: `payload.bytes.len() <= params.schema.max_encoded_bytes()`, every static and dynamic field in `0..params.schema.field_count()` decodes validly in ascending index order with canonical `32`-byte word padding, canonical `Bytes64` static two-word layout, canonical `Bytes20` `FixedBytes<20>` right-zero-padding, canonical dynamic `Bytes` head offsets, in-bounds dynamic lengths, and zero-padded `32`-byte dynamic tail words, and `payload.bytes.len() == tail_cursor` (zero trailing bytes).
//!   Decision: constructs validated `FieldFrame` over the decoded `Vec<FieldValue>`.
//!   Dependency: `FieldFrame::try_new`.
//!   Outcome: returns `Ok(DecodeFrameSuccessReturn { frame })`.
//!
//! Branches (`arb_malformed_evm_abi_bytes`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-MALFORMED-EVM-ABI-BYTES-STRATEGY`: Condition: caller supplies `MalformedEvmAbiStrategyParams` carrying a validated `FieldFrameSchema` and canonical `EvmAbiCodec` bytes for `schema`.
//!   Decision: composes shrinking `proptest` byte-corruption strategies producing over-limit, empty-header-truncated, static-head-truncated, word-misaligned, trailing-byte, non-canonical static-word padding (`Bool`, `Uint8`–`Uint64`, right-padded `Bytes20`), non-canonical dynamic head offset, non-canonical or out-of-bounds dynamic `Bytes` length word, dynamic-tail-truncated, and non-canonical dynamic-tail right-padding byte vectors.
//!   Dependency: none.
//!   Outcome: returns `BoxedStrategy<Vec<u8>>` emitting shrinking malformed EVM ABI wire encodings refused by `EvmAbiCodec::decode_frame` under `schema`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_decode_refusals;
#[cfg(test)]
mod test_decode_tail_refusals;

pub use self::interface::{EVM_ABI_WORD_BYTES, EvmAbiCodec, EvmAbiCodecConstructorParams};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EvmAbiCodecConstructorParamsOverrides, MalformedEvmAbiStrategyParams,
    MalformedEvmAbiStrategyParamsOverrides, arb_malformed_evm_abi_bytes, build_evm_abi_codec,
    build_evm_abi_codec_constructor_params, build_malformed_evm_abi_strategy_params,
};

use alloy_primitives::{Bytes, FixedBytes, U256};
use alloy_sol_types::{SolType, sol_data};

use crate::field_frame::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    DecodeFrameReturn, DecodeFrameSuccessReturn, EncodeFrameParams, EncodeFramePayload,
    EncodeFrameReturn, EncodeFrameSuccessReturn, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldKind, FieldValue, ICanonicalWordCodec,
    ValidateFieldFrameDeps, ValidateFieldFrameParams, ValidateFieldFramePayload,
    validate_field_frame,
};

impl EvmAbiCodec {
    /// Constructs a stateless deterministic 32-byte word EVM canonical ABI implementation of `ICanonicalWordCodec`.
    pub const fn new(_params: EvmAbiCodecConstructorParams) -> Self {
        Self { _private: () }
    }
}

const fn descriptor_head_bytes(descriptor: FieldDescriptor) -> usize {
    match descriptor {
        FieldDescriptor::Bytes64 => EVM_ABI_WORD_BYTES * 2,
        _ => EVM_ABI_WORD_BYTES,
    }
}

fn schema_static_head_bytes(schema: &FieldFrameSchema) -> usize {
    schema
        .descriptors()
        .iter()
        .copied()
        .fold(0_usize, |acc, descriptor| {
            acc.saturating_add(descriptor_head_bytes(descriptor))
        })
}

fn dynamic_tail_segment_bytes(payload_len: usize) -> usize {
    EVM_ABI_WORD_BYTES.saturating_add(
        payload_len
            .div_ceil(EVM_ABI_WORD_BYTES)
            .saturating_mul(EVM_ABI_WORD_BYTES),
    )
}

fn frame_static_head_bytes(frame: &FieldFrame) -> usize {
    frame.fields().iter().fold(0_usize, |acc, field| {
        let head_width = match field {
            FieldValue::Bytes64(_) => EVM_ABI_WORD_BYTES * 2,
            _ => EVM_ABI_WORD_BYTES,
        };
        acc.saturating_add(head_width)
    })
}

fn encoded_frame_byte_len(frame: &FieldFrame) -> usize {
    frame.fields().iter().fold(0_usize, |acc, field| {
        let slot_bytes = match field {
            FieldValue::Bytes64(_) => EVM_ABI_WORD_BYTES * 2,
            FieldValue::Bytes(bytes) => {
                EVM_ABI_WORD_BYTES.saturating_add(dynamic_tail_segment_bytes(bytes.len()))
            }
            _ => EVM_ABI_WORD_BYTES,
        };
        acc.saturating_add(slot_bytes)
    })
}

fn encode_head_slot(field: &FieldValue, tail_offset: &mut usize, out: &mut Vec<u8>) {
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
            *tail_offset = tail_offset.saturating_add(dynamic_tail_segment_bytes(slice.len()));
        }
    }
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
    head_remaining: &'a [u8],
    tail_cursor: usize,
}

impl DecodeCursor<'_> {
    fn take_head_word(
        &mut self,
        index: usize,
    ) -> Result<[u8; EVM_ABI_WORD_BYTES], CanonicalCodecError> {
        let Some((word, rest)) = self
            .head_remaining
            .split_first_chunk::<EVM_ABI_WORD_BYTES>()
        else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: self.head_remaining.len(),
            });
        };
        self.head_remaining = rest;
        Ok(*word)
    }

    fn take_head_two_words(
        &mut self,
        index: usize,
    ) -> Result<[u8; EVM_ABI_WORD_BYTES * 2], CanonicalCodecError> {
        let Some((two_words, rest)) = self
            .head_remaining
            .split_first_chunk::<{ EVM_ABI_WORD_BYTES * 2 }>()
        else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: EVM_ABI_WORD_BYTES * 2,
                remaining_bytes: self.head_remaining.len(),
            });
        };
        self.head_remaining = rest;
        Ok(*two_words)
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
            static_desc => {
                let word = self.take_head_word(index)?;
                decode_static_single_word(index, static_desc, &word)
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
        let tail_from_cursor = self.full_wire.get(self.tail_cursor..).unwrap_or(&[]);
        let Some((len_word, after_len)) =
            tail_from_cursor.split_first_chunk::<EVM_ABI_WORD_BYTES>()
        else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: tail_from_cursor.len(),
            });
        };
        if !len_word.starts_with(&[0_u8; 28]) {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        }
        let len_u256 = U256::from_be_bytes(*len_word);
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
        let padded_bytes = actual_bytes
            .div_ceil(EVM_ABI_WORD_BYTES)
            .saturating_mul(EVM_ABI_WORD_BYTES);
        let Some((padded_tail, _after_tail)) = after_len.split_at_checked(padded_bytes) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: after_len.len(),
            });
        };
        let Some((_data_slice, padding_slice)) = padded_tail.split_at_checked(actual_bytes) else {
            return Err(CanonicalCodecError::TruncatedField {
                index,
                needed_bytes: padded_bytes,
                remaining_bytes: after_len.len(),
            });
        };
        if padding_slice.iter().any(|&byte| byte != 0) {
            return Err(CanonicalCodecError::NonCanonicalEncoding {
                index,
                kind: FieldKind::Bytes,
            });
        }
        let mut single_tuple_wire = Vec::with_capacity(EVM_ABI_WORD_BYTES * 2 + padded_bytes);
        let head_ptr =
            <sol_data::Uint<256> as SolType>::abi_encode(&U256::from(EVM_ABI_WORD_BYTES));
        single_tuple_wire.extend_from_slice(&head_ptr);
        single_tuple_wire.extend_from_slice(len_word);
        single_tuple_wire.extend_from_slice(padded_tail);
        let decoded_bytes: Bytes = <sol_data::Bytes as SolType>::abi_decode_validate(
            &single_tuple_wire,
        )
        .map_err(|_| CanonicalCodecError::NonCanonicalEncoding {
            index,
            kind: FieldKind::Bytes,
        })?;
        self.tail_cursor = self
            .tail_cursor
            .saturating_add(EVM_ABI_WORD_BYTES)
            .saturating_add(padded_bytes);
        Ok(FieldValue::Bytes(Vec::from(decoded_bytes)))
    }
}

fn decode_bytes64_two_words(
    index: usize,
    two_words: &[u8; EVM_ABI_WORD_BYTES * 2],
) -> Result<FieldValue, CanonicalCodecError> {
    let [left, right]: [FixedBytes<32>; 2] =
        <sol_data::FixedArray<sol_data::FixedBytes<32>, 2> as SolType>::abi_decode_validate(
            two_words,
        )
        .map_err(|_| CanonicalCodecError::NonCanonicalEncoding {
            index,
            kind: FieldKind::Bytes64,
        })?;
    let mut combined = [0_u8; EVM_ABI_WORD_BYTES * 2];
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
        let actual_bytes = encoded_frame_byte_len(payload.frame);
        if actual_bytes > max_encoded_bytes {
            return Err(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes,
            });
        }
        let mut tail_offset = frame_static_head_bytes(payload.frame);
        let mut bytes = Vec::with_capacity(actual_bytes);
        for field in payload.frame.fields() {
            encode_head_slot(field, &mut tail_offset, &mut bytes);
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
        let static_head_bytes = schema_static_head_bytes(&params.schema);
        if payload.bytes.is_empty() {
            return Err(CanonicalCodecError::TruncatedHeader {
                needed_bytes: static_head_bytes,
                actual_bytes: 0,
            });
        }
        let mut cursor = DecodeCursor {
            full_wire: payload.bytes,
            head_remaining: payload.bytes,
            tail_cursor: static_head_bytes,
        };
        let mut fields = Vec::with_capacity(params.schema.field_count());
        for (index, descriptor) in params.schema.descriptors().iter().copied().enumerate() {
            let value = cursor.decode_field(index, descriptor)?;
            fields.push(value);
        }
        let trailing_bytes = payload.bytes.len().saturating_sub(cursor.tail_cursor);
        if trailing_bytes > 0 {
            return Err(CanonicalCodecError::TrailingBytes { trailing_bytes });
        }
        let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })?;
        Ok(DecodeFrameSuccessReturn { frame })
    }
}
