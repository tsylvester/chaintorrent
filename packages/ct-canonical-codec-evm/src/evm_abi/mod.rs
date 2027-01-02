//! Canonical 32-byte word EVM ABI encoding and decoding fixed canonical-format codec over
//! [`ct_canonical_frame::field_frame`].
//!
//! This folder sits in the Stage-1 `Base`-only `L1-CT` package `ct-canonical-codec-evm` with zero
//! plan-selected implementations, depends solely on `L0` [`ct_canonical_frame::field_frame`] plus
//! private pure-data `alloy-primitives` and `alloy-sol-types`, and is consumed by Stage-1 `Base`
//! EVM boundary packages (`concrete-chain-forms-evm` and `adapter-chain-base`) while excluded from
//! `L0` packages, `chaintorrent-products`, `plan-engine`, and `host-settings`. Pure-data
//! `alloy-primitives` and `alloy-sol-types` word representations remain private to this folder with
//! zero leaked vendor types or RPC/transport handles, and raw `FieldFrame` values never cross family
//! boundaries outside an owning product wrapper's additive-versioned private canonical encoding,
//! which is why `EvmAbiCodec` carries a fixed 32-byte word EVM ABI wire layout with no standalone
//! wire version header.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `CR-09`
//! - `LC-13`
//!
//! Architectural surface and owned types:
//! - Word-alignment constant: `EVM_ABI_WORD_BYTES` (`32`).
//! - Stateless schema-driven 32-byte word EVM canonical ABI codec `EvmAbiCodec` (`Clone`, `Copy`,
//!   `Debug`, `PartialEq`, `Eq`), constructed via
//!   `EvmAbiCodec::new(params: EvmAbiCodecConstructorParams) -> EvmAbiCodec` from typed
//!   `EvmAbiCodecConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), implementing
//!   `ICanonicalWordCodec` (`Send + Sync`) from [`ct_canonical_frame::field_frame`] with fixed
//!   3-arity methods
//!   `encode_frame(&self, params: EncodeFrameParams, payload: EncodeFramePayload<'_>) -> EncodeFrameReturn`
//!   and
//!   `decode_frame(&self, params: DecodeFrameParams, payload: DecodeFramePayload<'_>) -> DecodeFrameReturn`
//!   over `FieldFrameSchema`, `FieldFrame`, and `CanonicalCodecError` from
//!   [`ct_canonical_frame::field_frame`].
//! - Canonical 32-byte word EVM ABI tuple-sequence layout via private pure-data `alloy-primitives`
//!   (`U256`, `FixedBytes<20>`, `FixedBytes<32>`, `Bytes`) and `alloy-sol-types` (`sol_data::Bool`,
//!   `sol_data::Uint`, `sol_data::FixedBytes`, `sol_data::FixedArray`, `sol_data::Bytes`, `SolType`):
//!   - `FieldDescriptor::Bool`, `Uint8`, `Uint16`, `Uint32`, `Uint64`, and `Uint256`: single
//!     `32`-byte static head word big-endian right-aligned and left-zero-padded (`Bool` restricted to
//!     `0x00` or `0x01` in `word[31]` with `word[0..31] == [0_u8; 31]`; `Uint8`
//!     `word[0..31] == [0_u8; 31]`; `Uint16` `word[0..30] == [0_u8; 30]`; `Uint32`
//!     `word[0..28] == [0_u8; 28]`; `Uint64` `word[0..24] == [0_u8; 24]`; `Uint256` full `32`-byte
//!     big-endian `U256`).
//!   - `FieldDescriptor::Bytes20`: single `32`-byte static head word encoding `FixedBytes<20>` as
//!     EVM `bytes20`, left-aligned in `word[0..20]` and right-zero-padded with
//!     `word[20..32] == [0_u8; 12]`.
//!   - `FieldDescriptor::Bytes32`: single `32`-byte static head word encoding `FixedBytes<32>` as
//!     EVM `bytes32`.
//!   - `FieldDescriptor::Bytes64`: two-word `64`-byte static head entry encoding
//!     `[FixedBytes<32>; 2]` as EVM `bytes64` in-place (`bytes[0..32]` in the leading `32`-byte word
//!     and `bytes[32..64]` in the adjacent `32`-byte word, with zero dynamic offset or length
//!     indirection).
//!   - `FieldDescriptor::Bytes(ByteLengthBounds)`: single `32`-byte static head word holding the
//!     canonical big-endian `U256` byte offset from byte `0` of the frame to that field's dynamic
//!     tail segment, paired in ascending dynamic-field index order after the `static_head_bytes`
//!     static head region with a `32`-byte big-endian `U256` byte-length word
//!     (`word[0..28] == [0_u8; 28]` and `word[28..32]` within `ByteLengthBounds`) followed by
//!     `actual_bytes.div_ceil(EVM_ABI_WORD_BYTES).checked_mul(EVM_ABI_WORD_BYTES)` right-zero-padded
//!     `32`-byte tail payload bytes using checked offset, length, and cursor arithmetic.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   `EvmAbiCodecConstructorParamsOverrides`, `build_evm_abi_codec_constructor_params`,
//!   `build_evm_abi_codec`, `MalformedEvmAbiStrategyParams` (carrying `schema: FieldFrameSchema` and
//!   `canonical_bytes: Vec<u8>`), `MalformedEvmAbiStrategyParamsOverrides`,
//!   `build_malformed_evm_abi_strategy_params`, and shrinking malformed EVM ABI wire-byte `proptest`
//!   generator `arb_malformed_evm_abi_bytes` (exercised with persisted regression replay alongside
//!   `arb_field_frame_for_schema` and `run_canonical_word_codec_conformance` from
//!   [`ct_canonical_frame::field_frame`]).
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/evm_abi.rs` in
//!   `packages/ct-canonical-codec-evm/fuzz` exercising `EvmAbiCodec::decode_frame` over untrusted
//!   wire inputs through the public and `test-support` surface alone, seeded from
//!   `arb_malformed_evm_abi_bytes`, with reduced failing inputs persisted as regression fixtures
//!   replayed by the unit tests (`XA-01@v2`).
//!
//! Branches (`EvmAbiCodec::new`):
//! - `BRANCH-EVM-ABI-CODEC-NEW`: Condition: caller supplies `EvmAbiCodecConstructorParams`.
//!   Decision: constructs stateless deterministic 32-byte word EVM canonical ABI implementation of
//!   `ICanonicalWordCodec`.
//!   Dependency: none.
//!   Outcome: returns `EvmAbiCodec`.
//!
//! Branches (`EvmAbiCodec::encode_frame`):
//! - `BRANCH-EVM-ABI-ENCODE-VALIDATION-REFUSAL`: Condition: `payload.frame` violates `params.schema`
//!   by field-count mismatch, per-index `FieldKind` mismatch, or per-index `ByteLengthBounds`
//!   violation.
//!   Decision: delegates schema conformance validation to `validate_field_frame` ahead of 32-byte
//!   word ABI serialization.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError)` carrying the exact `FieldCountMismatch`,
//!   lowest-index `FieldKindMismatch`, or lowest-index `FieldLengthOutOfBounds` unchanged.
//! - `BRANCH-EVM-ABI-ENCODE-EXCEEDS-BYTE-LIMIT@v2`: Condition: `payload.frame` passes
//!   `validate_field_frame` against `params.schema`, and checked `32`-byte head-plus-tail EVM ABI
//!   byte-length arithmetic (`checked_mul`, `checked_add` summing `static_head_bytes` plus
//!   `EVM_ABI_WORD_BYTES` and `bytes.len().div_ceil(EVM_ABI_WORD_BYTES)` multiplied by
//!   `EVM_ABI_WORD_BYTES` for each dynamic `FieldValue::Bytes(bytes)` slot) overflows `usize` or
//!   exceeds `params.schema.max_encoded_bytes()`.
//!   Decision: checked `32`-byte word byte-ceiling guard refuses overflowing or oversized ABI output
//!   ahead of buffer allocation.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-EVM-ABI-ENCODE-SUCCESS`: Condition: `payload.frame` passes `validate_field_frame`
//!   against `params.schema` and its canonical 32-byte word EVM ABI encoded byte length is at most
//!   `params.schema.max_encoded_bytes()`.
//!   Decision: serializes static head words in ascending index order via pure-data
//!   `alloy-primitives` and `alloy-sol-types` (`Bool` and `Uint8`–`Uint256` big-endian right-aligned
//!   zero-padded `32`-byte words, `Bytes20` left-aligned right-zero-padded `32`-byte `bytes20` word,
//!   `Bytes32` single `32`-byte word, `Bytes64` static `64`-byte two-word `bytes64` slice, and
//!   dynamic `Bytes` canonical `32`-byte big-endian `U256` tail byte offset), followed in ascending
//!   dynamic-field index order by each `Bytes` slot's `32`-byte big-endian `U256` length word and
//!   `32`-byte right-zero-padded tail words.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Ok(EncodeFrameSuccessReturn { bytes })`.
//!
//! Branches (`EvmAbiCodec::decode_frame`):
//! - `BRANCH-EVM-ABI-DECODE-EXCEEDS-BYTE-LIMIT`: Condition:
//!   `payload.bytes.len() > params.schema.max_encoded_bytes()`.
//!   Decision: outer untrusted byte-length guard refuses oversized wire input ahead of head or tail
//!   parsing and allocation.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-TRUNCATED-HEADER`: Condition:
//!   `payload.bytes.len() <= params.schema.max_encoded_bytes()` and `payload.bytes.is_empty()`.
//!   Decision: empty-frame header guard refuses `0`-byte wire input lacking the schema's
//!   `static_head_bytes` static head region.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedHeader { needed_bytes: static_head_bytes, actual_bytes: 0 })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-HEAD@v2`: Condition: `payload.bytes` is non-empty
//!   with `payload.bytes.len() <= params.schema.max_encoded_bytes()`, every field below `index`
//!   decodes validly, and at the lowest offending `index` in `0..params.schema.field_count()`
//!   checked static-head slice arithmetic (`checked_add`, `checked_sub` from `payload.bytes.len()` at
//!   `head_cursor`) overflows `usize` or yields fewer `remaining_bytes` than the slot's required head
//!   byte width `needed_bytes` (`64` for `FieldDescriptor::Bytes64`; `32` for every other
//!   `FieldDescriptor`), including non-`32`-byte-word-aligned partial head slices.
//!   Decision: ascending per-index checked-arithmetic static-head slice guard refuses truncated or
//!   word-misaligned head input at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedField { index, needed_bytes, remaining_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-STATIC-WORD`: Condition: every field below
//!   `index` decodes validly, the static head slot at the lowest offending `index` in
//!   `0..params.schema.field_count()` is present for a static `FieldDescriptor`, and its `32`-byte
//!   ABI word violates canonical padding or domain representation (`Bool` with
//!   `word[0..31] != [0_u8; 31]` or `word[31] > 0x01`; `Uint8` with `word[0..31] != [0_u8; 31]`;
//!   `Uint16` with `word[0..30] != [0_u8; 30]`; `Uint32` with `word[0..28] != [0_u8; 28]`;
//!   `Uint64` with `word[0..24] != [0_u8; 24]`; or left-aligned `Bytes20` `FixedBytes<20>` with
//!   `word[20..32] != [0_u8; 12]`).
//!   Decision: ascending per-index canonical static-word check via pure-data `alloy-primitives` and
//!   `alloy-sol-types` refuses non-canonical upper or trailing padding or non-boolean byte at that
//!   lowest offending `index`.
//!   Dependency: `FieldDescriptor::kind`.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-OFFSET`: Condition: every field below
//!   `index` decodes validly, the `32`-byte head slot at the lowest offending `index` in
//!   `0..params.schema.field_count()` is present for `FieldDescriptor::Bytes(bounds)`, and its
//!   big-endian `U256` offset word does not equal `U256::from(tail_cursor)` (refusing overflowing
//!   `U256` offsets, offsets into `0..static_head_bytes`, non-`32`-byte-word-aligned offsets,
//!   backward or overlapping offsets, out-of-order dynamic offsets, and forward-gap offsets).
//!   Decision: ascending per-index canonical dynamic-offset check compares the `32`-byte `U256` head
//!   pointer against the exact expected `tail_cursor` byte offset and halts at that lowest offending
//!   `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind: FieldKind::Bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-LENGTH`: Condition: every field below
//!   `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index`
//!   carries the canonical `U256::from(tail_cursor)` head offset, and
//!   `payload.bytes.len().saturating_sub(tail_cursor) < 32` so fewer than `32` bytes remain at
//!   `tail_cursor` for the `32`-byte dynamic length word.
//!   Decision: ascending per-index dynamic-length slice guard refuses truncated or word-misaligned
//!   tail length word at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedField { index, needed_bytes: 32, remaining_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-LENGTH`: Condition: every field below
//!   `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index`
//!   carries the canonical head offset and a `32`-byte dynamic length word starting at `tail_cursor`
//!   (spanning `EVM_ABI_WORD_BYTES` bytes via `checked_add`), and that big-endian `U256` length word
//!   has non-zero upper bytes in `word[0..28]` (exceeding `u32::MAX`).
//!   Decision: ascending per-index canonical length-word check refuses unrepresentable `U256`
//!   byte-length words uniformly across `32`-bit and `64`-bit targets ahead of bounds comparison or
//!   allocation.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind: FieldKind::Bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: every field below `index`
//!   decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index` carries the
//!   canonical head offset and a canonical `32`-byte length word encoding `actual_bytes`
//!   (`0..=u32::MAX`), and `actual_bytes < bounds.min_bytes` or `actual_bytes > bounds.max_bytes`.
//!   Decision: ascending per-index `ByteLengthBounds` check refuses out-of-bounds dynamic payload
//!   length ahead of reading or allocating `actual_bytes`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::FieldLengthOutOfBounds { index, min_bytes: bounds.min_bytes, max_bytes: bounds.max_bytes, actual_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-TRUNCATED-DYNAMIC-TAIL@v2`: Condition: every field below
//!   `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index`
//!   carries the canonical head offset and an in-bounds `actual_bytes`, and checked `32`-byte
//!   dynamic-tail slice arithmetic
//!   (`actual_bytes.div_ceil(EVM_ABI_WORD_BYTES).checked_mul(EVM_ABI_WORD_BYTES)` for `needed_bytes`,
//!   plus `checked_add` and `checked_sub` after the `32`-byte length word at `tail_cursor`) overflows
//!   `usize` or yields fewer `remaining_bytes` than `needed_bytes` (including unpadded or
//!   non-`32`-byte-word-aligned tail slices).
//!   Decision: ascending per-index checked-arithmetic `32`-byte-word-aligned dynamic-tail slice guard
//!   refuses truncated or word-misaligned tail data words at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedField { index, needed_bytes, remaining_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-LOWEST-INDEX-NON-CANONICAL-DYNAMIC-PADDING`: Condition: every field below
//!   `index` decodes validly, `FieldDescriptor::Bytes(bounds)` at the lowest offending `index`
//!   carries the canonical head offset, an in-bounds `actual_bytes`, and all `padded_bytes`
//!   (`actual_bytes.div_ceil(EVM_ABI_WORD_BYTES)` multiplied via `checked_mul` by
//!   `EVM_ABI_WORD_BYTES`) tail data bytes, and any trailing right-padding byte between
//!   `actual_bytes` and `padded_bytes` (indexed via `checked_add` past the `32`-byte length word at
//!   `tail_cursor`) is non-zero.
//!   Decision: ascending per-index dynamic-tail padding check refuses non-zero trailing right-padding
//!   bytes in the final `32`-byte tail word at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind: FieldKind::Bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-TRAILING-BYTES`: Condition:
//!   `payload.bytes.len() <= params.schema.max_encoded_bytes()`, all `params.schema.field_count()`
//!   fields decode validly and canonically in ascending index order consuming `tail_cursor` bytes
//!   (`head_cursor == static_head_bytes`), and `payload.bytes.len().checked_sub(tail_cursor)` yields
//!   `Some(trailing_bytes)` with `trailing_bytes > 0` unconsumed bytes remaining (covering both
//!   non-`32`-byte-aligned trailing byte fragments and extra trailing `32`-byte words).
//!   Decision: end-of-frame completeness and word-alignment guard refuses unconsumed trailing bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TrailingBytes { trailing_bytes })`.
//! - `BRANCH-EVM-ABI-DECODE-SUCCESS`: Condition:
//!   `payload.bytes.len() <= params.schema.max_encoded_bytes()`, every static and dynamic field in
//!   `0..params.schema.field_count()` decodes validly in ascending index order with canonical
//!   `32`-byte word padding, canonical `Bytes64` static two-word layout, canonical `Bytes20`
//!   `FixedBytes<20>` right-zero-padding, canonical dynamic `Bytes` head offsets, in-bounds dynamic
//!   lengths, and zero-padded `32`-byte dynamic tail words, and `payload.bytes.len() == tail_cursor`
//!   (zero trailing bytes).
//!   Decision: constructs validated `FieldFrame` over the decoded `Vec<FieldValue>`.
//!   Dependency: `FieldFrame::try_new`.
//!   Outcome: returns `Ok(DecodeFrameSuccessReturn { frame })`.
//!
//! Branches (`arb_malformed_evm_abi_bytes`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-MALFORMED-EVM-ABI-BYTES-STRATEGY`: Condition: caller supplies
//!   `MalformedEvmAbiStrategyParams` carrying a validated `FieldFrameSchema` and canonical
//!   `EvmAbiCodec` bytes for `schema`.
//!   Decision: composes shrinking `proptest` byte-corruption strategies producing over-limit,
//!   empty-header-truncated, static-head-truncated, word-misaligned, trailing-byte, non-canonical
//!   static-word padding (`Bool`, `Uint8`–`Uint64`, right-padded `Bytes20`), non-canonical dynamic
//!   head offset, non-canonical or out-of-bounds dynamic `Bytes` length word, dynamic-tail-truncated,
//!   and non-canonical dynamic-tail right-padding byte vectors.
//!   Dependency: none.
//!   Outcome: returns `BoxedStrategy<Vec<u8>>` emitting shrinking malformed EVM ABI wire encodings
//!   refused by `EvmAbiCodec::decode_frame` under `schema`.

mod codec;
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
