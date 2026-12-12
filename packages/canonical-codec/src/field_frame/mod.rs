//! Deterministic field-count and per-index field-kind framing algebraic capability with lowest-index form refusals.
//!
//! This folder sits in the upstream algebraic-capability package `canonical-codec` with zero upstream folder
//! dependencies and operates strictly over owned value types below concrete, adapter, and shared-product packages
//! (never as a bounded product-transform family). Raw `FieldFrame` values never cross family boundaries outside an
//! owning product wrapper's private canonical encoding.
//!
//! Requirements:
//! - `XA-01`
//! - `CR-03`
//! - `CR-04`
//! - `CR-09`
//!
//! Architectural surface and owned types:
//! - Bounds constants: `MAX_FIELD_FRAME_FIELDS` (`256`) and `MAX_FIELD_FRAME_BYTES` (`2_097_152`).
//! - Closed field-kind identifier `FieldKind` (`Bool`, `Uint8`, `Uint16`, `Uint32`, `Uint64`, `Uint256`, `Bytes20`,
//!   `Bytes32`, `Bytes64`, `Bytes`) with `FieldKind::ALL`, total canonical spelling `FieldKind::name(self) -> &'static str`
//!   (`"bool"`, `"uint8"`, `"uint16"`, `"uint32"`, `"uint64"`, `"uint256"`, `"bytes20"`, `"bytes32"`, `"bytes64"`,
//!   `"bytes"`), and boundary text admission `FieldKind::try_from_name(name: &str) -> FieldKindTryFromNameReturn`
//!   (delegated by `TryFrom<&str> for FieldKind`).
//! - Per-slot schema descriptor `FieldDescriptor` (`Bool`, `Uint8`, `Uint16`, `Uint32`, `Uint64`, `Uint256`, `Bytes20`,
//!   `Bytes32`, `Bytes64`, `Bytes(ByteLengthBounds)` where `ByteLengthBounds { min_bytes, max_bytes }` bounds variable
//!   byte slices) with `FieldDescriptor::kind(&self) -> FieldKind`, and typed field payload `FieldValue` (`Bool(bool)`,
//!   `Uint8(u8)`, `Uint16(u16)`, `Uint32(u32)`, `Uint64(u64)`, `Uint256([u8; 32])`, `Bytes20([u8; 20])`,
//!   `Bytes32([u8; 32])`, `Bytes64([u8; 64])`, `Bytes(Vec<u8>)`) with `FieldValue::kind(&self) -> FieldKind`.
//! - Validated schema value object `FieldFrameSchema` (private `descriptors` and `max_encoded_bytes`, constructed
//!   exclusively via `FieldFrameSchema::try_new(params: FieldFrameSchemaConstructorParams) -> FieldFrameSchemaTryNewReturn`,
//!   exposing `descriptors(&self) -> &[FieldDescriptor]`, `field_count(&self) -> usize`, and
//!   `max_encoded_bytes(&self) -> usize`) and validated frame value object `FieldFrame` (private `fields`, constructed
//!   exclusively via `FieldFrame::try_new(params: FieldFrameConstructorParams) -> FieldFrameTryNewReturn`, exposing
//!   `fields(&self) -> &[FieldValue]` and `field_count(&self) -> usize`).
//! - Standalone four-slot validator `validate_field_frame(deps: &ValidateFieldFrameDeps, params: ValidateFieldFrameParams, payload: ValidateFieldFramePayload<'_>) -> ValidateFieldFrameReturn`
//!   (`ValidateFieldFrameFn`) checking deterministic field-count equality ahead of ascending per-index `FieldKind` and
//!   `ByteLengthBounds` checks, halting at the lowest offending index.
//! - Algebraic-capability trait `ICanonicalWordCodec: Send + Sync` exposing fixed 3-arity methods
//!   `encode_frame(&self, params: EncodeFrameParams, payload: EncodeFramePayload<'_>) -> EncodeFrameReturn` and
//!   `decode_frame(&self, params: DecodeFrameParams, payload: DecodeFramePayload<'_>) -> DecodeFrameReturn`, shared by
//!   self-tagged byte-frame `FieldFrameCodec` in this folder (constructed via
//!   `FieldFrameCodec::new(params: FieldFrameCodecConstructorParams) -> FieldFrameCodec`, framing a `2`-byte big-endian
//!   `u16` field count followed by per-index `1`-byte wire tags `0x01..=0x0A` and canonical big-endian or `4`-byte
//!   big-endian `u32` length-prefixed payloads) and schema-driven 32-byte word EVM ABI codecs.
//! - Uniquely owned thread-safe error `CanonicalCodecError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`,
//!   `Eq`, `Display`, `Error`, capturing structural indices, kinds, wire tags, and byte counts with zero raw field
//!   payload bytes): `UnknownFieldKindName`, `SchemaFieldCountOutOfBounds`, `SchemaByteLimitOutOfBounds`,
//!   `SchemaDescriptorBounds`, `FrameFieldCountOutOfBounds`, `FrameFieldBytesExceedMax`, `FieldCountMismatch`,
//!   `FieldKindMismatch`, `FieldLengthOutOfBounds`, `EncodedFrameExceedsLimit`, `TruncatedHeader`, `UnknownFieldTag`,
//!   `TruncatedField`, `NonCanonicalEncoding`, and `TrailingBytes`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders (handing borrowed fields ahead of `overrides`) and `mock_validate_field_frame`.
//!   - `proptest` multi-sample boundary/interior frame generator `arb_field_frame_for_schema` and shrinking malformed wire-byte generator `arb_malformed_frame_bytes` parameterized by `MalformedFrameStrategyParams` (with `MalformedFrameStrategyParamsOverrides` and `build_malformed_frame_strategy_params`).
//!   - Reusable four-slot codec conformance runner `run_canonical_word_codec_conformance` with persisted regression replay (`CodecConformanceReturn = Result<CodecConformanceSuccessReturn, CodecConformanceError>`), four-slot conformance types `CodecConformanceDeps`, `CodecConformanceParams`, `CodecConformancePayload`, and `CodecConformanceRegressionCase`, and closed refusal-check identifier `CodecConformanceRefusalCheck` (`ALL`, `name`).
//!   - Conformance `test-support` override and builder types `CodecConformanceDepsOverrides`, `build_codec_conformance_deps`, `CodecConformanceParamsOverrides`, `build_codec_conformance_params`, `CodecConformancePayloadOverrides`, `build_codec_conformance_payload`, `CodecConformanceRegressionCaseOverrides`, `build_codec_conformance_regression_case`, `CodecConformanceSuccessReturnOverrides`, and `build_codec_conformance_success_return`.
//!
//! Branches (`FieldKind::name`):
//! - `BRANCH-FIELD-KIND-NAME`: Condition: any `FieldKind` variant is queried for its canonical identifier spelling.
//!   Decision: exhaustive match maps each closed `FieldKind` variant to its unique static lowercase ASCII spelling.
//!   Dependency: none.
//!   Outcome: returns `"bool"`, `"uint8"`, `"uint16"`, `"uint32"`, `"uint64"`, `"uint256"`, `"bytes20"`, `"bytes32"`, `"bytes64"`, or `"bytes"`.
//!
//! Branches (`FieldKind::try_from_name`):
//! - `BRANCH-FIELD-KIND-ADMIT-KNOWN`: Condition: boundary `name` equals one of the closed spellings in `FieldKind::ALL`.
//!   Decision: total spelling comparison matches the unique `FieldKind` variant owning that spelling.
//!   Dependency: `FieldKind::name`.
//!   Outcome: returns `Ok(FieldKind)` for the matched spelling.
//! - `BRANCH-FIELD-KIND-ADMIT-UNKNOWN`: Condition: boundary `name` matches no spelling in `FieldKind::ALL`.
//!   Decision: spelling comparison exhausts all `FieldKind::ALL` variants without match.
//!   Dependency: `FieldKind::name`.
//!   Outcome: returns `Err(CanonicalCodecError::UnknownFieldKindName { unrecognized_name })`.
//!
//! Branches (`FieldDescriptor::kind`):
//! - `BRANCH-DESCRIPTOR-KIND`: Condition: any `FieldDescriptor` variant is queried for its field-kind identifier.
//!   Decision: exhaustive match projects the descriptor onto its corresponding `FieldKind` variant.
//!   Dependency: none.
//!   Outcome: returns the matching `FieldKind`.
//!
//! Branches (`FieldValue::kind`):
//! - `BRANCH-VALUE-KIND`: Condition: any `FieldValue` variant is queried for its field-kind identifier.
//!   Decision: exhaustive match projects the value onto its corresponding `FieldKind` variant.
//!   Dependency: none.
//!   Outcome: returns the matching `FieldKind`.
//!
//! Branches (`FieldFrameSchema::try_new`):
//! - `BRANCH-SCHEMA-FIELD-COUNT-OUT-OF-BOUNDS`: Condition: `params.descriptors.is_empty()` or `params.descriptors.len() > MAX_FIELD_FRAME_FIELDS`.
//!   Decision: schema descriptor-count guard rejects counts outside `1..=MAX_FIELD_FRAME_FIELDS` ahead of byte-limit and per-index checks.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::SchemaFieldCountOutOfBounds { min_fields: 1, max_fields: MAX_FIELD_FRAME_FIELDS, actual_fields })`.
//! - `BRANCH-SCHEMA-BYTE-LIMIT-OUT-OF-BOUNDS`: Condition: descriptor count lies within `1..=MAX_FIELD_FRAME_FIELDS`, and `params.max_encoded_bytes == 0` or `params.max_encoded_bytes > MAX_FIELD_FRAME_BYTES`.
//!   Decision: frame byte-ceiling guard rejects `max_encoded_bytes` outside `1..=MAX_FIELD_FRAME_BYTES` ahead of per-index descriptor checks.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::SchemaByteLimitOutOfBounds { min_bytes: 1, max_bytes: MAX_FIELD_FRAME_BYTES, actual_bytes })`.
//! - `BRANCH-SCHEMA-LOWEST-INDEX-DESCRIPTOR-BOUNDS`: Condition: descriptor count and `max_encoded_bytes` lie within bounds, and at least one `FieldDescriptor::Bytes(bounds)` entry satisfies `bounds.min_bytes > bounds.max_bytes` or `bounds.max_bytes > MAX_FIELD_FRAME_BYTES`.
//!   Decision: ascending scan across `0..params.descriptors.len()` halts at the lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::SchemaDescriptorBounds { index, min_bytes, max_bytes, max_allowed_bytes: MAX_FIELD_FRAME_BYTES })` naming that lowest `index`.
//! - `BRANCH-SCHEMA-VALID`: Condition: descriptor count lies within `1..=MAX_FIELD_FRAME_FIELDS`, `max_encoded_bytes` lies within `1..=MAX_FIELD_FRAME_BYTES`, and every `FieldDescriptor::Bytes(bounds)` entry satisfies `bounds.min_bytes <= bounds.max_bytes <= MAX_FIELD_FRAME_BYTES`.
//!   Decision: all schema-level and per-index descriptor bound guards succeed.
//!   Dependency: none.
//!   Outcome: returns `Ok(FieldFrameSchema)` preserving `descriptors` and `max_encoded_bytes`.
//!
//! Branches (`FieldFrame::try_new`):
//! - `BRANCH-FRAME-FIELD-COUNT-OUT-OF-BOUNDS`: Condition: `params.fields.is_empty()` or `params.fields.len() > MAX_FIELD_FRAME_FIELDS`.
//!   Decision: frame field-count guard rejects counts outside `1..=MAX_FIELD_FRAME_FIELDS` ahead of per-index payload length checks.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::FrameFieldCountOutOfBounds { min_fields: 1, max_fields: MAX_FIELD_FRAME_FIELDS, actual_fields })`.
//! - `BRANCH-FRAME-LOWEST-INDEX-BYTES-EXCEED-MAX`: Condition: field count lies within `1..=MAX_FIELD_FRAME_FIELDS`, and at least one `FieldValue::Bytes(bytes)` entry has `bytes.len() > MAX_FIELD_FRAME_BYTES`.
//!   Decision: ascending scan across `0..params.fields.len()` halts at the lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::FrameFieldBytesExceedMax { index, max_bytes: MAX_FIELD_FRAME_BYTES, actual_bytes })` naming that lowest `index`.
//! - `BRANCH-FRAME-VALID`: Condition: field count lies within `1..=MAX_FIELD_FRAME_FIELDS` and every `FieldValue::Bytes(bytes)` entry satisfies `bytes.len() <= MAX_FIELD_FRAME_BYTES`.
//!   Decision: all frame-level and per-index payload ceiling guards succeed.
//!   Dependency: none.
//!   Outcome: returns `Ok(FieldFrame)` preserving `fields`.
//!
//! Branches (`validate_field_frame`):
//! - `BRANCH-VALIDATE-FIELD-COUNT-MISMATCH`: Condition: `payload.frame.field_count() != params.schema.field_count()`.
//!   Decision: deterministic field-count check rejects mismatched arity ahead of per-index inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::FieldCountMismatch { expected_fields, actual_fields })`.
//! - `BRANCH-VALIDATE-LOWEST-INDEX-KIND-MISMATCH`: Condition: field counts match, and the lowest offending index in `0..params.schema.field_count()` has `payload.frame.fields()[index].kind() != params.schema.descriptors()[index].kind()`.
//!   Decision: ascending per-index scan compares actual `FieldKind` against expected `FieldKind` ahead of length-bound checks at `index` and halts at that lowest offending `index`.
//!   Dependency: `FieldDescriptor::kind`, `FieldValue::kind`.
//!   Outcome: returns `Err(CanonicalCodecError::FieldKindMismatch { index, expected_kind, actual_kind })`.
//! - `BRANCH-VALIDATE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: field counts match, and the lowest offending index in `0..params.schema.field_count()` carries `FieldDescriptor::Bytes(bounds)` and `FieldValue::Bytes(bytes)` with `bytes.len() < bounds.min_bytes` or `bytes.len() > bounds.max_bytes`.
//!   Decision: ascending per-index scan checks `ByteLengthBounds` at `index` and halts at that lowest offending `index`.
//!   Dependency: `FieldDescriptor::kind`, `FieldValue::kind`.
//!   Outcome: returns `Err(CanonicalCodecError::FieldLengthOutOfBounds { index, min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-VALIDATE-SUCCESS`: Condition: `payload.frame.field_count() == params.schema.field_count()` and every index in `0..params.schema.field_count()` satisfies its expected `FieldKind` and `ByteLengthBounds`.
//!   Decision: field-count and ascending per-index kind and byte-length guards all succeed.
//!   Dependency: `FieldDescriptor::kind`, `FieldValue::kind`.
//!   Outcome: returns `Ok(ValidateFieldFrameSuccessReturn { validated_field_count })`.
//!
//! Branches (`FieldFrameCodec::new`):
//! - `BRANCH-CODEC-NEW`: Condition: caller supplies `FieldFrameCodecConstructorParams`.
//!   Decision: constructs stateless deterministic self-tagged byte-frame implementation of `ICanonicalWordCodec`.
//!   Dependency: none.
//!   Outcome: returns `FieldFrameCodec`.
//!
//! Branches (`FieldFrameCodec::encode_frame`):
//! - `BRANCH-ENCODE-VALIDATION-REFUSAL`: Condition: `payload.frame` violates `params.schema` by field-count mismatch, per-index `FieldKind` mismatch, or per-index `ByteLengthBounds` violation.
//!   Decision: delegates schema conformance validation to `validate_field_frame` ahead of byte serialization.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError)` carrying the exact `FieldCountMismatch`, lowest-index `FieldKindMismatch`, or lowest-index `FieldLengthOutOfBounds` unchanged.
//! - `BRANCH-ENCODE-EXCEEDS-BYTE-LIMIT`: Condition: `payload.frame` passes `validate_field_frame` against `params.schema`, and the canonical encoded byte length exceeds `params.schema.max_encoded_bytes()`.
//!   Decision: encoded frame byte-ceiling check refuses serialized output exceeding `params.schema.max_encoded_bytes()`.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-ENCODE-SUCCESS`: Condition: `payload.frame` passes `validate_field_frame` against `params.schema` and its canonical encoded byte length is at most `params.schema.max_encoded_bytes()`.
//!   Decision: writes the `2`-byte big-endian `u16` field count followed in ascending index order by each field's `1`-byte wire tag (`0x01` `Bool` + `0x00`/`0x01`, `0x02` `Uint8` + `1`B, `0x03` `Uint16` + `2`B BE, `0x04` `Uint32` + `4`B BE, `0x05` `Uint64` + `8`B BE, `0x06` `Uint256` + `32`B BE, `0x07` `Bytes20` + `20`B, `0x08` `Bytes32` + `32`B, `0x09` `Bytes64` + `64`B, `0x0A` `Bytes` + `4`B BE `u32` length + raw bytes).
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Ok(EncodeFrameSuccessReturn { bytes })`.
//!
//! Branches (`FieldFrameCodec::decode_frame`):
//! - `BRANCH-DECODE-EXCEEDS-BYTE-LIMIT`: Condition: `payload.bytes.len() > params.schema.max_encoded_bytes()`.
//!   Decision: outer untrusted byte-length guard refuses oversized wire input ahead of parsing or allocation.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-DECODE-TRUNCATED-HEADER`: Condition: `payload.bytes.len() <= params.schema.max_encoded_bytes()` and `payload.bytes.len() < 2`.
//!   Decision: header length guard refuses wire input shorter than the `2`-byte big-endian `u16` field-count header.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedHeader { needed_bytes: 2, actual_bytes })`.
//! - `BRANCH-DECODE-FIELD-COUNT-MISMATCH`: Condition: `payload.bytes` carries the `2`-byte big-endian `u16` field-count header, and decoded `actual_fields != params.schema.field_count()`.
//!   Decision: deterministic field-count check refuses mismatched count ahead of per-index parsing.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::FieldCountMismatch { expected_fields, actual_fields })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-TRUNCATED-FIELD`: Condition: header field count equals `params.schema.field_count()`, and at the lowest offending `index` in `0..params.schema.field_count()` remaining unparsed bytes are fewer than required for the `1`-byte wire tag, the `4`-byte `Bytes` length prefix, or an in-bounds field value payload.
//!   Decision: ascending per-index slice-length guard refuses truncated input at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedField { index, needed_bytes, remaining_bytes })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-UNKNOWN-WIRE-TAG`: Condition: header field count equals `params.schema.field_count()`, and at the lowest offending `index` in `0..params.schema.field_count()` the `1`-byte wire tag lies outside `0x01..=0x0A`.
//!   Decision: ascending per-index wire-tag check refuses unrecognized tag byte ahead of `FieldKind` comparison.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::UnknownFieldTag { index, wire_tag })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-KIND-MISMATCH`: Condition: header field count equals `params.schema.field_count()`, and at the lowest offending `index` in `0..params.schema.field_count()` the recognized wire tag maps to `actual_kind != params.schema.descriptors()[index].kind()`.
//!   Decision: ascending per-index kind check refuses mismatched `FieldKind` at that lowest offending `index`.
//!   Dependency: `FieldDescriptor::kind`.
//!   Outcome: returns `Err(CanonicalCodecError::FieldKindMismatch { index, expected_kind, actual_kind })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-NON-CANONICAL-ENCODING`: Condition: header field count and `FieldKind` match through `index`, and at the lowest offending `index` the field value bytes violate canonical representation for `kind` (`FieldKind::Bool` byte outside `{0x00, 0x01}`).
//!   Decision: ascending per-index canonical-value check refuses non-canonical byte representation at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: header field count and `FieldKind::Bytes` match at `index` (`FieldDescriptor::Bytes(bounds)`), the `4`-byte big-endian `u32` length prefix is present, and at the lowest offending `index` declared `actual_bytes` satisfies `actual_bytes < bounds.min_bytes` or `actual_bytes > bounds.max_bytes`.
//!   Decision: ascending per-index `ByteLengthBounds` check refuses out-of-bounds length ahead of reading or allocating `actual_bytes`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::FieldLengthOutOfBounds { index, min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-DECODE-TRAILING-BYTES`: Condition: all `params.schema.field_count()` fields decode validly and canonically in ascending index order, and `trailing_bytes > 0` unconsumed bytes remain in `payload.bytes`.
//!   Decision: end-of-frame completeness guard refuses unconsumed trailing bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TrailingBytes { trailing_bytes })`.
//! - `BRANCH-DECODE-SUCCESS`: Condition: `payload.bytes.len() <= params.schema.max_encoded_bytes()`, header field count equals `params.schema.field_count()`, every field in `0..params.schema.field_count()` decodes with matching `FieldKind`, canonical representation, and valid `ByteLengthBounds`, and zero trailing bytes remain.
//!   Decision: constructs validated `FieldFrame` over the decoded `Vec<FieldValue>`.
//!   Dependency: `FieldFrame::try_new`.
//!   Outcome: returns `Ok(DecodeFrameSuccessReturn { frame })`.
//!
//! Branches (`arb_field_frame_for_schema`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-VALID-FRAME-STRATEGY`: Condition: caller supplies a validated `FieldFrameSchema`.
//!   Decision: composes per-descriptor `proptest` strategies covering boundary extremes and seeded interior values across all `FieldDescriptor` variants in `schema.descriptors()`.
//!   Dependency: `FieldFrame::try_new`.
//!   Outcome: returns `BoxedStrategy<FieldFrame>` emitting valid `FieldFrame` samples conforming to `schema`.
//!
//! Branches (`arb_malformed_frame_bytes`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-MALFORMED-BYTES-STRATEGY`: Condition: caller supplies `MalformedFrameStrategyParams` carrying a validated `FieldFrameSchema` and canonical `FieldFrameCodec` bytes for `schema`.
//!   Decision: composes shrinking `proptest` byte-corruption strategies producing over-limit, header-truncated, field-truncated, trailing-byte, count-mismatched, unknown-tag, kind-mismatched, and non-canonical byte vectors.
//!   Dependency: none.
//!   Outcome: returns `BoxedStrategy<Vec<u8>>` emitting shrinking malformed wire encodings refused by `FieldFrameCodec::decode_frame` under `schema`.
//!
//! Branches (`run_canonical_word_codec_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: ICanonicalWordCodec` fails canonical encode/decode round-trip equality, deterministic re-encoding byte equality, encode-side field-count or lowest-index kind/length or byte-limit refusal, or universal decode-side over-limit, empty-header truncation, mid-field truncation, non-canonical `Bool` byte (`0x02`), or `32`-byte trailing-bytes refusal across boundary fixtures or persisted/seeded `proptest` samples.
//!   Decision: conformance runner halts at the violated contract check and records the offending case in `CodecConformanceError`.
//!   Dependency: `ICanonicalWordCodec::encode_frame`, `ICanonicalWordCodec::decode_frame`, `arb_field_frame_for_schema`.
//!   Outcome: returns `Err(CodecConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: ICanonicalWordCodec` satisfies canonical round-trip equality, deterministic re-encoding byte equality, and all encode-side and universal decode-side refusal checks across boundary fixtures and persisted/seeded `proptest` samples.
//!   Decision: all conformance checks complete without discrepancy.
//!   Dependency: `ICanonicalWordCodec::encode_frame`, `ICanonicalWordCodec::decode_frame`, `arb_field_frame_for_schema`.
//!   Outcome: returns `Ok(CodecConformanceSuccessReturn { cases_verified })`.

mod codec;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_codec;
#[cfg(test)]
mod test_codec_refusals;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_validate;

pub use self::interface::{
    ByteLengthBounds, CanonicalCodecError, DecodeFrameParams, DecodeFramePayload,
    DecodeFrameReturn, DecodeFrameSuccessReturn, EncodeFrameParams, EncodeFramePayload,
    EncodeFrameReturn, EncodeFrameSuccessReturn, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldFrameSchemaTryNewReturn, FieldFrameTryNewReturn,
    FieldKind, FieldKindTryFromNameReturn, FieldValue, ICanonicalWordCodec, MAX_FIELD_FRAME_BYTES,
    MAX_FIELD_FRAME_FIELDS, ValidateFieldFrameDeps, ValidateFieldFrameFn, ValidateFieldFrameParams,
    ValidateFieldFramePayload, ValidateFieldFrameReturn, ValidateFieldFrameSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ByteLengthBoundsOverrides, CodecConformanceDepsOverrides, CodecConformanceParamsOverrides,
    CodecConformancePayloadOverrides, CodecConformanceRegressionCaseOverrides,
    CodecConformanceSuccessReturnOverrides, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, DecodeFrameSuccessReturnOverrides, EncodeFrameParamsOverrides,
    EncodeFramePayloadOverrides, EncodeFrameSuccessReturnOverrides,
    FieldFrameCodecConstructorParamsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, ValidateFieldFrameDepsOverrides,
    ValidateFieldFrameParamsOverrides, ValidateFieldFramePayloadOverrides,
    ValidateFieldFrameSuccessReturnOverrides, build_byte_length_bounds,
    build_codec_conformance_deps, build_codec_conformance_params, build_codec_conformance_payload,
    build_codec_conformance_regression_case, build_codec_conformance_success_return,
    build_decode_frame_params, build_decode_frame_payload, build_decode_frame_success_return,
    build_encode_frame_params, build_encode_frame_payload, build_encode_frame_success_return,
    build_field_frame, build_field_frame_codec, build_field_frame_codec_constructor_params,
    build_field_frame_constructor_params, build_field_frame_schema,
    build_field_frame_schema_constructor_params, build_validate_field_frame_deps,
    build_validate_field_frame_params, build_validate_field_frame_payload,
    build_validate_field_frame_success_return, mock_validate_field_frame,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    CodecConformanceDeps, CodecConformanceError, CodecConformanceParams, CodecConformancePayload,
    CodecConformanceRefusalCheck, CodecConformanceRegressionCase, CodecConformanceReturn,
    CodecConformanceSuccessReturn, run_canonical_word_codec_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    MalformedFrameStrategyParams, MalformedFrameStrategyParamsOverrides,
    arb_field_frame_for_schema, arb_malformed_frame_bytes, build_malformed_frame_strategy_params,
};

impl FieldKind {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `FieldKind`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Uint8 => "uint8",
            Self::Uint16 => "uint16",
            Self::Uint32 => "uint32",
            Self::Uint64 => "uint64",
            Self::Uint256 => "uint256",
            Self::Bytes20 => "bytes20",
            Self::Bytes32 => "bytes32",
            Self::Bytes64 => "bytes64",
            Self::Bytes => "bytes",
        }
    }

    /// Admits boundary text into its owning `FieldKind` by comparing against `FieldKind::ALL`.
    pub fn try_from_name(name: &str) -> FieldKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(CanonicalCodecError::UnknownFieldKindName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for FieldKind {
    type Error = CanonicalCodecError;

    fn try_from(value: &str) -> FieldKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl FieldDescriptor {
    /// Projects this schema descriptor onto its closed `FieldKind` identifier.
    pub const fn kind(&self) -> FieldKind {
        match self {
            Self::Bool => FieldKind::Bool,
            Self::Uint8 => FieldKind::Uint8,
            Self::Uint16 => FieldKind::Uint16,
            Self::Uint32 => FieldKind::Uint32,
            Self::Uint64 => FieldKind::Uint64,
            Self::Uint256 => FieldKind::Uint256,
            Self::Bytes20 => FieldKind::Bytes20,
            Self::Bytes32 => FieldKind::Bytes32,
            Self::Bytes64 => FieldKind::Bytes64,
            Self::Bytes(_) => FieldKind::Bytes,
        }
    }
}

impl FieldValue {
    /// Projects this field value onto its closed `FieldKind` identifier.
    pub const fn kind(&self) -> FieldKind {
        match self {
            Self::Bool(_) => FieldKind::Bool,
            Self::Uint8(_) => FieldKind::Uint8,
            Self::Uint16(_) => FieldKind::Uint16,
            Self::Uint32(_) => FieldKind::Uint32,
            Self::Uint64(_) => FieldKind::Uint64,
            Self::Uint256(_) => FieldKind::Uint256,
            Self::Bytes20(_) => FieldKind::Bytes20,
            Self::Bytes32(_) => FieldKind::Bytes32,
            Self::Bytes64(_) => FieldKind::Bytes64,
            Self::Bytes(_) => FieldKind::Bytes,
        }
    }
}

impl FieldFrameSchema {
    /// Validates descriptor count, encoded byte ceiling, and ascending per-index `ByteLengthBounds`.
    pub fn try_new(params: FieldFrameSchemaConstructorParams) -> FieldFrameSchemaTryNewReturn {
        let actual_fields = params.descriptors.len();
        if actual_fields == 0 || actual_fields > MAX_FIELD_FRAME_FIELDS {
            return Err(CanonicalCodecError::SchemaFieldCountOutOfBounds {
                min_fields: 1,
                max_fields: MAX_FIELD_FRAME_FIELDS,
                actual_fields,
            });
        }
        let actual_bytes = params.max_encoded_bytes;
        if actual_bytes == 0 || actual_bytes > MAX_FIELD_FRAME_BYTES {
            return Err(CanonicalCodecError::SchemaByteLimitOutOfBounds {
                min_bytes: 1,
                max_bytes: MAX_FIELD_FRAME_BYTES,
                actual_bytes,
            });
        }
        for (index, descriptor) in params.descriptors.iter().enumerate() {
            if let FieldDescriptor::Bytes(bounds) = *descriptor
                && (bounds.min_bytes > bounds.max_bytes || bounds.max_bytes > MAX_FIELD_FRAME_BYTES)
            {
                return Err(CanonicalCodecError::SchemaDescriptorBounds {
                    index,
                    min_bytes: bounds.min_bytes,
                    max_bytes: bounds.max_bytes,
                    max_allowed_bytes: MAX_FIELD_FRAME_BYTES,
                });
            }
        }
        Ok(Self {
            descriptors: params.descriptors,
            max_encoded_bytes: params.max_encoded_bytes,
        })
    }

    /// Returns the validated ordered per-index field descriptors.
    pub fn descriptors(&self) -> &[FieldDescriptor] {
        &self.descriptors
    }

    /// Returns the number of descriptors in this schema (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub fn field_count(&self) -> usize {
        self.descriptors.len()
    }

    /// Returns the maximum permitted encoded frame byte length (`1..=MAX_FIELD_FRAME_BYTES`).
    pub const fn max_encoded_bytes(&self) -> usize {
        self.max_encoded_bytes
    }
}

impl FieldFrame {
    /// Validates field count and ascending per-index `FieldValue::Bytes` byte ceilings.
    pub fn try_new(params: FieldFrameConstructorParams) -> FieldFrameTryNewReturn {
        let actual_fields = params.fields.len();
        if actual_fields == 0 || actual_fields > MAX_FIELD_FRAME_FIELDS {
            return Err(CanonicalCodecError::FrameFieldCountOutOfBounds {
                min_fields: 1,
                max_fields: MAX_FIELD_FRAME_FIELDS,
                actual_fields,
            });
        }
        for (index, field) in params.fields.iter().enumerate() {
            if let FieldValue::Bytes(bytes) = field
                && bytes.len() > MAX_FIELD_FRAME_BYTES
            {
                return Err(CanonicalCodecError::FrameFieldBytesExceedMax {
                    index,
                    max_bytes: MAX_FIELD_FRAME_BYTES,
                    actual_bytes: bytes.len(),
                });
            }
        }
        Ok(Self {
            fields: params.fields,
        })
    }

    /// Returns the validated ordered field payloads.
    pub fn fields(&self) -> &[FieldValue] {
        &self.fields
    }

    /// Returns the number of fields in this frame (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub fn field_count(&self) -> usize {
        self.fields.len()
    }
}

/// Validates deterministic field-count equality ahead of ascending per-index `FieldKind` and `ByteLengthBounds` checks.
pub fn validate_field_frame(
    _deps: &ValidateFieldFrameDeps,
    params: ValidateFieldFrameParams,
    payload: ValidateFieldFramePayload<'_>,
) -> ValidateFieldFrameReturn {
    let expected_fields = params.schema.field_count();
    let actual_fields = payload.frame.field_count();
    if actual_fields != expected_fields {
        return Err(CanonicalCodecError::FieldCountMismatch {
            expected_fields,
            actual_fields,
        });
    }
    for (index, (descriptor, value)) in params
        .schema
        .descriptors()
        .iter()
        .zip(payload.frame.fields().iter())
        .enumerate()
    {
        let expected_kind = descriptor.kind();
        let actual_kind = value.kind();
        if actual_kind != expected_kind {
            return Err(CanonicalCodecError::FieldKindMismatch {
                index,
                expected_kind,
                actual_kind,
            });
        }
        if let (FieldDescriptor::Bytes(bounds), FieldValue::Bytes(bytes)) = (descriptor, value) {
            let actual_bytes = bytes.len();
            if actual_bytes < bounds.min_bytes || actual_bytes > bounds.max_bytes {
                return Err(CanonicalCodecError::FieldLengthOutOfBounds {
                    index,
                    min_bytes: bounds.min_bytes,
                    max_bytes: bounds.max_bytes,
                    actual_bytes,
                });
            }
        }
    }
    Ok(ValidateFieldFrameSuccessReturn {
        validated_field_count: expected_fields,
    })
}
