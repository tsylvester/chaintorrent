//! Deterministic field-count and per-index field-kind framing, 512-bit canonical word encoding, and 512-bit big-endian versus little-endian boundary checks with lowest-index form refusals.
//!
//! This folder sits in the upstream fixed canonical-format package `canonical-codec` with zero upstream folder
//! dependencies, zero plan-selected implementations, and zero leaked vendor types, consumed by product-owning
//! `protocol-products` and `*-port` packages, algebraic-capability packages, and concrete or adapter packages, and
//! excluded from workflow orchestrators (`plan-orchestrator` and `settings-catalogue`). Raw `FieldFrame` values never
//! cross family boundaries outside an owning product wrapper's additive-versioned private canonical encoding, which is
//! why `FieldFrame` codecs carry fixed wire layouts with no standalone wire version header.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `CR-03`
//! - `CR-04`
//! - `CR-09@v2`
//! - `BS33`
//!
//! Architectural surface and owned types:
//! - Bounds constants: `MAX_FIELD_FRAME_FIELDS` (`256`, bounding worst-case linear per-slot validation and decode passes within `u16` frame arity across multi-slot protocol statements, hash-cards, and compatibility suites) and `MAX_FIELD_FRAME_BYTES` (`2_097_152`, bounding pre-parse untrusted wire allocation under `XA-01@v2` while accommodating worst-case post-quantum `(E_n, π)` settlement witness frames inside `Chain_PQ`'s `1.5 MiB` transaction ceiling).
//! - Closed field-kind identifier `FieldKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`;
//!   `Bool`, `Uint8`, `Uint16`, `Uint32`, `Uint64`, `Uint256`, `Bytes20`, `Bytes32`, `Bytes64`, `Bytes`) with
//!   `FieldKind::ALL`, total canonical spelling `FieldKind::name(self) -> &'static str` (`"bool"`, `"uint8"`, `"uint16"`,
//!   `"uint32"`, `"uint64"`, `"uint256"`, `"bytes20"`, `"bytes32"`, `"bytes64"`, `"bytes"`), and boundary text admission
//!   `FieldKind::try_from_name(name: &str) -> FieldKindTryFromNameReturn` (delegated by `TryFrom<&str> for FieldKind`).
//! - Per-slot schema descriptor `FieldDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`,
//!   `Hash`; `Bool`, `Uint8`, `Uint16`, `Uint32`, `Uint64`, `Uint256`, `Bytes20`, `Bytes32`, `Bytes64`,
//!   `Bytes(ByteLengthBounds)` where `ByteLengthBounds { min_bytes, max_bytes }` also derives `PartialOrd, Ord` and
//!   bounds variable byte slices) with `FieldDescriptor::kind(&self) -> FieldKind`, and typed field payload `FieldValue`
//!   (`Bool(bool)`, `Uint8(u8)`, `Uint16(u16)`, `Uint32(u32)`, `Uint64(u64)`, `Uint256([u8; 32])`, `Bytes20([u8; 20])`,
//!   `Bytes32([u8; 32])`, `Bytes64([u8; 64])`, `Bytes(Vec<u8>)`) with `FieldValue::kind(&self) -> FieldKind`.
//! - Validated schema value object `FieldFrameSchema` (private ordered positional `descriptors: Vec<FieldDescriptor>` —
//!   whose index `0..field_count` fixes the frame's sequential wire slot order and where identical `FieldDescriptor`
//!   values may repeat across distinct positional slots — and `max_encoded_bytes`, constructed exclusively via
//!   `FieldFrameSchema::try_new(params: FieldFrameSchemaConstructorParams) -> FieldFrameSchemaTryNewReturn`, exposing
//!   `descriptors(&self) -> &[FieldDescriptor]`, `field_count(&self) -> usize`, and `max_encoded_bytes(&self) -> usize`)
//!   and validated frame value object `FieldFrame` (private ordered positional `fields: Vec<FieldValue>` aligned 1-to-1
//!   with `descriptors` where values may repeat across slots, constructed exclusively via
//!   `FieldFrame::try_new(params: FieldFrameConstructorParams) -> FieldFrameTryNewReturn`, exposing
//!   `fields(&self) -> &[FieldValue]` and `field_count(&self) -> usize`).
//! - Standalone four-slot validator `validate_field_frame(deps: &ValidateFieldFrameDeps, params: ValidateFieldFrameParams, payload: ValidateFieldFramePayload<'_>) -> ValidateFieldFrameReturn`
//!   (`ValidateFieldFrameFn`) checking deterministic field-count equality ahead of ascending per-index `FieldKind` and
//!   `ByteLengthBounds` checks, halting at the lowest offending index.
//! - Fixed canonical-format trait `ICanonicalWordCodec: Send + Sync` exposing fixed 3-arity methods
//!   `encode_frame(&self, params: EncodeFrameParams, payload: EncodeFramePayload<'_>) -> EncodeFrameReturn` and
//!   `decode_frame(&self, params: DecodeFrameParams, payload: DecodeFramePayload<'_>) -> DecodeFrameReturn`, shared by:
//!   - self-tagged byte-frame `FieldFrameCodec` in this folder (constructed via
//!     `FieldFrameCodec::new(params: FieldFrameCodecConstructorParams) -> FieldFrameCodec`, framing a `2`-byte
//!     big-endian `u16` field count followed by per-index `1`-byte wire tags `0x01..=0x0A` and canonical big-endian or
//!     `4`-byte big-endian `u32` length-prefixed payloads);
//!   - schema-driven `512`-bit (`QRVM_WORD_BYTES = 64`) canonical word codec `Canonical512WordCodec` in this folder
//!     (constructed via `Canonical512WordCodec::new(params: Canonical512WordCodecConstructorParams) -> Canonical512WordCodec`,
//!     framing `schema.field_count()` `64`-byte head words — right-aligned big-endian integer scalars `Bool`, `Uint8`,
//!     `Uint16`, `Uint32`, `Uint64`, `Uint256` with leading `0x00` padding, left-aligned `Bytes20` and `Bytes32` with
//!     trailing `0x00` padding, exact `64`-byte `Bytes64`, and `64`-byte big-endian sequential dynamic-tail offsets for
//!     `Bytes` pointing to a `64`-byte big-endian byte-length word plus `64`-byte right-zero-padded data words — using
//!     checked offset/length/cursor arithmetic and refusing non-canonical padding, non-sequential offsets, and trailing
//!     bytes under `BS33`); and
//!   - schema-driven 32-byte word EVM ABI codecs.
//! - Explicit `512`-bit big-endian versus little-endian boundary constants, value objects, and error (`BS33`):
//!   - Width constants `QRVM_WORD_BYTES` (`64`, `512`-bit `QRVM` stack/ABI word width) and `MERKLE_U64LE_BYTES` (`8`,
//!     `CT-MERKLE-512-4K-V1` `u64le` length and index width).
//!   - `QrvmUint512Word` (private `64`-byte big-endian `uint512` `QRVM` word, constructed exclusively via
//!     `QrvmUint512Word::try_new(params: QrvmUint512WordConstructorParams) -> QrvmUint512WordTryNewReturn` over
//!     `QrvmUint512WordConstructorParams { big_endian_bytes, require_u64_range }`, exposing
//!     `be_bytes(&self) -> &[u8; QRVM_WORD_BYTES]`, `to_field_value(&self) -> FieldValue`, and
//!     `try_to_u64_be(&self) -> QrvmUint512TryToU64Return` returning `QrvmUint512U64SuccessReturn { value }`).
//!   - `MerkleU64LeLength` (private `u64` and `8`-byte little-endian `CT-MERKLE-512-4K-V1` `u64le` bytes, constructed
//!     exclusively via `MerkleU64LeLength::try_new(params: MerkleU64LeLengthConstructorParams) -> MerkleU64LeLengthTryNewReturn`
//!     over `MerkleU64LeLengthConstructorParams { little_endian_bytes }`, exposing `value(&self) -> u64` and
//!     `le_bytes(&self) -> &[u8; MERKLE_U64LE_BYTES]`).
//!   - `LittleEndianU64Coeffs` (private `modulus`, `Vec<u64>` coefficients, and canonical `u64le` byte buffer for
//!     little-endian lattice polynomial coefficient packing, constructed exclusively via
//!     `LittleEndianU64Coeffs::try_new(params: LittleEndianU64CoeffsConstructorParams) -> LittleEndianU64CoeffsTryNewReturn`
//!     over `LittleEndianU64CoeffsConstructorParams { modulus, little_endian_bytes }`, exposing `modulus(&self) -> u64`,
//!     `coefficients(&self) -> &[u64]`, and `le_bytes(&self) -> &[u8]`).
//!   - Uniquely owned thread-safe `EndianBoundaryError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`,
//!     `Display`, `Error`, capturing byte widths, byte/coefficient indices, and moduli with zero raw payload bytes):
//!     `WrongByteWidth`, `NonCanonicalHighPadding`, `InvalidModulus`, `CoefficientByteLengthOutOfBounds`,
//!     `UnalignedCoefficientBytes`, and `CoefficientExceedsModulus`.
//! - Uniquely owned thread-safe error `CanonicalCodecError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`,
//!   `Eq`, `Display`, `Error`, capturing structural indices, kinds, wire tags, and byte counts with zero raw field
//!   payload bytes): `UnknownFieldKindName`, `SchemaFieldCountOutOfBounds`, `SchemaByteLimitOutOfBounds`,
//!   `SchemaDescriptorBounds`, `FrameFieldCountOutOfBounds`, `FrameFieldBytesExceedMax`, `FieldCountMismatch`,
//!   `FieldKindMismatch`, `FieldLengthOutOfBounds`, `EncodedFrameExceedsLimit`, `TruncatedHeader`, `UnknownFieldTag`,
//!   `TruncatedField`, `NonCanonicalEncoding`, and `TrailingBytes`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for every owned struct and value type (handing borrowed fields ahead of `overrides`, including `Canonical512WordCodecConstructorParamsOverrides`, `build_canonical_512_word_codec_constructor_params`, `build_canonical_512_word_codec`, `QrvmUint512WordConstructorParamsOverrides`, `build_qrvm_uint512_word_constructor_params`, `build_qrvm_uint512_word`, `QrvmUint512U64SuccessReturnOverrides`, `build_qrvm_uint512_u64_success_return`, `MerkleU64LeLengthConstructorParamsOverrides`, `build_merkle_u64_le_length_constructor_params`, `build_merkle_u64_le_length`, `LittleEndianU64CoeffsConstructorParamsOverrides`, `build_little_endian_u64_coeffs_constructor_params`, and `build_little_endian_u64_coeffs`) plus `mock_validate_field_frame`.
//!   - `proptest` multi-sample boundary/interior frame generator `arb_field_frame_for_schema`, shrinking malformed self-tagged wire-byte generator `arb_malformed_frame_bytes` parameterized by `MalformedFrameStrategyParams` (`MalformedFrameStrategyParamsOverrides`, `build_malformed_frame_strategy_params`), and shrinking malformed `512`-bit word-frame byte generator `arb_malformed_512_word_frame_bytes` parameterized by `MalformedWord512FrameStrategyParams` (`MalformedWord512FrameStrategyParamsOverrides`, `build_malformed_word512_frame_strategy_params`).
//!   - Reusable four-slot codec conformance runner `run_canonical_word_codec_conformance` with persisted regression replay (`CodecConformanceReturn = Result<CodecConformanceSuccessReturn, CodecConformanceError>`), four-slot conformance types `CodecConformanceDeps`, `CodecConformanceParams`, `CodecConformancePayload`, and `CodecConformanceRegressionCase`, and closed refusal-check identifier `CodecConformanceRefusalCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ALL`, `name`).
//!   - Conformance `test-support` override and builder types `CodecConformanceDepsOverrides`, `build_codec_conformance_deps`, `CodecConformanceParamsOverrides`, `build_codec_conformance_params`, `CodecConformancePayloadOverrides`, `build_codec_conformance_payload`, `CodecConformanceRegressionCaseOverrides`, `build_codec_conformance_regression_case`, `CodecConformanceSuccessReturnOverrides`, and `build_codec_conformance_success_return`.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/field_frame.rs` in `packages/canonical-codec/fuzz` exercising `FieldFrameCodec::decode_frame`, `Canonical512WordCodec::decode_frame`, `FieldKind::try_from_name`, `QrvmUint512Word::try_new`, `MerkleU64LeLength::try_new`, and `LittleEndianU64Coeffs::try_new` over untrusted inputs, seeded from `arb_malformed_frame_bytes` and `arb_malformed_512_word_frame_bytes`, with reduced failing inputs persisted as regression fixtures replayed by the unit tests (`XA-01@v2`, `BS33`).
//!
//! Branches (`FieldKind`, `FieldDescriptor`, `ByteLengthBounds`, and `CodecConformanceRefusalCheck` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `FieldKind::ALL` and `CodecConformanceRefusalCheck::ALL` are inspected across adjacent pairs and `BTreeSet` insertion, and `FieldDescriptor` values (including `Bytes(ByteLengthBounds)` across distinct `(min_bytes, max_bytes)` bounds) are compared and inserted into a `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless variant in strictly ascending `ALL` order (`FieldKind` matching wire tags `0x01..=0x0A`) and orders `FieldDescriptor` deterministically by variant then `ByteLengthBounds`.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `FieldDescriptor` iterates deterministically in `BTreeSet`.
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
//! Branches (`Canonical512WordCodec::new`):
//! - `BRANCH-WORD512-CODEC-NEW`: Condition: caller supplies `Canonical512WordCodecConstructorParams`.
//!   Decision: constructs stateless deterministic `64`-byte (`512`-bit `QRVM_WORD_BYTES`) fixed-slot and dynamic-tail implementation of `ICanonicalWordCodec`.
//!   Dependency: none.
//!   Outcome: returns `Canonical512WordCodec`.
//!
//! Branches (`Canonical512WordCodec::encode_frame`):
//! - `BRANCH-WORD512-ENCODE-VALIDATION-REFUSAL`: Condition: `payload.frame` violates `params.schema` by field-count mismatch, per-index `FieldKind` mismatch, or per-index `ByteLengthBounds` violation.
//!   Decision: delegates schema conformance validation to `validate_field_frame` ahead of `64`-byte word serialization.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError)` carrying the exact `FieldCountMismatch`, lowest-index `FieldKindMismatch`, or lowest-index `FieldLengthOutOfBounds` unchanged.
//! - `BRANCH-WORD512-ENCODE-EXCEEDS-BYTE-LIMIT`: Condition: `payload.frame` passes `validate_field_frame` against `params.schema`, and checked `64`-byte head-plus-tail byte-length arithmetic (`checked_mul`, `checked_add`) overflows `usize` or exceeds `params.schema.max_encoded_bytes()`.
//!   Decision: checked `64`-byte word byte-ceiling guard refuses serialized output exceeding `params.schema.max_encoded_bytes()`.
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-WORD512-ENCODE-SUCCESS`: Condition: `payload.frame` passes `validate_field_frame` against `params.schema` and its canonical `64`-byte word-encoded byte length is at most `params.schema.max_encoded_bytes()`.
//!   Decision: writes `params.schema.field_count()` `64`-byte head words in ascending index order (`Bool`/`Uint8`/`Uint16`/`Uint32`/`Uint64`/`Uint256` right-aligned big-endian with leading `0x00` padding, `Bytes20`/`Bytes32` left-aligned with trailing `0x00` padding, `Bytes64` exact `64` bytes, `Bytes` `64`-byte big-endian sequential dynamic-tail byte offset) followed by each `Bytes` tail (`64`-byte big-endian byte length plus `64`-byte right-zero-padded data words).
//!   Dependency: `validate_field_frame`.
//!   Outcome: returns `Ok(EncodeFrameSuccessReturn { bytes })`.
//!
//! Branches (`Canonical512WordCodec::decode_frame`):
//! - `BRANCH-WORD512-DECODE-EXCEEDS-BYTE-LIMIT`: Condition: `payload.bytes.len() > params.schema.max_encoded_bytes()`.
//!   Decision: outer pre-parse byte-length guard refuses oversized wire input ahead of parsing or allocation.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { max_encoded_bytes, actual_bytes })`.
//! - `BRANCH-WORD512-DECODE-TRUNCATED-HEADER`: Condition: `payload.bytes.len() <= params.schema.max_encoded_bytes()` and `payload.bytes.len() < QRVM_WORD_BYTES`.
//!   Decision: initial `64`-byte word header guard refuses input shorter than one `512`-bit `QRVM` word.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedHeader { needed_bytes: QRVM_WORD_BYTES, actual_bytes })`.
//! - `BRANCH-WORD512-DECODE-LOWEST-INDEX-TRUNCATED-FIELD`: Condition: `payload.bytes.len() >= QRVM_WORD_BYTES`, and at the lowest offending `index` in `0..params.schema.field_count()` remaining bytes are insufficient for the `64`-byte head word at `index`, the `64`-byte dynamic length word of a `Bytes` field at `index`, or the `64`-byte-padded data words of an in-bounds `Bytes` field at `index`.
//!   Decision: ascending checked-arithmetic slice-bound guard (`checked_mul`, `checked_add`, `checked_sub`) refuses truncated head or dynamic-tail word data at that lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TruncatedField { index, needed_bytes, remaining_bytes })`.
//! - `BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING`: Condition: required head/tail bytes are present at `index`, and at the lowest offending `index` in `0..params.schema.field_count()` a `64`-byte word violates canonical `512`-bit representation (`Bool` bytes `0..63` non-zero or byte `63` outside `{0x00, 0x01}`, `Uint8`/`Uint16`/`Uint32`/`Uint64`/`Uint256` leading big-endian padding bytes non-zero, `Bytes20`/`Bytes32` trailing padding bytes non-zero, or `Bytes` head-offset word high bytes `0..56` non-zero, offset not equal to the exact sequential dynamic-tail byte cursor, length-word high bytes `0..56` non-zero, or final `64`-byte data-word trailing padding bytes non-zero).
//!   Decision: ascending per-index `512`-bit canonical zero-padding and sequential-offset check refuses non-canonical byte representation at that lowest offending `index`.
//!   Dependency: `FieldDescriptor::kind`.
//!   Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { index, kind })`.
//! - `BRANCH-WORD512-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: `FieldDescriptor::Bytes(bounds)` at the lowest offending `index` carries a canonical `64`-byte head offset and canonical `64`-byte length word whose decoded `actual_bytes` satisfies `actual_bytes < bounds.min_bytes` or `actual_bytes > bounds.max_bytes`.
//!   Decision: ascending per-index `ByteLengthBounds` check refuses out-of-bounds dynamic byte length ahead of reading or allocating payload bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::FieldLengthOutOfBounds { index, min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-WORD512-DECODE-TRAILING-BYTES`: Condition: all `params.schema.field_count()` `64`-byte head words and dynamic tails decode validly and canonically in ascending index order, and `trailing_bytes > 0` unconsumed bytes remain past the canonical frame end.
//!   Decision: end-of-frame completeness guard refuses unconsumed trailing bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(CanonicalCodecError::TrailingBytes { trailing_bytes })`.
//! - `BRANCH-WORD512-DECODE-SUCCESS`: Condition: `payload.bytes.len() <= params.schema.max_encoded_bytes()`, every `64`-byte head word and dynamic tail in `0..params.schema.field_count()` decodes with canonical zero-padding, sequential offsets, and valid `ByteLengthBounds`, and zero trailing bytes remain.
//!   Decision: constructs validated `FieldFrame` over the decoded `Vec<FieldValue>`.
//!   Dependency: `FieldFrame::try_new`.
//!   Outcome: returns `Ok(DecodeFrameSuccessReturn { frame })`.
//!
//! Branches (`QrvmUint512Word::try_new`):
//! - `BRANCH-UINT512-WRONG-WIDTH`: Condition: `params.big_endian_bytes.len() != QRVM_WORD_BYTES`.
//!   Decision: exact `64`-byte width guard refuses non-`512`-bit slices (including `8`-byte `u64le` and `32`-byte EVM slices) ahead of padding checks.
//!   Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::WrongByteWidth { expected_bytes: QRVM_WORD_BYTES, actual_bytes })`.
//! - `BRANCH-UINT512-NON-CANONICAL-HIGH-PADDING`: Condition: `params.big_endian_bytes.len() == QRVM_WORD_BYTES`, `params.require_u64_range` is `true`, and at least one byte in `0..56` is non-zero.
//!   Decision: ascending scan across `0..56` halts at `lowest_nonzero_byte_index`, refusing non-zero high padding (including little-endian `u64le` bytes placed in low indices `0..8`).
//!   Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::NonCanonicalHighPadding { lowest_nonzero_byte_index })`.
//! - `BRANCH-UINT512-VALID`: Condition: `params.big_endian_bytes.len() == QRVM_WORD_BYTES` and either `!params.require_u64_range` or all high bytes `0..56` equal `0x00`.
//!   Decision: admits canonical `64`-byte big-endian `QRVM` word.
//!   Dependency: none.
//!   Outcome: returns `Ok(QrvmUint512Word)`.
//!
//! Branches (`QrvmUint512Word::try_to_u64_be`):
//! - `BRANCH-UINT512-TO-U64-NON-CANONICAL-HIGH-PADDING`: Condition: at least one high byte in `self.be_bytes()[0..56]` is non-zero.
//!   Decision: ascending scan across `0..56` halts at `lowest_nonzero_byte_index` and refuses lossy big-endian `u64` narrowing.
//!   Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::NonCanonicalHighPadding { lowest_nonzero_byte_index })`.
//! - `BRANCH-UINT512-TO-U64-VALID`: Condition: all high bytes in `self.be_bytes()[0..56]` equal `0x00`.
//!   Decision: decodes big-endian `u64::from_be_bytes` from `self.be_bytes()[56..64]`.
//!   Dependency: none.
//!   Outcome: returns `Ok(QrvmUint512U64SuccessReturn { value })`.
//!
//! Branches (`MerkleU64LeLength::try_new`):
//! - `BRANCH-MERKLE-U64LE-WRONG-WIDTH`: Condition: `params.little_endian_bytes.len() != MERKLE_U64LE_BYTES`.
//!   Decision: exact `8`-byte width guard refuses non-`u64le` slices (including `64`-byte `uint512` words, truncated slices, and trailing bytes).
//!   Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::WrongByteWidth { expected_bytes: MERKLE_U64LE_BYTES, actual_bytes })`.
//! - `BRANCH-MERKLE-U64LE-VALID`: Condition: `params.little_endian_bytes.len() == MERKLE_U64LE_BYTES`.
//!   Decision: decodes canonical little-endian `u64::from_le_bytes` (`index 0` least-significant byte, `index 7` most-significant byte).
//!   Dependency: none.
//!   Outcome: returns `Ok(MerkleU64LeLength)`.
//!
//! Branches (`LittleEndianU64Coeffs::try_new`):
//! - `BRANCH-LATTICE-LE-INVALID-MODULUS`: Condition: `params.modulus < 2`.
//!   Decision: modulus guard refuses degenerate moduli `< 2` ahead of byte-slice inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::InvalidModulus { modulus })`.
//! - `BRANCH-LATTICE-LE-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: `params.modulus >= 2`, and `params.little_endian_bytes.is_empty()` or `params.little_endian_bytes.len() > MAX_FIELD_FRAME_BYTES`.
//!   Decision: pre-parse byte-ceiling guard refuses empty or oversized buffers ahead of alignment and coefficient decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::CoefficientByteLengthOutOfBounds { min_bytes: MERKLE_U64LE_BYTES, max_bytes: MAX_FIELD_FRAME_BYTES, actual_bytes })`.
//! - `BRANCH-LATTICE-LE-UNALIGNED-BYTES`: Condition: `params.modulus >= 2`, byte length lies within `1..=MAX_FIELD_FRAME_BYTES`, and `params.little_endian_bytes.len().checked_rem(MERKLE_U64LE_BYTES) != Some(0)`.
//!   Decision: `8`-byte element-alignment guard refuses partial trailing coefficient bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::UnalignedCoefficientBytes { element_bytes: MERKLE_U64LE_BYTES, actual_bytes })`.
//! - `BRANCH-LATTICE-LE-LOWEST-INDEX-EXCEEDS-MODULUS`: Condition: `params.modulus >= 2`, byte length lies within `MERKLE_U64LE_BYTES..=MAX_FIELD_FRAME_BYTES` as an exact multiple of `MERKLE_U64LE_BYTES`, and at least one `8`-byte chunk decodes via `u64::from_le_bytes` to `actual_coefficient >= params.modulus`.
//!   Decision: ascending `8`-byte little-endian coefficient scan halts at the lowest offending coefficient `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::CoefficientExceedsModulus { index, modulus, actual_coefficient })` naming that lowest `index`.
//! - `BRANCH-LATTICE-LE-VALID`: Condition: `params.modulus >= 2`, byte length lies within `MERKLE_U64LE_BYTES..=MAX_FIELD_FRAME_BYTES` as an exact multiple of `MERKLE_U64LE_BYTES`, and every `8`-byte chunk decodes via `u64::from_le_bytes` to `coefficient < params.modulus`.
//!   Decision: admits canonical little-endian lattice coefficient vector and preserves its exact `le_bytes`.
//!   Dependency: none.
//!   Outcome: returns `Ok(LittleEndianU64Coeffs)`.
//!
//! Branches (`arb_malformed_512_word_frame_bytes`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-MALFORMED-WORD512-BYTES-STRATEGY`: Condition: caller supplies `MalformedWord512FrameStrategyParams` carrying a validated `FieldFrameSchema` and canonical `Canonical512WordCodec` bytes for `schema`.
//!   Decision: composes shrinking `proptest` byte-corruption strategies producing over-limit, header-truncated, mid-word/tail-truncated, non-zero leading/trailing `64`-byte slot padding, non-canonical `Bool` byte, non-canonical dynamic-tail offset/length/data-padding, out-of-bounds `Bytes` length, and trailing-byte vectors.
//!   Dependency: none.
//!   Outcome: returns `BoxedStrategy<Vec<u8>>` emitting shrinking malformed `512`-bit word encodings refused by `Canonical512WordCodec::decode_frame` under `schema`.
//!
//! Branches (`run_canonical_word_codec_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION@v2`: Condition: tested `C: ICanonicalWordCodec` (`FieldFrameCodec`, `Canonical512WordCodec`, or 32-byte `EvmAbiCodec`) fails canonical encode/decode round-trip equality, deterministic re-encoding byte equality, encode-side field-count or lowest-index kind/length or byte-limit refusal, or universal decode-side over-limit, empty-header truncation, mid-field truncation, non-canonical `Bool` byte (`0x02`), or `32`-byte trailing-bytes refusal across boundary fixtures or persisted/seeded `proptest` samples.
//!   Decision: conformance runner halts at the violated contract check and records the offending case in `CodecConformanceError`.
//!   Dependency: `ICanonicalWordCodec::encode_frame`, `ICanonicalWordCodec::decode_frame`, `arb_field_frame_for_schema`.
//!   Outcome: returns `Err(CodecConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS@v2`: Condition: tested `C: ICanonicalWordCodec` (`FieldFrameCodec`, `Canonical512WordCodec`, or 32-byte `EvmAbiCodec`) satisfies canonical round-trip equality, deterministic re-encoding byte equality, and all encode-side and universal decode-side refusal checks across boundary fixtures and persisted/seeded `proptest` samples.
//!   Decision: all conformance checks complete without discrepancy.
//!   Dependency: `ICanonicalWordCodec::encode_frame`, `ICanonicalWordCodec::decode_frame`, `arb_field_frame_for_schema`.
//!   Outcome: returns `Ok(CodecConformanceSuccessReturn { cases_verified })`.

mod codec;
mod codec_word512;
mod endian_boundary;
mod interface;
mod interface_bs33;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_bs33;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_word512_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_codec;
#[cfg(test)]
mod test_codec_refusals;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_endian_boundary;
#[cfg(test)]
mod test_validate;
#[cfg(test)]
mod test_word512;
#[cfg(test)]
mod test_word512_refusals;
mod validate;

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
pub use self::interface_bs33::{
    Canonical512WordCodec, Canonical512WordCodecConstructorParams, EndianBoundaryError,
    LittleEndianU64Coeffs, LittleEndianU64CoeffsConstructorParams,
    LittleEndianU64CoeffsTryNewReturn, MERKLE_U64LE_BYTES, MerkleU64LeLength,
    MerkleU64LeLengthConstructorParams, MerkleU64LeLengthTryNewReturn, QRVM_WORD_BYTES,
    QrvmUint512TryToU64Return, QrvmUint512U64SuccessReturn, QrvmUint512Word,
    QrvmUint512WordConstructorParams, QrvmUint512WordTryNewReturn,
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
pub use self::mock_bs33::{
    Canonical512WordCodecConstructorParamsOverrides,
    LittleEndianU64CoeffsConstructorParamsOverrides, MerkleU64LeLengthConstructorParamsOverrides,
    QrvmUint512U64SuccessReturnOverrides, QrvmUint512WordConstructorParamsOverrides,
    build_canonical_512_word_codec, build_canonical_512_word_codec_constructor_params,
    build_little_endian_u64_coeffs, build_little_endian_u64_coeffs_constructor_params,
    build_merkle_u64_le_length, build_merkle_u64_le_length_constructor_params,
    build_qrvm_uint512_u64_success_return, build_qrvm_uint512_word,
    build_qrvm_uint512_word_constructor_params,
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
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_word512_proptest::{
    MalformedWord512FrameStrategyParams, MalformedWord512FrameStrategyParamsOverrides,
    arb_malformed_512_word_frame_bytes, build_malformed_word512_frame_strategy_params,
};
pub use self::validate::validate_field_frame;
