//! Deterministic `BS33` canonical headers (`4`-B magic + `1`-B `@v1` + `u16be` `FIELD_COUNT`),
//! `<= 2 MiB` pre-parse byte ceilings, `OptionSlot<T>` (`0x00`/`0x01`), `ClosedEnumTagU8`, strict
//! ascending duplicate-free byte sets, zero trailing-byte checks, `FieldFrame` validation and
//! codecs, `512`-bit `Canonical512WordCodec`, and `512`-bit big-endian versus little-endian
//! boundary checks with lowest-index refusal reporting.
//!
//! This `L0` folder in `ct-canonical-frame` compiles cleanly on `wasm32-unknown-unknown
//! --no-default-features` with zero `alloy-*` dependencies, `0 KB` lookup tables, zero
//! floating-point operations, and `#![forbid(unsafe_code)]`, and is excluded from `plan-engine`
//! and `host-settings`.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `CR-03`
//! - `CR-04`
//! - `CR-09@v2`
//! - `BS33`
//!
//! Architectural surface and owned types:
//! - Bounds and header constants: `MAX_FIELD_FRAME_FIELDS` (`256`), `MAX_FIELD_FRAME_BYTES` /
//!   `MAX_WIRE_FRAME_BYTES` (`2_097_152`, `2 MiB`), `BS33_MAGIC_BYTES` (`4`), `BS33_HEADER_BYTES`
//!   (`7`), `MAX_SORTED_SET_ITEMS` (`65_535`), `OPTION_SLOT_NONE_TAG` (`0x00`),
//!   `OPTION_SLOT_SOME_TAG` (`0x01`), `QRVM_WORD_BYTES` (`64`), and `MERKLE_U64LE_BYTES` (`8`).
//! - `BS33` canonical wire header & slot primitives: `Bs33EncodingVersion` (`V1`, `ALL`, `name`,
//!   `tag`, `from_tag`), `Bs33FrameHeader` (`try_new`, `magic`, `version`, `field_count`,
//!   `encode`), `decode_bs33_header`, `encode_bs33_headed_frame`, `decode_bs33_headed_frame`,
//!   `ensure_zero_trailing_bytes`, `OptionSlot<T>` (`0x00`/`0x01`), `ClosedEnumTagU8` (`admit`,
//!   `decode_from`, `encode_into`), `CanonicalSortedByteSet` (strict ascending `a < b`
//!   duplicate-free byte set with `try_new`, `encode_into`, `decode_from`), and `Bs33FrameError`.
//! - Closed field-kind identifier `FieldKind`, `ByteLengthBounds`, `FieldDescriptor`,
//!   `FieldValue`, `FieldFrameSchema`, `FieldFrame`, `validate_field_frame`,
//!   `ICanonicalWordCodec`, self-tagged `FieldFrameCodec`, `512`-bit `Canonical512WordCodec`, and
//!   `CanonicalCodecError`.
//! - `512`-bit BE/LE boundary value objects (`QrvmUint512Word`, `MerkleU64LeLength`,
//!   `LittleEndianU64Coeffs`) and `EndianBoundaryError`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` and `build_*`
//!   builders for every owned struct and value type, `proptest` generators
//!   `arb_field_frame_for_schema`, `arb_malformed_frame_bytes`, and
//!   `arb_malformed_512_word_frame_bytes`, and four-slot `run_canonical_word_codec_conformance`.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/field_frame.rs` in
//!   `packages/ct-canonical-frame/fuzz`.
//!
//! Branches (`FieldKind`, `FieldDescriptor`, `ByteLengthBounds`, `CodecConformanceRefusalCheck`,
//! `Bs33EncodingVersion`, and `OptionSlot` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `FieldKind::ALL`,
//!   `CodecConformanceRefusalCheck::ALL`, and `Bs33EncodingVersion::ALL` are inspected across
//!   adjacent pairs and `BTreeSet` insertion, and `FieldDescriptor` and `OptionSlot` values are
//!   inserted into `BTreeSet`. Decision: derived `Ord` ranks every parameterless variant in
//!   strictly ascending `ALL` order and orders parameterized variants deterministically.
//!   Dependency: `Ord::cmp`. Outcome: `ALL` and `BTreeSet` iteration orders match identically.
//!
//! Branches (`FieldKind`, `FieldDescriptor`, `FieldValue`, `FieldFrameSchema`, `FieldFrame`, and
//! `validate_field_frame`):
//! - `BRANCH-FIELD-KIND-NAME`: Condition: any `FieldKind` queried via `name`. Decision: exhaustive
//!   `match` maps to canonical lowercase ASCII spelling. Dependency: none. Outcome: returns static
//!   `&'static str`.
//! - `BRANCH-FIELD-KIND-ADMIT-KNOWN`: Condition: boundary `name` matches a closed `FieldKind::ALL`
//!   spelling. Decision: admits matching `FieldKind`. Dependency: `FieldKind::name`. Outcome:
//!   returns `Ok(FieldKind)`.
//! - `BRANCH-FIELD-KIND-ADMIT-UNKNOWN`: Condition: boundary `name` matches no `FieldKind::ALL`
//!   spelling. Decision: refuses unrecognized text. Dependency: `FieldKind::name`. Outcome:
//!   returns `Err(CanonicalCodecError::UnknownFieldKindName { unrecognized_name })`.
//! - `BRANCH-DESCRIPTOR-KIND`: Condition: `FieldDescriptor::kind` queried. Decision: projects onto
//!   corresponding `FieldKind`. Dependency: none. Outcome: returns `FieldKind`.
//! - `BRANCH-VALUE-KIND`: Condition: `FieldValue::kind` queried. Decision: projects onto
//!   corresponding `FieldKind`. Dependency: none. Outcome: returns `FieldKind`.
//! - `BRANCH-SCHEMA-FIELD-COUNT-OUT-OF-BOUNDS`: Condition: descriptor count outside
//!   `1..=MAX_FIELD_FRAME_FIELDS`. Decision: refuses schema ahead of byte-limit and per-index
//!   checks. Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::SchemaFieldCountOutOfBounds { .. })`.
//! - `BRANCH-SCHEMA-BYTE-LIMIT-OUT-OF-BOUNDS`: Condition: `max_encoded_bytes` outside
//!   `1..=MAX_FIELD_FRAME_BYTES`. Decision: refuses schema ahead of per-index checks. Dependency:
//!   none. Outcome: returns `Err(CanonicalCodecError::SchemaByteLimitOutOfBounds { .. })`.
//! - `BRANCH-SCHEMA-LOWEST-INDEX-DESCRIPTOR-BOUNDS`: Condition: `FieldDescriptor::Bytes(bounds)`
//!   has `min_bytes > max_bytes` or `max_bytes > MAX_FIELD_FRAME_BYTES`. Decision: ascending scan
//!   halts at lowest offending `index`. Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::SchemaDescriptorBounds { .. })`.
//! - `BRANCH-SCHEMA-VALID`: Condition: descriptor count, `max_encoded_bytes`, and all per-index
//!   bounds valid. Decision: constructs `FieldFrameSchema`. Dependency: none. Outcome: returns
//!   `Ok(FieldFrameSchema)`.
//! - `BRANCH-FRAME-FIELD-COUNT-OUT-OF-BOUNDS`: Condition: field count outside
//!   `1..=MAX_FIELD_FRAME_FIELDS`. Decision: refuses frame ahead of payload length checks.
//!   Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::FrameFieldCountOutOfBounds { .. })`.
//! - `BRANCH-FRAME-LOWEST-INDEX-BYTES-EXCEED-MAX`: Condition: `FieldValue::Bytes(bytes)` exceeds
//!   `MAX_FIELD_FRAME_BYTES`. Decision: ascending scan halts at lowest offending `index`.
//!   Dependency: none. Outcome: returns `Err(CanonicalCodecError::FrameFieldBytesExceedMax { .. })`.
//! - `BRANCH-FRAME-VALID`: Condition: field count and payload byte lengths valid. Decision:
//!   constructs `FieldFrame`. Dependency: none. Outcome: returns `Ok(FieldFrame)`.
//! - `BRANCH-VALIDATE-FIELD-COUNT-MISMATCH`: Condition: frame arity differs from schema arity.
//!   Decision: rejects arity mismatch ahead of per-index checks. Dependency: none. Outcome:
//!   returns `Err(CanonicalCodecError::FieldCountMismatch { .. })`.
//! - `BRANCH-VALIDATE-LOWEST-INDEX-KIND-MISMATCH`: Condition: equal arity and per-index
//!   `FieldKind` mismatch. Decision: ascending scan halts at lowest offending `index`. Dependency:
//!   `FieldDescriptor::kind`, `FieldValue::kind`. Outcome: returns
//!   `Err(CanonicalCodecError::FieldKindMismatch { .. })`.
//! - `BRANCH-VALIDATE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: equal arity and kinds through
//!   `index`, and `Bytes` length violates `ByteLengthBounds`. Decision: ascending scan halts at
//!   lowest offending `index`. Dependency: `FieldDescriptor::kind`, `FieldValue::kind`. Outcome:
//!   returns `Err(CanonicalCodecError::FieldLengthOutOfBounds { .. })`.
//! - `BRANCH-VALIDATE-SUCCESS`: Condition: arity, per-index kinds, and `ByteLengthBounds` all
//!   match. Decision: confirms frame conformance. Dependency: `FieldDescriptor::kind`,
//!   `FieldValue::kind`. Outcome: returns `Ok(ValidateFieldFrameSuccessReturn { .. })`.
//!
//! Branches (`FieldFrameCodec` and `Canonical512WordCodec`):
//! - `BRANCH-CODEC-NEW`: Condition: `FieldFrameCodec::new` called. Decision: constructs stateless
//!   self-tagged codec. Dependency: none. Outcome: returns `FieldFrameCodec`.
//! - `BRANCH-ENCODE-VALIDATION-REFUSAL`: Condition: `payload.frame` violates `params.schema`.
//!   Decision: propagates `validate_field_frame` error ahead of serialization. Dependency:
//!   `validate_field_frame`. Outcome: returns `Err(CanonicalCodecError)`.
//! - `BRANCH-ENCODE-EXCEEDS-BYTE-LIMIT`: Condition: encoded byte length exceeds
//!   `params.schema.max_encoded_bytes()`. Decision: refuses oversized output. Dependency:
//!   `validate_field_frame`. Outcome: returns
//!   `Err(CanonicalCodecError::EncodedFrameExceedsLimit { .. })`.
//! - `BRANCH-ENCODE-SUCCESS`: Condition: valid frame fits `max_encoded_bytes`. Decision: writes
//!   `u16be` count and per-index tagged fields. Dependency: `validate_field_frame`. Outcome:
//!   returns `Ok(EncodeFrameSuccessReturn { bytes })`.
//! - `BRANCH-DECODE-EXCEEDS-BYTE-LIMIT`: Condition: `payload.bytes.len() > max_encoded_bytes`.
//!   Decision: pre-parse ceiling guard refuses oversized wire input. Dependency: none. Outcome:
//!   returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { .. })`.
//! - `BRANCH-DECODE-TRUNCATED-HEADER`: Condition: `payload.bytes.len() < 2`. Decision: refuses
//!   truncated `u16be` count header. Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::TruncatedHeader { .. })`.
//! - `BRANCH-DECODE-FIELD-COUNT-MISMATCH`: Condition: decoded `u16be` count differs from
//!   `schema.field_count()`. Decision: refuses mismatched arity ahead of slot parsing. Dependency:
//!   none. Outcome: returns `Err(CanonicalCodecError::FieldCountMismatch { .. })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-TRUNCATED-FIELD`: Condition: insufficient bytes at lowest
//!   offending `index`. Decision: halts with `TruncatedField`. Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::TruncatedField { .. })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-UNKNOWN-WIRE-TAG`: Condition: wire tag outside `0x01..=0x0A` at
//!   lowest offending `index`. Decision: halts with `UnknownFieldTag`. Dependency: none. Outcome:
//!   returns `Err(CanonicalCodecError::UnknownFieldTag { .. })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-KIND-MISMATCH`: Condition: wire tag kind disagrees with
//!   `schema.descriptors()[index].kind()`. Decision: halts with `FieldKindMismatch`. Dependency:
//!   `FieldDescriptor::kind`. Outcome: returns `Err(CanonicalCodecError::FieldKindMismatch { .. })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-NON-CANONICAL-ENCODING`: Condition: `Bool` byte outside
//!   `{0x00, 0x01}` at lowest offending `index`. Decision: halts with `NonCanonicalEncoding`.
//!   Dependency: none. Outcome: returns `Err(CanonicalCodecError::NonCanonicalEncoding { .. })`.
//! - `BRANCH-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: `Bytes` `u32be` length outside
//!   `ByteLengthBounds` at lowest offending `index`. Decision: halts ahead of payload allocation.
//!   Dependency: none. Outcome: returns `Err(CanonicalCodecError::FieldLengthOutOfBounds { .. })`.
//! - `BRANCH-DECODE-TRAILING-BYTES`: Condition: unconsumed bytes remain after decoding all fields.
//!   Decision: refuses trailing bytes. Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::TrailingBytes { .. })`.
//! - `BRANCH-DECODE-SUCCESS`: Condition: canonical wire bytes match schema with zero trailing
//!   bytes. Decision: constructs `FieldFrame`. Dependency: `FieldFrame::try_new`. Outcome: returns
//!   `Ok(DecodeFrameSuccessReturn { frame })`.
//! - `BRANCH-WORD512-CODEC-NEW`: Condition: `Canonical512WordCodec::new` called. Decision:
//!   constructs stateless `64`-byte word codec. Dependency: none. Outcome: returns
//!   `Canonical512WordCodec`.
//! - `BRANCH-WORD512-ENCODE-VALIDATION-REFUSAL`: Condition: frame violates schema. Decision:
//!   propagates `validate_field_frame` refusal. Dependency: `validate_field_frame`. Outcome:
//!   returns `Err(CanonicalCodecError)`.
//! - `BRANCH-WORD512-ENCODE-EXCEEDS-BYTE-LIMIT`: Condition: `64`-byte word frame exceeds
//!   `max_encoded_bytes`. Decision: refuses oversized output. Dependency: `validate_field_frame`.
//!   Outcome: returns `Err(CanonicalCodecError::EncodedFrameExceedsLimit { .. })`.
//! - `BRANCH-WORD512-ENCODE-SUCCESS`: Condition: valid frame fits `max_encoded_bytes`. Decision:
//!   writes `64`-byte head words and dynamic tails. Dependency: `validate_field_frame`. Outcome:
//!   returns `Ok(EncodeFrameSuccessReturn { bytes })`.
//! - `BRANCH-WORD512-DECODE-EXCEEDS-BYTE-LIMIT`: Condition: `payload.bytes.len() > max_encoded_bytes`.
//!   Decision: refuses oversized wire slice pre-parse. Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::EncodedFrameExceedsLimit { .. })`.
//! - `BRANCH-WORD512-DECODE-TRUNCATED-HEADER`: Condition: `payload.bytes.len() < QRVM_WORD_BYTES`.
//!   Decision: refuses input shorter than one `64`-byte word. Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::TruncatedHeader { .. })`.
//! - `BRANCH-WORD512-DECODE-LOWEST-INDEX-TRUNCATED-FIELD`: Condition: head or dynamic-tail word
//!   truncated at lowest offending `index`. Decision: halts with `TruncatedField`. Dependency:
//!   none. Outcome: returns `Err(CanonicalCodecError::TruncatedField { .. })`.
//! - `BRANCH-WORD512-DECODE-LOWEST-INDEX-NON-CANONICAL-PADDING`: Condition: dirty zero-padding or
//!   non-sequential dynamic offset at lowest offending `index`. Decision: halts with
//!   `NonCanonicalEncoding`. Dependency: `FieldDescriptor::kind`. Outcome: returns
//!   `Err(CanonicalCodecError::NonCanonicalEncoding { .. })`.
//! - `BRANCH-WORD512-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: dynamic `Bytes` length
//!   outside `ByteLengthBounds` at lowest offending `index`. Decision: halts ahead of payload read.
//!   Dependency: none. Outcome: returns `Err(CanonicalCodecError::FieldLengthOutOfBounds { .. })`.
//! - `BRANCH-WORD512-DECODE-TRAILING-BYTES`: Condition: unconsumed bytes remain past `tail_cursor`.
//!   Decision: refuses trailing bytes. Dependency: none. Outcome: returns
//!   `Err(CanonicalCodecError::TrailingBytes { .. })`.
//! - `BRANCH-WORD512-DECODE-SUCCESS`: Condition: canonical `64`-byte words match schema with zero
//!   trailing bytes. Decision: constructs `FieldFrame`. Dependency: `FieldFrame::try_new`.
//!   Outcome: returns `Ok(DecodeFrameSuccessReturn { frame })`.
//!
//! Branches (`512`-bit BE/LE boundary checks):
//! - `BRANCH-UINT512-WRONG-WIDTH`: Condition: slice length `!= 64`. Decision: refuses wrong byte
//!   width. Dependency: none. Outcome: returns `Err(EndianBoundaryError::WrongByteWidth { .. })`.
//! - `BRANCH-UINT512-NON-CANONICAL-HIGH-PADDING`: Condition: `require_u64_range` and non-zero byte
//!   in `0..56`. Decision: halts at `lowest_nonzero_byte_index`. Dependency: none. Outcome:
//!   returns `Err(EndianBoundaryError::NonCanonicalHighPadding { .. })`.
//! - `BRANCH-UINT512-VALID`: Condition: `64`-byte slice satisfies padding policy. Decision: admits
//!   `QrvmUint512Word`. Dependency: none. Outcome: returns `Ok(QrvmUint512Word)`.
//! - `BRANCH-UINT512-TO-U64-NON-CANONICAL-HIGH-PADDING`: Condition: non-zero byte in `0..56`.
//!   Decision: refuses lossy `u64` narrowing at `lowest_nonzero_byte_index`. Dependency: none.
//!   Outcome: returns `Err(EndianBoundaryError::NonCanonicalHighPadding { .. })`.
//! - `BRANCH-UINT512-TO-U64-VALID`: Condition: bytes `0..56` all zero. Decision: decodes big-endian
//!   `u64` from `56..64`. Dependency: none. Outcome: returns `Ok(QrvmUint512U64SuccessReturn)`.
//! - `BRANCH-MERKLE-U64LE-WRONG-WIDTH`: Condition: slice length `!= 8`. Decision: refuses wrong
//!   width. Dependency: none. Outcome: returns `Err(EndianBoundaryError::WrongByteWidth { .. })`.
//! - `BRANCH-MERKLE-U64LE-VALID`: Condition: exact `8`-byte slice. Decision: decodes `u64le`.
//!   Dependency: none. Outcome: returns `Ok(MerkleU64LeLength)`.
//! - `BRANCH-LATTICE-LE-INVALID-MODULUS`: Condition: `modulus < 2`. Decision: refuses degenerate
//!   modulus. Dependency: none. Outcome: returns `Err(EndianBoundaryError::InvalidModulus { .. })`.
//! - `BRANCH-LATTICE-LE-BYTE-LENGTH-OUT-OF-BOUNDS`: Condition: empty or `> MAX_FIELD_FRAME_BYTES`
//!   buffer. Decision: refuses out-of-bounds buffer length. Dependency: none. Outcome: returns
//!   `Err(EndianBoundaryError::CoefficientByteLengthOutOfBounds { .. })`.
//! - `BRANCH-LATTICE-LE-UNALIGNED-BYTES`: Condition: buffer length not a multiple of `8`.
//!   Decision: refuses partial trailing coefficient bytes. Dependency: none. Outcome: returns
//!   `Err(EndianBoundaryError::UnalignedCoefficientBytes { .. })`.
//! - `BRANCH-LATTICE-LE-LOWEST-INDEX-EXCEEDS-MODULUS`: Condition: `u64le` chunk `>= modulus` at
//!   lowest offending `index`. Decision: halts at `index`. Dependency: none. Outcome: returns
//!   `Err(EndianBoundaryError::CoefficientExceedsModulus { .. })`.
//! - `BRANCH-LATTICE-LE-VALID`: Condition: aligned `u64le` chunks all `< modulus`. Decision:
//!   admits `LittleEndianU64Coeffs`. Dependency: none. Outcome: returns
//!   `Ok(LittleEndianU64Coeffs)`.
//!
//! Branches (`BS33` canonical wire header, headed positional frame, `OptionSlot`,
//! `ClosedEnumTagU8`, `CanonicalSortedByteSet`, and `Bs33FrameError`):
//! - `BRANCH-BS33-VERSION-NAME`: Condition: `Bs33EncodingVersion::name` queried. Decision: maps
//!   `V1` to `"v1"`. Dependency: none. Outcome: returns `"v1"`.
//! - `BRANCH-BS33-VERSION-TAG`: Condition: `Bs33EncodingVersion::tag` queried. Decision: maps `V1`
//!   to `0x01`. Dependency: none. Outcome: returns `0x01`.
//! - `BRANCH-BS33-VERSION-FROM-TAG-VALID`: Condition: `tag == 0x01`. Decision: admits
//!   `Bs33EncodingVersion::V1`. Dependency: none. Outcome: returns `Ok(Bs33EncodingVersion::V1)`.
//! - `BRANCH-BS33-VERSION-FROM-TAG-UNKNOWN`: Condition: `tag == 0x00` or `tag >= 0x02`. Decision:
//!   refuses unrecognized version tag fail-closed. Dependency: none. Outcome: returns
//!   `Err(Bs33FrameError::UnsupportedEncodingVersion { version_tag })`.
//! - `BRANCH-BS33-HEADER-ZERO-MAGIC`: Condition: `magic == [0_u8; 4]`. Decision: refuses all-zero
//!   magic prefix. Dependency: none. Outcome: returns `Err(Bs33FrameError::ZeroHeaderMagic)`.
//! - `BRANCH-BS33-HEADER-FIELD-COUNT-OUT-OF-BOUNDS`: Condition: `field_count` outside `1..=256`.
//!   Decision: refuses out-of-bounds field count. Dependency: none. Outcome: returns
//!   `Err(Bs33FrameError::HeaderFieldCountOutOfBounds { .. })`.
//! - `BRANCH-BS33-HEADER-VALID`: Condition: non-zero `4`-B magic and `field_count` in `1..=256`.
//!   Decision: constructs `Bs33FrameHeader` and encodes `7`-B `[magic, @v1, u16be]`. Dependency:
//!   `Bs33EncodingVersion::tag`. Outcome: returns `Ok(Bs33FrameHeader)`.
//! - `BRANCH-BS33-HEADER-DECODE-BYTE-LIMIT-OUT-OF-BOUNDS`: Condition: `max_frame_bytes` outside
//!   `1..=MAX_WIRE_FRAME_BYTES`. Decision: refuses invalid ceiling configuration ahead of parsing.
//!   Dependency: none. Outcome: returns `Err(Bs33FrameError::FrameByteLimitOutOfBounds { .. })`.
//! - `BRANCH-BS33-HEADER-DECODE-EXCEEDS-LIMIT`: Condition: `payload.bytes.len() > max_frame_bytes`.
//!   Decision: pre-parse ceiling guard refuses oversized wire slice. Dependency: none. Outcome:
//!   returns `Err(Bs33FrameError::FrameExceedsByteLimit { .. })`.
//! - `BRANCH-BS33-HEADER-DECODE-TRUNCATED`: Condition: `payload.bytes.len() < BS33_HEADER_BYTES`
//!   (`7`). Decision: refuses truncated `BS33` header. Dependency: none. Outcome: returns
//!   `Err(Bs33FrameError::TruncatedBs33Header { .. })`.
//! - `BRANCH-BS33-HEADER-DECODE-MAGIC-MISMATCH`: Condition: observed `4`-B magic differs from
//!   `expected_magic`. Decision: refuses foreign or corrupted magic prefix. Dependency: none.
//!   Outcome: returns `Err(Bs33FrameError::HeaderMagicMismatch { .. })`.
//! - `BRANCH-BS33-HEADER-DECODE-VERSION-UNSUPPORTED`: Condition: byte `4` version tag unrecognized.
//!   Decision: propagates `Bs33EncodingVersion::from_tag` refusal. Dependency:
//!   `Bs33EncodingVersion::from_tag`. Outcome: returns
//!   `Err(Bs33FrameError::UnsupportedEncodingVersion { .. })`.
//! - `BRANCH-BS33-HEADER-DECODE-COUNT-MISMATCH`: Condition: `u16be` `FIELD_COUNT` differs from
//!   `expected_field_count`. Decision: refuses mismatched slot arity ahead of slot decoding.
//!   Dependency: none. Outcome: returns `Err(Bs33FrameError::HeaderFieldCountMismatch { .. })`.
//! - `BRANCH-BS33-HEADER-DECODE-VALID`: Condition: `bytes.len() <= max_frame_bytes` and `7`-B
//!   header matches magic, `@v1`, and `u16be` `FIELD_COUNT`. Decision: returns `Bs33FrameHeader`
//!   and `remaining` slice. Dependency: `Bs33EncodingVersion::from_tag`. Outcome: returns
//!   `Ok(DecodeBs33HeaderSuccessReturn)`.
//! - `BRANCH-BS33-HEADED-ENCODE-REFUSAL`: Condition: header invalid or `validate_field_frame`
//!   fails. Decision: refuses frame before byte emission. Dependency: `Bs33FrameHeader::try_new`,
//!   `validate_field_frame`. Outcome: returns `Err(Bs33FrameError)`.
//! - `BRANCH-BS33-HEADED-ENCODE-EXCEEDS-LIMIT`: Condition: `7`-B header plus positional slots
//!   exceed `schema.max_encoded_bytes()`. Decision: refuses oversized frame. Dependency:
//!   `validate_field_frame`. Outcome: returns `Err(Bs33FrameError::FrameExceedsByteLimit { .. })`.
//! - `BRANCH-BS33-HEADED-ENCODE-SUCCESS`: Condition: valid header and frame fit
//!   `schema.max_encoded_bytes()`. Decision: writes `7`-B `BS33` header followed by canonical
//!   untagged positional slots. Dependency: `Bs33FrameHeader::encode`, `validate_field_frame`.
//!   Outcome: returns `Ok(EncodeFrameSuccessReturn)`.
//! - `BRANCH-BS33-HEADED-DECODE-LOWEST-INDEX-TRUNCATED`: Condition: valid `BS33` header and
//!   positional slot truncated at lowest offending `index`. Decision: halts with `TruncatedSlot`.
//!   Dependency: `decode_bs33_header`. Outcome: returns
//!   `Err(Bs33FrameError::TruncatedSlot { .. })`.
//! - `BRANCH-BS33-HEADED-DECODE-LOWEST-INDEX-NON-CANONICAL`: Condition: positional `Bool` byte
//!   outside `{0x00, 0x01}` at lowest offending `index`. Decision: halts with
//!   `NonCanonicalSlotEncoding`. Dependency: `decode_bs33_header`. Outcome: returns
//!   `Err(Bs33FrameError::NonCanonicalSlotEncoding { .. })`.
//! - `BRANCH-BS33-HEADED-DECODE-LOWEST-INDEX-LENGTH-OUT-OF-BOUNDS`: Condition: positional `Bytes`
//!   `u32be` length outside `ByteLengthBounds` at lowest offending `index`. Decision: halts ahead
//!   of payload allocation. Dependency: `decode_bs33_header`. Outcome: returns
//!   `Err(Bs33FrameError::SlotLengthOutOfBounds { .. })`.
//! - `BRANCH-BS33-HEADED-DECODE-TRAILING-BYTES`: Condition: unconsumed bytes remain after all
//!   positional slots decode. Decision: `ensure_zero_trailing_bytes` refuses trailing bytes.
//!   Dependency: `ensure_zero_trailing_bytes`. Outcome: returns
//!   `Err(Bs33FrameError::TrailingBytes { .. })`.
//! - `BRANCH-BS33-HEADED-DECODE-SUCCESS`: Condition: valid `7`-B `BS33` header, canonical
//!   positional slots, and zero trailing bytes. Decision: constructs `FieldFrame`. Dependency:
//!   `decode_bs33_header`, `ensure_zero_trailing_bytes`, `FieldFrame::try_new`. Outcome: returns
//!   `Ok(DecodeBs33HeadedFrameSuccessReturn)`.
//! - `BRANCH-BS33-ENSURE-ZERO-TRAILING-BYTES-OK`: Condition: `remaining.is_empty()`. Decision:
//!   confirms end-of-frame completeness. Dependency: none. Outcome: returns `Ok(())`.
//! - `BRANCH-BS33-ENSURE-ZERO-TRAILING-BYTES-ERR`: Condition: `!remaining.is_empty()`. Decision:
//!   refuses unconsumed trailing bytes. Dependency: none. Outcome: returns
//!   `Err(Bs33FrameError::TrailingBytes { trailing_bytes })`.
//! - `BRANCH-OPTION-SLOT-ENCODE`: Condition: `OptionSlot::encode_into` called on `None` or
//!   `Some(T)`. Decision: writes `0x00` (`0` payload bytes) or `0x01` + `T` bytes. Dependency:
//!   caller `encode_some`. Outcome: appends canonical option-slot bytes.
//! - `BRANCH-OPTION-SLOT-DECODE-TRUNCATED`: Condition: `remaining.is_empty()` at `slot_index`.
//!   Decision: refuses missing option tag byte. Dependency: none. Outcome: returns
//!   `Err(Bs33FrameError::TruncatedSlot { index: slot_index, needed_bytes: 1, remaining_bytes: 0 })`.
//! - `BRANCH-OPTION-SLOT-DECODE-NONE`: Condition: option tag equals `0x00`. Decision: consumes `1`
//!   byte and decodes `OptionSlot::None`. Dependency: none. Outcome: returns
//!   `Ok(OptionSlot::None)`.
//! - `BRANCH-OPTION-SLOT-DECODE-SOME`: Condition: option tag equals `0x01`. Decision: consumes `1`
//!   byte and delegates payload decoding to `decode_some`. Dependency: caller `decode_some`.
//!   Outcome: returns `Ok(OptionSlot::Some(T))` or inner `Err(Bs33FrameError)`.
//! - `BRANCH-OPTION-SLOT-INVALID-TAG`: Condition: option tag in `0x02..=0xFF`. Decision: refuses
//!   non-canonical option tag fail-closed. Dependency: none. Outcome: returns
//!   `Err(Bs33FrameError::InvalidOptionSlotTag { index: slot_index, tag })`.
//! - `BRANCH-OPTION-SLOT-CONVERSIONS`: Condition: `OptionSlot` inspected or converted via `tag`,
//!   `is_some`, `is_none`, `as_ref`, `into_option`, `from_option`, or `From<Option<T>>`. Decision:
//!   maps `None <-> None` and `Some(v) <-> Some(v)`. Dependency: none. Outcome: preserves exact
//!   option presence and payload.
//! - `BRANCH-CLOSED-ENUM-TAG-VALID`: Condition: `raw_tag` appears in `allowed_tags`. Decision:
//!   admits `ClosedEnumTagU8`. Dependency: none. Outcome: returns `Ok(ClosedEnumTagU8)`.
//! - `BRANCH-CLOSED-ENUM-TAG-UNASSIGNED`: Condition: `raw_tag` absent from `allowed_tags`.
//!   Decision: refuses unassigned enum discriminant fail-closed. Dependency: none. Outcome: returns
//!   `Err(Bs33FrameError::UnassignedEnumTag { index: slot_index, tag: raw_tag })`.
//! - `BRANCH-CLOSED-ENUM-TAG-DECODE-TRUNCATED`: Condition: `remaining.is_empty()` in
//!   `ClosedEnumTagU8::decode_from`. Decision: refuses missing enum tag byte. Dependency: none.
//!   Outcome: returns `Err(Bs33FrameError::TruncatedSlot { .. })`.
//! - `BRANCH-CLOSED-ENUM-TAG-ENCODE-DECODE`: Condition: `ClosedEnumTagU8` encoded via `encode_into`
//!   and decoded via `decode_from`. Decision: writes and admits single `u8` tag byte. Dependency:
//!   `ClosedEnumTagU8::admit`. Outcome: round-trips `ClosedEnumTagU8`.
//! - `BRANCH-SORTED-SET-INVALID-BOUNDS`: Condition: `min_items > max_items`,
//!   `max_items > MAX_SORTED_SET_ITEMS`, `item_bounds.min_bytes > item_bounds.max_bytes`, or
//!   `item_bounds.max_bytes > MAX_WIRE_FRAME_BYTES`. Decision: refuses invalid set bounds ahead of
//!   element inspection. Dependency: none. Outcome: returns
//!   `Err(Bs33FrameError::InvalidSetItemCountBounds { .. })` or
//!   `Err(Bs33FrameError::InvalidSetElementByteBounds { .. })`.
//! - `BRANCH-SORTED-SET-COUNT-OUT-OF-BOUNDS`: Condition: item count outside
//!   `min_items..=max_items`. Decision: refuses cardinality violation ahead of element allocation.
//!   Dependency: none. Outcome: returns `Err(Bs33FrameError::SetItemCountOutOfBounds { .. })`.
//! - `BRANCH-SORTED-SET-ELEMENT-LENGTH-OUT-OF-BOUNDS`: Condition: element byte length outside
//!   `item_bounds` at lowest offending `element_index`. Decision: halts at `element_index`.
//!   Dependency: none. Outcome: returns `Err(Bs33FrameError::SetElementLengthOutOfBounds { .. })`.
//! - `BRANCH-SORTED-SET-DUPLICATE`: Condition: `prev == curr` at lowest offending `element_index`.
//!   Decision: halts at `element_index` refusing duplicate set elements. Dependency: `Ord::cmp`.
//!   Outcome: returns `Err(Bs33FrameError::DuplicateSetElement { index, element_index })`.
//! - `BRANCH-SORTED-SET-UNSORTED`: Condition: `prev > curr` at lowest offending `element_index`.
//!   Decision: halts at `element_index` refusing descending set elements. Dependency: `Ord::cmp`.
//!   Outcome: returns `Err(Bs33FrameError::UnsortedSetElement { index, element_index })`.
//! - `BRANCH-SORTED-SET-VALID`: Condition: item count in bounds, every element length in bounds,
//!   every adjacent pair strictly ascending `prev < curr`, and wire size `<= 2 MiB`. Decision:
//!   constructs `CanonicalSortedByteSet`. Dependency: `Ord::cmp`. Outcome: returns
//!   `Ok(CanonicalSortedByteSet)`.
//! - `BRANCH-SORTED-SET-ENCODE-DECODE`: Condition: `CanonicalSortedByteSet` encoded via
//!   `encode_into` (`u16be` count + `u32be` lengths + bytes) and decoded via `decode_from`.
//!   Decision: validates bounds and strict ascending order during decode. Dependency: `Ord::cmp`.
//!   Outcome: round-trips `CanonicalSortedByteSet` or halts at lowest offending `element_index`.
//! - `BRANCH-BS33-ERROR-DISPLAY-AND-SOURCE`: Condition: `Bs33FrameError` formatted via `Display`
//!   or queried via `std::error::Error::source`. Decision: renders structural payload-free
//!   diagnostics across all 21 variants, returning `Some(inner)` on `FrameValidation(inner)` and
//!   `None` on all 20 direct variants. Dependency: `CanonicalCodecError::fmt`. Outcome: returns
//!   formatted diagnostic or optional underlying error reference.
//!
//! Branches (`proptest` strategies and `run_canonical_word_codec_conformance`,
//! `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-VALID-FRAME-STRATEGY`: Condition: caller supplies validated
//!   `FieldFrameSchema`. Decision: composes per-descriptor boundary/interior `proptest`
//!   strategies. Dependency: `FieldFrame::try_new`. Outcome: returns `BoxedStrategy<FieldFrame>`.
//! - `BRANCH-PROPTEST-MALFORMED-BYTES-STRATEGY`: Condition: caller supplies
//!   `MalformedFrameStrategyParams`. Decision: composes shrinking malformed self-tagged wire
//!   strategies. Dependency: none. Outcome: returns `BoxedStrategy<Vec<u8>>`.
//! - `BRANCH-PROPTEST-MALFORMED-WORD512-BYTES-STRATEGY`: Condition: caller supplies
//!   `MalformedWord512FrameStrategyParams`. Decision: composes shrinking malformed `512`-bit word
//!   wire strategies. Dependency: none. Outcome: returns `BoxedStrategy<Vec<u8>>`.
//! - `BRANCH-CONFORMANCE-VIOLATION@v2`: Condition: tested `C: ICanonicalWordCodec` violates
//!   round-trip equality, re-encoding determinism, or refusal contracts. Decision: halts with
//!   `CodecConformanceError`. Dependency: `ICanonicalWordCodec`, `arb_field_frame_for_schema`.
//!   Outcome: returns `Err(CodecConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS@v2`: Condition: tested `C: ICanonicalWordCodec` satisfies all
//!   conformance checks. Decision: completes verification count. Dependency:
//!   `ICanonicalWordCodec`, `arb_field_frame_for_schema`. Outcome: returns
//!   `Ok(CodecConformanceSuccessReturn { cases_verified })`.

mod bs33_header;
mod codec;
mod codec_word512;
mod endian_boundary;
mod interface;
mod interface_bs33;
mod interface_bs33_header;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_bs33;
#[cfg(any(test, feature = "test-support"))]
mod mock_bs33_header;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_word512_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bs33_header;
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

pub use self::bs33_header::{
    decode_bs33_headed_frame, decode_bs33_header, encode_bs33_headed_frame,
    ensure_zero_trailing_bytes,
};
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
pub use self::interface_bs33_header::{
    BS33_HEADER_BYTES, BS33_MAGIC_BYTES, Bs33EncodingVersion, Bs33EncodingVersionFromTagReturn,
    Bs33FrameError, Bs33FrameHeader, Bs33FrameHeaderConstructorParams, Bs33FrameHeaderTryNewReturn,
    CanonicalSortedByteSet, CanonicalSortedByteSetConstructorParams,
    CanonicalSortedByteSetTryNewReturn, ClosedEnumTagU8, ClosedEnumTagU8AdmitReturn,
    DecodeBs33HeadedFrameParams, DecodeBs33HeadedFramePayload, DecodeBs33HeadedFrameReturn,
    DecodeBs33HeadedFrameSuccessReturn, DecodeBs33HeaderParams, DecodeBs33HeaderPayload,
    DecodeBs33HeaderReturn, DecodeBs33HeaderSuccessReturn, DecodeCanonicalSortedByteSetParams,
    EncodeBs33HeadedFrameParams, EncodeBs33HeadedFramePayload, EncodeBs33HeadedFrameReturn,
    EnsureZeroTrailingBytesReturn, MAX_SORTED_SET_ITEMS, MAX_WIRE_FRAME_BYTES,
    OPTION_SLOT_NONE_TAG, OPTION_SLOT_SOME_TAG, OptionSlot,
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
pub use self::mock_bs33_header::{
    Bs33FrameHeaderConstructorParamsOverrides, CanonicalSortedByteSetConstructorParamsOverrides,
    ClosedEnumTagU8Overrides, DecodeBs33HeadedFrameParamsOverrides,
    DecodeBs33HeadedFramePayloadOverrides, DecodeBs33HeadedFrameSuccessReturnOverrides,
    DecodeBs33HeaderParamsOverrides, DecodeBs33HeaderPayloadOverrides,
    DecodeBs33HeaderSuccessReturnOverrides, DecodeCanonicalSortedByteSetParamsOverrides,
    EncodeBs33HeadedFrameParamsOverrides, EncodeBs33HeadedFramePayloadOverrides,
    build_bs33_frame_header, build_bs33_frame_header_constructor_params,
    build_canonical_sorted_byte_set, build_canonical_sorted_byte_set_constructor_params,
    build_closed_enum_tag_u8, build_decode_bs33_headed_frame_params,
    build_decode_bs33_headed_frame_payload, build_decode_bs33_headed_frame_success_return,
    build_decode_bs33_header_params, build_decode_bs33_header_payload,
    build_decode_bs33_header_success_return, build_decode_canonical_sorted_byte_set_params,
    build_encode_bs33_headed_frame_params, build_encode_bs33_headed_frame_payload,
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
