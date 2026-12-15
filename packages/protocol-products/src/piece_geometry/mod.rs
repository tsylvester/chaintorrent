//! Deterministic piece, piece-group, group-index, and addressable-extent alignment boundary product forms over [`canonical_codec::field_frame`] and [`canonical_codec::evm_abi`].
//!
//! This folder sits in the upstream shared-product package `protocol-products` and depends solely on
//! [`canonical_codec::field_frame`] and [`canonical_codec::evm_abi`]. It owns validated geometric value objects,
//! closed bounded form descriptors computable strictly from declarations and plan parameters without reading runtime
//! payload values, boundary product wrappers with additive-versioned private canonical encodings so raw field frames
//! never cross family boundaries, form encoders, receipt-decoder conformance checks enforcing encoding version,
//! manifest geometry, and checked-overflow counter-extent bounds ahead of credential or key exercise, `proptest`-backed
//! `test-support` multi-sample seeded form builders plus shrinking malformed-encoding generators with persisted
//! regression replay, and the coverage-guided fuzz target `fuzz/fuzz_targets/piece_geometry.rs`.
//!
//! Requirements:
//! - `CR-01@v2`
//! - `CR-06@v2`
//! - `XA-01@v2`
//!
//! Architectural surface and owned types:
//! - Protocol alignment and counter-extent constants:
//!   - `AES_CTR_BLOCK_BYTES` (`16_u32`, `128`-bit AES-256-CTR cipher block byte width governing counter increments and group byte alignment), `MIN_PIECE_SIZE_BYTES` (`16_384_u32`, `16 KiB`, aligning the smallest CAN piece to four `4 KiB` `CT-MERKLE-512-4K-V1` leaves and sixteen `1 KiB` `BLAKE3` leaves while bounding worst-case per-deployment piece-index metadata), and `MAX_PIECE_SIZE_BYTES` (`2_147_483_648_u32`, `1_u32 << 31`, `2 GiB`, largest power-of-two `u32` byte width so single-piece verification buffers fit `32`-bit unsigned piece-size fields).
//!   - Reference suite piece-group size constants `CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES` (`16_384_u32`, `16 KiB`, matching single-piece classical group granularity for explicit reference suite declarations) and `PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES` (`4_194_304_u32`, `4 MiB`, amortizing post-quantum sidecar key-encapsulation overhead across `256` minimum-width pieces for explicit reference suite declarations), never substituted implicitly in place of explicit plan parameters.
//!   - Addressable block and byte ceilings `AES_CTR_64_64_MAX_BLOCKS` (`1_u128 << 64`, total distinct `64`-bit block counter states `0..=u64::MAX` before counter wraparound), `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` (`1_u128 << 68`, `256 EiB`, `AES_CTR_64_64_MAX_BLOCKS.checked_mul(16_u128)` so no `64`-bit block counter state repeats under one key), `AES_CTR_96_32_MAX_BLOCKS` (`1_u128 << 32`, total distinct `32`-bit block counter states `0..=u32::MAX` before counter wraparound), and `AES_CTR_96_32_MAX_ADDRESSABLE_BYTES` (`1_u128 << 36`, `64 GiB`, `AES_CTR_96_32_MAX_BLOCKS.checked_mul(16_u128)` so no `32`-bit block counter state repeats under one key).
//!   - Addressable index ceilings `MAX_PIECE_INDEX` (`0x003F_FFFF_FFFF_FFFF_u64`, `18_014_398_509_481_983_u64`, `(1_u64 << 54).checked_sub(1_u64)`, highest zero-based piece index whose `16 KiB` minimum-piece byte offset stays strictly below `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES`) and `MAX_GROUP_INDEX` (`0x003F_FFFF_FFFF_FFFF_u64`, `18_014_398_509_481_983_u64`, `(1_u64 << 54).checked_sub(1_u64)`, highest zero-based group index whose `16 KiB` minimum-group byte offset stays strictly below `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES`).
//!   - Versioned canonical product byte ceilings `GROUP_INDEX_MAX_ENCODED_BYTES` (`33_usize`, `1`-byte `PieceGeometryEncodingVersion` wire-tag header `checked_add` the `32`-byte single-word `EvmAbiCodec` `V1` `[FieldDescriptor::Uint64]` frame ceiling, bounding pre-parse untrusted `GroupIndexProduct` buffers across `12`-byte `FieldFrame` and `33`-byte `EvmAbi` `V1` encodings) and `PIECE_GEOMETRY_MAX_ENCODED_BYTES` (`193_usize`, `1`-byte `PieceGeometryEncodingVersion` wire-tag header `checked_add` the `192`-byte six-word `EvmAbiCodec` `V1` `[Uint8, Uint32, Uint32, Uint64|Uint256, Uint64, Uint64]` frame ceiling, bounding pre-parse untrusted `PieceGeometryProduct` buffers across `42`-byte or `66`-byte `FieldFrame` and `193`-byte `EvmAbi` `V1` encodings).
//! - Closed additive encoding-version identifier `PieceGeometryEncodingVersion` (`V1`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, carrying nonzero wire tag `1_u8` so zero-initialized bytes fail closed rather than matching an admitted version) with `PieceGeometryEncodingVersion::ALL`, `name(self) -> &'static str` (`"v1"`), `wire_tag(self) -> u8` (`1_u8`), `try_from_name(name: &str) -> PieceGeometryEncodingVersionTryFromNameReturn` (`TryFrom<&str>`), and `try_from_wire_tag(wire_tag: u8) -> PieceGeometryEncodingVersionTryFromWireTagReturn` (`TryFrom<u8>`).
//! - Closed wire-encoding identifier `PieceGeometryWireEncoding` (`FieldFrame`, `EvmAbi`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with `PieceGeometryWireEncoding::ALL`, `name(self) -> &'static str` (`"field_frame"`, `"evm_abi"`), and `try_from_name(name: &str) -> PieceGeometryWireEncodingTryFromNameReturn` (`TryFrom<&str>`).
//! - Closed cipher counter-layout identifier `CounterLayout` (`SixtyFourIvSixtyFour`, `NinetySixIvThirtyTwo`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with `CounterLayout::ALL`, `name(self) -> &'static str` (`"aes_ctr_64_iv_64_block"`, `"aes_ctr_96_iv_32_block"`), `wire_code(self) -> u8` (`1_u8`, `2_u8`, reserving `0_u8` outside `CounterLayout::ALL` so zero-initialized bytes fail closed), `iv_bits(self) -> u8` (`64`, `96`), `counter_bits(self) -> u8` (`32` on `NinetySixIvThirtyTwo`, `64` on `SixtyFourIvSixtyFour`), `block_bytes(self) -> u32` (`AES_CTR_BLOCK_BYTES`), `max_blocks(self) -> u128`, `max_addressable_bytes(self) -> u128`, `try_from_name(name: &str) -> CounterLayoutTryFromNameReturn` (`TryFrom<&str>`), and `try_from_wire_code(wire_code: u8) -> CounterLayoutTryFromWireCodeReturn` (`TryFrom<u8>`).
//! - Closed extent wire-width identifier `ExtentWireWidth` (`SixtyFour`, `TwoFiftySix`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with `ExtentWireWidth::ALL`, `name(self) -> &'static str` (`"uint64"`, `"uint256"`), and `try_from_name(name: &str) -> ExtentWireWidthTryFromNameReturn` (`TryFrom<&str>`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `GroupIndexForm` (`FieldFrame`, `EvmAbi`) with `GroupIndexForm::ALL`, `name(self) -> &'static str` (`"group_index_field_frame"`, `"group_index_evm_abi"`), `wire_encoding(self) -> PieceGeometryWireEncoding`, and `try_from_name(name: &str) -> GroupIndexFormTryFromNameReturn` (`TryFrom<&str>`), binding the leading `1`-byte `PieceGeometryEncodingVersion` header (`PieceGeometryEncodingVersion::V1` = `1_u8`) ahead of the `1`-field `[FieldDescriptor::Uint64]` `FieldFrameCodec` or `EvmAbiCodec` `V1` frame (`32`-byte inner `V1` frame ceiling `GROUP_INDEX_MAX_ENCODED_BYTES.checked_sub(1_usize)`), capped overall at `GROUP_INDEX_MAX_ENCODED_BYTES` (`33_usize`).
//!   - `PieceGeometryForm` (`FieldFrame { counter_layout: CounterLayout, extent_width: ExtentWireWidth }`, `EvmAbi { counter_layout: CounterLayout, extent_width: ExtentWireWidth }`) with `PieceGeometryForm::ALL` (all `8` closed combinations), `name(self) -> &'static str` (`"piece_geometry_{field_frame|evm_abi}_{aes_ctr_64_iv_64_block|aes_ctr_96_iv_32_block}_{uint64|uint256}"`), `wire_encoding(self) -> PieceGeometryWireEncoding`, `counter_layout(self) -> CounterLayout`, `extent_width(self) -> ExtentWireWidth`, and `try_from_name(name: &str) -> PieceGeometryFormTryFromNameReturn` (`TryFrom<&str>`).
//!     Each `PieceGeometryForm` binds the leading `1`-byte `PieceGeometryEncodingVersion` header (`PieceGeometryEncodingVersion::V1` = `1_u8`) ahead of the `6`-field `[Uint8, Uint32, Uint32, Uint64|Uint256, Uint64, Uint64]` `FieldFrameCodec` or `EvmAbiCodec` `V1` frame (`counter_layout`, `piece_size`, `piece_group_size`, `total_extent`, `piece_count`, `group_count`; `192`-byte inner `V1` frame ceiling `PIECE_GEOMETRY_MAX_ENCODED_BYTES.checked_sub(1_usize)`), capped overall at `PIECE_GEOMETRY_MAX_ENCODED_BYTES` (`193_usize`).
//! - Validated geometric value objects and span records:
//!   - `PieceSize` (private `bytes: u32` and `blocks_per_piece: u32`, constructed exclusively via `PieceSize::try_new(params: PieceSizeConstructorParams) -> PieceSizeTryNewReturn`, enforcing power-of-two size in `MIN_PIECE_SIZE_BYTES..=MAX_PIECE_SIZE_BYTES`, `bytes.checked_rem(AES_CTR_BLOCK_BYTES) == Some(0)`, and `bytes.checked_div(AES_CTR_BLOCK_BYTES)`; exposing `bytes(&self) -> u32` and `blocks_per_piece(&self) -> u32`).
//!   - `PieceGroupSize` (private `bytes: u32` and `blocks_per_group: u32`, constructed exclusively via `PieceGroupSize::try_new(params: PieceGroupSizeConstructorParams) -> PieceGroupSizeTryNewReturn`, enforcing `bytes >= MIN_PIECE_SIZE_BYTES`, `bytes.checked_rem(AES_CTR_BLOCK_BYTES) == Some(0)`, and `bytes.checked_div(AES_CTR_BLOCK_BYTES)`; exposing `bytes(&self) -> u32` and `blocks_per_group(&self) -> u32`).
//!   - `AddressableExtent` (private `counter_layout: CounterLayout`, `total_bytes: u128`, `total_blocks: u128`, and `highest_block_index: Option<u64>`, constructed exclusively via `AddressableExtent::try_new(params: AddressableExtentConstructorParams) -> AddressableExtentTryNewReturn`, enforcing `total_bytes <= counter_layout.max_addressable_bytes()` and deriving `total_blocks` and `highest_block_index` via `checked_div`, `checked_rem`, `checked_add`, `checked_sub`, and `u64::try_from`; exposing `counter_layout(&self) -> CounterLayout`, `total_bytes(&self) -> u128`, `total_bytes_u64(&self) -> Option<u64>` via `u64::try_from(self.total_bytes).ok()`, `total_blocks(&self) -> u128`, and `highest_block_index(&self) -> Option<u64>`).
//!   - `PieceIndex` and `GroupIndex` (private `index: u64`, constructed exclusively via `PieceIndex::try_new(params: PieceIndexConstructorParams) -> PieceIndexTryNewReturn` and `GroupIndex::try_new(params: GroupIndexConstructorParams) -> GroupIndexTryNewReturn` bounded by `0..=MAX_PIECE_INDEX` and `0..=MAX_GROUP_INDEX`; exposing `index(&self) -> u64`).
//!   - `PieceGeometry` (private `piece_size: PieceSize`, `piece_group_size: PieceGroupSize`, `addressable_extent: AddressableExtent`, `pieces_per_group: u32`, `piece_count: u64`, and `group_count: u64`, constructed exclusively via `PieceGeometry::try_new(params: PieceGeometryConstructorParams) -> PieceGeometryTryNewReturn` enforcing `piece_group_size.bytes().checked_rem(piece_size.bytes()) == Some(0)` and deriving `pieces_per_group`, `piece_count`, and `group_count` via `checked_div`, `checked_rem`, `checked_add`, and `u64::try_from`).
//!     `PieceGeometry` exposes `piece_size(&self) -> PieceSize`, `piece_group_size(&self) -> PieceGroupSize`, `addressable_extent(&self) -> AddressableExtent`, `counter_layout(&self) -> CounterLayout`, `pieces_per_group(&self) -> u32`, `piece_count(&self) -> u64`, `group_count(&self) -> u64`, `total_blocks(&self) -> u128`, `highest_block_index(&self) -> Option<u64>`, `resolve_piece(&self, params: ResolvePieceSpanParams) -> ResolvePieceSpanReturn` yielding `PieceSpan`, and `resolve_group(&self, params: ResolveGroupSpanParams) -> ResolveGroupSpanReturn` yielding `GroupSpan`.
//! - Boundary product wrappers, typed views, encoders, and receipt decoders:
//!   - `GroupIndexView { pub group_index: GroupIndex }` and `GroupIndexProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`, private `form: GroupIndexForm` and additive-versioned `encoding: Vec<u8>` prepending the `1`-byte `PieceGeometryEncodingVersion` wire-tag header ahead of the version-selected `FieldFrameCodec` or `EvmAbiCodec` frame, exposing `form(&self) -> GroupIndexForm`, `GroupIndexProduct::encode(params: EncodeGroupIndexParams) -> EncodeGroupIndexReturn`, and `GroupIndexProduct::decode_receipt(&self, params: DecodeGroupIndexReceiptParams) -> DecodeGroupIndexReceiptReturn`).
//!   - `PieceGeometryView { pub geometry: PieceGeometry }` and `PieceGeometryProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`, private `form: PieceGeometryForm` and additive-versioned `encoding: Vec<u8>` prepending the `1`-byte `PieceGeometryEncodingVersion` wire-tag header ahead of the version-selected `FieldFrameCodec` or `EvmAbiCodec` frame, exposing `form(&self) -> PieceGeometryForm`, `PieceGeometryProduct::encode(params: EncodePieceGeometryParams) -> EncodePieceGeometryReturn`, and `PieceGeometryProduct::decode_receipt(&self, params: DecodePieceGeometryReceiptParams) -> DecodePieceGeometryReceiptReturn`).
//! - Uniquely owned thread-safe error `PieceGeometryError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Error`, zero shared variant prefix or suffix, carrying `CanonicalCodecError` from [`canonical_codec::field_frame`] unchanged via `PieceGeometryError::CanonicalCodec`):
//!   - Identifier, version, and arithmetic refusal variants: `UnknownEncodingVersionName`, `UnknownWireEncodingName`, `UnknownCounterLayoutName`, `UnknownCounterLayoutWireCode`, `UnknownExtentWireWidthName`, `UnknownGroupIndexFormName`, `UnknownPieceGeometryFormName`, `EmptyProductEncoding`, `UnsupportedEncodingVersion`, and `ArithmeticOverflow`.
//!   - Geometric domain, form-conformance, and inner-codec refusal variants: `PieceSizeBelowMinimum`, `PieceSizeNotPowerOfTwo`, `PieceGroupSizeBelowMinimum`, `PieceGroupSizeNotBlockAligned`, `PieceGroupNotPieceMultiple`, `ExtentExceedsMaxAddressableBytes`, `Uint256ExtentOverflow`, `ExtentExceedsUint64WireWidth`, `PieceIndexExceedsAddressableCeiling`, `GroupIndexExceedsAddressableCeiling`, `PieceIndexOutOfRange`, `GroupIndexOutOfRange`, `GroupIndexFormMismatch`, `PieceGeometryFormMismatch`, `CounterLayoutMismatch`, `PieceCountMismatch`, `GroupCountMismatch`, and `CanonicalCodec`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` and `build_*` builders for every owned struct and wrapper type.
//!   - Multi-sample seeded `proptest` form builders `arb_group_index_product`, `arb_any_group_index_product`, `arb_piece_geometry_product`, and `arb_any_piece_geometry_product` covering every closed form variant, boundary extreme (`0`-byte, `1`-byte, `16`-byte block, `16 KiB` minimum piece and classical group, `4 MiB` post-quantum group, non-power-of-two `piece_size.bytes().checked_mul(k)` group multiples, `2 GiB` piece size, `64 GiB` `CounterLayout::NinetySixIvThirtyTwo` ceiling, and `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` `CounterLayout::SixtyFourIvSixtyFour` maximum-valid `u64::MAX` block counter), and seeded interior values encoded with `PieceGeometryEncodingVersion::V1`.
//!   - Deterministic persisted minimal regression fixture sets `malformed_group_index_regression_fixtures` and `malformed_piece_geometry_regression_fixtures` replayed ahead of seeded `proptest` generation, paired with `MalformedGroupIndexStrategyParams`, `arb_malformed_group_index_product`, `MalformedPieceGeometryStrategyParams`, and `arb_malformed_piece_geometry_product` emitting empty `0`-byte encodings, unsupported `PieceGeometryEncodingVersion` wire tags (`0_u8` and `2_u8..=u8::MAX`), and `PieceGeometryEncodingVersion::V1`-prefixed shrinking wire-level and domain-invalid encodings wrapped under valid form descriptors with `FileFailurePersistence` regression persistence.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/piece_geometry.rs` in `packages/protocol-products/fuzz`:
//!   - Exercises `GroupIndexProduct::decode_receipt`, `PieceGeometryProduct::decode_receipt`, `PieceGeometryEncodingVersion::try_from_name`, `PieceGeometryEncodingVersion::try_from_wire_tag`, `PieceGeometryWireEncoding::try_from_name`, `CounterLayout::try_from_name`, `CounterLayout::try_from_wire_code`, `ExtentWireWidth::try_from_name`, `GroupIndexForm::try_from_name`, `PieceGeometryForm::try_from_name`, `PieceSize::try_new`, `PieceGroupSize::try_new`, `AddressableExtent::try_new`, `PieceIndex::try_new`, `GroupIndex::try_new`, `PieceGeometry::try_new`, `PieceGeometry::resolve_piece`, and `PieceGeometry::resolve_group` over untrusted inputs through the public and `test-support` surface alone.
//!   - Seeded from `arb_malformed_group_index_product` and `arb_malformed_piece_geometry_product` (`malformed_group_index_regression_fixtures` and `malformed_piece_geometry_regression_fixtures`), with reduced failing inputs persisted as minimal regression fixtures inside `protocol-products` and replayed by the unit tests (`CR-01@v2`, `CR-06@v2`, `XA-01@v2`).
//!
//! Branches (`PieceGeometryEncodingVersion::name` and `PieceGeometryEncodingVersion::wire_tag`):
//! - `BRANCH-ENCODING-VERSION-METADATA`: Condition: any `PieceGeometryEncodingVersion` variant is queried for its canonical lowercase ASCII spelling or nonzero `u8` wire tag.
//!   Decision: exhaustive matches project `PieceGeometryEncodingVersion::V1` onto `"v1"` for `name` and nonzero `1_u8` for `wire_tag` (reserving `0_u8` outside `PieceGeometryEncodingVersion::ALL` so zero-initialized bytes fail closed).
//!   Dependency: none.
//!   Outcome: returns `"v1"` from `name` or `1_u8` from `wire_tag`.
//!
//! Branches (`PieceGeometryEncodingVersion::try_from_name`):
//! - `BRANCH-ENCODING-VERSION-ADMIT-NAME-KNOWN`: Condition: boundary `name` matches a spelling in `PieceGeometryEncodingVersion::ALL`.
//!   Decision: total spelling comparison matches the unique `PieceGeometryEncodingVersion` variant.
//!   Dependency: `PieceGeometryEncodingVersion::name`.
//!   Outcome: returns `Ok(PieceGeometryEncodingVersion)` for the matched spelling.
//! - `BRANCH-ENCODING-VERSION-ADMIT-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `PieceGeometryEncodingVersion::ALL`.
//!   Decision: spelling scan exhausts `PieceGeometryEncodingVersion::ALL` without match.
//!   Dependency: `PieceGeometryEncodingVersion::name`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownEncodingVersionName { unrecognized_name })`.
//!
//! Branches (`PieceGeometryEncodingVersion::try_from_wire_tag`):
//! - `BRANCH-ENCODING-VERSION-ADMIT-WIRE-TAG-KNOWN`: Condition: boundary `wire_tag` equals `1_u8`.
//!   Decision: total wire-tag comparison against `PieceGeometryEncodingVersion::ALL` matches `PieceGeometryEncodingVersion::V1`.
//!   Dependency: `PieceGeometryEncodingVersion::wire_tag`.
//!   Outcome: returns `Ok(PieceGeometryEncodingVersion::V1)`.
//! - `BRANCH-ENCODING-VERSION-ADMIT-WIRE-TAG-UNSUPPORTED`: Condition: boundary `wire_tag` matches no variant in `PieceGeometryEncodingVersion::ALL` (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: wire-tag scan exhausts `PieceGeometryEncodingVersion::ALL` without match, refusing zero-initialized and unrecognized encoding versions as value refusals.
//!   Dependency: `PieceGeometryEncodingVersion::wire_tag`.
//!   Outcome: returns `Err(PieceGeometryError::UnsupportedEncodingVersion { wire_tag })`.
//!
//! Branches (`PieceGeometryWireEncoding::name`):
//! - `BRANCH-WIRE-ENCODING-NAME`: Condition: any `PieceGeometryWireEncoding` variant is queried for its canonical spelling.
//!   Decision: exhaustive match maps `FieldFrame` and `EvmAbi` to their unique static lowercase ASCII spellings.
//!   Dependency: none.
//!   Outcome: returns `"field_frame"` or `"evm_abi"`.
//!
//! Branches (`PieceGeometryWireEncoding::try_from_name`):
//! - `BRANCH-WIRE-ENCODING-ADMIT-KNOWN`: Condition: boundary `name` matches a spelling in `PieceGeometryWireEncoding::ALL`.
//!   Decision: total spelling comparison matches the unique `PieceGeometryWireEncoding` variant.
//!   Dependency: `PieceGeometryWireEncoding::name`.
//!   Outcome: returns `Ok(PieceGeometryWireEncoding)` for the matched spelling.
//! - `BRANCH-WIRE-ENCODING-ADMIT-UNKNOWN`: Condition: boundary `name` matches no spelling in `PieceGeometryWireEncoding::ALL`.
//!   Decision: spelling scan exhausts `PieceGeometryWireEncoding::ALL` without match.
//!   Dependency: `PieceGeometryWireEncoding::name`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownWireEncodingName { unrecognized_name })`.
//!
//! Branches (`CounterLayout::name` and layout projections):
//! - `BRANCH-COUNTER-LAYOUT-METADATA@v2`: Condition: any `CounterLayout` variant is queried for its canonical spelling, wire code, IV bit width, counter bit width, cipher block byte width, or addressable block or byte ceiling.
//!   Decision: exhaustive matches project `CounterLayout::SixtyFourIvSixtyFour` onto `"aes_ctr_64_iv_64_block"`, wire code `1_u8`, `iv_bits` `64_u8`, `counter_bits` `64_u8`, `block_bytes` `AES_CTR_BLOCK_BYTES` (`16_u32`), `AES_CTR_64_64_MAX_BLOCKS`, and `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES`, and project `CounterLayout::NinetySixIvThirtyTwo` onto `"aes_ctr_96_iv_32_block"`, wire code `2_u8`, `iv_bits` `96_u8`, `counter_bits` `32_u8`, `block_bytes` `AES_CTR_BLOCK_BYTES` (`16_u32`), `AES_CTR_96_32_MAX_BLOCKS`, and `AES_CTR_96_32_MAX_ADDRESSABLE_BYTES`.
//!   Dependency: none.
//!   Outcome: returns the declared static spelling from `name`, `u8` from `wire_code`, `iv_bits`, or `counter_bits`, `u32` from `block_bytes`, or `u128` from `max_blocks` or `max_addressable_bytes`.
//!
//! Branches (`CounterLayout::try_from_name`):
//! - `BRANCH-COUNTER-LAYOUT-ADMIT-NAME-KNOWN@v2`: Condition: boundary `name` matches a spelling in `CounterLayout::ALL`.
//!   Decision: total spelling comparison matches `CounterLayout::SixtyFourIvSixtyFour` or `CounterLayout::NinetySixIvThirtyTwo`.
//!   Dependency: `CounterLayout::name`.
//!   Outcome: returns `Ok(CounterLayout)` for the matched spelling.
//! - `BRANCH-COUNTER-LAYOUT-ADMIT-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `CounterLayout::ALL`.
//!   Decision: spelling scan exhausts `CounterLayout::ALL` without match.
//!   Dependency: `CounterLayout::name`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownCounterLayoutName { unrecognized_name })`.
//!
//! Branches (`CounterLayout::try_from_wire_code`):
//! - `BRANCH-COUNTER-LAYOUT-ADMIT-WIRE-CODE-KNOWN@v2`: Condition: boundary `wire_code` equals `1_u8` or `2_u8`.
//!   Decision: total wire-code comparison matches `CounterLayout::SixtyFourIvSixtyFour` (`1_u8`) or `CounterLayout::NinetySixIvThirtyTwo` (`2_u8`).
//!   Dependency: `CounterLayout::wire_code`.
//!   Outcome: returns `Ok(CounterLayout)` for the matched wire code.
//! - `BRANCH-COUNTER-LAYOUT-ADMIT-WIRE-CODE-UNKNOWN`: Condition: boundary `wire_code` matches no variant in `CounterLayout::ALL` (`0_u8` or `3_u8..=u8::MAX`).
//!   Decision: wire-code scan exhausts `CounterLayout::ALL` without match.
//!   Dependency: `CounterLayout::wire_code`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownCounterLayoutWireCode { wire_code })`.
//!
//! Branches (`ExtentWireWidth::name`):
//! - `BRANCH-EXTENT-WIDTH-NAME@v2`: Condition: any `ExtentWireWidth` variant is queried for its canonical spelling.
//!   Decision: exhaustive match maps `ExtentWireWidth::SixtyFour` to `"uint64"` and `ExtentWireWidth::TwoFiftySix` to `"uint256"`.
//!   Dependency: none.
//!   Outcome: returns `"uint64"` or `"uint256"`.
//!
//! Branches (`ExtentWireWidth::try_from_name`):
//! - `BRANCH-EXTENT-WIDTH-ADMIT-KNOWN@v2`: Condition: boundary `name` matches a spelling in `ExtentWireWidth::ALL`.
//!   Decision: total spelling comparison matches `ExtentWireWidth::SixtyFour` or `ExtentWireWidth::TwoFiftySix`.
//!   Dependency: `ExtentWireWidth::name`.
//!   Outcome: returns `Ok(ExtentWireWidth)` for the matched spelling.
//! - `BRANCH-EXTENT-WIDTH-ADMIT-UNKNOWN`: Condition: boundary `name` matches no spelling in `ExtentWireWidth::ALL`.
//!   Decision: spelling scan exhausts `ExtentWireWidth::ALL` without match.
//!   Dependency: `ExtentWireWidth::name`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownExtentWireWidthName { unrecognized_name })`.
//!
//! Branches (`GroupIndexForm::name`):
//! - `BRANCH-GROUP-INDEX-FORM-NAME`: Condition: any `GroupIndexForm` variant is queried for its canonical spelling or wire encoding.
//!   Decision: exhaustive match maps `FieldFrame` to `"group_index_field_frame"` (`PieceGeometryWireEncoding::FieldFrame`) and `EvmAbi` to `"group_index_evm_abi"` (`PieceGeometryWireEncoding::EvmAbi`).
//!   Dependency: none.
//!   Outcome: returns the unique static form spelling or `PieceGeometryWireEncoding`.
//!
//! Branches (`GroupIndexForm::try_from_name`):
//! - `BRANCH-GROUP-INDEX-FORM-ADMIT-KNOWN`: Condition: boundary `name` matches a spelling in `GroupIndexForm::ALL`.
//!   Decision: total spelling comparison matches the unique `GroupIndexForm` variant.
//!   Dependency: `GroupIndexForm::name`.
//!   Outcome: returns `Ok(GroupIndexForm)` for the matched spelling.
//! - `BRANCH-GROUP-INDEX-FORM-ADMIT-UNKNOWN`: Condition: boundary `name` matches no spelling in `GroupIndexForm::ALL`.
//!   Decision: spelling scan exhausts `GroupIndexForm::ALL` without match.
//!   Dependency: `GroupIndexForm::name`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownGroupIndexFormName { unrecognized_name })`.
//!
//! Branches (`PieceGeometryForm::name` and component projections):
//! - `BRANCH-PIECE-GEOMETRY-FORM-NAME@v2`: Condition: any of the `8` closed `PieceGeometryForm` combinations in `PieceGeometryForm::ALL` (across `PieceGeometryWireEncoding`, `CounterLayout::SixtyFourIvSixtyFour` or `CounterLayout::NinetySixIvThirtyTwo`, and `ExtentWireWidth::SixtyFour` or `ExtentWireWidth::TwoFiftySix`) is queried for its canonical spelling or component identifiers.
//!   Decision: exhaustive matches map each `PieceGeometryForm` combination onto its unique static spelling `"piece_geometry_{field_frame|evm_abi}_{aes_ctr_64_iv_64_block|aes_ctr_96_iv_32_block}_{uint64|uint256}"` and project its `PieceGeometryWireEncoding`, `CounterLayout`, or `ExtentWireWidth`.
//!   Dependency: none.
//!   Outcome: returns the unique static form spelling from `name`, `PieceGeometryWireEncoding` from `wire_encoding`, `CounterLayout` from `counter_layout`, or `ExtentWireWidth` from `extent_width`.
//!
//! Branches (`PieceGeometryForm::try_from_name`):
//! - `BRANCH-PIECE-GEOMETRY-FORM-ADMIT-KNOWN@v2`: Condition: boundary `name` matches a spelling in `PieceGeometryForm::ALL`.
//!   Decision: total spelling comparison matches the unique `PieceGeometryForm` entry in `PieceGeometryForm::ALL` over `CounterLayout` and `ExtentWireWidth`.
//!   Dependency: `PieceGeometryForm::name`.
//!   Outcome: returns `Ok(PieceGeometryForm)` for the matched spelling.
//! - `BRANCH-PIECE-GEOMETRY-FORM-ADMIT-UNKNOWN`: Condition: boundary `name` matches no spelling in `PieceGeometryForm::ALL`.
//!   Decision: spelling scan exhausts `PieceGeometryForm::ALL` without match.
//!   Dependency: `PieceGeometryForm::name`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownPieceGeometryFormName { unrecognized_name })`.
//!
//! Branches (canonical closed-set ordering across all piece-geometry identifiers and form descriptors):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `PieceGeometryEncodingVersion`, `PieceGeometryWireEncoding`, `CounterLayout`, `ExtentWireWidth`, `GroupIndexForm`, or parameterized `PieceGeometryForm` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `wire_tag`/`wire_code` where present) order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (`PieceSize::try_new`):
//! - `BRANCH-PIECE-SIZE-BELOW-MIN`: Condition: `params.bytes < MIN_PIECE_SIZE_BYTES` (`16_384_u32`, including `0`).
//!   Decision: minimum piece-size guard refuses sub-`16 KiB` piece sizes ahead of power-of-two checks.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceSizeBelowMinimum { min_bytes: MIN_PIECE_SIZE_BYTES, actual_bytes: params.bytes })`.
//! - `BRANCH-PIECE-SIZE-NOT-POWER-OF-TWO`: Condition: `params.bytes >= MIN_PIECE_SIZE_BYTES` and `!params.bytes.is_power_of_two()`.
//!   Decision: power-of-two guard refuses non-power-of-two CAN piece sizes.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceSizeNotPowerOfTwo { actual_bytes: params.bytes })`.
//! - `BRANCH-PIECE-SIZE-VALID@v2`: Condition: `params.bytes >= MIN_PIECE_SIZE_BYTES` and `params.bytes.is_power_of_two()` (in `MIN_PIECE_SIZE_BYTES..=MAX_PIECE_SIZE_BYTES`, with `params.bytes.checked_rem(AES_CTR_BLOCK_BYTES) == Some(0)`).
//!   Decision: minimum and power-of-two guards succeed, and `params.bytes.checked_div(AES_CTR_BLOCK_BYTES)` precomputes `blocks_per_piece` (returning `Err(PieceGeometryError::ArithmeticOverflow)` if `checked_rem` or `checked_div` returns `None`).
//!   Dependency: none.
//!   Outcome: returns `Ok(PieceSize)` exposing `bytes() == params.bytes` and `blocks_per_piece() == blocks_per_piece` (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked-division failure).
//!
//! Branches (`PieceGroupSize::try_new`):
//! - `BRANCH-PIECE-GROUP-SIZE-BELOW-MIN`: Condition: `params.bytes < MIN_PIECE_SIZE_BYTES` (`16_384_u32`, including `0`).
//!   Decision: minimum group-size guard refuses sub-`16 KiB` piece-group sizes ahead of block-alignment checks.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceGroupSizeBelowMinimum { min_bytes: MIN_PIECE_SIZE_BYTES, actual_bytes: params.bytes })`.
//! - `BRANCH-PIECE-GROUP-SIZE-NOT-BLOCK-ALIGNED@v2`: Condition: `params.bytes >= MIN_PIECE_SIZE_BYTES` and `params.bytes.checked_rem(AES_CTR_BLOCK_BYTES)` yields `Some(remainder)` with `remainder != 0` (or `None`).
//!   Decision: `16`-byte AES block-alignment guard via `params.bytes.checked_rem(AES_CTR_BLOCK_BYTES)` refuses unaligned piece-group byte widths (returning `Err(PieceGeometryError::ArithmeticOverflow)` if `checked_rem` returns `None`).
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceGroupSizeNotBlockAligned { block_bytes: AES_CTR_BLOCK_BYTES, actual_bytes: params.bytes })` (or `Err(PieceGeometryError::ArithmeticOverflow)` if `checked_rem` returns `None`).
//! - `BRANCH-PIECE-GROUP-SIZE-VALID@v2`: Condition: `params.bytes >= MIN_PIECE_SIZE_BYTES` and `params.bytes.checked_rem(AES_CTR_BLOCK_BYTES) == Some(0)`.
//!   Decision: minimum and `16`-byte block-alignment guards succeed, and `params.bytes.checked_div(AES_CTR_BLOCK_BYTES)` precomputes `blocks_per_group` (returning `Err(PieceGeometryError::ArithmeticOverflow)` if `checked_div` returns `None`).
//!   Dependency: none.
//!   Outcome: returns `Ok(PieceGroupSize)` exposing `bytes() == params.bytes` and `blocks_per_group() == blocks_per_group` (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked-division failure).
//!
//! Branches (`AddressableExtent::try_new`):
//! - `BRANCH-EXTENT-EXCEEDS-MAX-ADDRESSABLE@v2`: Condition: `params.total_bytes > params.counter_layout.max_addressable_bytes()`.
//!   Decision: counter-layout addressable-extent guard refuses extents exceeding the layout's counter ceiling (`AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` under `CounterLayout::SixtyFourIvSixtyFour`; `AES_CTR_96_32_MAX_ADDRESSABLE_BYTES` under `CounterLayout::NinetySixIvThirtyTwo`) rather than wrapping block counters.
//!   Dependency: `CounterLayout::max_addressable_bytes`.
//!   Outcome: returns `Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes { counter_layout: params.counter_layout, max_addressable_bytes, actual_bytes: params.total_bytes })`.
//! - `BRANCH-EXTENT-EMPTY`: Condition: `params.total_bytes == 0`.
//!   Decision: admits empty `0`-byte deployment extent with zero cipher blocks and no highest block index.
//!   Dependency: `CounterLayout::max_addressable_bytes`.
//!   Outcome: returns `Ok(AddressableExtent)` with `total_bytes() == 0`, `total_bytes_u64() == Some(0)`, `total_blocks() == 0`, and `highest_block_index() == None`.
//! - `BRANCH-EXTENT-NON-EMPTY-VALID@v2`: Condition: `1 <= params.total_bytes <= params.counter_layout.max_addressable_bytes()`.
//!   Decision: widens `block_bytes = u128::from(params.counter_layout.block_bytes())`, derives `total_blocks` in `1..=params.counter_layout.max_blocks()` via `params.total_bytes.checked_div(block_bytes)`, `params.total_bytes.checked_rem(block_bytes)`, and `quotient.checked_add(1_u128)` when the remainder is non-zero, and derives `highest_block_index` via `total_blocks.checked_sub(1_u128)` followed by `u64::try_from` (reaching `Some(u64::MAX)` at `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` under `CounterLayout::SixtyFourIvSixtyFour` and `Some(u64::from(u32::MAX))` at `AES_CTR_96_32_MAX_ADDRESSABLE_BYTES` under `CounterLayout::NinetySixIvThirtyTwo`), returning `Err(PieceGeometryError::ArithmeticOverflow)` if any checked operation or `u64::try_from` fails.
//!   Dependency: `CounterLayout::max_addressable_bytes`, `CounterLayout::block_bytes`.
//!   Outcome: returns `Ok(AddressableExtent)` exposing `total_bytes`, `total_bytes_u64` via `u64::try_from(total_bytes).ok()`, `total_blocks`, and `Some(highest_block_index)` (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked-arithmetic or `u64::try_from` overflow).
//!
//! Branches (`PieceIndex::try_new`):
//! - `BRANCH-PIECE-INDEX-EXCEEDS-CEILING`: Condition: `params.index > MAX_PIECE_INDEX` (`0x003F_FFFF_FFFF_FFFF_u64`).
//!   Decision: protocol addressable piece-index ceiling guard refuses indices whose `16 KiB`-minimum byte offset reaches or exceeds `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES`.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceIndexExceedsAddressableCeiling { max_index: MAX_PIECE_INDEX, actual_index: params.index })`.
//! - `BRANCH-PIECE-INDEX-VALID`: Condition: `params.index <= MAX_PIECE_INDEX`.
//!   Decision: protocol addressable piece-index ceiling guard succeeds.
//!   Dependency: none.
//!   Outcome: returns `Ok(PieceIndex)` exposing `index() == params.index`.
//!
//! Branches (`GroupIndex::try_new`):
//! - `BRANCH-GROUP-INDEX-EXCEEDS-CEILING`: Condition: `params.index > MAX_GROUP_INDEX` (`0x003F_FFFF_FFFF_FFFF_u64`).
//!   Decision: protocol addressable group-index ceiling guard refuses indices whose `16 KiB`-minimum byte offset reaches or exceeds `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES`.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::GroupIndexExceedsAddressableCeiling { max_index: MAX_GROUP_INDEX, actual_index: params.index })`.
//! - `BRANCH-GROUP-INDEX-VALID`: Condition: `params.index <= MAX_GROUP_INDEX`.
//!   Decision: protocol addressable group-index ceiling guard succeeds.
//!   Dependency: none.
//!   Outcome: returns `Ok(GroupIndex)` exposing `index() == params.index`.
//!
//! Branches (`PieceGeometry::try_new`):
//! - `BRANCH-GEOMETRY-GROUP-NOT-PIECE-MULTIPLE@v2`: Condition: `params.piece_group_size.bytes().checked_rem(params.piece_size.bytes())` yields `Some(remainder)` with `remainder != 0` (including `params.piece_group_size.bytes() < params.piece_size.bytes()`, or `None`).
//!   Decision: piece-to-group divisibility guard via `checked_rem` refuses piece-group sizes that are not exact positive integer multiples of `params.piece_size` (returning `Err(PieceGeometryError::ArithmeticOverflow)` if `checked_rem` returns `None`).
//!   Dependency: `PieceSize::bytes`, `PieceGroupSize::bytes`.
//!   Outcome: returns `Err(PieceGeometryError::PieceGroupNotPieceMultiple { piece_size_bytes: params.piece_size.bytes(), piece_group_size_bytes: params.piece_group_size.bytes() })` (or `Err(PieceGeometryError::ArithmeticOverflow)` if `checked_rem` returns `None`).
//! - `BRANCH-GEOMETRY-VALID@v2`: Condition: `params.piece_group_size.bytes().checked_rem(params.piece_size.bytes()) == Some(0)`.
//!   Decision: derives `pieces_per_group` (`>= 1`) via `params.piece_group_size.bytes().checked_div(params.piece_size.bytes())`, derives `piece_count` (`0..=1_u64 << 54`) from `total_bytes` and `u128::from(params.piece_size.bytes())` via `checked_div`, `checked_rem`, `checked_add(1_u128)` when the remainder is non-zero, and `u64::try_from`, and derives `group_count` (`0..=1_u64 << 54`) from `total_bytes` and `u128::from(params.piece_group_size.bytes())` via `checked_div`, `checked_rem`, `checked_add(1_u128)` when the remainder is non-zero, and `u64::try_from`, returning `Err(PieceGeometryError::ArithmeticOverflow)` if any checked operation or `u64::try_from` fails.
//!   Dependency: `PieceSize::bytes`, `PieceGroupSize::bytes`, `AddressableExtent::total_bytes`.
//!   Outcome: returns `Ok(PieceGeometry)` preserving `piece_size`, `piece_group_size`, `addressable_extent`, `pieces_per_group`, `piece_count`, and `group_count` (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked-arithmetic or `u64::try_from` overflow).
//!
//! Branches (`PieceGeometry::resolve_piece`):
//! - `BRANCH-RESOLVE-PIECE-OUT-OF-RANGE`: Condition: `params.piece_index.index() >= self.piece_count` (including every `PieceIndex` when `self.piece_count == 0`).
//!   Decision: manifest piece-index range guard refuses out-of-range piece indices rather than computing unchecked offsets.
//!   Dependency: `PieceIndex::index`.
//!   Outcome: returns `Err(PieceGeometryError::PieceIndexOutOfRange { index: params.piece_index.index(), piece_count: self.piece_count })`.
//! - `BRANCH-RESOLVE-PIECE-VALID@v2`: Condition: `params.piece_index.index() < self.piece_count`.
//!   Decision: derives `containing_group_index` via `piece_index.checked_div(u64::from(self.pieces_per_group))` and `GroupIndex::try_new`, `piece_offset_in_group` via `piece_index.checked_rem(u64::from(self.pieces_per_group))` and `u32::try_from`, `byte_offset` via `u128::from(piece_index).checked_mul(u128::from(self.piece_size.bytes()))`, and `byte_length` (`1..=self.piece_size.bytes()`) via `total_bytes.checked_sub(byte_offset)`, `min` against `u128::from(self.piece_size.bytes())`, and `u32::try_from`.
//!   Derives `starting_block_index` via `byte_offset.checked_div(u128::from(AES_CTR_BLOCK_BYTES))` and `u64::try_from`, `block_count` (`1..=self.piece_size.blocks_per_piece()`) from `u128::from(byte_length)` and `u128::from(AES_CTR_BLOCK_BYTES)` via `checked_div`, `checked_rem`, `checked_add(1_u128)` on non-zero remainder, and `u32::try_from`, and `ending_block_index` via `block_count.checked_sub(1_u32)`, `u64::from`, and `starting_block_index.checked_add`, returning `Err(PieceGeometryError::ArithmeticOverflow)` if any checked operation or `TryFrom` conversion fails.
//!   Dependency: `PieceIndex::index`, `GroupIndex::try_new`.
//!   Outcome: returns `Ok(PieceSpan)` with exact group membership, byte window, and non-wrapping `64`-bit block-counter bounds (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked-arithmetic or `TryFrom` overflow, or `GroupIndex::try_new` refusal unchanged).
//!
//! Branches (`PieceGeometry::resolve_group`):
//! - `BRANCH-RESOLVE-GROUP-OUT-OF-RANGE`: Condition: `params.group_index.index() >= self.group_count` (including every `GroupIndex` when `self.group_count == 0`).
//!   Decision: manifest group-index range guard refuses out-of-range piece-group indices rather than computing unchecked offsets.
//!   Dependency: `GroupIndex::index`.
//!   Outcome: returns `Err(PieceGeometryError::GroupIndexOutOfRange { index: params.group_index.index(), group_count: self.group_count })`.
//! - `BRANCH-RESOLVE-GROUP-VALID@v2`: Condition: `params.group_index.index() < self.group_count`.
//!   Decision: derives `first_piece_index` via `group_index.checked_mul(u64::from(self.pieces_per_group))` and `PieceIndex::try_new`, `piece_count_in_group` (`1..=self.pieces_per_group`) via `self.piece_count.checked_sub(first_piece_raw)`, `min` against `u64::from(self.pieces_per_group)`, and `u32::try_from`, `byte_offset` via `u128::from(group_index).checked_mul(u128::from(self.piece_group_size.bytes()))`, and `byte_length` (`1..=self.piece_group_size.bytes()`) via `total_bytes.checked_sub(byte_offset)`, `min` against `u128::from(self.piece_group_size.bytes())`, and `u32::try_from`.
//!   Derives `starting_block_index` via `byte_offset.checked_div(u128::from(AES_CTR_BLOCK_BYTES))` and `u64::try_from`, `block_count` (`1..=self.piece_group_size.blocks_per_group()`) from `u128::from(byte_length)` and `u128::from(AES_CTR_BLOCK_BYTES)` via `checked_div`, `checked_rem`, `checked_add(1_u128)` on non-zero remainder, and `u32::try_from`, and `ending_block_index` via `block_count.checked_sub(1_u32)`, `u64::from`, and `starting_block_index.checked_add`, returning `Err(PieceGeometryError::ArithmeticOverflow)` if any checked operation or `TryFrom` conversion fails.
//!   Dependency: `GroupIndex::index`, `PieceIndex::try_new`.
//!   Outcome: returns `Ok(GroupSpan)` with exact piece window, byte window, and non-wrapping `64`-bit block-counter bounds (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked-arithmetic or `TryFrom` overflow, or `PieceIndex::try_new` refusal unchanged).
//!
//! Branches (`GroupIndexProduct::encode`):
//! - `BRANCH-ENCODE-GROUP-INDEX-FIELD-FRAME@v2`: Condition: `params.form == GroupIndexForm::FieldFrame`.
//!   Decision: derives the `32`-byte `V1` inner frame ceiling via `GROUP_INDEX_MAX_ENCODED_BYTES.checked_sub(1_usize)`, constructs the `1`-field `[FieldValue::Uint64(params.view.group_index.index())]` frame against `[FieldDescriptor::Uint64]`, serializes `11` canonical self-tagged bytes via `FieldFrameCodec::encode_frame`, checks `1_usize.checked_add(frame_bytes.len())` against `GROUP_INDEX_MAX_ENCODED_BYTES` (`33_usize`), and prepends `PieceGeometryEncodingVersion::V1.wire_tag()` (`1_u8`).
//!   Dependency: `PieceGeometryEncodingVersion::wire_tag`, `FieldFrame::try_new`, `FieldFrameSchema::try_new`, `FieldFrameCodec::encode_frame`.
//!   Outcome: returns `Ok(GroupIndexProduct)` holding `GroupIndexForm::FieldFrame` and private `12`-byte `PieceGeometryEncodingVersion::V1` canonical encoding (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked byte-length overflow, or `Err(PieceGeometryError::CanonicalCodec(error))` unchanged on codec refusal).
//! - `BRANCH-ENCODE-GROUP-INDEX-EVM-ABI@v2`: Condition: `params.form == GroupIndexForm::EvmAbi`.
//!   Decision: derives the `32`-byte `V1` inner frame ceiling via `GROUP_INDEX_MAX_ENCODED_BYTES.checked_sub(1_usize)`, constructs the `1`-field `[FieldValue::Uint64(params.view.group_index.index())]` frame against `[FieldDescriptor::Uint64]`, serializes a canonical `32`-byte EVM ABI `uint64` word via `EvmAbiCodec::encode_frame`, checks `1_usize.checked_add(frame_bytes.len())` against `GROUP_INDEX_MAX_ENCODED_BYTES` (`33_usize`), and prepends `PieceGeometryEncodingVersion::V1.wire_tag()` (`1_u8`).
//!   Dependency: `PieceGeometryEncodingVersion::wire_tag`, `FieldFrame::try_new`, `FieldFrameSchema::try_new`, `EvmAbiCodec::encode_frame`.
//!   Outcome: returns `Ok(GroupIndexProduct)` holding `GroupIndexForm::EvmAbi` and private `33`-byte `PieceGeometryEncodingVersion::V1` canonical encoding (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked byte-length overflow, or `Err(PieceGeometryError::CanonicalCodec(error))` unchanged on codec refusal).
//!
//! Branches (`GroupIndexProduct::decode_receipt`):
//! - `BRANCH-DECODE-GROUP-INDEX-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: receipt form-descriptor equality check refuses mismatched form before touching `self.encoding`.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::GroupIndexFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-DECODE-GROUP-INDEX-EMPTY-ENCODING`: Condition: `self.form == params.accepted_form` and `self.encoding.is_empty()`.
//!   Decision: leading version-header presence guard refuses `0`-byte product payloads lacking the `1`-byte `PieceGeometryEncodingVersion` wire tag ahead of version or codec decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::EmptyProductEncoding)`.
//! - `BRANCH-DECODE-GROUP-INDEX-UNSUPPORTED-VERSION`: Condition: `self.form == params.accepted_form`, `self.encoding` is non-empty, and `self.encoding[0]` matches no wire tag in `PieceGeometryEncodingVersion::ALL` (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: additive encoding-version admission via `PieceGeometryEncodingVersion::try_from_wire_tag` refuses unrecognized version tags ahead of codec frame parsing.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`.
//!   Outcome: returns `Err(PieceGeometryError::UnsupportedEncodingVersion { wire_tag })`.
//! - `BRANCH-DECODE-GROUP-INDEX-CODEC-REFUSAL@v2`: Condition: `self.form == params.accepted_form`, `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1` (`1_u8`), and the trailing frame slice `&self.encoding[1..]` fails wire framing, the `32`-byte `V1` inner frame ceiling (`GROUP_INDEX_MAX_ENCODED_BYTES.checked_sub(1_usize)`), header or field truncation (including `1`-byte `[1_u8]` input with empty `&self.encoding[1..]`), wire-tag, non-canonical `32`-byte ABI upper-zero padding, or trailing-byte checks.
//!   Decision: delegates canonical `V1` frame validation on `&self.encoding[1..]` to `FieldFrameCodec::decode_frame` (`GroupIndexForm::FieldFrame`) or `EvmAbiCodec::decode_frame` (`GroupIndexForm::EvmAbi`).
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`.
//!   Outcome: returns `Err(PieceGeometryError::CanonicalCodec(error))` carrying `CanonicalCodecError` unchanged (or `Err(PieceGeometryError::ArithmeticOverflow)` if checked ceiling derivation fails).
//! - `BRANCH-DECODE-GROUP-INDEX-CEILING-REFUSAL@v2`: Condition: `self.form == params.accepted_form`, `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, canonical `V1` frame decode on `&self.encoding[1..]` yields `FieldValue::Uint64(index)`, and `index > MAX_GROUP_INDEX`.
//!   Decision: domain ceiling conformance check via `GroupIndex::try_new` refuses unaddressable group index.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`, `GroupIndex::try_new`.
//!   Outcome: returns `Err(PieceGeometryError::GroupIndexExceedsAddressableCeiling { max_index: MAX_GROUP_INDEX, actual_index: index })`.
//! - `BRANCH-DECODE-GROUP-INDEX-VALID@v2`: Condition: `self.form == params.accepted_form`, `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, canonical `V1` frame decode on `&self.encoding[1..]` yields `FieldValue::Uint64(index)`, and `index <= MAX_GROUP_INDEX`.
//!   Decision: encoding-version, wire-frame, and domain conformance checks all succeed.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`, `GroupIndex::try_new`.
//!   Outcome: returns `Ok(GroupIndexView { group_index })`.
//!
//! Branches (`PieceGeometryProduct::encode`):
//! - `BRANCH-ENCODE-GEOMETRY-LAYOUT-MISMATCH`: Condition: `params.view.geometry.counter_layout() != params.form.counter_layout()`.
//!   Decision: form-to-view counter-layout alignment guard refuses mismatched counter layout before serialization.
//!   Dependency: `PieceGeometry::counter_layout`, `PieceGeometryForm::counter_layout`.
//!   Outcome: returns `Err(PieceGeometryError::CounterLayoutMismatch { expected_layout: params.form.counter_layout(), actual_layout: params.view.geometry.counter_layout() })`.
//! - `BRANCH-ENCODE-GEOMETRY-UINT64-WIDTH-OVERFLOW@v2`: Condition: counter layouts match, `params.form.extent_width() == ExtentWireWidth::SixtyFour`, and `params.view.geometry.addressable_extent().total_bytes() > u128::from(u64::MAX)`.
//!   Decision: lossless wire-width guard via `AddressableExtent::total_bytes_u64` refuses extents above `u64::MAX` under `ExtentWireWidth::SixtyFour` ahead of frame assembly.
//!   Dependency: `AddressableExtent::total_bytes_u64`.
//!   Outcome: returns `Err(PieceGeometryError::ExtentExceedsUint64WireWidth { total_bytes })`.
//! - `BRANCH-ENCODE-GEOMETRY-FIELD-FRAME@v2`: Condition: counter layouts match, `total_bytes` fits `params.form.extent_width()`, and `params.form.wire_encoding() == PieceGeometryWireEncoding::FieldFrame`.
//!   Decision: derives the `192`-byte `V1` inner frame ceiling via `PIECE_GEOMETRY_MAX_ENCODED_BYTES.checked_sub(1_usize)`, builds the `6`-field `[Uint8, Uint32, Uint32, Uint64|Uint256, Uint64, Uint64]` frame, serializes canonical self-tagged bytes via `FieldFrameCodec::encode_frame`, checks `1_usize.checked_add(frame_bytes.len())` against `PIECE_GEOMETRY_MAX_ENCODED_BYTES` (`193_usize`), and prepends `PieceGeometryEncodingVersion::V1.wire_tag()` (`1_u8`).
//!   Dependency: `PieceGeometryEncodingVersion::wire_tag`, `FieldFrame::try_new`, `FieldFrameSchema::try_new`, `FieldFrameCodec::encode_frame`.
//!   Outcome: returns `Ok(PieceGeometryProduct)` holding `params.form` and private `42`-byte or `66`-byte `PieceGeometryEncodingVersion::V1` canonical encoding (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked byte-length overflow, or `Err(PieceGeometryError::CanonicalCodec(error))` unchanged on codec refusal).
//! - `BRANCH-ENCODE-GEOMETRY-EVM-ABI@v2`: Condition: counter layouts match, `total_bytes` fits `params.form.extent_width()`, and `params.form.wire_encoding() == PieceGeometryWireEncoding::EvmAbi`.
//!   Decision: derives the `192`-byte `V1` inner frame ceiling via `PIECE_GEOMETRY_MAX_ENCODED_BYTES.checked_sub(1_usize)`, builds the `6`-field `[Uint8, Uint32, Uint32, Uint64|Uint256, Uint64, Uint64]` frame, serializes `192` canonical `32`-byte EVM ABI bytes via `EvmAbiCodec::encode_frame`, checks `1_usize.checked_add(frame_bytes.len())` against `PIECE_GEOMETRY_MAX_ENCODED_BYTES` (`193_usize`), and prepends `PieceGeometryEncodingVersion::V1.wire_tag()` (`1_u8`).
//!   Dependency: `PieceGeometryEncodingVersion::wire_tag`, `FieldFrame::try_new`, `FieldFrameSchema::try_new`, `EvmAbiCodec::encode_frame`.
//!   Outcome: returns `Ok(PieceGeometryProduct)` holding `params.form` and private `193`-byte `PieceGeometryEncodingVersion::V1` canonical EVM ABI encoding (or `Err(PieceGeometryError::ArithmeticOverflow)` on checked byte-length overflow, or `Err(PieceGeometryError::CanonicalCodec(error))` unchanged on codec refusal).
//!
//! Branches (`PieceGeometryProduct::decode_receipt`):
//! - `BRANCH-DECODE-GEOMETRY-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: receipt form-descriptor equality check refuses mismatched form before touching `self.encoding`.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceGeometryFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-DECODE-GEOMETRY-EMPTY-ENCODING`: Condition: `self.form == params.accepted_form` and `self.encoding.is_empty()`.
//!   Decision: leading version-header presence guard refuses `0`-byte product payloads lacking the `1`-byte `PieceGeometryEncodingVersion` wire tag ahead of version or codec decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::EmptyProductEncoding)`.
//! - `BRANCH-DECODE-GEOMETRY-UNSUPPORTED-VERSION`: Condition: `self.form == params.accepted_form`, `self.encoding` is non-empty, and `self.encoding[0]` matches no wire tag in `PieceGeometryEncodingVersion::ALL` (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: additive encoding-version admission via `PieceGeometryEncodingVersion::try_from_wire_tag` refuses unrecognized version tags ahead of codec frame parsing.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`.
//!   Outcome: returns `Err(PieceGeometryError::UnsupportedEncodingVersion { wire_tag })`.
//! - `BRANCH-DECODE-GEOMETRY-CODEC-REFUSAL@v2`: Condition: `self.form == params.accepted_form`, `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1` (`1_u8`), and the trailing frame slice `&self.encoding[1..]` fails `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame` against `params.accepted_form`'s `6`-field `V1` schema (`192`-byte `V1` inner frame ceiling `PIECE_GEOMETRY_MAX_ENCODED_BYTES.checked_sub(1_usize)`, including `1`-byte `[1_u8]` input with empty `&self.encoding[1..]`).
//!   Decision: delegates canonical `V1` wire-level framing, padding, truncation, byte-limit, and trailing-byte validation on `&self.encoding[1..]` to the form's canonical codec.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`.
//!   Outcome: returns `Err(PieceGeometryError::CanonicalCodec(error))` carrying `CanonicalCodecError` unchanged (or `Err(PieceGeometryError::ArithmeticOverflow)` if checked ceiling derivation fails).
//! - `BRANCH-DECODE-GEOMETRY-UNKNOWN-COUNTER-LAYOUT@v2`: Condition: `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, canonical `V1` frame decode on `&self.encoding[1..]` succeeds, and slot `0` `Uint8` wire code is not in `CounterLayout::ALL`.
//!   Decision: counter-layout wire-code admission refuses unrecognized layout byte ahead of size or extent checks.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `CounterLayout::try_from_wire_code`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownCounterLayoutWireCode { wire_code })`.
//! - `BRANCH-DECODE-GEOMETRY-COUNTER-LAYOUT-MISMATCH@v2`: Condition: `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, canonical `V1` frame decode succeeds, and slot `0` decodes to a known `CounterLayout` that does not equal `params.accepted_form.counter_layout()`.
//!   Decision: counter-layout form conformance check refuses wire payloads whose encoded layout disagrees with `params.accepted_form`.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `CounterLayout::try_from_wire_code`, `PieceGeometryForm::counter_layout`.
//!   Outcome: returns `Err(PieceGeometryError::CounterLayoutMismatch { expected_layout: params.accepted_form.counter_layout(), actual_layout })`.
//! - `BRANCH-DECODE-GEOMETRY-INVALID-PIECE-OR-GROUP-SIZE@v2`: Condition: `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, slot `0` matches `params.accepted_form.counter_layout()`, and slot `1` (`piece_size`) violates `PieceSize::try_new`, slot `2` (`piece_group_size`) violates `PieceGroupSize::try_new`, or `piece_group_size.bytes().checked_rem(piece_size.bytes()) != Some(0)`.
//!   Decision: piece-size, piece-group-size, and checked piece-to-group multiple guards refuse invalid or misaligned geometry ahead of extent and count consistency checks.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `PieceSize::try_new`, `PieceGroupSize::try_new`, `PieceGeometry::try_new`.
//!   Outcome: returns `Err(PieceGeometryError)` carrying `PieceSizeBelowMinimum`, `PieceSizeNotPowerOfTwo`, `PieceGroupSizeBelowMinimum`, `PieceGroupSizeNotBlockAligned`, `PieceGroupNotPieceMultiple`, or `ArithmeticOverflow`.
//! - `BRANCH-DECODE-GEOMETRY-UINT256-OVERFLOW@v2`: Condition: `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, `params.accepted_form.extent_width() == ExtentWireWidth::TwoFiftySix`, slots `0..=2` pass layout and size checks, and slot `3` `FieldValue::Uint256(raw_be_bytes)` has non-zero upper `128` bits (`raw_be_bytes[0..16] != [0_u8; 16]`).
//!   Decision: upper-word `u128` domain check refuses `256`-bit integers exceeding `u128::MAX` ahead of `AddressableExtent::try_new`.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`.
//!   Outcome: returns `Err(PieceGeometryError::Uint256ExtentOverflow { upper_be_bytes })`.
//! - `BRANCH-DECODE-GEOMETRY-EXTENT-EXCEEDS-MAX@v2`: Condition: `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, slots `0..=2` pass layout and size checks, slot `3` decodes into `total_bytes: u128`, and `total_bytes > params.accepted_form.counter_layout().max_addressable_bytes()`.
//!   Decision: counter-layout addressable-byte ceiling check via `AddressableExtent::try_new` refuses counter-overflowing extents.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `AddressableExtent::try_new`.
//!   Outcome: returns `Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes { counter_layout, max_addressable_bytes, actual_bytes: total_bytes })`.
//! - `BRANCH-DECODE-GEOMETRY-PIECE-COUNT-MISMATCH@v2`: Condition: `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, slots `0..=3` construct a valid `PieceGeometry`, and slot `4` `Uint64(declared_piece_count)` does not equal `geometry.piece_count()`.
//!   Decision: manifest piece-count consistency check refuses inconsistent `piece_count` ahead of group-count acceptance.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `PieceGeometry::try_new`, `PieceGeometry::piece_count`.
//!   Outcome: returns `Err(PieceGeometryError::PieceCountMismatch { expected_piece_count: geometry.piece_count(), actual_piece_count: declared_piece_count })`.
//! - `BRANCH-DECODE-GEOMETRY-GROUP-COUNT-MISMATCH@v2`: Condition: `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, slots `0..=3` construct a valid `PieceGeometry`, slot `4` matches `geometry.piece_count()`, and slot `5` `Uint64(declared_group_count)` does not equal `geometry.group_count()`.
//!   Decision: manifest group-count consistency check refuses inconsistent `group_count`.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `PieceGeometry::try_new`, `PieceGeometry::group_count`.
//!   Outcome: returns `Err(PieceGeometryError::GroupCountMismatch { expected_group_count: geometry.group_count(), actual_group_count: declared_group_count })`.
//! - `BRANCH-DECODE-GEOMETRY-VALID@v2`: Condition: `self.form == params.accepted_form`, `self.encoding[0]` decodes to `PieceGeometryEncodingVersion::V1`, canonical `V1` frame decode on `&self.encoding[1..]` succeeds, slot `0` matches `params.accepted_form.counter_layout()`, slots `1..=3` construct a valid `PieceGeometry`, slot `4` equals `geometry.piece_count()`, and slot `5` equals `geometry.group_count()`.
//!   Decision: encoding-version, wire-frame, counter-layout, checked piece and group alignment, addressable-extent, and piece and group count conformance checks all succeed.
//!   Dependency: `PieceGeometryEncodingVersion::try_from_wire_tag`, `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`, `CounterLayout::try_from_wire_code`, `PieceSize::try_new`, `PieceGroupSize::try_new`, `AddressableExtent::try_new`, `PieceGeometry::try_new`.
//!   Outcome: returns `Ok(PieceGeometryView { geometry })`.
//!
//! Branches (`arb_group_index_product` and `arb_any_group_index_product`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-GROUP-INDEX-FORM-BUILDER@v2`: Condition: caller supplies a `GroupIndexForm` (or samples across `GroupIndexForm::ALL`).
//!   Decision: composes boundary extremes (`0`, `1`, `u64::from(u32::MAX)`, `MAX_GROUP_INDEX.checked_sub(1_u64)`, `MAX_GROUP_INDEX`) and seeded interior `0..=MAX_GROUP_INDEX` strategies encoded exclusively through `GroupIndexProduct::encode` with leading `PieceGeometryEncodingVersion::V1` (`1_u8`).
//!   Dependency: `GroupIndex::try_new`, `GroupIndexProduct::encode`.
//!   Outcome: returns `BoxedStrategy<GroupIndexProduct>` emitting valid `PieceGeometryEncodingVersion::V1` `GroupIndexProduct` instances passing `GroupIndexProduct::decode_receipt`.
//!
//! Branches (`arb_malformed_group_index_product` and `malformed_group_index_regression_fixtures`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-MALFORMED-GROUP-INDEX-GENERATOR@v2`: Condition: caller supplies `MalformedGroupIndexStrategyParams` carrying a `GroupIndexForm` (or requests persisted minimal regression fixtures for `form` replayed ahead of seeded `proptest` samples).
//!   Decision: wraps deterministic minimal regression fixtures, empty `0`-byte product encodings, unsupported `PieceGeometryEncodingVersion` wire tags (`0_u8` and `2_u8..=u8::MAX`), `PieceGeometryEncodingVersion::V1`-prefixed shrinking wire-level corruptions (`arb_malformed_frame_bytes` from [`canonical_codec::field_frame`] or `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`]), and `PieceGeometryEncodingVersion::V1`-prefixed domain-invalid canonical frames (`index` from `MAX_GROUP_INDEX.checked_add(1_u64)` through `u64::MAX`) inside `GroupIndexProduct` under `form`.
//!   Dependency: `PieceGeometryEncodingVersion::wire_tag`, `arb_malformed_frame_bytes` or `arb_malformed_evm_abi_bytes`.
//!   Outcome: returns persisted `Vec<GroupIndexProduct>` fixtures and `BoxedStrategy<GroupIndexProduct>` whose emitted wrappers carry `form` and fail `GroupIndexProduct::decode_receipt` with `Err(PieceGeometryError)`.
//!
//! Branches (`arb_piece_geometry_product` and `arb_any_piece_geometry_product`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-PIECE-GEOMETRY-FORM-BUILDER@v2`: Condition: caller supplies a `PieceGeometryForm` (or samples across all `8` closed forms in `PieceGeometryForm::ALL`).
//!   Decision: composes power-of-two `PieceSize` values (`MIN_PIECE_SIZE_BYTES..=MAX_PIECE_SIZE_BYTES`), integer-multiple `PieceGroupSize` values (`16 KiB` classical, `4 MiB` post-quantum, and non-power-of-two `piece_size.bytes().checked_mul(k)` multiples), and `AddressableExtent` boundary extremes (`0`, `1`, `16`, `u128::from(piece_size.bytes()).checked_sub(1_u128)`, `u128::from(piece_size.bytes())`, `u128::from(piece_group_size.bytes()).checked_add(1_u128)`, and the form's maximum addressable extent up to `AES_CTR_96_32_MAX_ADDRESSABLE_BYTES` for `CounterLayout::NinetySixIvThirtyTwo`, `u128::from(u64::MAX)` for `CounterLayout::SixtyFourIvSixtyFour` with `ExtentWireWidth::SixtyFour`, and `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` with `highest_block_index == Some(u64::MAX)` for `CounterLayout::SixtyFourIvSixtyFour` with `ExtentWireWidth::TwoFiftySix`) plus seeded interior ranges encoded through `PieceGeometryProduct::encode` with leading `PieceGeometryEncodingVersion::V1` (`1_u8`).
//!   Dependency: `PieceSize::try_new`, `PieceGroupSize::try_new`, `AddressableExtent::try_new`, `PieceGeometry::try_new`, `PieceGeometryProduct::encode`.
//!   Outcome: returns `BoxedStrategy<PieceGeometryProduct>` emitting valid `PieceGeometryEncodingVersion::V1` `PieceGeometryProduct` instances passing `PieceGeometryProduct::decode_receipt`.
//!
//! Branches (`arb_malformed_piece_geometry_product` and `malformed_piece_geometry_regression_fixtures`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-MALFORMED-PIECE-GEOMETRY-GENERATOR@v2`: Condition: caller supplies `MalformedPieceGeometryStrategyParams` carrying a `PieceGeometryForm` (or requests persisted minimal regression fixtures for `form` replayed ahead of seeded `proptest` samples).
//!   Decision: wraps deterministic minimal regression fixtures, empty `0`-byte product encodings, unsupported `PieceGeometryEncodingVersion` wire tags (`0_u8` and `2_u8..=u8::MAX`), `PieceGeometryEncodingVersion::V1`-prefixed shrinking wire-level corruptions (`arb_malformed_frame_bytes` from [`canonical_codec::field_frame`] or `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`]), and `PieceGeometryEncodingVersion::V1`-prefixed domain-invalid canonical `6`-field `V1` frames (unknown or form-mismatched `counter_layout` wire code, sub-`16 KiB` or non-power-of-two `piece_size`, sub-`16 KiB` or non-`16`-byte-aligned or non-piece-multiple `piece_group_size`, non-zero upper `128` bits on `ExtentWireWidth::TwoFiftySix` extent, `total_bytes > counter_layout.max_addressable_bytes()`, mismatched `piece_count`, and mismatched `group_count`) inside `PieceGeometryProduct` under `form`.
//!   Dependency: `PieceGeometryEncodingVersion::wire_tag`, `arb_malformed_frame_bytes` or `arb_malformed_evm_abi_bytes`, `FieldFrameCodec::encode_frame` or `EvmAbiCodec::encode_frame`.
//!   Outcome: returns persisted `Vec<PieceGeometryProduct>` fixtures and `BoxedStrategy<PieceGeometryProduct>` whose emitted wrappers carry `form` and fail `PieceGeometryProduct::decode_receipt` with `Err(PieceGeometryError)`.

mod error;
mod geometry;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_group;
mod product;
mod product_forms;
mod spans;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_geometry;
#[cfg(test)]
mod test_product_refusals;
#[cfg(test)]
mod test_products;
#[cfg(test)]
mod test_proptest;
#[cfg(test)]
mod test_spans;

pub use self::interface::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS,
    AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_BLOCKS, AES_CTR_BLOCK_BYTES,
    AddressableExtent, AddressableExtentConstructorParams, AddressableExtentTryNewReturn,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, CounterLayoutTryFromNameReturn,
    CounterLayoutTryFromWireCodeReturn, DecodeGroupIndexReceiptParams,
    DecodeGroupIndexReceiptReturn, DecodePieceGeometryReceiptParams,
    DecodePieceGeometryReceiptReturn, EncodeGroupIndexParams, EncodeGroupIndexReturn,
    EncodePieceGeometryParams, EncodePieceGeometryReturn, ExtentWireWidth,
    ExtentWireWidthTryFromNameReturn, GROUP_INDEX_MAX_ENCODED_BYTES, GroupIndex,
    GroupIndexConstructorParams, GroupIndexForm, GroupIndexFormTryFromNameReturn,
    GroupIndexProduct, GroupIndexTryNewReturn, GroupIndexView, GroupSpan, MAX_GROUP_INDEX,
    MAX_PIECE_INDEX, MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES, PIECE_GEOMETRY_MAX_ENCODED_BYTES,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryEncodingVersion, PieceGeometryEncodingVersionTryFromNameReturn,
    PieceGeometryEncodingVersionTryFromWireTagReturn, PieceGeometryError, PieceGeometryForm,
    PieceGeometryFormTryFromNameReturn, PieceGeometryProduct, PieceGeometryTryNewReturn,
    PieceGeometryView, PieceGeometryWireEncoding, PieceGeometryWireEncodingTryFromNameReturn,
    PieceGroupSize, PieceGroupSizeConstructorParams, PieceGroupSizeTryNewReturn, PieceIndex,
    PieceIndexConstructorParams, PieceIndexTryNewReturn, PieceSize, PieceSizeConstructorParams,
    PieceSizeTryNewReturn, PieceSpan, ResolveGroupSpanParams, ResolveGroupSpanReturn,
    ResolvePieceSpanParams, ResolvePieceSpanReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AddressableExtentConstructorParamsOverrides, DecodeGroupIndexReceiptParamsOverrides,
    DecodePieceGeometryReceiptParamsOverrides, EncodeGroupIndexParamsOverrides,
    EncodePieceGeometryParamsOverrides, GroupIndexConstructorParamsOverrides,
    GroupIndexProductOverrides, GroupIndexViewOverrides, GroupSpanOverrides,
    MalformedGroupIndexStrategyParamsOverrides, MalformedPieceGeometryStrategyParamsOverrides,
    PieceGeometryConstructorParamsOverrides, PieceGeometryProductOverrides,
    PieceGeometryViewOverrides, PieceGroupSizeConstructorParamsOverrides,
    PieceIndexConstructorParamsOverrides, PieceSizeConstructorParamsOverrides, PieceSpanOverrides,
    ResolveGroupSpanParamsOverrides, ResolvePieceSpanParamsOverrides, build_addressable_extent,
    build_addressable_extent_constructor_params, build_decode_group_index_receipt_params,
    build_decode_piece_geometry_receipt_params, build_encode_group_index_params,
    build_encode_piece_geometry_params, build_group_index, build_group_index_constructor_params,
    build_group_index_product, build_group_index_view, build_group_span,
    build_malformed_group_index_strategy_params, build_malformed_piece_geometry_strategy_params,
    build_piece_geometry, build_piece_geometry_constructor_params, build_piece_geometry_product,
    build_piece_geometry_view, build_piece_group_size, build_piece_group_size_constructor_params,
    build_piece_index, build_piece_index_constructor_params, build_piece_size,
    build_piece_size_constructor_params, build_piece_span, build_resolve_group_span_params,
    build_resolve_piece_span_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    MalformedPieceGeometryStrategyParams, arb_any_piece_geometry_product,
    arb_malformed_piece_geometry_product, arb_piece_geometry_product,
    malformed_piece_geometry_regression_fixtures,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_group::{
    MalformedGroupIndexStrategyParams, arb_any_group_index_product, arb_group_index_product,
    arb_malformed_group_index_product, malformed_group_index_regression_fixtures,
};

impl PieceGeometryWireEncoding {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `PieceGeometryWireEncoding`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FieldFrame => "field_frame",
            Self::EvmAbi => "evm_abi",
        }
    }

    /// Admits boundary text into its owning `PieceGeometryWireEncoding` by comparing against `Self::ALL`.
    pub fn try_from_name(name: &str) -> PieceGeometryWireEncodingTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceGeometryError::UnknownWireEncodingName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for PieceGeometryWireEncoding {
    type Error = PieceGeometryError;

    fn try_from(value: &str) -> PieceGeometryWireEncodingTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl PieceGeometryEncodingVersion {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `PieceGeometryEncodingVersion`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the nonzero `1`-byte wire tag (`1_u8`) for this `PieceGeometryEncodingVersion`.
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits boundary text into its owning `PieceGeometryEncodingVersion` by comparing against `Self::ALL`.
    pub fn try_from_name(name: &str) -> PieceGeometryEncodingVersionTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceGeometryError::UnknownEncodingVersionName {
            unrecognized_name: String::from(name),
        })
    }

    /// Admits a boundary `1`-byte wire tag into its owning `PieceGeometryEncodingVersion`.
    pub fn try_from_wire_tag(wire_tag: u8) -> PieceGeometryEncodingVersionTryFromWireTagReturn {
        for candidate in Self::ALL {
            if candidate.wire_tag() == wire_tag {
                return Ok(candidate);
            }
        }
        Err(PieceGeometryError::UnsupportedEncodingVersion { wire_tag })
    }
}

impl TryFrom<&str> for PieceGeometryEncodingVersion {
    type Error = PieceGeometryError;

    fn try_from(value: &str) -> PieceGeometryEncodingVersionTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PieceGeometryEncodingVersion {
    type Error = PieceGeometryError;

    fn try_from(value: u8) -> PieceGeometryEncodingVersionTryFromWireTagReturn {
        Self::try_from_wire_tag(value)
    }
}

impl ExtentWireWidth {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `ExtentWireWidth`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SixtyFour => "uint64",
            Self::TwoFiftySix => "uint256",
        }
    }

    /// Admits boundary text into its owning `ExtentWireWidth` by comparing against `Self::ALL`.
    pub fn try_from_name(name: &str) -> ExtentWireWidthTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceGeometryError::UnknownExtentWireWidthName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for ExtentWireWidth {
    type Error = PieceGeometryError;

    fn try_from(value: &str) -> ExtentWireWidthTryFromNameReturn {
        Self::try_from_name(value)
    }
}
