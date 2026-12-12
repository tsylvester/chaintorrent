//! Deterministic piece, piece-group, group-index, and addressable-extent alignment boundary product forms over [`canonical_codec::field_frame`] and [`canonical_codec::evm_abi`].
//!
//! This folder sits in the upstream shared-product package `protocol-products` and depends solely on
//! [`canonical_codec::field_frame`] and [`canonical_codec::evm_abi`]. It owns validated geometric value objects,
//! closed bounded form descriptors computable strictly from declarations and plan parameters without reading runtime
//! payload values, boundary product wrappers with private canonical encodings so raw field frames never cross family
//! boundaries, form encoders, receipt-decoder conformance checks enforcing manifest geometry and counter-extent bounds
//! ahead of credential or key exercise, and `proptest`-backed `test-support` multi-sample seeded form builders plus
//! shrinking malformed-encoding generators with persisted regression replay.
//!
//! Requirements:
//! - `CR-01`
//! - `CR-06`
//! - `XA-01`
//!
//! Architectural surface and owned types:
//! - Protocol alignment and counter-extent constants:
//!   - `AES_CTR_BLOCK_BYTES` (`16_u32`), `MIN_PIECE_SIZE_BYTES` (`16_384_u32`, `16 KiB`), and `MAX_PIECE_SIZE_BYTES`
//!     (`2_147_483_648_u32`, `1_u32 << 31`, `2 GiB`).
//!   - Reference suite piece-group size constants `CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES` (`16_384_u32`, `16 KiB`)
//!     and `PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES` (`4_194_304_u32`, `4 MiB`), never substituted implicitly as production
//!     fallback defaults.
//!   - Addressable block and byte ceilings `AES_CTR_64_64_MAX_BLOCKS` (`1_u128 << 64`),
//!     `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` (`1_u128 << 68`, `256 EiB`), `AES_CTR_96_32_MAX_BLOCKS` (`1_u128 << 32`),
//!     `AES_CTR_96_32_MAX_ADDRESSABLE_BYTES` (`1_u128 << 36`, `64 GiB`), `MAX_PIECE_INDEX` (`(1_u64 << 54) - 1`), and
//!     `MAX_GROUP_INDEX` (`(1_u64 << 54) - 1`).
//!   - Canonical wire frame ceilings `GROUP_INDEX_MAX_ENCODED_BYTES` (`32_usize`) and
//!     `PIECE_GEOMETRY_MAX_ENCODED_BYTES` (`192_usize`).
//! - Closed wire-encoding identifier `PieceGeometryWireEncoding` (`FieldFrame`, `EvmAbi`) with
//!   `PieceGeometryWireEncoding::ALL`, `name(self) -> &'static str` (`"field_frame"`, `"evm_abi"`), and
//!   `try_from_name(name: &str) -> PieceGeometryWireEncodingTryFromNameReturn` (`TryFrom<&str>`).
//! - Closed cipher counter-layout identifier `CounterLayout` (`AesCtr64Iv64Block`, `AesCtr96Iv32Block`) with
//!   `CounterLayout::ALL`, `name(self) -> &'static str` (`"aes_ctr_64_iv_64_block"`, `"aes_ctr_96_iv_32_block"`),
//!   `wire_code(self) -> u8` (`1_u8`, `2_u8`), `iv_bits(self) -> u8` (`64`, `96`), `counter_bits(self) -> u8`
//!   (`64`, `32`), `block_bytes(self) -> u32` (`AES_CTR_BLOCK_BYTES`), `max_blocks(self) -> u128`,
//!   `max_addressable_bytes(self) -> u128`, `try_from_name(name: &str) -> CounterLayoutTryFromNameReturn`
//!   (`TryFrom<&str>`), and `try_from_wire_code(wire_code: u8) -> CounterLayoutTryFromWireCodeReturn` (`TryFrom<u8>`).
//! - Closed extent wire-width identifier `ExtentWireWidth` (`Uint64`, `Uint256`) with `ExtentWireWidth::ALL`,
//!   `name(self) -> &'static str` (`"uint64"`, `"uint256"`), and
//!   `try_from_name(name: &str) -> ExtentWireWidthTryFromNameReturn` (`TryFrom<&str>`).
//! - Closed bounded form descriptors:
//!   - `GroupIndexForm` (`FieldFrame`, `EvmAbi`) with `GroupIndexForm::ALL`, `name(self) -> &'static str`
//!     (`"group_index_field_frame"`, `"group_index_evm_abi"`), `wire_encoding(self) -> PieceGeometryWireEncoding`, and
//!     `try_from_name(name: &str) -> GroupIndexFormTryFromNameReturn` (`TryFrom<&str>`), binding the `1`-field
//!     `[FieldDescriptor::Uint64]` schema capped at `GROUP_INDEX_MAX_ENCODED_BYTES`.
//!   - `PieceGeometryForm` (`FieldFrame { counter_layout: CounterLayout, extent_width: ExtentWireWidth }`,
//!     `EvmAbi { counter_layout: CounterLayout, extent_width: ExtentWireWidth }`) with `PieceGeometryForm::ALL`
//!     (all `8` closed combinations), `name(self) -> &'static str`
//!     (`"piece_geometry_{field_frame|evm_abi}_{aes_ctr_64_iv_64_block|aes_ctr_96_iv_32_block}_{uint64|uint256}"`),
//!     `wire_encoding(self) -> PieceGeometryWireEncoding`, `counter_layout(self) -> CounterLayout`,
//!     `extent_width(self) -> ExtentWireWidth`, and `try_from_name(name: &str) -> PieceGeometryFormTryFromNameReturn`
//!     (`TryFrom<&str>`), binding the `6`-field `[Uint8, Uint32, Uint32, Uint64|Uint256, Uint64, Uint64]` schema
//!     (`counter_layout`, `piece_size`, `piece_group_size`, `total_extent`, `piece_count`, `group_count`) capped at
//!     `PIECE_GEOMETRY_MAX_ENCODED_BYTES`.
//! - Validated geometric value objects and span records:
//!   - `PieceSize` (private `bytes: u32`, constructed exclusively via
//!     `PieceSize::try_new(params: PieceSizeConstructorParams) -> PieceSizeTryNewReturn`, enforcing power-of-two size
//!     in `MIN_PIECE_SIZE_BYTES..=MAX_PIECE_SIZE_BYTES` and `AES_CTR_BLOCK_BYTES` divisibility; exposing
//!     `bytes(&self) -> u32` and `blocks_per_piece(&self) -> u32`).
//!   - `PieceGroupSize` (private `bytes: u32`, constructed exclusively via
//!     `PieceGroupSize::try_new(params: PieceGroupSizeConstructorParams) -> PieceGroupSizeTryNewReturn`, enforcing
//!     `bytes >= MIN_PIECE_SIZE_BYTES` and `bytes % AES_CTR_BLOCK_BYTES == 0`; exposing `bytes(&self) -> u32` and
//!     `blocks_per_group(&self) -> u32`).
//!   - `AddressableExtent` (private `counter_layout: CounterLayout` and `total_bytes: u128`, constructed exclusively via
//!     `AddressableExtent::try_new(params: AddressableExtentConstructorParams) -> AddressableExtentTryNewReturn`,
//!     enforcing `total_bytes <= counter_layout.max_addressable_bytes()`; exposing
//!     `counter_layout(&self) -> CounterLayout`, `total_bytes(&self) -> u128`, `total_bytes_u64(&self) -> Option<u64>`,
//!     `total_blocks(&self) -> u128`, and `highest_block_index(&self) -> Option<u64>`).
//!   - `PieceIndex` and `GroupIndex` (private `index: u64`, constructed exclusively via
//!     `PieceIndex::try_new(params: PieceIndexConstructorParams) -> PieceIndexTryNewReturn` and
//!     `GroupIndex::try_new(params: GroupIndexConstructorParams) -> GroupIndexTryNewReturn` bounded by
//!     `0..=MAX_PIECE_INDEX` and `0..=MAX_GROUP_INDEX`; exposing `index(&self) -> u64`).
//!   - `PieceGeometry` (private `piece_size: PieceSize`, `piece_group_size: PieceGroupSize`,
//!     `addressable_extent: AddressableExtent`, `pieces_per_group: u32`, `piece_count: u64`, and `group_count: u64`,
//!     constructed exclusively via
//!     `PieceGeometry::try_new(params: PieceGeometryConstructorParams) -> PieceGeometryTryNewReturn` enforcing
//!     `piece_group_size.bytes() % piece_size.bytes() == 0`; exposing `piece_size`, `piece_group_size`,
//!     `addressable_extent`, `counter_layout`, `pieces_per_group`, `piece_count`, `group_count`, `total_blocks`,
//!     `highest_block_index`, `resolve_piece(&self, params: ResolvePieceSpanParams) -> ResolvePieceSpanReturn` yielding
//!     `PieceSpan`, and `resolve_group(&self, params: ResolveGroupSpanParams) -> ResolveGroupSpanReturn` yielding
//!     `GroupSpan`).
//! - Boundary product wrappers, typed views, encoders, and receipt decoders:
//!   - `GroupIndexView { pub group_index: GroupIndex }` and `GroupIndexProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`,
//!     private `form: GroupIndexForm` and `encoding: Vec<u8>`, exposing `form(&self) -> GroupIndexForm`,
//!     `GroupIndexProduct::encode(params: EncodeGroupIndexParams) -> EncodeGroupIndexReturn`, and
//!     `GroupIndexProduct::decode_receipt(&self, params: DecodeGroupIndexReceiptParams) -> DecodeGroupIndexReceiptReturn`).
//!   - `PieceGeometryView { pub geometry: PieceGeometry }` and `PieceGeometryProduct` (`Clone`, `Debug`, `PartialEq`,
//!     `Eq`, private `form: PieceGeometryForm` and `encoding: Vec<u8>`, exposing `form(&self) -> PieceGeometryForm`,
//!     `PieceGeometryProduct::encode(params: EncodePieceGeometryParams) -> EncodePieceGeometryReturn`, and
//!     `PieceGeometryProduct::decode_receipt(&self, params: DecodePieceGeometryReceiptParams) -> DecodePieceGeometryReceiptReturn`).
//! - Uniquely owned thread-safe error `PieceGeometryError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`,
//!   `Eq`, `Display`, `Error`, carrying `CanonicalCodecError` from [`canonical_codec::field_frame`] unchanged via
//!   `PieceGeometryError::CanonicalCodec`): `UnknownWireEncodingName`, `UnknownCounterLayoutName`,
//!   `UnknownCounterLayoutWireCode`, `UnknownExtentWireWidthName`, `UnknownGroupIndexFormName`,
//!   `UnknownPieceGeometryFormName`, `PieceSizeBelowMinimum`, `PieceSizeNotPowerOfTwo`, `PieceGroupSizeBelowMinimum`,
//!   `PieceGroupSizeNotBlockAligned`, `PieceGroupNotPieceMultiple`, `ExtentExceedsMaxAddressableBytes`,
//!   `Uint256ExtentOverflow`, `ExtentExceedsUint64WireWidth`, `PieceIndexExceedsAddressableCeiling`,
//!   `GroupIndexExceedsAddressableCeiling`, `PieceIndexOutOfRange`, `GroupIndexOutOfRange`, `GroupIndexFormMismatch`,
//!   `PieceGeometryFormMismatch`, `CounterLayoutMismatch`, `PieceCountMismatch`, `GroupCountMismatch`, and
//!   `CanonicalCodec`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` and `build_*` builders for every owned struct and wrapper type.
//!   - Multi-sample seeded `proptest` form builders `arb_group_index_product`, `arb_any_group_index_product`,
//!     `arb_piece_geometry_product`, and `arb_any_piece_geometry_product` covering every closed form variant, boundary
//!     extreme (`0`-byte, `1`-byte, `16`-byte block, `16 KiB` minimum piece and classical group, `4 MiB` post-quantum
//!     group, non-power-of-two `k * piece_size` group multiples, `2 GiB` piece size, `64 GiB` `96/32` ceiling, and
//!     `2^68` `64/64` maximum-valid `u64::MAX` block counter), and seeded interior values.
//!   - Deterministic persisted minimal regression fixture sets `malformed_group_index_regression_fixtures` and
//!     `malformed_piece_geometry_regression_fixtures` replayed ahead of seeded `proptest` generation, paired with
//!     `MalformedGroupIndexStrategyParams`, `arb_malformed_group_index_product`,
//!     `MalformedPieceGeometryStrategyParams`, and `arb_malformed_piece_geometry_product` emitting shrinking wire-level
//!     and domain-invalid encodings wrapped under valid form descriptors with `FileFailurePersistence` regression
//!     persistence.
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
//! - `BRANCH-COUNTER-LAYOUT-METADATA`: Condition: any `CounterLayout` variant is queried for its canonical spelling, wire code, IV/counter bit widths, cipher block width, or addressable block/byte ceiling.
//!   Decision: exhaustive matches project `AesCtr64Iv64Block` onto `("aes_ctr_64_iv_64_block", 1_u8, 64_u8, 64_u8, 16_u32, AES_CTR_64_64_MAX_BLOCKS, AES_CTR_64_64_MAX_ADDRESSABLE_BYTES)` and `AesCtr96Iv32Block` onto `("aes_ctr_96_iv_32_block", 2_u8, 96_u8, 32_u8, 16_u32, AES_CTR_96_32_MAX_BLOCKS, AES_CTR_96_32_MAX_ADDRESSABLE_BYTES)`.
//!   Dependency: none.
//!   Outcome: returns the declared static spelling, `u8` wire code, bit/block widths, or `u128` addressable ceiling.
//!
//! Branches (`CounterLayout::try_from_name`):
//! - `BRANCH-COUNTER-LAYOUT-ADMIT-NAME-KNOWN`: Condition: boundary `name` matches a spelling in `CounterLayout::ALL`.
//!   Decision: total spelling comparison matches the unique `CounterLayout` variant.
//!   Dependency: `CounterLayout::name`.
//!   Outcome: returns `Ok(CounterLayout)` for the matched spelling.
//! - `BRANCH-COUNTER-LAYOUT-ADMIT-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `CounterLayout::ALL`.
//!   Decision: spelling scan exhausts `CounterLayout::ALL` without match.
//!   Dependency: `CounterLayout::name`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownCounterLayoutName { unrecognized_name })`.
//!
//! Branches (`CounterLayout::try_from_wire_code`):
//! - `BRANCH-COUNTER-LAYOUT-ADMIT-WIRE-CODE-KNOWN`: Condition: boundary `wire_code` equals `1_u8` or `2_u8`.
//!   Decision: total wire-code comparison matches `AesCtr64Iv64Block` (`1_u8`) or `AesCtr96Iv32Block` (`2_u8`).
//!   Dependency: `CounterLayout::wire_code`.
//!   Outcome: returns `Ok(CounterLayout)` for the matched wire code.
//! - `BRANCH-COUNTER-LAYOUT-ADMIT-WIRE-CODE-UNKNOWN`: Condition: boundary `wire_code` matches no variant in `CounterLayout::ALL` (`0_u8` or `3_u8..=u8::MAX`).
//!   Decision: wire-code scan exhausts `CounterLayout::ALL` without match.
//!   Dependency: `CounterLayout::wire_code`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownCounterLayoutWireCode { wire_code })`.
//!
//! Branches (`ExtentWireWidth::name`):
//! - `BRANCH-EXTENT-WIDTH-NAME`: Condition: any `ExtentWireWidth` variant is queried for its canonical spelling.
//!   Decision: exhaustive match maps `Uint64` and `Uint256` to `"uint64"` and `"uint256"`.
//!   Dependency: none.
//!   Outcome: returns `"uint64"` or `"uint256"`.
//!
//! Branches (`ExtentWireWidth::try_from_name`):
//! - `BRANCH-EXTENT-WIDTH-ADMIT-KNOWN`: Condition: boundary `name` matches a spelling in `ExtentWireWidth::ALL`.
//!   Decision: total spelling comparison matches the unique `ExtentWireWidth` variant.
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
//! Branches (`PieceGeometryForm::name`):
//! - `BRANCH-PIECE-GEOMETRY-FORM-NAME`: Condition: any of the `8` closed `PieceGeometryForm` combinations in `PieceGeometryForm::ALL` is queried for its canonical spelling or component descriptors.
//!   Decision: exhaustive match maps `(wire_encoding, counter_layout, extent_width)` onto its unique static spelling `"piece_geometry_{field_frame|evm_abi}_{aes_ctr_64_iv_64_block|aes_ctr_96_iv_32_block}_{uint64|uint256}"` and component identifiers.
//!   Dependency: none.
//!   Outcome: returns the unique static form spelling or `(PieceGeometryWireEncoding, CounterLayout, ExtentWireWidth)`.
//!
//! Branches (`PieceGeometryForm::try_from_name`):
//! - `BRANCH-PIECE-GEOMETRY-FORM-ADMIT-KNOWN`: Condition: boundary `name` matches a spelling in `PieceGeometryForm::ALL`.
//!   Decision: total spelling comparison matches the unique `PieceGeometryForm` entry in `PieceGeometryForm::ALL`.
//!   Dependency: `PieceGeometryForm::name`.
//!   Outcome: returns `Ok(PieceGeometryForm)` for the matched spelling.
//! - `BRANCH-PIECE-GEOMETRY-FORM-ADMIT-UNKNOWN`: Condition: boundary `name` matches no spelling in `PieceGeometryForm::ALL`.
//!   Decision: spelling scan exhausts `PieceGeometryForm::ALL` without match.
//!   Dependency: `PieceGeometryForm::name`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownPieceGeometryFormName { unrecognized_name })`.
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
//! - `BRANCH-PIECE-SIZE-VALID`: Condition: `params.bytes >= MIN_PIECE_SIZE_BYTES` and `params.bytes.is_power_of_two()` (in `16_384..=MAX_PIECE_SIZE_BYTES` and divisible by `AES_CTR_BLOCK_BYTES`).
//!   Decision: minimum and power-of-two guards both succeed.
//!   Dependency: none.
//!   Outcome: returns `Ok(PieceSize)` exposing `bytes() == params.bytes` and `blocks_per_piece() == params.bytes / AES_CTR_BLOCK_BYTES`.
//!
//! Branches (`PieceGroupSize::try_new`):
//! - `BRANCH-PIECE-GROUP-SIZE-BELOW-MIN`: Condition: `params.bytes < MIN_PIECE_SIZE_BYTES` (`16_384_u32`, including `0`).
//!   Decision: minimum group-size guard refuses sub-`16 KiB` piece-group sizes ahead of block-alignment checks.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceGroupSizeBelowMinimum { min_bytes: MIN_PIECE_SIZE_BYTES, actual_bytes: params.bytes })`.
//! - `BRANCH-PIECE-GROUP-SIZE-NOT-BLOCK-ALIGNED`: Condition: `params.bytes >= MIN_PIECE_SIZE_BYTES` and `params.bytes % AES_CTR_BLOCK_BYTES != 0`.
//!   Decision: `16`-byte AES block-alignment guard refuses unaligned piece-group byte widths.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceGroupSizeNotBlockAligned { block_bytes: AES_CTR_BLOCK_BYTES, actual_bytes: params.bytes })`.
//! - `BRANCH-PIECE-GROUP-SIZE-VALID`: Condition: `params.bytes >= MIN_PIECE_SIZE_BYTES` and `params.bytes % AES_CTR_BLOCK_BYTES == 0`.
//!   Decision: minimum and `16`-byte block-alignment guards both succeed.
//!   Dependency: none.
//!   Outcome: returns `Ok(PieceGroupSize)` exposing `bytes() == params.bytes` and `blocks_per_group() == params.bytes / AES_CTR_BLOCK_BYTES`.
//!
//! Branches (`AddressableExtent::try_new`):
//! - `BRANCH-EXTENT-EXCEEDS-MAX-ADDRESSABLE`: Condition: `params.total_bytes > params.counter_layout.max_addressable_bytes()`.
//!   Decision: counter-layout addressable-extent guard refuses extents exceeding the layout's counter ceiling (`2^68` bytes under `AesCtr64Iv64Block`; `2^36` bytes under `AesCtr96Iv32Block`) rather than wrapping block counters.
//!   Dependency: `CounterLayout::max_addressable_bytes`.
//!   Outcome: returns `Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes { counter_layout: params.counter_layout, max_addressable_bytes, actual_bytes: params.total_bytes })`.
//! - `BRANCH-EXTENT-EMPTY`: Condition: `params.total_bytes == 0`.
//!   Decision: admits empty `0`-byte deployment extent with zero cipher blocks and no highest block index.
//!   Dependency: `CounterLayout::max_addressable_bytes`.
//!   Outcome: returns `Ok(AddressableExtent)` with `total_bytes() == 0`, `total_bytes_u64() == Some(0)`, `total_blocks() == 0`, and `highest_block_index() == None`.
//! - `BRANCH-EXTENT-NON-EMPTY-VALID`: Condition: `1 <= params.total_bytes <= params.counter_layout.max_addressable_bytes()`.
//!   Decision: computes `total_blocks = params.total_bytes.div_ceil(u128::from(params.counter_layout.block_bytes()))` in `1..=params.counter_layout.max_blocks()` and lossless `u64` `highest_block_index = total_blocks - 1` (reaching `Some(u64::MAX)` at `2^68` bytes under `AesCtr64Iv64Block` and `Some(u64::from(u32::MAX))` at `2^36` bytes under `AesCtr96Iv32Block`).
//!   Dependency: `CounterLayout::max_addressable_bytes`, `CounterLayout::block_bytes`.
//!   Outcome: returns `Ok(AddressableExtent)` exposing `total_bytes`, `total_bytes_u64`, `total_blocks`, and `Some(highest_block_index)`.
//!
//! Branches (`PieceIndex::try_new`):
//! - `BRANCH-PIECE-INDEX-EXCEEDS-CEILING`: Condition: `params.index > MAX_PIECE_INDEX` (`(1_u64 << 54) - 1`).
//!   Decision: protocol addressable piece-index ceiling guard refuses indices whose `16 KiB`-minimum byte offset reaches or exceeds `2^68` bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceIndexExceedsAddressableCeiling { max_index: MAX_PIECE_INDEX, actual_index: params.index })`.
//! - `BRANCH-PIECE-INDEX-VALID`: Condition: `params.index <= MAX_PIECE_INDEX`.
//!   Decision: protocol addressable piece-index ceiling guard succeeds.
//!   Dependency: none.
//!   Outcome: returns `Ok(PieceIndex)` exposing `index() == params.index`.
//!
//! Branches (`GroupIndex::try_new`):
//! - `BRANCH-GROUP-INDEX-EXCEEDS-CEILING`: Condition: `params.index > MAX_GROUP_INDEX` (`(1_u64 << 54) - 1`).
//!   Decision: protocol addressable group-index ceiling guard refuses indices whose `16 KiB`-minimum byte offset reaches or exceeds `2^68` bytes.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::GroupIndexExceedsAddressableCeiling { max_index: MAX_GROUP_INDEX, actual_index: params.index })`.
//! - `BRANCH-GROUP-INDEX-VALID`: Condition: `params.index <= MAX_GROUP_INDEX`.
//!   Decision: protocol addressable group-index ceiling guard succeeds.
//!   Dependency: none.
//!   Outcome: returns `Ok(GroupIndex)` exposing `index() == params.index`.
//!
//! Branches (`PieceGeometry::try_new`):
//! - `BRANCH-GEOMETRY-GROUP-NOT-PIECE-MULTIPLE`: Condition: `params.piece_group_size.bytes() % params.piece_size.bytes() != 0` (including `params.piece_group_size.bytes() < params.piece_size.bytes()`).
//!   Decision: piece-to-group divisibility guard refuses piece-group sizes that are not exact positive integer multiples of `params.piece_size`.
//!   Dependency: `PieceSize::bytes`, `PieceGroupSize::bytes`.
//!   Outcome: returns `Err(PieceGeometryError::PieceGroupNotPieceMultiple { piece_size_bytes: params.piece_size.bytes(), piece_group_size_bytes: params.piece_group_size.bytes() })`.
//! - `BRANCH-GEOMETRY-VALID`: Condition: `params.piece_group_size.bytes() % params.piece_size.bytes() == 0`.
//!   Decision: derives `pieces_per_group = params.piece_group_size.bytes() / params.piece_size.bytes()` (`>= 1`), `piece_count = total_bytes.div_ceil(u128::from(params.piece_size.bytes()))` (`0..=1_u64 << 54`), and `group_count = total_bytes.div_ceil(u128::from(params.piece_group_size.bytes()))` (`0..=1_u64 << 54`).
//!   Dependency: `PieceSize::bytes`, `PieceGroupSize::bytes`, `AddressableExtent::total_bytes`.
//!   Outcome: returns `Ok(PieceGeometry)` preserving `piece_size`, `piece_group_size`, `addressable_extent`, `pieces_per_group`, `piece_count`, and `group_count`.
//!
//! Branches (`PieceGeometry::resolve_piece`):
//! - `BRANCH-RESOLVE-PIECE-OUT-OF-RANGE`: Condition: `params.piece_index.index() >= self.piece_count` (including every `PieceIndex` when `self.piece_count == 0`).
//!   Decision: manifest piece-index range guard refuses out-of-range piece indices rather than computing unchecked offsets.
//!   Dependency: `PieceIndex::index`.
//!   Outcome: returns `Err(PieceGeometryError::PieceIndexOutOfRange { index: params.piece_index.index(), piece_count: self.piece_count })`.
//! - `BRANCH-RESOLVE-PIECE-VALID`: Condition: `params.piece_index.index() < self.piece_count`.
//!   Decision: computes `containing_group_index` (`piece_index / pieces_per_group`), `piece_offset_in_group` (`piece_index % pieces_per_group`), `byte_offset = u128::from(piece_index) * u128::from(piece_size)`, `byte_length = min(u128::from(piece_size), total_bytes - byte_offset)` (`1..=piece_size`), `starting_block_index = byte_offset / 16` (`(PieceIndex * PieceSize) / 16`), `block_count = byte_length.div_ceil(16)`, and `ending_block_index = starting_block_index + u64::from(block_count - 1)`.
//!   Dependency: `PieceIndex::index`, `GroupIndex::try_new`.
//!   Outcome: returns `Ok(PieceSpan)` with exact group membership, byte window, and non-wrapping `64`-bit block-counter bounds.
//!
//! Branches (`PieceGeometry::resolve_group`):
//! - `BRANCH-RESOLVE-GROUP-OUT-OF-RANGE`: Condition: `params.group_index.index() >= self.group_count` (including every `GroupIndex` when `self.group_count == 0`).
//!   Decision: manifest group-index range guard refuses out-of-range piece-group indices rather than computing unchecked offsets.
//!   Dependency: `GroupIndex::index`.
//!   Outcome: returns `Err(PieceGeometryError::GroupIndexOutOfRange { index: params.group_index.index(), group_count: self.group_count })`.
//! - `BRANCH-RESOLVE-GROUP-VALID`: Condition: `params.group_index.index() < self.group_count`.
//!   Decision: computes `first_piece_index` (`group_index * pieces_per_group`), `piece_count_in_group = min(u64::from(pieces_per_group), self.piece_count - first_piece_index)`, `byte_offset = u128::from(group_index) * u128::from(piece_group_size)`, `byte_length = min(u128::from(piece_group_size), total_bytes - byte_offset)` (`1..=piece_group_size`), `starting_block_index = byte_offset / 16`, `block_count = byte_length.div_ceil(16)`, and `ending_block_index = starting_block_index + u64::from(block_count - 1)`.
//!   Dependency: `GroupIndex::index`, `PieceIndex::try_new`.
//!   Outcome: returns `Ok(GroupSpan)` with exact piece window, byte window, and non-wrapping `64`-bit block-counter bounds.
//!
//! Branches (`GroupIndexProduct::encode`):
//! - `BRANCH-ENCODE-GROUP-INDEX-FIELD-FRAME`: Condition: `params.form == GroupIndexForm::FieldFrame`.
//!   Decision: constructs the `1`-field `[FieldValue::Uint64(params.view.group_index.index())]` frame against `[FieldDescriptor::Uint64]` (`GROUP_INDEX_MAX_ENCODED_BYTES`) and serializes canonical self-tagged bytes.
//!   Dependency: `FieldFrame::try_new`, `FieldFrameSchema::try_new`, `FieldFrameCodec::encode_frame`.
//!   Outcome: returns `Ok(GroupIndexProduct)` holding `GroupIndexForm::FieldFrame` and private `11`-byte canonical encoding (or `Err(PieceGeometryError::CanonicalCodec(error))` unchanged on codec refusal).
//! - `BRANCH-ENCODE-GROUP-INDEX-EVM-ABI`: Condition: `params.form == GroupIndexForm::EvmAbi`.
//!   Decision: constructs the `1`-field `[FieldValue::Uint64(params.view.group_index.index())]` frame against `[FieldDescriptor::Uint64]` (`GROUP_INDEX_MAX_ENCODED_BYTES`) and serializes a canonical `32`-byte EVM ABI `uint64` word.
//!   Dependency: `FieldFrame::try_new`, `FieldFrameSchema::try_new`, `EvmAbiCodec::encode_frame`.
//!   Outcome: returns `Ok(GroupIndexProduct)` holding `GroupIndexForm::EvmAbi` and private `32`-byte canonical encoding (or `Err(PieceGeometryError::CanonicalCodec(error))` unchanged on codec refusal).
//!
//! Branches (`GroupIndexProduct::decode_receipt`):
//! - `BRANCH-DECODE-GROUP-INDEX-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: receipt form-descriptor equality check refuses mismatched form before touching `self.encoding`.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::GroupIndexFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-DECODE-GROUP-INDEX-CODEC-REFUSAL`: Condition: `self.form == params.accepted_form`, and `self.encoding` fails wire framing, byte-ceiling, header/field truncation, wire-tag, non-canonical `32`-byte ABI upper-zero padding, or trailing-byte checks.
//!   Decision: delegates canonical wire validation to `FieldFrameCodec::decode_frame` (`GroupIndexForm::FieldFrame`) or `EvmAbiCodec::decode_frame` (`GroupIndexForm::EvmAbi`).
//!   Dependency: `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`.
//!   Outcome: returns `Err(PieceGeometryError::CanonicalCodec(error))` carrying `CanonicalCodecError` unchanged.
//! - `BRANCH-DECODE-GROUP-INDEX-CEILING-REFUSAL`: Condition: `self.form == params.accepted_form`, canonical wire decode yields `FieldValue::Uint64(index)`, and `index > MAX_GROUP_INDEX`.
//!   Decision: domain ceiling conformance check via `GroupIndex::try_new` refuses unaddressable group index.
//!   Dependency: `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`, `GroupIndex::try_new`.
//!   Outcome: returns `Err(PieceGeometryError::GroupIndexExceedsAddressableCeiling { max_index: MAX_GROUP_INDEX, actual_index: index })`.
//! - `BRANCH-DECODE-GROUP-INDEX-VALID`: Condition: `self.form == params.accepted_form`, canonical wire decode yields `FieldValue::Uint64(index)`, and `index <= MAX_GROUP_INDEX`.
//!   Decision: wire and domain conformance checks both succeed.
//!   Dependency: `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`, `GroupIndex::try_new`.
//!   Outcome: returns `Ok(GroupIndexView { group_index })`.
//!
//! Branches (`PieceGeometryProduct::encode`):
//! - `BRANCH-ENCODE-GEOMETRY-LAYOUT-MISMATCH`: Condition: `params.view.geometry.counter_layout() != params.form.counter_layout()`.
//!   Decision: form-to-view counter-layout alignment guard refuses mismatched counter layout before serialization.
//!   Dependency: `PieceGeometry::counter_layout`, `PieceGeometryForm::counter_layout`.
//!   Outcome: returns `Err(PieceGeometryError::CounterLayoutMismatch { expected_layout: params.form.counter_layout(), actual_layout: params.view.geometry.counter_layout() })`.
//! - `BRANCH-ENCODE-GEOMETRY-UINT64-WIDTH-OVERFLOW`: Condition: counter layouts match, `params.form.extent_width() == ExtentWireWidth::Uint64`, and `params.view.geometry.addressable_extent().total_bytes() > u128::from(u64::MAX)`.
//!   Decision: lossless wire-width guard refuses extents above `u64::MAX` under `ExtentWireWidth::Uint64` ahead of frame assembly.
//!   Dependency: `AddressableExtent::total_bytes_u64`.
//!   Outcome: returns `Err(PieceGeometryError::ExtentExceedsUint64WireWidth { total_bytes })`.
//! - `BRANCH-ENCODE-GEOMETRY-FIELD-FRAME`: Condition: counter layouts match, `total_bytes` fits `params.form.extent_width()`, and `params.form.wire_encoding() == PieceGeometryWireEncoding::FieldFrame`.
//!   Decision: builds the `6`-field `[Uint8, Uint32, Uint32, Uint64|Uint256, Uint64, Uint64]` frame and serializes canonical self-tagged bytes via `FieldFrameCodec::encode_frame`.
//!   Dependency: `FieldFrame::try_new`, `FieldFrameSchema::try_new`, `FieldFrameCodec::encode_frame`.
//!   Outcome: returns `Ok(PieceGeometryProduct)` holding `params.form` and private canonical byte encoding (or `Err(PieceGeometryError::CanonicalCodec(error))` unchanged on codec refusal).
//! - `BRANCH-ENCODE-GEOMETRY-EVM-ABI`: Condition: counter layouts match, `total_bytes` fits `params.form.extent_width()`, and `params.form.wire_encoding() == PieceGeometryWireEncoding::EvmAbi`.
//!   Decision: builds the `6`-field `[Uint8, Uint32, Uint32, Uint64|Uint256, Uint64, Uint64]` frame and serializes `192` canonical `32`-byte EVM ABI words via `EvmAbiCodec::encode_frame`.
//!   Dependency: `FieldFrame::try_new`, `FieldFrameSchema::try_new`, `EvmAbiCodec::encode_frame`.
//!   Outcome: returns `Ok(PieceGeometryProduct)` holding `params.form` and private `192`-byte canonical EVM ABI encoding (or `Err(PieceGeometryError::CanonicalCodec(error))` unchanged on codec refusal).
//!
//! Branches (`PieceGeometryProduct::decode_receipt`):
//! - `BRANCH-DECODE-GEOMETRY-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: receipt form-descriptor equality check refuses mismatched form before touching `self.encoding`.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::PieceGeometryFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-DECODE-GEOMETRY-CODEC-REFUSAL`: Condition: `self.form == params.accepted_form`, and `self.encoding` fails `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame` against `params.accepted_form`'s `6`-field schema (`PIECE_GEOMETRY_MAX_ENCODED_BYTES`).
//!   Decision: delegates canonical wire-level framing, padding, truncation, and trailing-byte validation to the form's canonical codec.
//!   Dependency: `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`.
//!   Outcome: returns `Err(PieceGeometryError::CanonicalCodec(error))` carrying `CanonicalCodecError` unchanged.
//! - `BRANCH-DECODE-GEOMETRY-UNKNOWN-COUNTER-LAYOUT`: Condition: canonical wire decode succeeds, and slot `0` `Uint8` wire code is not in `CounterLayout::ALL`.
//!   Decision: counter-layout wire-code admission refuses unrecognized layout byte ahead of size or extent checks.
//!   Dependency: `CounterLayout::try_from_wire_code`.
//!   Outcome: returns `Err(PieceGeometryError::UnknownCounterLayoutWireCode { wire_code })`.
//! - `BRANCH-DECODE-GEOMETRY-COUNTER-LAYOUT-MISMATCH`: Condition: slot `0` decodes to a known `CounterLayout` that does not equal `params.accepted_form.counter_layout()`.
//!   Decision: counter-layout form conformance check refuses wire payloads whose encoded layout disagrees with `params.accepted_form`.
//!   Dependency: `CounterLayout::try_from_wire_code`, `PieceGeometryForm::counter_layout`.
//!   Outcome: returns `Err(PieceGeometryError::CounterLayoutMismatch { expected_layout: params.accepted_form.counter_layout(), actual_layout })`.
//! - `BRANCH-DECODE-GEOMETRY-INVALID-PIECE-OR-GROUP-SIZE`: Condition: slot `0` matches `params.accepted_form.counter_layout()`, and slot `1` (`piece_size`) violates `PieceSize::try_new`, slot `2` (`piece_group_size`) violates `PieceGroupSize::try_new`, or `piece_group_size % piece_size != 0`.
//!   Decision: piece-size, piece-group-size, and piece-to-group multiple checks refuse invalid or misaligned geometry ahead of extent/count consistency acceptance.
//!   Dependency: `PieceSize::try_new`, `PieceGroupSize::try_new`, `PieceGeometry::try_new`.
//!   Outcome: returns `Err(PieceGeometryError)` carrying `PieceSizeBelowMinimum`, `PieceSizeNotPowerOfTwo`, `PieceGroupSizeBelowMinimum`, `PieceGroupSizeNotBlockAligned`, or `PieceGroupNotPieceMultiple`.
//! - `BRANCH-DECODE-GEOMETRY-UINT256-OVERFLOW`: Condition: `params.accepted_form.extent_width() == ExtentWireWidth::Uint256`, slots `0..=2` pass layout and size checks, and slot `3` `FieldValue::Uint256(raw_be_bytes)` has non-zero upper `128` bits (`raw_be_bytes[0..16] != [0_u8; 16]`).
//!   Decision: upper-word `u128` domain check refuses `256`-bit integers exceeding `u128::MAX` ahead of `AddressableExtent::try_new`.
//!   Dependency: none.
//!   Outcome: returns `Err(PieceGeometryError::Uint256ExtentOverflow { upper_be_bytes })`.
//! - `BRANCH-DECODE-GEOMETRY-EXTENT-EXCEEDS-MAX`: Condition: slots `0..=2` pass layout and size checks, slot `3` decodes into `total_bytes: u128`, and `total_bytes > params.accepted_form.counter_layout().max_addressable_bytes()`.
//!   Decision: counter-layout addressable-byte ceiling check via `AddressableExtent::try_new` refuses counter-overflowing extents.
//!   Dependency: `AddressableExtent::try_new`.
//!   Outcome: returns `Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes { counter_layout, max_addressable_bytes, actual_bytes: total_bytes })`.
//! - `BRANCH-DECODE-GEOMETRY-PIECE-COUNT-MISMATCH`: Condition: slots `0..=3` construct a valid `PieceGeometry`, and slot `4` `Uint64(declared_piece_count)` does not equal `geometry.piece_count()`.
//!   Decision: manifest piece-count consistency check refuses inconsistent `piece_count` ahead of group-count acceptance.
//!   Dependency: `PieceGeometry::try_new`, `PieceGeometry::piece_count`.
//!   Outcome: returns `Err(PieceGeometryError::PieceCountMismatch { expected_piece_count: geometry.piece_count(), actual_piece_count: declared_piece_count })`.
//! - `BRANCH-DECODE-GEOMETRY-GROUP-COUNT-MISMATCH`: Condition: slots `0..=3` construct a valid `PieceGeometry`, slot `4` matches `geometry.piece_count()`, and slot `5` `Uint64(declared_group_count)` does not equal `geometry.group_count()`.
//!   Decision: manifest group-count consistency check refuses inconsistent `group_count`.
//!   Dependency: `PieceGeometry::try_new`, `PieceGeometry::group_count`.
//!   Outcome: returns `Err(PieceGeometryError::GroupCountMismatch { expected_group_count: geometry.group_count(), actual_group_count: declared_group_count })`.
//! - `BRANCH-DECODE-GEOMETRY-VALID`: Condition: `self.form == params.accepted_form`, canonical wire decode succeeds, slot `0` matches `params.accepted_form.counter_layout()`, slots `1..=3` construct a valid `PieceGeometry`, slot `4` equals `geometry.piece_count()`, and slot `5` equals `geometry.group_count()`.
//!   Decision: all wire, counter-layout, piece/group alignment, addressable-extent, and piece/group count conformance checks succeed.
//!   Dependency: `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame`, `CounterLayout::try_from_wire_code`, `PieceSize::try_new`, `PieceGroupSize::try_new`, `AddressableExtent::try_new`, `PieceGeometry::try_new`.
//!   Outcome: returns `Ok(PieceGeometryView { geometry })`.
//!
//! Branches (`arb_group_index_product` and `arb_any_group_index_product`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-GROUP-INDEX-FORM-BUILDER`: Condition: caller supplies a `GroupIndexForm` (or samples across `GroupIndexForm::ALL`).
//!   Decision: composes boundary extremes (`0`, `1`, `u64::from(u32::MAX)`, `MAX_GROUP_INDEX - 1`, `MAX_GROUP_INDEX`) and seeded interior `0..=MAX_GROUP_INDEX` strategies encoded exclusively through `GroupIndexProduct::encode`.
//!   Dependency: `GroupIndex::try_new`, `GroupIndexProduct::encode`.
//!   Outcome: returns `BoxedStrategy<GroupIndexProduct>` emitting valid `GroupIndexProduct` instances passing `GroupIndexProduct::decode_receipt`.
//!
//! Branches (`arb_malformed_group_index_product` and `malformed_group_index_regression_fixtures`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-MALFORMED-GROUP-INDEX-GENERATOR`: Condition: caller supplies `MalformedGroupIndexStrategyParams` carrying a `GroupIndexForm` (or requests persisted minimal regression fixtures for `form` replayed ahead of seeded `proptest` samples).
//!   Decision: wraps deterministic minimal regression fixtures and shrinking wire-level corruptions (`arb_malformed_frame_bytes` from [`canonical_codec::field_frame`] or `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`]) together with domain-invalid canonical encodings (`index` in `(MAX_GROUP_INDEX + 1)..=u64::MAX`) inside `GroupIndexProduct` under `form`.
//!   Dependency: `arb_malformed_frame_bytes` or `arb_malformed_evm_abi_bytes`.
//!   Outcome: returns persisted `Vec<GroupIndexProduct>` fixtures and `BoxedStrategy<GroupIndexProduct>` whose emitted wrappers carry `form` and fail `GroupIndexProduct::decode_receipt` with `Err(PieceGeometryError)`.
//!
//! Branches (`arb_piece_geometry_product` and `arb_any_piece_geometry_product`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-PIECE-GEOMETRY-FORM-BUILDER`: Condition: caller supplies a `PieceGeometryForm` (or samples across all `8` closed forms in `PieceGeometryForm::ALL`).
//!   Decision: composes power-of-two `PieceSize` values (`16 KiB`..=`2 GiB`), integer-multiple `PieceGroupSize` values (`16 KiB` classical, `4 MiB` post-quantum, and non-power-of-two `k * piece_size` multiples), and `AddressableExtent` boundary extremes (`0`, `1`, `16`, `piece_size - 1`, `piece_size`, `piece_group_size + 1`, and the form's maximum addressable extent up to `2^36` for `AesCtr96Iv32Block`, `u64::MAX` for `AesCtr64Iv64Block` + `Uint64`, and `2^68` with `highest_block_index == Some(u64::MAX)` for `AesCtr64Iv64Block` + `Uint256`) plus seeded interior ranges encoded through `PieceGeometryProduct::encode`.
//!   Dependency: `PieceSize::try_new`, `PieceGroupSize::try_new`, `AddressableExtent::try_new`, `PieceGeometry::try_new`, `PieceGeometryProduct::encode`.
//!   Outcome: returns `BoxedStrategy<PieceGeometryProduct>` emitting valid `PieceGeometryProduct` instances passing `PieceGeometryProduct::decode_receipt`.
//!
//! Branches (`arb_malformed_piece_geometry_product` and `malformed_piece_geometry_regression_fixtures`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-MALFORMED-PIECE-GEOMETRY-GENERATOR`: Condition: caller supplies `MalformedPieceGeometryStrategyParams` carrying a `PieceGeometryForm` (or requests persisted minimal regression fixtures for `form` replayed ahead of seeded `proptest` samples).
//!   Decision: wraps deterministic minimal regression fixtures and shrinking wire-level corruptions (`arb_malformed_frame_bytes` from [`canonical_codec::field_frame`] or `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`]) together with domain-invalid canonical `6`-field frames (unknown or form-mismatched `counter_layout` wire code, sub-`16 KiB` or non-power-of-two `piece_size`, sub-`16 KiB` or non-`16`-byte-aligned or non-piece-multiple `piece_group_size`, non-zero upper `128` bits on `Uint256` extent, `total_bytes > counter_layout.max_addressable_bytes()`, mismatched `piece_count`, and mismatched `group_count`) inside `PieceGeometryProduct` under `form`.
//!   Dependency: `arb_malformed_frame_bytes` or `arb_malformed_evm_abi_bytes`, `FieldFrameCodec::encode_frame` or `EvmAbiCodec::encode_frame`.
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
    PieceGeometryError, PieceGeometryForm, PieceGeometryFormTryFromNameReturn,
    PieceGeometryProduct, PieceGeometryTryNewReturn, PieceGeometryView, PieceGeometryWireEncoding,
    PieceGeometryWireEncodingTryFromNameReturn, PieceGroupSize, PieceGroupSizeConstructorParams,
    PieceGroupSizeTryNewReturn, PieceIndex, PieceIndexConstructorParams, PieceIndexTryNewReturn,
    PieceSize, PieceSizeConstructorParams, PieceSizeTryNewReturn, PieceSpan,
    ResolveGroupSpanParams, ResolveGroupSpanReturn, ResolvePieceSpanParams, ResolvePieceSpanReturn,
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

impl ExtentWireWidth {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `ExtentWireWidth`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Uint64 => "uint64",
            Self::Uint256 => "uint256",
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
