//! Validated geometric value objects (`PieceSize`, `PieceGroupSize`, `AddressableExtent`, `PieceIndex`, `GroupIndex`,
//! and `PieceGeometry`) and span/block-counter resolution.

use super::interface::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS,
    AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_BLOCKS, AES_CTR_BLOCK_BYTES,
    AddressableExtent, AddressableExtentConstructorParams, AddressableExtentTryNewReturn,
    CounterLayout, CounterLayoutTryFromNameReturn, CounterLayoutTryFromWireCodeReturn, GroupIndex,
    GroupIndexConstructorParams, GroupIndexTryNewReturn, GroupSpan, MAX_GROUP_INDEX,
    MAX_PIECE_INDEX, MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryError, PieceGeometryTryNewReturn, PieceGroupSize, PieceGroupSizeConstructorParams,
    PieceGroupSizeTryNewReturn, PieceIndex, PieceIndexConstructorParams, PieceIndexTryNewReturn,
    PieceSize, PieceSizeConstructorParams, PieceSizeTryNewReturn, PieceSpan,
    ResolveGroupSpanParams, ResolveGroupSpanReturn, ResolvePieceSpanParams, ResolvePieceSpanReturn,
};

impl CounterLayout {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `CounterLayout`.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-06, XA-01, BRANCH-COUNTER-LAYOUT-METADATA, BRANCH-COUNTER-LAYOUT-ADMIT-NAME-KNOWN, BRANCH-COUNTER-LAYOUT-ADMIT-WIRE-CODE-KNOWN
    /// // Contract: CounterLayout exposes IV/counter widths, wire codes, and non-wrapping byte ceilings and admits canonical names and wire codes.
    /// // Arrange: select CounterLayout::AesCtr64Iv64Block and boundary inputs "aes_ctr_96_iv_32_block" and wire code 1_u8.
    /// // Act: query layout projections and invoke try_from_name and try_from_wire_code.
    /// // Assert: 64/64 layout reports 2^68 max bytes and wire code 1, and boundary admissions yield the matching CounterLayout variants.
    /// use protocol_products::piece_geometry::{
    ///     AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS, AES_CTR_BLOCK_BYTES,
    ///     CounterLayout,
    /// };
    ///
    /// // Arrange
    /// let layout_64 = CounterLayout::AesCtr64Iv64Block;
    ///
    /// // Act
    /// let by_name = CounterLayout::try_from_name("aes_ctr_96_iv_32_block")?;
    /// let by_code = CounterLayout::try_from_wire_code(1_u8)?;
    ///
    /// // Assert
    /// assert_eq!(layout_64.name(), "aes_ctr_64_iv_64_block");
    /// assert_eq!(layout_64.wire_code(), 1_u8);
    /// assert_eq!(layout_64.iv_bits(), 64_u8);
    /// assert_eq!(layout_64.counter_bits(), 64_u8);
    /// assert_eq!(layout_64.block_bytes(), AES_CTR_BLOCK_BYTES);
    /// assert_eq!(layout_64.max_blocks(), AES_CTR_64_64_MAX_BLOCKS);
    /// assert_eq!(layout_64.max_addressable_bytes(), AES_CTR_64_64_MAX_ADDRESSABLE_BYTES);
    /// assert_eq!(by_name, CounterLayout::AesCtr96Iv32Block);
    /// assert_eq!(by_code, CounterLayout::AesCtr64Iv64Block);
    /// # Ok::<(), protocol_products::piece_geometry::PieceGeometryError>(())
    /// ```
    pub const fn name(self) -> &'static str {
        match self {
            Self::AesCtr64Iv64Block => "aes_ctr_64_iv_64_block",
            Self::AesCtr96Iv32Block => "aes_ctr_96_iv_32_block",
        }
    }

    /// Returns the canonical `1`-byte wire code (`1` for `64/64`, `2` for `96/32`).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AesCtr64Iv64Block => 1_u8,
            Self::AesCtr96Iv32Block => 2_u8,
        }
    }

    /// Returns the AES-CTR initialization-vector bit width (`64` or `96`).
    pub const fn iv_bits(self) -> u8 {
        match self {
            Self::AesCtr64Iv64Block => 64_u8,
            Self::AesCtr96Iv32Block => 96_u8,
        }
    }

    /// Returns the AES-CTR block-counter bit width (`64` or `32`).
    pub const fn counter_bits(self) -> u8 {
        match self {
            Self::AesCtr64Iv64Block => 64_u8,
            Self::AesCtr96Iv32Block => 32_u8,
        }
    }

    /// Returns the cipher block width in bytes (`AES_CTR_BLOCK_BYTES`).
    pub const fn block_bytes(self) -> u32 {
        match self {
            Self::AesCtr64Iv64Block | Self::AesCtr96Iv32Block => AES_CTR_BLOCK_BYTES,
        }
    }

    /// Returns the maximum non-wrapping addressable `16`-byte cipher block count (`2^64` or `2^32`).
    pub const fn max_blocks(self) -> u128 {
        match self {
            Self::AesCtr64Iv64Block => AES_CTR_64_64_MAX_BLOCKS,
            Self::AesCtr96Iv32Block => AES_CTR_96_32_MAX_BLOCKS,
        }
    }

    /// Returns the maximum non-wrapping addressable deployment byte extent (`2^68` or `2^36`).
    pub const fn max_addressable_bytes(self) -> u128 {
        match self {
            Self::AesCtr64Iv64Block => AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
            Self::AesCtr96Iv32Block => AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
        }
    }

    /// Admits boundary text into its owning `CounterLayout` by comparing against `CounterLayout::ALL`.
    pub fn try_from_name(name: &str) -> CounterLayoutTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceGeometryError::UnknownCounterLayoutName {
            unrecognized_name: String::from(name),
        })
    }

    /// Admits a `1`-byte wire code into its owning `CounterLayout` by comparing against `CounterLayout::ALL`.
    pub fn try_from_wire_code(wire_code: u8) -> CounterLayoutTryFromWireCodeReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(PieceGeometryError::UnknownCounterLayoutWireCode { wire_code })
    }
}

impl TryFrom<&str> for CounterLayout {
    type Error = PieceGeometryError;

    fn try_from(value: &str) -> CounterLayoutTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CounterLayout {
    type Error = PieceGeometryError;

    fn try_from(value: u8) -> CounterLayoutTryFromWireCodeReturn {
        Self::try_from_wire_code(value)
    }
}

impl PieceSize {
    /// Validates a power-of-two CAN piece byte width in `MIN_PIECE_SIZE_BYTES..=MAX_PIECE_SIZE_BYTES`.
    pub const fn try_new(params: PieceSizeConstructorParams) -> PieceSizeTryNewReturn {
        if params.bytes < MIN_PIECE_SIZE_BYTES {
            return Err(PieceGeometryError::PieceSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: params.bytes,
            });
        }
        if !params.bytes.is_power_of_two() {
            return Err(PieceGeometryError::PieceSizeNotPowerOfTwo {
                actual_bytes: params.bytes,
            });
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Returns the validated power-of-two piece width in bytes (`16 KiB..=2 GiB`).
    pub const fn bytes(&self) -> u32 {
        self.bytes
    }

    /// Returns the exact number of `16`-byte AES-CTR cipher blocks per full piece (`bytes / 16`).
    pub const fn blocks_per_piece(&self) -> u32 {
        self.bytes / AES_CTR_BLOCK_BYTES
    }
}

impl PieceGroupSize {
    /// Validates a `16`-byte-aligned piece-group byte width (`>= MIN_PIECE_SIZE_BYTES`).
    pub const fn try_new(params: PieceGroupSizeConstructorParams) -> PieceGroupSizeTryNewReturn {
        if params.bytes < MIN_PIECE_SIZE_BYTES {
            return Err(PieceGeometryError::PieceGroupSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: params.bytes,
            });
        }
        if !params.bytes.is_multiple_of(AES_CTR_BLOCK_BYTES) {
            return Err(PieceGeometryError::PieceGroupSizeNotBlockAligned {
                block_bytes: AES_CTR_BLOCK_BYTES,
                actual_bytes: params.bytes,
            });
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Returns the validated `16`-byte-aligned piece-group width in bytes (`>= 16 KiB`).
    pub const fn bytes(&self) -> u32 {
        self.bytes
    }

    /// Returns the exact number of `16`-byte AES-CTR cipher blocks per full piece group (`bytes / 16`).
    pub const fn blocks_per_group(&self) -> u32 {
        self.bytes / AES_CTR_BLOCK_BYTES
    }
}

impl AddressableExtent {
    /// Validates `params.total_bytes` against `params.counter_layout.max_addressable_bytes()`.
    pub fn try_new(params: AddressableExtentConstructorParams) -> AddressableExtentTryNewReturn {
        let max_addressable_bytes = params.counter_layout.max_addressable_bytes();
        if params.total_bytes > max_addressable_bytes {
            return Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                counter_layout: params.counter_layout,
                max_addressable_bytes,
                actual_bytes: params.total_bytes,
            });
        }
        if params.total_bytes == 0 {
            return Ok(Self {
                counter_layout: params.counter_layout,
                total_bytes: 0,
            });
        }
        let block_width = u128::from(params.counter_layout.block_bytes());
        let total_blocks = params.total_bytes.div_ceil(block_width);
        let Some(highest_u128) = total_blocks.checked_sub(1) else {
            return Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                counter_layout: params.counter_layout,
                max_addressable_bytes,
                actual_bytes: params.total_bytes,
            });
        };
        if u64::try_from(highest_u128).is_err() {
            return Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                counter_layout: params.counter_layout,
                max_addressable_bytes,
                actual_bytes: params.total_bytes,
            });
        }
        Ok(Self {
            counter_layout: params.counter_layout,
            total_bytes: params.total_bytes,
        })
    }

    /// Returns the governing cipher `CounterLayout`.
    pub const fn counter_layout(&self) -> CounterLayout {
        self.counter_layout
    }

    /// Returns the validated total byte extent (`0..=counter_layout.max_addressable_bytes()`).
    pub const fn total_bytes(&self) -> u128 {
        self.total_bytes
    }

    /// Converts `total_bytes` losslessly to `u64` when `total_bytes <= u128::from(u64::MAX)`.
    pub fn total_bytes_u64(&self) -> Option<u64> {
        u64::try_from(self.total_bytes).ok()
    }

    /// Returns the total number of `16`-byte AES-CTR cipher blocks (`0..=counter_layout.max_blocks()`).
    pub fn total_blocks(&self) -> u128 {
        if self.total_bytes == 0 {
            0
        } else {
            self.total_bytes
                .div_ceil(u128::from(self.counter_layout.block_bytes()))
        }
    }

    /// Returns the inclusive zero-based highest `16`-byte cipher block index, or `None` when `total_bytes == 0`.
    pub fn highest_block_index(&self) -> Option<u64> {
        let highest = self.total_blocks().checked_sub(1)?;
        u64::try_from(highest).ok()
    }
}

impl PieceIndex {
    /// Validates a zero-based piece index against `0..=MAX_PIECE_INDEX`.
    pub const fn try_new(params: PieceIndexConstructorParams) -> PieceIndexTryNewReturn {
        if params.index > MAX_PIECE_INDEX {
            return Err(PieceGeometryError::PieceIndexExceedsAddressableCeiling {
                max_index: MAX_PIECE_INDEX,
                actual_index: params.index,
            });
        }
        Ok(Self {
            index: params.index,
        })
    }

    /// Returns the validated zero-based piece index (`0..=MAX_PIECE_INDEX`).
    pub const fn index(&self) -> u64 {
        self.index
    }
}

impl GroupIndex {
    /// Validates a zero-based piece-group index against `0..=MAX_GROUP_INDEX`.
    pub const fn try_new(params: GroupIndexConstructorParams) -> GroupIndexTryNewReturn {
        if params.index > MAX_GROUP_INDEX {
            return Err(PieceGeometryError::GroupIndexExceedsAddressableCeiling {
                max_index: MAX_GROUP_INDEX,
                actual_index: params.index,
            });
        }
        Ok(Self {
            index: params.index,
        })
    }

    /// Returns the validated zero-based piece-group index (`0..=MAX_GROUP_INDEX`).
    pub const fn index(&self) -> u64 {
        self.index
    }
}

impl PieceGeometry {
    /// Validates `piece_group_size % piece_size == 0` and derives `pieces_per_group`, `piece_count`, and `group_count`.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-01, CR-06, BRANCH-PIECE-SIZE-VALID, BRANCH-PIECE-GROUP-SIZE-VALID, BRANCH-EXTENT-NON-EMPTY-VALID, BRANCH-PIECE-INDEX-VALID, BRANCH-GROUP-INDEX-VALID, BRANCH-GEOMETRY-VALID, BRANCH-RESOLVE-PIECE-VALID, BRANCH-RESOLVE-GROUP-VALID
    /// // Contract: PieceGeometry validates non-power-of-two k * piece_size groups and resolves trailing piece and group byte/block spans without counter wrap.
    /// // Arrange: 16 KiB PieceSize, 48 KiB (3 * 16 KiB) PieceGroupSize, and 50_000-byte AesCtr64Iv64Block AddressableExtent.
    /// // Act: construct PieceGeometry and resolve trailing PieceIndex(3) and GroupIndex(1).
    /// // Assert: geometry has 4 pieces, 2 groups, 3_125 blocks, highest_block_index Some(3_124), and trailing spans report 848 bytes (53 blocks, 3_072..=3_124).
    /// use protocol_products::piece_geometry::{
    ///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout, GroupIndex,
    ///     GroupIndexConstructorParams, GroupSpan, MIN_PIECE_SIZE_BYTES, PieceGeometry,
    ///     PieceGeometryConstructorParams, PieceGroupSize, PieceGroupSizeConstructorParams,
    ///     PieceIndex, PieceIndexConstructorParams, PieceSize, PieceSizeConstructorParams,
    ///     PieceSpan, ResolveGroupSpanParams, ResolvePieceSpanParams,
    /// };
    ///
    /// // Arrange
    /// let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })?;
    /// let piece_group_size = PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
    ///     bytes: MIN_PIECE_SIZE_BYTES * 3,
    /// })?;
    /// let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
    ///     counter_layout: CounterLayout::AesCtr64Iv64Block,
    ///     total_bytes: 50_000,
    /// })?;
    /// let piece_three = PieceIndex::try_new(PieceIndexConstructorParams { index: 3 })?;
    /// let group_one = GroupIndex::try_new(GroupIndexConstructorParams { index: 1 })?;
    ///
    /// // Act
    /// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
    ///     piece_size,
    ///     piece_group_size,
    ///     addressable_extent,
    /// })?;
    /// let piece_span: PieceSpan = geometry.resolve_piece(ResolvePieceSpanParams { piece_index: piece_three })?;
    /// let group_span: GroupSpan = geometry.resolve_group(ResolveGroupSpanParams { group_index: group_one })?;
    ///
    /// // Assert
    /// assert_eq!(geometry.pieces_per_group(), 3);
    /// assert_eq!(geometry.piece_count(), 4);
    /// assert_eq!(geometry.group_count(), 2);
    /// assert_eq!(geometry.total_blocks(), 3_125);
    /// assert_eq!(geometry.highest_block_index(), Some(3_124));
    /// assert_eq!(piece_span.containing_group_index, group_one);
    /// assert_eq!(piece_span.piece_offset_in_group, 0);
    /// assert_eq!(piece_span.byte_offset, 49_152);
    /// assert_eq!(piece_span.byte_length, 848);
    /// assert_eq!(piece_span.starting_block_index, 3_072);
    /// assert_eq!(piece_span.block_count, 53);
    /// assert_eq!(piece_span.ending_block_index, 3_124);
    /// assert_eq!(group_span.first_piece_index, piece_three);
    /// assert_eq!(group_span.piece_count_in_group, 1);
    /// assert_eq!(group_span.byte_length, 848);
    /// # Ok::<(), protocol_products::piece_geometry::PieceGeometryError>(())
    /// ```
    pub fn try_new(params: PieceGeometryConstructorParams) -> PieceGeometryTryNewReturn {
        let piece_bytes = params.piece_size.bytes();
        let group_bytes = params.piece_group_size.bytes();
        if !group_bytes.is_multiple_of(piece_bytes) {
            return Err(PieceGeometryError::PieceGroupNotPieceMultiple {
                piece_size_bytes: piece_bytes,
                piece_group_size_bytes: group_bytes,
            });
        }
        let pieces_per_group = group_bytes.checked_div(piece_bytes).ok_or(
            PieceGeometryError::PieceSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: piece_bytes,
            },
        )?;
        let total_bytes = params.addressable_extent.total_bytes();
        let layout = params.addressable_extent.counter_layout();
        let max_addressable_bytes = layout.max_addressable_bytes();
        let piece_count =
            u64::try_from(total_bytes.div_ceil(u128::from(piece_bytes))).map_err(|_| {
                PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                    counter_layout: layout,
                    max_addressable_bytes,
                    actual_bytes: total_bytes,
                }
            })?;
        let group_count =
            u64::try_from(total_bytes.div_ceil(u128::from(group_bytes))).map_err(|_| {
                PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                    counter_layout: layout,
                    max_addressable_bytes,
                    actual_bytes: total_bytes,
                }
            })?;
        Ok(Self {
            piece_size: params.piece_size,
            piece_group_size: params.piece_group_size,
            addressable_extent: params.addressable_extent,
            pieces_per_group,
            piece_count,
            group_count,
        })
    }

    /// Returns the validated `PieceSize`.
    pub const fn piece_size(&self) -> PieceSize {
        self.piece_size
    }

    /// Returns the validated `PieceGroupSize`.
    pub const fn piece_group_size(&self) -> PieceGroupSize {
        self.piece_group_size
    }

    /// Returns the validated `AddressableExtent`.
    pub const fn addressable_extent(&self) -> AddressableExtent {
        self.addressable_extent
    }

    /// Returns the governing cipher `CounterLayout`.
    pub const fn counter_layout(&self) -> CounterLayout {
        self.addressable_extent.counter_layout()
    }

    /// Returns the exact positive integer piece multiple per piece group (`>= 1`).
    pub const fn pieces_per_group(&self) -> u32 {
        self.pieces_per_group
    }

    /// Returns the derived manifest piece count (`0..=1_u64 << 54`).
    pub const fn piece_count(&self) -> u64 {
        self.piece_count
    }

    /// Returns the derived manifest piece-group count (`0..=1_u64 << 54`).
    pub const fn group_count(&self) -> u64 {
        self.group_count
    }

    /// Returns the total number of `16`-byte AES-CTR cipher blocks in `addressable_extent`.
    pub fn total_blocks(&self) -> u128 {
        self.addressable_extent.total_blocks()
    }

    /// Returns the inclusive zero-based highest `16`-byte AES-CTR cipher block index, or `None` when empty.
    pub fn highest_block_index(&self) -> Option<u64> {
        self.addressable_extent.highest_block_index()
    }

    /// Resolves group membership, byte window, and non-wrapping `64`-bit AES-CTR block-counter bounds for one piece.
    pub fn resolve_piece(&self, params: ResolvePieceSpanParams) -> ResolvePieceSpanReturn {
        let raw_index = params.piece_index.index();
        if raw_index >= self.piece_count {
            return Err(PieceGeometryError::PieceIndexOutOfRange {
                index: raw_index,
                piece_count: self.piece_count,
            });
        }
        let ppg_u64 = u64::from(self.pieces_per_group);
        let raw_group_index =
            raw_index
                .checked_div(ppg_u64)
                .ok_or(PieceGeometryError::PieceIndexOutOfRange {
                    index: raw_index,
                    piece_count: self.piece_count,
                })?;
        let containing_group_index = GroupIndex::try_new(GroupIndexConstructorParams {
            index: raw_group_index,
        })?;
        let rem_u64 =
            raw_index
                .checked_rem(ppg_u64)
                .ok_or(PieceGeometryError::PieceIndexOutOfRange {
                    index: raw_index,
                    piece_count: self.piece_count,
                })?;
        let piece_offset_in_group =
            u32::try_from(rem_u64).map_err(|_| PieceGeometryError::PieceIndexOutOfRange {
                index: raw_index,
                piece_count: self.piece_count,
            })?;
        let piece_bytes_u128 = u128::from(self.piece_size.bytes());
        let byte_offset = u128::from(raw_index).saturating_mul(piece_bytes_u128);
        let remaining_bytes = self
            .addressable_extent
            .total_bytes()
            .saturating_sub(byte_offset);
        let byte_length = u32::try_from(piece_bytes_u128.min(remaining_bytes)).map_err(|_| {
            PieceGeometryError::PieceIndexOutOfRange {
                index: raw_index,
                piece_count: self.piece_count,
            }
        })?;
        let starting_block_index = u64::try_from(byte_offset / u128::from(AES_CTR_BLOCK_BYTES))
            .map_err(|_| PieceGeometryError::PieceIndexOutOfRange {
                index: raw_index,
                piece_count: self.piece_count,
            })?;
        let block_count = byte_length.div_ceil(AES_CTR_BLOCK_BYTES);
        let ending_block_index =
            starting_block_index.saturating_add(u64::from(block_count.saturating_sub(1)));
        Ok(PieceSpan {
            piece_index: params.piece_index,
            containing_group_index,
            piece_offset_in_group,
            byte_offset,
            byte_length,
            starting_block_index,
            block_count,
            ending_block_index,
        })
    }

    /// Resolves piece window, byte window, and non-wrapping `64`-bit AES-CTR block-counter bounds for one piece group.
    pub fn resolve_group(&self, params: ResolveGroupSpanParams) -> ResolveGroupSpanReturn {
        let raw_group = params.group_index.index();
        if raw_group >= self.group_count {
            return Err(PieceGeometryError::GroupIndexOutOfRange {
                index: raw_group,
                group_count: self.group_count,
            });
        }
        let ppg_u64 = u64::from(self.pieces_per_group);
        let raw_first_piece = raw_group.saturating_mul(ppg_u64);
        let first_piece_index = PieceIndex::try_new(PieceIndexConstructorParams {
            index: raw_first_piece,
        })?;
        let remaining_pieces = self.piece_count.saturating_sub(raw_first_piece);
        let piece_count_in_group = u32::try_from(ppg_u64.min(remaining_pieces)).map_err(|_| {
            PieceGeometryError::GroupIndexOutOfRange {
                index: raw_group,
                group_count: self.group_count,
            }
        })?;
        let group_bytes_u128 = u128::from(self.piece_group_size.bytes());
        let byte_offset = u128::from(raw_group).saturating_mul(group_bytes_u128);
        let remaining_bytes = self
            .addressable_extent
            .total_bytes()
            .saturating_sub(byte_offset);
        let byte_length = u32::try_from(group_bytes_u128.min(remaining_bytes)).map_err(|_| {
            PieceGeometryError::GroupIndexOutOfRange {
                index: raw_group,
                group_count: self.group_count,
            }
        })?;
        let starting_block_index = u64::try_from(byte_offset / u128::from(AES_CTR_BLOCK_BYTES))
            .map_err(|_| PieceGeometryError::GroupIndexOutOfRange {
                index: raw_group,
                group_count: self.group_count,
            })?;
        let block_count = byte_length.div_ceil(AES_CTR_BLOCK_BYTES);
        let ending_block_index =
            starting_block_index.saturating_add(u64::from(block_count.saturating_sub(1)));
        Ok(GroupSpan {
            group_index: params.group_index,
            first_piece_index,
            piece_count_in_group,
            byte_offset,
            byte_length,
            starting_block_index,
            block_count,
            ending_block_index,
        })
    }
}
