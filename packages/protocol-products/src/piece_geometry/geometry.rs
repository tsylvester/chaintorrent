//! Validated geometric value objects (`PieceSize`, `PieceGroupSize`, `AddressableExtent`, `PieceIndex`, `GroupIndex`,
//! and `PieceGeometry`) and span/block-counter resolution.

use super::interface::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS,
    AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_BLOCKS, AES_CTR_BLOCK_BYTES,
    AddressableExtent, AddressableExtentConstructorParams, AddressableExtentTryNewReturn,
    CounterLayout, CounterLayoutTryFromNameReturn, CounterLayoutTryFromWireCodeReturn, GroupIndex,
    GroupIndexConstructorParams, GroupIndexTryNewReturn, MAX_GROUP_INDEX, MAX_PIECE_INDEX,
    MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams, PieceGeometryError,
    PieceGeometryTryNewReturn, PieceGroupSize, PieceGroupSizeConstructorParams,
    PieceGroupSizeTryNewReturn, PieceIndex, PieceIndexConstructorParams, PieceIndexTryNewReturn,
    PieceSize, PieceSizeConstructorParams, PieceSizeTryNewReturn,
};

pub(super) fn checked_ceil_div_u128(
    dividend: u128,
    divisor: u128,
) -> Result<u128, PieceGeometryError> {
    let quotient = dividend
        .checked_div(divisor)
        .ok_or(PieceGeometryError::ArithmeticOverflow)?;
    let remainder = dividend
        .checked_rem(divisor)
        .ok_or(PieceGeometryError::ArithmeticOverflow)?;
    if remainder == 0 {
        Ok(quotient)
    } else {
        quotient
            .checked_add(1_u128)
            .ok_or(PieceGeometryError::ArithmeticOverflow)
    }
}

impl CounterLayout {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `CounterLayout`.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-06@v2, XA-01@v2, BRANCH-COUNTER-LAYOUT-METADATA@v2, BRANCH-COUNTER-LAYOUT-ADMIT-NAME-KNOWN@v2, BRANCH-COUNTER-LAYOUT-ADMIT-WIRE-CODE-KNOWN@v2
    /// // Contract: CounterLayout exposes IV/counter widths, wire codes, and non-wrapping byte ceilings and admits canonical names and wire codes.
    /// // Arrange: select CounterLayout::SixtyFourIvSixtyFour and boundary inputs "aes_ctr_96_iv_32_block" and wire code 1_u8.
    /// // Act: query layout projections and invoke try_from_name and try_from_wire_code.
    /// // Assert: 64/64 layout reports canonical name "aes_ctr_64_iv_64_block", wire code 1, 64-bit IV, 64-bit counter, 16-byte blocks, 2^64 max blocks, and 2^68 max bytes, and boundary name and wire-code admissions yield NinetySixIvThirtyTwo and SixtyFourIvSixtyFour.
    /// use protocol_products::piece_geometry::{
    ///     AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS, AES_CTR_BLOCK_BYTES,
    ///     CounterLayout,
    /// };
    ///
    /// // Arrange
    /// let layout_64 = CounterLayout::SixtyFourIvSixtyFour;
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
    /// assert_eq!(by_name, CounterLayout::NinetySixIvThirtyTwo);
    /// assert_eq!(by_code, CounterLayout::SixtyFourIvSixtyFour);
    /// # Ok::<(), protocol_products::piece_geometry::PieceGeometryError>(())
    /// ```
    pub const fn name(self) -> &'static str {
        match self {
            Self::SixtyFourIvSixtyFour => "aes_ctr_64_iv_64_block",
            Self::NinetySixIvThirtyTwo => "aes_ctr_96_iv_32_block",
        }
    }

    /// Returns the canonical `1`-byte wire code (`1` for `64/64`, `2` for `96/32`).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SixtyFourIvSixtyFour => 1_u8,
            Self::NinetySixIvThirtyTwo => 2_u8,
        }
    }

    /// Returns the AES-CTR initialization-vector bit width (`64` or `96`).
    pub const fn iv_bits(self) -> u8 {
        match self {
            Self::SixtyFourIvSixtyFour => 64_u8,
            Self::NinetySixIvThirtyTwo => 96_u8,
        }
    }

    /// Returns the AES-CTR block-counter bit width (`64` or `32`).
    pub const fn counter_bits(self) -> u8 {
        match self {
            Self::SixtyFourIvSixtyFour => 64_u8,
            Self::NinetySixIvThirtyTwo => 32_u8,
        }
    }

    /// Returns the cipher block width in bytes (`AES_CTR_BLOCK_BYTES`).
    pub const fn block_bytes(self) -> u32 {
        match self {
            Self::SixtyFourIvSixtyFour | Self::NinetySixIvThirtyTwo => AES_CTR_BLOCK_BYTES,
        }
    }

    /// Returns the maximum non-wrapping addressable `16`-byte cipher block count (`2^64` or `2^32`).
    pub const fn max_blocks(self) -> u128 {
        match self {
            Self::SixtyFourIvSixtyFour => AES_CTR_64_64_MAX_BLOCKS,
            Self::NinetySixIvThirtyTwo => AES_CTR_96_32_MAX_BLOCKS,
        }
    }

    /// Returns the maximum non-wrapping addressable deployment byte extent (`2^68` or `2^36`).
    pub const fn max_addressable_bytes(self) -> u128 {
        match self {
            Self::SixtyFourIvSixtyFour => AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
            Self::NinetySixIvThirtyTwo => AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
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
        let Some(0) = params.bytes.checked_rem(AES_CTR_BLOCK_BYTES) else {
            return Err(PieceGeometryError::ArithmeticOverflow);
        };
        let Some(blocks_per_piece) = params.bytes.checked_div(AES_CTR_BLOCK_BYTES) else {
            return Err(PieceGeometryError::ArithmeticOverflow);
        };
        Ok(Self {
            bytes: params.bytes,
            blocks_per_piece,
        })
    }

    /// Returns the validated power-of-two piece width in bytes (`16 KiB..=2 GiB`).
    pub const fn bytes(&self) -> u32 {
        self.bytes
    }

    /// Returns the exact number of `16`-byte AES-CTR cipher blocks per full piece (`bytes / 16`).
    pub const fn blocks_per_piece(&self) -> u32 {
        self.blocks_per_piece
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
        match params.bytes.checked_rem(AES_CTR_BLOCK_BYTES) {
            None => return Err(PieceGeometryError::ArithmeticOverflow),
            Some(rem) if rem != 0 => {
                return Err(PieceGeometryError::PieceGroupSizeNotBlockAligned {
                    block_bytes: AES_CTR_BLOCK_BYTES,
                    actual_bytes: params.bytes,
                });
            }
            Some(_) => {}
        }
        let Some(blocks_per_group) = params.bytes.checked_div(AES_CTR_BLOCK_BYTES) else {
            return Err(PieceGeometryError::ArithmeticOverflow);
        };
        Ok(Self {
            bytes: params.bytes,
            blocks_per_group,
        })
    }

    /// Returns the validated `16`-byte-aligned piece-group width in bytes (`>= 16 KiB`).
    pub const fn bytes(&self) -> u32 {
        self.bytes
    }

    /// Returns the exact number of `16`-byte AES-CTR cipher blocks per full piece group (`bytes / 16`).
    pub const fn blocks_per_group(&self) -> u32 {
        self.blocks_per_group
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
                total_blocks: 0,
                highest_block_index: None,
            });
        }
        let block_width = u128::from(params.counter_layout.block_bytes());
        let total_blocks = checked_ceil_div_u128(params.total_bytes, block_width)?;
        let highest_u128 = total_blocks
            .checked_sub(1_u128)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let highest_u64 =
            u64::try_from(highest_u128).map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        Ok(Self {
            counter_layout: params.counter_layout,
            total_bytes: params.total_bytes,
            total_blocks,
            highest_block_index: Some(highest_u64),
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
    pub const fn total_blocks(&self) -> u128 {
        self.total_blocks
    }

    /// Returns the inclusive zero-based highest `16`-byte cipher block index, or `None` when `total_bytes == 0`.
    pub const fn highest_block_index(&self) -> Option<u64> {
        self.highest_block_index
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
    /// // Covers: CR-01@v2, CR-06@v2, BRANCH-PIECE-SIZE-VALID@v2, BRANCH-PIECE-GROUP-SIZE-VALID@v2, BRANCH-EXTENT-NON-EMPTY-VALID@v2, BRANCH-PIECE-INDEX-VALID, BRANCH-GROUP-INDEX-VALID, BRANCH-GEOMETRY-VALID@v2, BRANCH-RESOLVE-PIECE-VALID@v2, BRANCH-RESOLVE-GROUP-VALID@v2
    /// // Contract: PieceGeometry validates non-power-of-two k * piece_size groups and resolves trailing piece and group byte/block spans without counter wrap.
    /// // Arrange: 16 KiB PieceSize, 48 KiB (3 * 16 KiB) PieceGroupSize, and 50_000-byte SixtyFourIvSixtyFour AddressableExtent.
    /// // Act: construct PieceGeometry and resolve trailing PieceIndex(3) and GroupIndex(1).
    /// // Assert: geometry reports 3 pieces_per_group, 4 pieces, 2 groups, 3_125 blocks, and highest_block_index Some(3_124); trailing piece_span reports group 1, piece offset 0, byte offset 49_152, 848 bytes, and 53 blocks (3_072..=3_124); trailing group_span reports first piece 3, 1 piece, and 848 bytes.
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
    ///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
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
        match group_bytes.checked_rem(piece_bytes) {
            None => return Err(PieceGeometryError::ArithmeticOverflow),
            Some(rem) if rem != 0 => {
                return Err(PieceGeometryError::PieceGroupNotPieceMultiple {
                    piece_size_bytes: piece_bytes,
                    piece_group_size_bytes: group_bytes,
                });
            }
            Some(_) => {}
        }
        let pieces_per_group = group_bytes
            .checked_div(piece_bytes)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let total_bytes = params.addressable_extent.total_bytes();
        let piece_count = if total_bytes == 0 {
            0_u64
        } else {
            let count_u128 = checked_ceil_div_u128(total_bytes, u128::from(piece_bytes))?;
            u64::try_from(count_u128).map_err(|_| PieceGeometryError::ArithmeticOverflow)?
        };
        let group_count = if total_bytes == 0 {
            0_u64
        } else {
            let count_u128 = checked_ceil_div_u128(total_bytes, u128::from(group_bytes))?;
            u64::try_from(count_u128).map_err(|_| PieceGeometryError::ArithmeticOverflow)?
        };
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
    pub const fn total_blocks(&self) -> u128 {
        self.addressable_extent.total_blocks()
    }

    /// Returns the inclusive zero-based highest `16`-byte AES-CTR cipher block index, or `None` when empty.
    pub const fn highest_block_index(&self) -> Option<u64> {
        self.addressable_extent.highest_block_index()
    }
}
