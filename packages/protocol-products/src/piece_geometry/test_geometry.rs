//! Unit tests for validated geometric value objects (`PieceSize`, `PieceGroupSize`, `AddressableExtent`,
//! `PieceIndex`, `GroupIndex`, `PieceGeometry`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use super::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, AES_CTR_BLOCK_BYTES,
    AddressableExtent, AddressableExtentConstructorParamsOverrides,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, GroupIndex,
    GroupIndexConstructorParamsOverrides, MAX_GROUP_INDEX, MAX_PIECE_INDEX, MAX_PIECE_SIZE_BYTES,
    MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry,
    PieceGeometryConstructorParamsOverrides, PieceGeometryError, PieceGroupSize,
    PieceGroupSizeConstructorParamsOverrides, PieceIndex, PieceIndexConstructorParamsOverrides,
    PieceSize, PieceSizeConstructorParamsOverrides, build_addressable_extent,
    build_addressable_extent_constructor_params, build_group_index_constructor_params,
    build_piece_geometry_constructor_params, build_piece_group_size,
    build_piece_group_size_constructor_params, build_piece_index_constructor_params,
    build_piece_size, build_piece_size_constructor_params,
};

/// Covers: CR-01@v2, CR-06@v2, BRANCH-PIECE-SIZE-BELOW-MIN, BRANCH-PIECE-SIZE-NOT-POWER-OF-TWO, BRANCH-PIECE-SIZE-VALID@v2
/// Contract: PieceSize::try_new refuses sub-16 KiB and non-power-of-two byte widths and admits power-of-two sizes in 16 KiB..=2 GiB with exact 16-byte block counts.
/// Arrange: table of 8 PieceSizeConstructorParams cases across sub-minimum (0, 8_192, 16_383), non-power-of-two (16_385, 24_576, u32::MAX), and valid power-of-two boundaries (16 KiB, 2 GiB).
/// Act: invoke PieceSize::try_new on each case.
/// Assert: sub-minimum cases return PieceSizeBelowMinimum, non-power-of-two cases return PieceSizeNotPowerOfTwo, and valid cases return Ok(PieceSize) with exact bytes() and blocks_per_piece().
#[test]
fn piece_size_try_new_enforces_minimum_power_of_two_and_block_count_bounds() {
    // Arrange
    let cases = [
        // BRANCH-PIECE-SIZE-BELOW-MIN
        (
            "zero_bytes",
            build_piece_size_constructor_params(PieceSizeConstructorParamsOverrides {
                bytes: Some(0),
            }),
            Err(PieceGeometryError::PieceSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: 0,
            }),
        ),
        // BRANCH-PIECE-SIZE-BELOW-MIN
        (
            "power_of_two_below_min_8kib",
            build_piece_size_constructor_params(PieceSizeConstructorParamsOverrides {
                bytes: Some(8_192),
            }),
            Err(PieceGeometryError::PieceSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: 8_192,
            }),
        ),
        // BRANCH-PIECE-SIZE-BELOW-MIN
        (
            "just_below_min_16383",
            build_piece_size_constructor_params(PieceSizeConstructorParamsOverrides {
                bytes: Some(16_383),
            }),
            Err(PieceGeometryError::PieceSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: 16_383,
            }),
        ),
        // BRANCH-PIECE-SIZE-NOT-POWER-OF-TWO
        (
            "just_above_min_16385",
            build_piece_size_constructor_params(PieceSizeConstructorParamsOverrides {
                bytes: Some(16_385),
            }),
            Err(PieceGeometryError::PieceSizeNotPowerOfTwo {
                actual_bytes: 16_385,
            }),
        ),
        // BRANCH-PIECE-SIZE-NOT-POWER-OF-TWO
        (
            "block_aligned_non_power_of_two_24kib",
            build_piece_size_constructor_params(PieceSizeConstructorParamsOverrides {
                bytes: Some(24_576),
            }),
            Err(PieceGeometryError::PieceSizeNotPowerOfTwo {
                actual_bytes: 24_576,
            }),
        ),
        // BRANCH-PIECE-SIZE-NOT-POWER-OF-TWO
        (
            "u32_max",
            build_piece_size_constructor_params(PieceSizeConstructorParamsOverrides {
                bytes: Some(u32::MAX),
            }),
            Err(PieceGeometryError::PieceSizeNotPowerOfTwo {
                actual_bytes: u32::MAX,
            }),
        ),
        // BRANCH-PIECE-SIZE-VALID@v2
        (
            "min_16kib",
            build_piece_size_constructor_params(PieceSizeConstructorParamsOverrides {
                bytes: Some(MIN_PIECE_SIZE_BYTES),
            }),
            Ok((16_384_u32, 1_024_u32)),
        ),
        // BRANCH-PIECE-SIZE-VALID@v2
        (
            "max_2gib",
            build_piece_size_constructor_params(PieceSizeConstructorParamsOverrides {
                bytes: Some(MAX_PIECE_SIZE_BYTES),
            }),
            Ok((2_147_483_648_u32, 134_217_728_u32)),
        ),
    ];

    for (case_name, params, expected) in cases {
        // Act
        let actual = PieceSize::try_new(params)
            .map(|piece_size| (piece_size.bytes(), piece_size.blocks_per_piece()));

        // Assert
        assert_eq!(actual, expected, "case {case_name}");
    }
} // piece_size_try_new_enforces_minimum_power_of_two_and_block_count_bounds

/// Covers: CR-01@v2, CR-06@v2, BRANCH-PIECE-GROUP-SIZE-BELOW-MIN, BRANCH-PIECE-GROUP-SIZE-NOT-BLOCK-ALIGNED@v2, BRANCH-PIECE-GROUP-SIZE-VALID@v2
/// Contract: PieceGroupSize::try_new refuses sub-16 KiB and non-16-byte-aligned byte widths and admits 16-byte-aligned sizes >= 16 KiB including non-power-of-two multiples.
/// Arrange: table of 8 PieceGroupSizeConstructorParams cases across sub-minimum (0, 16_368), unaligned (16_385, 16_399, u32::MAX), and valid aligned widths (16 KiB classical, 48 KiB non-power-of-two, 4 MiB PQ).
/// Act: invoke PieceGroupSize::try_new on each case.
/// Assert: sub-minimum cases return PieceGroupSizeBelowMinimum, unaligned cases return PieceGroupSizeNotBlockAligned, and valid cases expose exact bytes() and blocks_per_group().
#[test]
fn piece_group_size_try_new_enforces_minimum_and_sixteen_byte_block_alignment() {
    // Arrange
    let cases = [
        // BRANCH-PIECE-GROUP-SIZE-BELOW-MIN
        (
            "zero_bytes",
            build_piece_group_size_constructor_params(PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(0),
            }),
            Err(PieceGeometryError::PieceGroupSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: 0,
            }),
        ),
        // BRANCH-PIECE-GROUP-SIZE-BELOW-MIN
        (
            "aligned_below_min_16368",
            build_piece_group_size_constructor_params(PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(16_368),
            }),
            Err(PieceGeometryError::PieceGroupSizeBelowMinimum {
                min_bytes: MIN_PIECE_SIZE_BYTES,
                actual_bytes: 16_368,
            }),
        ),
        // BRANCH-PIECE-GROUP-SIZE-NOT-BLOCK-ALIGNED@v2
        (
            "unaligned_16385",
            build_piece_group_size_constructor_params(PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(16_385),
            }),
            Err(PieceGeometryError::PieceGroupSizeNotBlockAligned {
                block_bytes: AES_CTR_BLOCK_BYTES,
                actual_bytes: 16_385,
            }),
        ),
        // BRANCH-PIECE-GROUP-SIZE-NOT-BLOCK-ALIGNED@v2
        (
            "unaligned_16399",
            build_piece_group_size_constructor_params(PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(16_399),
            }),
            Err(PieceGeometryError::PieceGroupSizeNotBlockAligned {
                block_bytes: AES_CTR_BLOCK_BYTES,
                actual_bytes: 16_399,
            }),
        ),
        // BRANCH-PIECE-GROUP-SIZE-NOT-BLOCK-ALIGNED@v2
        (
            "unaligned_u32_max",
            build_piece_group_size_constructor_params(PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(u32::MAX),
            }),
            Err(PieceGeometryError::PieceGroupSizeNotBlockAligned {
                block_bytes: AES_CTR_BLOCK_BYTES,
                actual_bytes: u32::MAX,
            }),
        ),
        // BRANCH-PIECE-GROUP-SIZE-VALID@v2
        (
            "classical_16kib",
            build_piece_group_size_constructor_params(PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            }),
            Ok((16_384_u32, 1_024_u32)),
        ),
        // BRANCH-PIECE-GROUP-SIZE-VALID@v2
        (
            "non_power_of_two_48kib",
            build_piece_group_size_constructor_params(PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(49_152),
            }),
            Ok((49_152_u32, 3_072_u32)),
        ),
        // BRANCH-PIECE-GROUP-SIZE-VALID@v2
        (
            "pq_4mib",
            build_piece_group_size_constructor_params(PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            }),
            Ok((4_194_304_u32, 262_144_u32)),
        ),
    ];

    for (case_name, params, expected) in cases {
        // Act
        let actual = PieceGroupSize::try_new(params)
            .map(|group_size| (group_size.bytes(), group_size.blocks_per_group()));

        // Assert
        assert_eq!(actual, expected, "case {case_name}");
    }
} // piece_group_size_try_new_enforces_minimum_and_sixteen_byte_block_alignment

/// Covers: CR-06@v2, BRANCH-EXTENT-EXCEEDS-MAX-ADDRESSABLE@v2, BRANCH-EXTENT-EMPTY, BRANCH-EXTENT-NON-EMPTY-VALID@v2
/// Contract: AddressableExtent::try_new enforces CounterLayout byte ceilings (2^68 and 2^36) and computes non-wrapping block counts and lossless u64 highest_block_index bounds.
/// Arrange: table of 8 AddressableExtentConstructorParams cases covering 0B empty extent, 1B, 16B, 17B, 2^36 ceiling and 2^36 + 1 refusal under 96/32, and 2^68 ceiling (highest_block_index == Some(u64::MAX)) and 2^68 + 1 refusal under 64/64.
/// Act: invoke AddressableExtent::try_new on each case and project counter_layout, total_bytes, total_bytes_u64, total_blocks, and highest_block_index.
/// Assert: over-ceiling cases return ExtentExceedsMaxAddressableBytes, empty extent yields (0, Some(0), 0, None), and non-empty extents yield exact block counts and highest_block_index values without counter wrap.
#[test]
fn addressable_extent_try_new_enforces_layout_ceilings_and_computes_non_wrapping_block_bounds() {
    // Arrange
    let l64 = CounterLayout::SixtyFourIvSixtyFour;
    let l96 = CounterLayout::NinetySixIvThirtyTwo;
    let cases = [
        // BRANCH-EXTENT-EMPTY
        (
            "empty_64_64",
            build_addressable_extent_constructor_params(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(l64),
                    total_bytes: Some(0),
                },
            ),
            Ok((l64, 0_u128, Some(0_u64), 0_u128, None)),
        ),
        // BRANCH-EXTENT-NON-EMPTY-VALID@v2
        (
            "one_byte_96_32",
            build_addressable_extent_constructor_params(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(l96),
                    total_bytes: Some(1),
                },
            ),
            Ok((l96, 1_u128, Some(1_u64), 1_u128, Some(0_u64))),
        ),
        // BRANCH-EXTENT-NON-EMPTY-VALID@v2
        (
            "single_full_block_16b",
            build_addressable_extent_constructor_params(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(l64),
                    total_bytes: Some(16),
                },
            ),
            Ok((l64, 16_u128, Some(16_u64), 1_u128, Some(0_u64))),
        ),
        // BRANCH-EXTENT-NON-EMPTY-VALID@v2
        (
            "two_blocks_17b",
            build_addressable_extent_constructor_params(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(l64),
                    total_bytes: Some(17),
                },
            ),
            Ok((l64, 17_u128, Some(17_u64), 2_u128, Some(1_u64))),
        ),
        // BRANCH-EXTENT-NON-EMPTY-VALID@v2
        (
            "max_96_32_ceiling_64gib",
            build_addressable_extent_constructor_params(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(l96),
                    total_bytes: Some(AES_CTR_96_32_MAX_ADDRESSABLE_BYTES),
                },
            ),
            Ok((
                l96,
                1_u128 << 36,
                Some(1_u64 << 36),
                1_u128 << 32,
                Some(4_294_967_295_u64),
            )),
        ),
        // BRANCH-EXTENT-EXCEEDS-MAX-ADDRESSABLE@v2
        (
            "exceeds_96_32_ceiling_by_1b",
            build_addressable_extent_constructor_params(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(l96),
                    total_bytes: Some(AES_CTR_96_32_MAX_ADDRESSABLE_BYTES + 1),
                },
            ),
            Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                counter_layout: l96,
                max_addressable_bytes: AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
                actual_bytes: AES_CTR_96_32_MAX_ADDRESSABLE_BYTES + 1,
            }),
        ),
        // BRANCH-EXTENT-NON-EMPTY-VALID@v2
        (
            "max_64_64_ceiling_256eib",
            build_addressable_extent_constructor_params(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(l64),
                    total_bytes: Some(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES),
                },
            ),
            Ok((l64, 1_u128 << 68, None, 1_u128 << 64, Some(u64::MAX))),
        ),
        // BRANCH-EXTENT-EXCEEDS-MAX-ADDRESSABLE@v2
        (
            "exceeds_64_64_ceiling_by_1b",
            build_addressable_extent_constructor_params(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(l64),
                    total_bytes: Some(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES + 1),
                },
            ),
            Err(PieceGeometryError::ExtentExceedsMaxAddressableBytes {
                counter_layout: l64,
                max_addressable_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
                actual_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES + 1,
            }),
        ),
    ];

    for (case_name, params, expected) in cases {
        // Act
        let actual = AddressableExtent::try_new(params).map(|ext| {
            (
                ext.counter_layout(),
                ext.total_bytes(),
                ext.total_bytes_u64(),
                ext.total_blocks(),
                ext.highest_block_index(),
            )
        });

        // Assert
        assert_eq!(actual, expected, "case {case_name}");
    }
} // addressable_extent_try_new_enforces_layout_ceilings_and_computes_non_wrapping_block_bounds

/// Covers: CR-01@v2, CR-06@v2, BRANCH-PIECE-INDEX-EXCEEDS-CEILING, BRANCH-PIECE-INDEX-VALID, BRANCH-GROUP-INDEX-EXCEEDS-CEILING, BRANCH-GROUP-INDEX-VALID
/// Contract: PieceIndex::try_new and GroupIndex::try_new admit 0..=2^54 - 1 and refuse indices >= 2^54 whose 16 KiB byte offsets reach or exceed 2^68 bytes.
/// Arrange: boundary piece and group indices 0, MAX_PIECE_INDEX / MAX_GROUP_INDEX, 2^54, and u64::MAX.
/// Act: invoke PieceIndex::try_new and GroupIndex::try_new on each boundary candidate.
/// Assert: 0 and 2^54 - 1 succeed preserving index(), while 2^54 and u64::MAX return PieceIndexExceedsAddressableCeiling and GroupIndexExceedsAddressableCeiling.
#[test]
fn piece_index_and_group_index_try_new_enforce_addressable_index_ceilings() {
    // Arrange
    let piece_zero = build_piece_index_constructor_params(PieceIndexConstructorParamsOverrides {
        index: Some(0),
    });
    let piece_max = build_piece_index_constructor_params(PieceIndexConstructorParamsOverrides {
        index: Some(MAX_PIECE_INDEX),
    });
    let piece_over = build_piece_index_constructor_params(PieceIndexConstructorParamsOverrides {
        index: Some(MAX_PIECE_INDEX + 1),
    });
    let piece_u64_max =
        build_piece_index_constructor_params(PieceIndexConstructorParamsOverrides {
            index: Some(u64::MAX),
        });

    let group_zero = build_group_index_constructor_params(GroupIndexConstructorParamsOverrides {
        index: Some(0),
    });
    let group_max = build_group_index_constructor_params(GroupIndexConstructorParamsOverrides {
        index: Some(MAX_GROUP_INDEX),
    });
    let group_over = build_group_index_constructor_params(GroupIndexConstructorParamsOverrides {
        index: Some(MAX_GROUP_INDEX + 1),
    });
    let group_u64_max =
        build_group_index_constructor_params(GroupIndexConstructorParamsOverrides {
            index: Some(u64::MAX),
        });

    // Act
    let p_zero = PieceIndex::try_new(piece_zero).map(|idx| idx.index());
    let p_max = PieceIndex::try_new(piece_max).map(|idx| idx.index());
    let p_over = PieceIndex::try_new(piece_over);
    let p_u64_max = PieceIndex::try_new(piece_u64_max);

    let g_zero = GroupIndex::try_new(group_zero).map(|idx| idx.index());
    let g_max = GroupIndex::try_new(group_max).map(|idx| idx.index());
    let g_over = GroupIndex::try_new(group_over);
    let g_u64_max = GroupIndex::try_new(group_u64_max);

    // Assert
    assert_eq!(p_zero, Ok(0));
    assert_eq!(p_max, Ok((1_u64 << 54) - 1));
    assert_eq!(
        p_over,
        Err(PieceGeometryError::PieceIndexExceedsAddressableCeiling {
            max_index: MAX_PIECE_INDEX,
            actual_index: 1_u64 << 54,
        })
    );
    assert_eq!(
        p_u64_max,
        Err(PieceGeometryError::PieceIndexExceedsAddressableCeiling {
            max_index: MAX_PIECE_INDEX,
            actual_index: u64::MAX,
        })
    );
    assert_eq!(g_zero, Ok(0));
    assert_eq!(g_max, Ok((1_u64 << 54) - 1));
    assert_eq!(
        g_over,
        Err(PieceGeometryError::GroupIndexExceedsAddressableCeiling {
            max_index: MAX_GROUP_INDEX,
            actual_index: 1_u64 << 54,
        })
    );
    assert_eq!(
        g_u64_max,
        Err(PieceGeometryError::GroupIndexExceedsAddressableCeiling {
            max_index: MAX_GROUP_INDEX,
            actual_index: u64::MAX,
        })
    );
} // piece_index_and_group_index_try_new_enforce_addressable_index_ceilings

/// Covers: CR-01@v2, CR-06@v2, BRANCH-GEOMETRY-GROUP-NOT-PIECE-MULTIPLE@v2, BRANCH-GEOMETRY-VALID@v2
/// Contract: PieceGeometry::try_new refuses piece-group sizes that are not exact multiples of piece_size and derives exact pieces_per_group, piece_count, and group_count for valid extents.
/// Arrange: two misaligned pairs (32 KiB piece with 16 KiB and 48 KiB groups) and three valid configurations (0-byte empty, 48 KiB non-power-of-two group over 65_537 bytes, and 2^68-byte 16 KiB/4 MiB PQ extent).
/// Act: invoke PieceGeometry::try_new on each configuration.
/// Assert: misaligned configurations return PieceGroupNotPieceMultiple and valid configurations preserve components and expose exact derived counts and block ceilings.
#[test]
fn piece_geometry_try_new_enforces_group_multiple_and_derives_exact_counts() {
    // Arrange
    let piece_16k = build_piece_size(PieceSizeConstructorParamsOverrides {
        bytes: Some(MIN_PIECE_SIZE_BYTES),
    });
    let piece_32k = build_piece_size(PieceSizeConstructorParamsOverrides {
        bytes: Some(32_768),
    });
    let group_16k = build_piece_group_size(PieceGroupSizeConstructorParamsOverrides {
        bytes: Some(16_384),
    });
    let group_48k = build_piece_group_size(PieceGroupSizeConstructorParamsOverrides {
        bytes: Some(49_152),
    });
    let group_pq = build_piece_group_size(PieceGroupSizeConstructorParamsOverrides {
        bytes: Some(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES),
    });

    let smaller_group_params =
        build_piece_geometry_constructor_params(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(piece_32k),
            piece_group_size: Some(group_16k),
            addressable_extent: None,
        });
    let non_multiple_params =
        build_piece_geometry_constructor_params(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(piece_32k),
            piece_group_size: Some(group_48k),
            addressable_extent: None,
        });
    let empty_params =
        build_piece_geometry_constructor_params(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(piece_16k),
            piece_group_size: Some(group_48k),
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                    total_bytes: Some(0),
                },
            )),
        });
    let partial_params =
        build_piece_geometry_constructor_params(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(piece_16k),
            piece_group_size: Some(group_48k),
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                    total_bytes: Some(65_537),
                },
            )),
        });
    let max_pq_params =
        build_piece_geometry_constructor_params(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(piece_16k),
            piece_group_size: Some(group_pq),
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                    total_bytes: Some(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES),
                },
            )),
        });

    // Act
    let smaller_outcome = PieceGeometry::try_new(smaller_group_params);
    let non_multiple_outcome = PieceGeometry::try_new(non_multiple_params);
    let empty_geom = PieceGeometry::try_new(empty_params).expect("empty geometry is valid");
    let partial_geom = PieceGeometry::try_new(partial_params).expect("48 KiB multiple is valid");
    let max_pq_geom = PieceGeometry::try_new(max_pq_params).expect("2^68 PQ geometry is valid");

    // Assert
    assert_eq!(
        smaller_outcome,
        Err(PieceGeometryError::PieceGroupNotPieceMultiple {
            piece_size_bytes: 32_768,
            piece_group_size_bytes: 16_384,
        })
    );
    assert_eq!(
        non_multiple_outcome,
        Err(PieceGeometryError::PieceGroupNotPieceMultiple {
            piece_size_bytes: 32_768,
            piece_group_size_bytes: 49_152,
        })
    );
    assert_eq!(empty_geom.piece_count(), 0);
    assert_eq!(empty_geom.group_count(), 0);
    assert_eq!(empty_geom.total_blocks(), 0);
    assert_eq!(empty_geom.highest_block_index(), None);
    assert_eq!(partial_geom.piece_size(), piece_16k);
    assert_eq!(partial_geom.piece_group_size(), group_48k);
    assert_eq!(
        partial_geom.counter_layout(),
        CounterLayout::NinetySixIvThirtyTwo
    );
    assert_eq!(partial_geom.pieces_per_group(), 3);
    assert_eq!(partial_geom.piece_count(), 5);
    assert_eq!(partial_geom.group_count(), 2);
    assert_eq!(max_pq_geom.pieces_per_group(), 256);
    assert_eq!(max_pq_geom.piece_count(), 1_u64 << 54);
    assert_eq!(max_pq_geom.group_count(), 1_u64 << 46);
    assert_eq!(max_pq_geom.highest_block_index(), Some(u64::MAX));
} // piece_geometry_try_new_enforces_group_multiple_and_derives_exact_counts
