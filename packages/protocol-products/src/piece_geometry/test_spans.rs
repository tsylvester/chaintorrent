//! Unit tests for `PieceGeometry::resolve_piece` and `PieceGeometry::resolve_group` span and block-counter resolution.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use super::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AddressableExtentConstructorParamsOverrides,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, GroupIndexConstructorParamsOverrides,
    GroupSpanOverrides, MAX_GROUP_INDEX, MAX_PIECE_INDEX, PieceGeometryConstructorParamsOverrides,
    PieceGeometryError, PieceGroupSizeConstructorParamsOverrides,
    PieceIndexConstructorParamsOverrides, PieceSpanOverrides, ResolveGroupSpanParamsOverrides,
    ResolvePieceSpanParamsOverrides, build_addressable_extent, build_group_index, build_group_span,
    build_piece_geometry, build_piece_group_size, build_piece_index, build_piece_span,
    build_resolve_group_span_params, build_resolve_piece_span_params,
};

/// Covers: CR-01@v2, CR-06@v2, BRANCH-RESOLVE-PIECE-OUT-OF-RANGE, BRANCH-RESOLVE-PIECE-VALID@v2
/// Contract: PieceGeometry::resolve_piece refuses indices >= piece_count and resolves exact group membership, byte windows, and non-wrapping 64-bit block-counter bounds up to u64::MAX.
/// Arrange: 0-byte empty geometry, 65_537-byte (16 KiB piece / 48 KiB group) geometry, and 2^68-byte (16 KiB piece / 16 KiB group) max-ceiling geometry.
/// Act: resolve piece 0 on empty, piece 5 (out of range), piece 2 (full), and piece 4 (1-byte tail) on partial geometry, and piece MAX_PIECE_INDEX on 2^68-byte geometry.
/// Assert: out-of-range indices return PieceIndexOutOfRange, piece 2 and trailing piece 4 match exact spans, and MAX_PIECE_INDEX ends cleanly at block u64::MAX.
#[test]
fn piece_geometry_resolve_piece_computes_exact_spans_and_refuses_out_of_range_indices() {
    // Arrange
    let empty_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: None,
                total_bytes: Some(0),
            },
        )),
        ..PieceGeometryConstructorParamsOverrides::default()
    });
    let partial_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(49_152),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: None,
                total_bytes: Some(65_537),
            },
        )),
        ..PieceGeometryConstructorParamsOverrides::default()
    });
    let max_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                total_bytes: Some(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES),
            },
        )),
        ..PieceGeometryConstructorParamsOverrides::default()
    });

    // Act
    let empty_err = empty_geom.resolve_piece(build_resolve_piece_span_params(
        ResolvePieceSpanParamsOverrides::default(),
    ));
    let oob_err = partial_geom.resolve_piece(build_resolve_piece_span_params(
        ResolvePieceSpanParamsOverrides {
            piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(5),
            })),
        },
    ));
    let full_span = partial_geom.resolve_piece(build_resolve_piece_span_params(
        ResolvePieceSpanParamsOverrides {
            piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(2),
            })),
        },
    ));
    let tail_span = partial_geom.resolve_piece(build_resolve_piece_span_params(
        ResolvePieceSpanParamsOverrides {
            piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(4),
            })),
        },
    ));
    let max_span = max_geom.resolve_piece(build_resolve_piece_span_params(
        ResolvePieceSpanParamsOverrides {
            piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(MAX_PIECE_INDEX),
            })),
        },
    ));

    // Assert
    assert_eq!(
        empty_err,
        Err(PieceGeometryError::PieceIndexOutOfRange {
            index: 0,
            piece_count: 0,
        })
    );
    assert_eq!(
        oob_err,
        Err(PieceGeometryError::PieceIndexOutOfRange {
            index: 5,
            piece_count: 5,
        })
    );
    assert_eq!(
        full_span,
        Ok(build_piece_span(PieceSpanOverrides {
            piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(2),
            })),
            containing_group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(0),
            })),
            piece_offset_in_group: Some(2),
            byte_offset: Some(32_768),
            byte_length: Some(16_384),
            starting_block_index: Some(2_048),
            block_count: Some(1_024),
            ending_block_index: Some(3_071),
        }))
    );
    assert_eq!(
        tail_span,
        Ok(build_piece_span(PieceSpanOverrides {
            piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(4),
            })),
            containing_group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(1),
            })),
            piece_offset_in_group: Some(1),
            byte_offset: Some(65_536),
            byte_length: Some(1),
            starting_block_index: Some(4_096),
            block_count: Some(1),
            ending_block_index: Some(4_096),
        }))
    );
    assert_eq!(
        max_span,
        Ok(build_piece_span(PieceSpanOverrides {
            piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(MAX_PIECE_INDEX),
            })),
            containing_group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(MAX_GROUP_INDEX),
            })),
            piece_offset_in_group: Some(0),
            byte_offset: Some((1_u128 << 68) - 16_384),
            byte_length: Some(16_384),
            starting_block_index: Some(u64::MAX - 1_023),
            block_count: Some(1_024),
            ending_block_index: Some(u64::MAX),
        }))
    );
} // piece_geometry_resolve_piece_computes_exact_spans_and_refuses_out_of_range_indices

/// Covers: CR-01@v2, CR-06@v2, BRANCH-RESOLVE-GROUP-OUT-OF-RANGE, BRANCH-RESOLVE-GROUP-VALID@v2
/// Contract: PieceGeometry::resolve_group refuses indices >= group_count and resolves exact piece windows, byte windows, and non-wrapping 64-bit block-counter bounds up to u64::MAX.
/// Arrange: 0-byte empty geometry, 65_537-byte (16 KiB piece / 48 KiB group) geometry, and 2^68-byte (16 KiB piece / 16 KiB group) max-ceiling geometry.
/// Act: resolve group 0 on empty, group 2 (out of range), group 0 (full), and group 1 (2-piece partial tail) on partial geometry, and group MAX_GROUP_INDEX on 2^68-byte geometry.
/// Assert: out-of-range indices return GroupIndexOutOfRange, group 0 and trailing group 1 match exact spans, and MAX_GROUP_INDEX ends cleanly at block u64::MAX.
#[test]
fn piece_geometry_resolve_group_computes_exact_spans_and_refuses_out_of_range_indices() {
    // Arrange
    let empty_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: None,
                total_bytes: Some(0),
            },
        )),
        ..PieceGeometryConstructorParamsOverrides::default()
    });
    let partial_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(49_152),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: None,
                total_bytes: Some(65_537),
            },
        )),
        ..PieceGeometryConstructorParamsOverrides::default()
    });
    let max_geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                total_bytes: Some(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES),
            },
        )),
        ..PieceGeometryConstructorParamsOverrides::default()
    });

    // Act
    let empty_err = empty_geom.resolve_group(build_resolve_group_span_params(
        ResolveGroupSpanParamsOverrides::default(),
    ));
    let oob_err = partial_geom.resolve_group(build_resolve_group_span_params(
        ResolveGroupSpanParamsOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(2),
            })),
        },
    ));
    let full_group = partial_geom.resolve_group(build_resolve_group_span_params(
        ResolveGroupSpanParamsOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(0),
            })),
        },
    ));
    let tail_group = partial_geom.resolve_group(build_resolve_group_span_params(
        ResolveGroupSpanParamsOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(1),
            })),
        },
    ));
    let max_group = max_geom.resolve_group(build_resolve_group_span_params(
        ResolveGroupSpanParamsOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(MAX_GROUP_INDEX),
            })),
        },
    ));

    // Assert
    assert_eq!(
        empty_err,
        Err(PieceGeometryError::GroupIndexOutOfRange {
            index: 0,
            group_count: 0,
        })
    );
    assert_eq!(
        oob_err,
        Err(PieceGeometryError::GroupIndexOutOfRange {
            index: 2,
            group_count: 2,
        })
    );
    assert_eq!(
        full_group,
        Ok(build_group_span(GroupSpanOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(0),
            })),
            first_piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(0),
            })),
            piece_count_in_group: Some(3),
            byte_offset: Some(0),
            byte_length: Some(49_152),
            starting_block_index: Some(0),
            block_count: Some(3_072),
            ending_block_index: Some(3_071),
        }))
    );
    assert_eq!(
        tail_group,
        Ok(build_group_span(GroupSpanOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(1),
            })),
            first_piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(3),
            })),
            piece_count_in_group: Some(2),
            byte_offset: Some(49_152),
            byte_length: Some(16_385),
            starting_block_index: Some(3_072),
            block_count: Some(1_025),
            ending_block_index: Some(4_096),
        }))
    );
    assert_eq!(
        max_group,
        Ok(build_group_span(GroupSpanOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(MAX_GROUP_INDEX),
            })),
            first_piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
                index: Some(MAX_PIECE_INDEX),
            })),
            piece_count_in_group: Some(1),
            byte_offset: Some((1_u128 << 68) - 16_384),
            byte_length: Some(16_384),
            starting_block_index: Some(u64::MAX - 1_023),
            block_count: Some(1_024),
            ending_block_index: Some(u64::MAX),
        }))
    );
} // piece_geometry_resolve_group_computes_exact_spans_and_refuses_out_of_range_indices
