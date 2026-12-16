//! Unit tests for `CipherCounterBlock` disjoint-field arithmetic and `CipherCounterWindow` alignment, group-containment, and `2^68`-byte extent resolution (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::compatibility_suite::{PayloadCipherIvOverrides, build_payload_cipher_iv};
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AddressableExtentConstructorParamsOverrides,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout, GroupIndexConstructorParamsOverrides,
    MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES, PieceGeometryConstructorParamsOverrides,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_group_index, build_piece_geometry, build_piece_group_size,
    build_piece_size,
};

use super::counter_and_declaration::validate_window_extent_and_counter_bounds;
use super::interface::{
    AES_CTR_64_64_MAX_COUNTER_VALUE, AES_CTR_96_32_MAX_COUNTER_VALUE, CIPHER_BLOCK_BYTES,
    CipherCounterBlock, CipherCounterBlockConstructorParams, CipherCounterWindow,
    CipherDeclarationError, MAX_CIPHER_SLICE_BYTES,
};
use super::mock::{
    CipherCounterBlockConstructorParamsOverrides, ResolveCipherCounterWindowParamsOverrides,
    build_cipher_counter_block, build_cipher_counter_block_constructor_params,
    build_resolve_cipher_counter_window_params,
};

/// Covers: CR-01, BRANCH-COUNTER-BLOCK-32BIT-OVERFLOW
/// Contract: `CipherCounterBlock::try_new` under `CounterLayout::NinetySixIvThirtyTwo` refuses `block_counter > u32::MAX` rather than truncating or carrying into the 96-bit IV field.
/// Arrange: `12`-byte `NinetySixIvThirtyTwo` `PayloadCipherIv` and `block_counter = u64::from(u32::MAX) + 1`.
/// Act: invoke `CipherCounterBlock::try_new`.
/// Assert: returns `Err(CipherDeclarationError::CounterBlockOverflow)` with `starting_block_index == u64::from(u32::MAX) + 1` and `block_count == 1`.
#[test]
fn counter_block_refuses_32bit_counter_overflow_under_96_32_layout() {
    // Arrange
    let iv_96 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        bytes: Some(vec![0x3C_u8; 12]),
    });
    let overflow_counter = u64::from(AES_CTR_96_32_MAX_COUNTER_VALUE) + 1;
    let params = build_cipher_counter_block_constructor_params(
        CipherCounterBlockConstructorParamsOverrides {
            initialization_vector: Some(iv_96),
            block_counter: Some(overflow_counter),
        },
    );

    // Act
    let result = CipherCounterBlock::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            starting_block_index: overflow_counter,
            block_count: 1,
        })
    );
} // counter_block_refuses_32bit_counter_overflow_under_96_32_layout

/// Covers: CR-01, BRANCH-COUNTER-BLOCK-DISJOINT-64-64-VALID, BRANCH-COUNTER-BLOCK-DISJOINT-96-32-VALID
/// Contract: `CipherCounterBlock::try_new` packs `[8B IV || 8B BE counter]` on `64/64` (including `u64::MAX`) and `[12B IV || 4B BE counter]` on `96/32` (including `u32::MAX`) as disjoint fields.
/// Arrange: distinct non-zero `8`-byte `64/64` IV at `u64::MAX` and `12`-byte `96/32` IV at `u32::MAX`.
/// Act: construct both `CipherCounterBlock` values via `try_new`.
/// Assert: `as_bytes()` places IV bytes in `[0..8]` / `[0..12]` and big-endian counter bytes in `[8..16]` / `[12..16]` with exact accessors.
#[test]
fn counter_block_packs_disjoint_iv_and_big_endian_counter_fields_across_layouts() {
    // Arrange
    let iv_64_raw = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let iv_64 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        bytes: Some(iv_64_raw.to_vec()),
    });
    let iv_96_raw = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
    ];
    let iv_96 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        bytes: Some(iv_96_raw.to_vec()),
    });

    // Act
    let block_64 = CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
        initialization_vector: iv_64,
        block_counter: AES_CTR_64_64_MAX_COUNTER_VALUE,
    })
    .expect("u64::MAX is valid under 64/64");
    let block_96 = CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
        initialization_vector: iv_96,
        block_counter: u64::from(AES_CTR_96_32_MAX_COUNTER_VALUE),
    })
    .expect("u32::MAX is valid under 96/32");

    // Assert
    assert_eq!(
        block_64.counter_layout(),
        CounterLayout::SixtyFourIvSixtyFour
    );
    assert_eq!(block_64.initialization_vector(), iv_64);
    assert_eq!(block_64.block_counter(), u64::MAX);
    assert_eq!(&block_64.as_bytes()[0..8], &iv_64_raw);
    assert_eq!(&block_64.as_bytes()[8..16], &[0xFF_u8; 8]);

    assert_eq!(
        block_96.counter_layout(),
        CounterLayout::NinetySixIvThirtyTwo
    );
    assert_eq!(block_96.initialization_vector(), iv_96);
    assert_eq!(block_96.block_counter(), u64::from(u32::MAX));
    assert_eq!(&block_96.as_bytes()[0..12], &iv_96_raw);
    assert_eq!(&block_96.as_bytes()[12..16], &[0xFF_u8; 4]);
} // counter_block_packs_disjoint_iv_and_big_endian_counter_fields_across_layouts

/// Covers: CR-01, BRANCH-COUNTER-BLOCK-ADVANCE-VALID, BRANCH-COUNTER-BLOCK-ADVANCE-OVERFLOW
/// Contract: `CipherCounterBlock::advance` advances the low-order counter without touching high-order IV bytes and refuses wraparound past `u64::MAX` (`64/64`) or `u32::MAX` (`96/32`).
/// Arrange: `64/64` counter block at `u64::MAX - 2` and `96/32` counter block at `u32::MAX - 1`.
/// Act: advance each to its exact ceiling and then attempt to advance 1 block past its ceiling.
/// Assert: exact ceiling advances succeed with unchanged IV bytes; advances past ceiling fail with `CounterBlockOverflow`.
#[test]
fn counter_block_advance_preserves_iv_bytes_and_refuses_layout_wraparound() {
    // Arrange
    let block_64 = build_cipher_counter_block(CipherCounterBlockConstructorParamsOverrides {
        initialization_vector: None,
        block_counter: Some(u64::MAX - 2),
    });
    let iv_96 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        bytes: Some(vec![0x7E_u8; 12]),
    });
    let block_96 = build_cipher_counter_block(CipherCounterBlockConstructorParamsOverrides {
        initialization_vector: Some(iv_96),
        block_counter: Some(u64::from(u32::MAX) - 1),
    });

    // Act
    let advanced_64 = block_64.advance(2).expect("u64::MAX fits in 64/64");
    let overflow_64 = advanced_64.advance(1);
    let advanced_96 = block_96.advance(1).expect("u32::MAX fits in 96/32");
    let overflow_96 = advanced_96.advance(2);

    // Assert
    assert_eq!(advanced_64.block_counter(), u64::MAX);
    assert_eq!(&advanced_64.as_bytes()[0..8], &block_64.as_bytes()[0..8]);
    assert_eq!(
        overflow_64,
        Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            starting_block_index: u64::MAX,
            block_count: 1,
        })
    );
    assert_eq!(advanced_96.block_counter(), u64::from(u32::MAX));
    assert_eq!(&advanced_96.as_bytes()[0..12], &[0x7E_u8; 12]);
    assert_eq!(
        overflow_96,
        Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            starting_block_index: u64::from(u32::MAX),
            block_count: 2,
        })
    );
} // counter_block_advance_preserves_iv_bytes_and_refuses_layout_wraparound

/// Covers: CR-01, BRANCH-WINDOW-COUNTER-LAYOUT-MISMATCH, BRANCH-WINDOW-SLICE-LENGTH-OUT-OF-BOUNDS, BRANCH-WINDOW-GROUP-INDEX-OUT-OF-RANGE, BRANCH-WINDOW-GROUP-OFFSET-NOT-BLOCK-ALIGNED, BRANCH-WINDOW-SLICE-EXCEEDS-GROUP-OR-NON-TERMINAL-ALIGNMENT
/// Contract: `CipherCounterWindow::resolve` refuses layout disagreement, empty or `> 4 MiB` slice lengths, out-of-range group indices (including empty `0`-byte deployments), unaligned `group_byte_offset`, group-boundary overruns, and non-terminal partial blocks.
/// Arrange: `SixtyFourIvSixtyFour` `PieceGeometry` (`2` groups of `16 KiB` = `32_768` bytes) alongside an empty `0`-byte `PieceGeometry` and `96/32` IV.
/// Act: invoke `CipherCounterWindow::resolve` for each violated precondition.
/// Assert: each call fails closed with its exact `CipherDeclarationError` variant.
#[test]
fn counter_window_refuses_layout_length_group_range_offset_alignment_and_containment_violations() {
    // Arrange
    let geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(MIN_PIECE_SIZE_BYTES),
        })),
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                total_bytes: Some(32_768),
            },
        )),
    });
    let empty_geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: None,
        piece_group_size: None,
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                total_bytes: Some(0),
            },
        )),
    });
    let iv_96 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        bytes: Some(vec![0x42_u8; 12]),
    });

    // Act
    let layout_mismatch = CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
        &geometry,
        ResolveCipherCounterWindowParamsOverrides {
            initialization_vector: Some(iv_96),
            ..ResolveCipherCounterWindowParamsOverrides::default()
        },
    ));
    let empty_slice = CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
        &geometry,
        ResolveCipherCounterWindowParamsOverrides {
            slice_byte_length: Some(0),
            ..ResolveCipherCounterWindowParamsOverrides::default()
        },
    ));
    let over_max_slice = CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
        &geometry,
        ResolveCipherCounterWindowParamsOverrides {
            slice_byte_length: Some(MAX_CIPHER_SLICE_BYTES + 1),
            ..ResolveCipherCounterWindowParamsOverrides::default()
        },
    ));
    let group_out_of_range =
        CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
            &geometry,
            ResolveCipherCounterWindowParamsOverrides {
                group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                    index: Some(2),
                })),
                ..ResolveCipherCounterWindowParamsOverrides::default()
            },
        ));
    let empty_deployment_group =
        CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
            &empty_geometry,
            ResolveCipherCounterWindowParamsOverrides {
                slice_byte_length: Some(16),
                ..ResolveCipherCounterWindowParamsOverrides::default()
            },
        ));
    let unaligned_offset =
        CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
            &geometry,
            ResolveCipherCounterWindowParamsOverrides {
                group_byte_offset: Some(8),
                ..ResolveCipherCounterWindowParamsOverrides::default()
            },
        ));
    let straddling_group =
        CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
            &geometry,
            ResolveCipherCounterWindowParamsOverrides {
                group_byte_offset: Some(16_368),
                slice_byte_length: Some(32),
                ..ResolveCipherCounterWindowParamsOverrides::default()
            },
        ));
    let unaligned_non_terminal =
        CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
            &geometry,
            ResolveCipherCounterWindowParamsOverrides {
                group_byte_offset: Some(0),
                slice_byte_length: Some(23),
                ..ResolveCipherCounterWindowParamsOverrides::default()
            },
        ));

    // Assert
    assert_eq!(
        layout_mismatch,
        Err(CipherDeclarationError::CounterLayoutMismatch {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            actual_layout: CounterLayout::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(empty_slice, Err(CipherDeclarationError::EmptySlicePayload));
    assert_eq!(
        over_max_slice,
        Err(CipherDeclarationError::SliceLengthExceedsMaximum {
            max_bytes: MAX_CIPHER_SLICE_BYTES,
            actual_bytes: usize::try_from(MAX_CIPHER_SLICE_BYTES + 1).expect("u32 fits in usize"),
        })
    );
    assert_eq!(
        group_out_of_range,
        Err(CipherDeclarationError::GroupIndexOutOfRange {
            group_index: 2,
            group_count: 2,
        })
    );
    assert_eq!(
        empty_deployment_group,
        Err(CipherDeclarationError::GroupIndexOutOfRange {
            group_index: 0,
            group_count: 0,
        })
    );
    assert_eq!(
        unaligned_offset,
        Err(CipherDeclarationError::GroupOffsetNotBlockAligned {
            block_bytes: CIPHER_BLOCK_BYTES,
            group_byte_offset: 8,
        })
    );
    assert_eq!(
        straddling_group,
        Err(CipherDeclarationError::SliceExceedsGroupBounds {
            group_index: 0,
            group_byte_length: CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
            group_byte_offset: 16_368,
            slice_byte_length: 32,
        })
    );
    assert_eq!(
        unaligned_non_terminal,
        Err(CipherDeclarationError::NonTerminalSliceNotBlockAligned {
            block_bytes: CIPHER_BLOCK_BYTES,
            slice_byte_length: 23,
        })
    );
} // counter_window_refuses_layout_length_group_range_offset_alignment_and_containment_violations

/// Covers: CR-01, BRANCH-WINDOW-RESOLVE-VALID, BRANCH-WINDOW-COUNTER-BLOCK-AT-VALID, BRANCH-WINDOW-COUNTER-BLOCK-AT-OUT-OF-RANGE
/// Contract: `CipherCounterWindow::resolve` resolves `2^68`-byte maximum-valid `u64::MAX` windows and keystream-truncated final slices, and projects exact counter blocks via `initial_counter_block` and `counter_block_at` while refusing `block_offset >= block_count`.
/// Arrange: `2^68`-byte (`AES_CTR_64_64_MAX_ADDRESSABLE_BYTES`) `SixtyFourIvSixtyFour` geometry at its final `16`-byte block (`u64::MAX`), plus a `16_405`-byte deployment with a `5`-byte truncated final slice.
/// Act: resolve both windows, query every accessor, `initial_counter_block()`, `counter_block_at(1)`, and out-of-range `counter_block_at(1)` on the 1-block window.
/// Assert: `2^68` window accessors report layout, group, offset, length, `[2^68 - 16, 2^68]` byte span, `starting_block_index == ending_block_index == u64::MAX`, `block_count == 1`, `trailing_partial_block_bytes == None`, `is_final == true`, `initial_counter_block` at `u64::MAX`, and out-of-range `Err(BlockOffsetOutOfRange)`; truncated window reports `[1_024, 1_025]` blocks, `block_count == 2`, `trailing_partial_block_bytes == Some(5)`, `is_final == true`, matching IV, and `counter_block_at(1)` at `1_025`.
#[test]
fn counter_window_resolves_2_pow_68_ceiling_and_final_truncation_and_guards_block_offsets() {
    // Arrange
    let max_geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(MAX_PIECE_SIZE_BYTES),
        })),
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(MAX_PIECE_SIZE_BYTES),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                total_bytes: Some(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES),
            },
        )),
    });
    let last_group = build_group_index(GroupIndexConstructorParamsOverrides {
        index: Some(max_geometry.group_count() - 1),
    });
    let truncated_geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(MIN_PIECE_SIZE_BYTES),
        })),
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(MIN_PIECE_SIZE_BYTES),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                total_bytes: Some(16_384 + 21),
            },
        )),
    });

    // Act
    let max_window = CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
        &max_geometry,
        ResolveCipherCounterWindowParamsOverrides {
            group_index: Some(last_group),
            group_byte_offset: Some(MAX_PIECE_SIZE_BYTES - CIPHER_BLOCK_BYTES),
            slice_byte_length: Some(CIPHER_BLOCK_BYTES),
            ..ResolveCipherCounterWindowParamsOverrides::default()
        },
    ))
    .expect("final 16-byte block at 2^68 bytes resolves without counter overflow");
    let initial_max_block = max_window
        .initial_counter_block()
        .expect("initial counter block at u64::MAX succeeds");
    let out_of_range_block = max_window.counter_block_at(1);

    let truncated_window =
        CipherCounterWindow::resolve(build_resolve_cipher_counter_window_params(
            &truncated_geometry,
            ResolveCipherCounterWindowParamsOverrides {
                group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                    index: Some(1),
                })),
                group_byte_offset: Some(0),
                slice_byte_length: Some(21),
                ..ResolveCipherCounterWindowParamsOverrides::default()
            },
        ))
        .expect("21-byte final slice with 5-byte trailing partial block resolves cleanly");
    let second_block = truncated_window
        .counter_block_at(1)
        .expect("block_offset 1 within 2-block window succeeds");

    // Assert
    assert_eq!(
        max_window.counter_layout(),
        CounterLayout::SixtyFourIvSixtyFour
    );
    assert_eq!(max_window.group_index(), last_group);
    assert_eq!(
        max_window.group_byte_offset(),
        MAX_PIECE_SIZE_BYTES - CIPHER_BLOCK_BYTES
    );
    assert_eq!(max_window.slice_byte_length(), CIPHER_BLOCK_BYTES);
    assert_eq!(
        max_window.deployment_start_byte(),
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES - 16
    );
    assert_eq!(
        max_window.deployment_end_byte(),
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES
    );
    assert_eq!(max_window.starting_block_index(), u64::MAX);
    assert_eq!(max_window.ending_block_index(), u64::MAX);
    assert_eq!(max_window.block_count(), 1);
    assert_eq!(max_window.trailing_partial_block_bytes(), None);
    assert!(max_window.is_final_deployment_slice());
    assert_eq!(initial_max_block.block_counter(), u64::MAX);
    assert_eq!(
        out_of_range_block,
        Err(CipherDeclarationError::BlockOffsetOutOfRange {
            block_offset: 1,
            block_count: 1,
        })
    );

    assert_eq!(truncated_window.starting_block_index(), 1_024);
    assert_eq!(truncated_window.ending_block_index(), 1_025);
    assert_eq!(truncated_window.block_count(), 2);
    assert_eq!(truncated_window.trailing_partial_block_bytes(), Some(5));
    assert!(truncated_window.is_final_deployment_slice());
    assert_eq!(
        truncated_window.initialization_vector(),
        second_block.initialization_vector()
    );
    assert_eq!(second_block.block_counter(), 1_025);
} // counter_window_resolves_2_pow_68_ceiling_and_final_truncation_and_guards_block_offsets

/// Covers: CR-01, BRANCH-WINDOW-COUNTER-OR-EXTENT-OVERFLOW
/// Contract: window extent-and-counter validation fails closed with `ExtentExceedsMaxAddressableBytes` when `deployment_end_byte` exceeds `2^68`, `CounterBlockOverflow` when `starting_block_index + (block_count - 1)` wraps past `u64::MAX`, and `ArithmeticOverflow` on zero-length block arithmetic.
/// Arrange: `SixtyFourIvSixtyFour` `PayloadCipherIv` fixture with `2^68 + 16` end-byte extent, a `32`-byte 2-block span starting at `u64::MAX`, and a `0`-byte degenerate span.
/// Act: invoke `validate_window_extent_and_counter_bounds` across the `2^68 + 16` end-byte span, the 2-block `u64::MAX` wraparound span, and the `0`-byte span.
/// Assert: returns `Err(ExtentExceedsMaxAddressableBytes)`, `Err(CounterBlockOverflow)`, and `Err(ArithmeticOverflow)` respectively.
#[test]
fn counter_window_bounds_guard_refuses_extent_and_counter_overflows() {
    // Arrange
    let iv_64 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        bytes: Some(vec![0x55_u8; 8]),
    });
    let over_extent_end = AES_CTR_64_64_MAX_ADDRESSABLE_BYTES + 16;
    let last_block_start = AES_CTR_64_64_MAX_ADDRESSABLE_BYTES - 16;

    // Act
    let extent_err = validate_window_extent_and_counter_bounds(
        CounterLayout::SixtyFourIvSixtyFour,
        iv_64,
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
        over_extent_end,
        16,
    );
    let counter_wrap_err = validate_window_extent_and_counter_bounds(
        CounterLayout::SixtyFourIvSixtyFour,
        iv_64,
        last_block_start,
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
        32,
    );
    let zero_slice_overflow = validate_window_extent_and_counter_bounds(
        CounterLayout::SixtyFourIvSixtyFour,
        iv_64,
        0,
        0,
        0,
    );

    // Assert
    assert_eq!(
        extent_err,
        Err(CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            max_addressable_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
            actual_end_byte: over_extent_end,
        })
    );
    assert_eq!(
        counter_wrap_err,
        Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            starting_block_index: u64::MAX,
            block_count: 2,
        })
    );
    assert_eq!(
        zero_slice_overflow,
        Err(CipherDeclarationError::ArithmeticOverflow)
    );
} // counter_window_bounds_guard_refuses_extent_and_counter_overflows
