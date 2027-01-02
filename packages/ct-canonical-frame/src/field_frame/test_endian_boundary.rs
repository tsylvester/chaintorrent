//! Unit tests for `BS33` `QrvmUint512Word`, `MerkleU64LeLength`, `LittleEndianU64Coeffs`, and `EndianBoundaryError`.

#![allow(clippy::expect_used, clippy::panic)]

use super::{
    EndianBoundaryError, FieldValue, LittleEndianU64Coeffs,
    LittleEndianU64CoeffsConstructorParamsOverrides, MAX_FIELD_FRAME_BYTES, MERKLE_U64LE_BYTES,
    MerkleU64LeLength, MerkleU64LeLengthConstructorParamsOverrides, QRVM_WORD_BYTES,
    QrvmUint512U64SuccessReturn, QrvmUint512U64SuccessReturnOverrides, QrvmUint512Word,
    QrvmUint512WordConstructorParamsOverrides, build_little_endian_u64_coeffs,
    build_little_endian_u64_coeffs_constructor_params, build_merkle_u64_le_length,
    build_merkle_u64_le_length_constructor_params, build_qrvm_uint512_u64_success_return,
    build_qrvm_uint512_word, build_qrvm_uint512_word_constructor_params,
};

/// Covers: XA-01@v2, CR-04, BS33, BRANCH-UINT512-WRONG-WIDTH
/// Contract: QrvmUint512Word::try_new refuses non-64-byte slices (including 0B, 8B u64le, 32B EVM, and 65B) ahead of padding checks.
/// Arrange: four candidate byte vectors of lengths 0, 8, 32, and 65 filled with non-zero bytes and require_u64_range true.
/// Act: invoke QrvmUint512Word::try_new on each wrong-width slice.
/// Assert: each call returns Err(EndianBoundaryError::WrongByteWidth { expected_bytes: 64, actual_bytes }).
#[test]
fn qrvm_uint512_word_try_new_refuses_non_64_byte_slices_ahead_of_padding_checks() {
    // Arrange
    let widths = [0_usize, 8, 32, 65];

    // Act
    let outcomes: Vec<_> = widths
        .iter()
        .map(|&len| {
            QrvmUint512Word::try_new(build_qrvm_uint512_word_constructor_params(
                QrvmUint512WordConstructorParamsOverrides {
                    big_endian_bytes: Some(vec![0xFF_u8; len]),
                    require_u64_range: Some(true),
                },
            ))
        })
        .collect();

    // Assert
    for (outcome, actual_bytes) in outcomes.into_iter().zip(widths) {
        assert_eq!(
            outcome,
            Err(EndianBoundaryError::WrongByteWidth {
                expected_bytes: QRVM_WORD_BYTES,
                actual_bytes,
            })
        );
    }
} // qrvm_uint512_word_try_new_refuses_non_64_byte_slices_ahead_of_padding_checks

/// Covers: CR-04, BS33, BRANCH-UINT512-NON-CANONICAL-HIGH-PADDING
/// Contract: QrvmUint512Word::try_new with require_u64_range true halts at lowest_nonzero_byte_index across 0..56 (including little-endian u64le bytes placed in 0..8).
/// Arrange: 64-byte slice with u64le value 1 placed at index 0 (and dirty byte at 55) plus a second slice with dirty bytes at indices 19 and 55.
/// Act: invoke QrvmUint512Word::try_new with require_u64_range true on both 64-byte vectors.
/// Assert: returns Err(EndianBoundaryError::NonCanonicalHighPadding) reporting lowest_nonzero_byte_index 0 and 19.
#[test]
fn qrvm_uint512_word_try_new_halts_at_lowest_nonzero_high_padding_byte_when_u64_range_required() {
    // Arrange
    let mut le_in_low_indices = vec![0_u8; QRVM_WORD_BYTES];
    le_in_low_indices[..8].copy_from_slice(&1_u64.to_le_bytes());
    le_in_low_indices[55] = 0xAA;

    let mut mid_high_dirty = vec![0_u8; QRVM_WORD_BYTES];
    mid_high_dirty[19] = 0x01;
    mid_high_dirty[55] = 0xFF;

    // Act
    let le_outcome = QrvmUint512Word::try_new(build_qrvm_uint512_word_constructor_params(
        QrvmUint512WordConstructorParamsOverrides {
            big_endian_bytes: Some(le_in_low_indices),
            require_u64_range: Some(true),
        },
    ));
    let mid_outcome = QrvmUint512Word::try_new(build_qrvm_uint512_word_constructor_params(
        QrvmUint512WordConstructorParamsOverrides {
            big_endian_bytes: Some(mid_high_dirty),
            require_u64_range: Some(true),
        },
    ));

    // Assert
    assert_eq!(
        le_outcome,
        Err(EndianBoundaryError::NonCanonicalHighPadding {
            lowest_nonzero_byte_index: 0,
        })
    );
    assert_eq!(
        mid_outcome,
        Err(EndianBoundaryError::NonCanonicalHighPadding {
            lowest_nonzero_byte_index: 19,
        })
    );
} // qrvm_uint512_word_try_new_halts_at_lowest_nonzero_high_padding_byte_when_u64_range_required

/// Covers: XA-01@v2, BS33, BRANCH-UINT512-VALID
/// Contract: QrvmUint512Word::try_new admits full 512-bit words when !require_u64_range and zero-high-padded words when require_u64_range is true.
/// Arrange: full non-zero [0xA5; 64] word with require_u64_range false, and default built zero-high-padded QrvmUint512Word.
/// Act: construct full_word via QrvmUint512Word::try_new and project be_bytes() and to_field_value() on both words.
/// Assert: full_word preserves [0xA5; 64] and FieldValue::Bytes64([0xA5; 64]), and default built word preserves 42_u64 in bytes 56..64.
#[test]
fn qrvm_uint512_word_try_new_admits_full_512_bit_and_zero_high_padded_words() {
    // Arrange
    let full_params =
        build_qrvm_uint512_word_constructor_params(QrvmUint512WordConstructorParamsOverrides {
            big_endian_bytes: Some(vec![0xA5_u8; QRVM_WORD_BYTES]),
            require_u64_range: Some(false),
        });
    let default_built =
        build_qrvm_uint512_word(QrvmUint512WordConstructorParamsOverrides::default());

    // Act
    let full_word = QrvmUint512Word::try_new(full_params).expect("full 64B uint512 word is valid");
    let projected = full_word.to_field_value();

    // Assert
    assert_eq!(full_word.be_bytes(), &[0xA5_u8; 64]);
    assert_eq!(projected, FieldValue::Bytes64([0xA5_u8; 64]));
    assert_eq!(&default_built.be_bytes()[..56], &[0_u8; 56]);
    assert_eq!(&default_built.be_bytes()[56..64], &42_u64.to_be_bytes());
} // qrvm_uint512_word_try_new_admits_full_512_bit_and_zero_high_padded_words

/// Covers: CR-04, BS33, BRANCH-UINT512-TO-U64-NON-CANONICAL-HIGH-PADDING
/// Contract: QrvmUint512Word::try_to_u64_be scans 0..56 in ascending order and refuses lossy narrowing when any high byte is non-zero.
/// Arrange: QrvmUint512Word admitted with require_u64_range false carrying non-zero bytes at indices 55 and 56.
/// Act: invoke try_to_u64_be on the word.
/// Assert: returns Err(EndianBoundaryError::NonCanonicalHighPadding { lowest_nonzero_byte_index: 55 }).
#[test]
fn qrvm_uint512_word_try_to_u64_be_refuses_lossy_narrowing_at_lowest_nonzero_high_byte() {
    // Arrange
    let mut raw = vec![0_u8; QRVM_WORD_BYTES];
    raw[55] = 0x01;
    raw[56] = 0xFF;
    let word = build_qrvm_uint512_word(QrvmUint512WordConstructorParamsOverrides {
        big_endian_bytes: Some(raw),
        require_u64_range: Some(false),
    });

    // Act
    let outcome = word.try_to_u64_be();

    // Assert
    assert_eq!(
        outcome,
        Err(EndianBoundaryError::NonCanonicalHighPadding {
            lowest_nonzero_byte_index: 55,
        })
    );
} // qrvm_uint512_word_try_to_u64_be_refuses_lossy_narrowing_at_lowest_nonzero_high_byte

/// Covers: XA-01@v2, BS33, BRANCH-UINT512-TO-U64-VALID
/// Contract: QrvmUint512Word::try_to_u64_be decodes big-endian u64 from bytes 56..64 when all high bytes 0..56 equal 0x00.
/// Arrange: QrvmUint512Word carrying zero high bytes 0..56 and u64::MAX in bytes 56..64, plus built QrvmUint512U64SuccessReturn.
/// Act: invoke try_to_u64_be on the word.
/// Assert: returns Ok(QrvmUint512U64SuccessReturn { value: u64::MAX }) matching the built return struct.
#[test]
fn qrvm_uint512_word_try_to_u64_be_decodes_big_endian_u64_when_high_bytes_are_zero() {
    // Arrange
    let mut raw = vec![0_u8; QRVM_WORD_BYTES];
    raw[56..64].copy_from_slice(&u64::MAX.to_be_bytes());
    let word = build_qrvm_uint512_word(QrvmUint512WordConstructorParamsOverrides {
        big_endian_bytes: Some(raw),
        require_u64_range: Some(false),
    });
    let expected = build_qrvm_uint512_u64_success_return(QrvmUint512U64SuccessReturnOverrides {
        value: Some(u64::MAX),
    });

    // Act
    let outcome = word.try_to_u64_be();

    // Assert
    assert_eq!(outcome, Ok(QrvmUint512U64SuccessReturn { value: u64::MAX }));
    assert_eq!(outcome, Ok(expected));
} // qrvm_uint512_word_try_to_u64_be_decodes_big_endian_u64_when_high_bytes_are_zero

/// Covers: XA-01@v2, CR-04, BS33, BRANCH-MERKLE-U64LE-WRONG-WIDTH
/// Contract: MerkleU64LeLength::try_new refuses non-8-byte slices (including 0B, 7B, 9B, and 64B uint512 words).
/// Arrange: four candidate byte vectors of lengths 0, 7, 9, and 64.
/// Act: invoke MerkleU64LeLength::try_new on each wrong-width slice.
/// Assert: every call returns Err(EndianBoundaryError::WrongByteWidth { expected_bytes: 8, actual_bytes }).
#[test]
fn merkle_u64_le_length_try_new_refuses_non_8_byte_slices() {
    // Arrange
    let widths = [0_usize, 7, 9, 64];

    // Act
    let outcomes: Vec<_> = widths
        .iter()
        .map(|&len| {
            MerkleU64LeLength::try_new(build_merkle_u64_le_length_constructor_params(
                MerkleU64LeLengthConstructorParamsOverrides {
                    little_endian_bytes: Some(vec![0x11_u8; len]),
                },
            ))
        })
        .collect();

    // Assert
    for (outcome, actual_bytes) in outcomes.into_iter().zip(widths) {
        assert_eq!(
            outcome,
            Err(EndianBoundaryError::WrongByteWidth {
                expected_bytes: MERKLE_U64LE_BYTES,
                actual_bytes,
            })
        );
    }
} // merkle_u64_le_length_try_new_refuses_non_8_byte_slices

/// Covers: XA-01@v2, BS33, BRANCH-MERKLE-U64LE-VALID
/// Contract: MerkleU64LeLength::try_new decodes exact 8-byte u64le slices with index 0 as least-significant byte.
/// Arrange: 8-byte little-endian slice [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80] and default built MerkleU64LeLength.
/// Act: construct MerkleU64LeLength via MerkleU64LeLength::try_new.
/// Assert: value() equals 0x8000_0000_0000_0001 (distinct from big-endian 0x0100_0000_0000_0080), le_bytes() matches input, and default builder yields 1024.
#[test]
fn merkle_u64_le_length_try_new_decodes_canonical_8_byte_little_endian_length() {
    // Arrange
    let raw: [u8; MERKLE_U64LE_BYTES] = [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80];
    let default_built =
        build_merkle_u64_le_length(MerkleU64LeLengthConstructorParamsOverrides::default());

    // Act
    let parsed = MerkleU64LeLength::try_new(build_merkle_u64_le_length_constructor_params(
        MerkleU64LeLengthConstructorParamsOverrides {
            little_endian_bytes: Some(raw.to_vec()),
        },
    ))
    .expect("8-byte u64le slice is valid");

    // Assert
    assert_eq!(MERKLE_U64LE_BYTES, 8);
    assert_eq!(parsed.value(), 0x8000_0000_0000_0001);
    assert_eq!(parsed.le_bytes(), &raw);
    assert_eq!(default_built.value(), 1024);
} // merkle_u64_le_length_try_new_decodes_canonical_8_byte_little_endian_length

/// Covers: CR-04, BS33, BRANCH-LATTICE-LE-INVALID-MODULUS
/// Contract: LittleEndianU64Coeffs::try_new refuses degenerate moduli 0 and 1 ahead of byte-length and alignment checks.
/// Arrange: moduli 0 and 1 paired with empty little_endian_bytes.
/// Act: invoke LittleEndianU64Coeffs::try_new on modulus 0 and modulus 1.
/// Assert: returns Err(EndianBoundaryError::InvalidModulus { modulus: 0 }) and { modulus: 1 }.
#[test]
fn little_endian_u64_coeffs_try_new_refuses_moduli_below_two_ahead_of_byte_checks() {
    // Arrange
    let zero_params = build_little_endian_u64_coeffs_constructor_params(
        LittleEndianU64CoeffsConstructorParamsOverrides {
            modulus: Some(0),
            little_endian_bytes: Some(Vec::new()),
        },
    );
    let one_params = build_little_endian_u64_coeffs_constructor_params(
        LittleEndianU64CoeffsConstructorParamsOverrides {
            modulus: Some(1),
            little_endian_bytes: Some(Vec::new()),
        },
    );

    // Act
    let zero_outcome = LittleEndianU64Coeffs::try_new(zero_params);
    let one_outcome = LittleEndianU64Coeffs::try_new(one_params);

    // Assert
    assert_eq!(
        zero_outcome,
        Err(EndianBoundaryError::InvalidModulus { modulus: 0 })
    );
    assert_eq!(
        one_outcome,
        Err(EndianBoundaryError::InvalidModulus { modulus: 1 })
    );
} // little_endian_u64_coeffs_try_new_refuses_moduli_below_two_ahead_of_byte_checks

/// Covers: XA-01@v2, CR-04, BS33, BRANCH-LATTICE-LE-BYTE-LENGTH-OUT-OF-BOUNDS
/// Contract: LittleEndianU64Coeffs::try_new refuses empty (0B) and oversized (> MAX_FIELD_FRAME_BYTES) buffers ahead of alignment checks.
/// Arrange: modulus 17 paired with an empty buffer and a MAX_FIELD_FRAME_BYTES + 1 buffer.
/// Act: invoke LittleEndianU64Coeffs::try_new on both buffers.
/// Assert: returns Err(EndianBoundaryError::CoefficientByteLengthOutOfBounds) reporting actual_bytes 0 and 2_097_153.
#[test]
fn little_endian_u64_coeffs_try_new_refuses_empty_and_over_max_byte_buffers() {
    // Arrange
    let empty_params = build_little_endian_u64_coeffs_constructor_params(
        LittleEndianU64CoeffsConstructorParamsOverrides {
            modulus: Some(17),
            little_endian_bytes: Some(Vec::new()),
        },
    );
    let over_params = build_little_endian_u64_coeffs_constructor_params(
        LittleEndianU64CoeffsConstructorParamsOverrides {
            modulus: Some(17),
            little_endian_bytes: Some(vec![0_u8; MAX_FIELD_FRAME_BYTES + 1]),
        },
    );

    // Act
    let empty_outcome = LittleEndianU64Coeffs::try_new(empty_params);
    let over_outcome = LittleEndianU64Coeffs::try_new(over_params);

    // Assert
    assert_eq!(
        empty_outcome,
        Err(EndianBoundaryError::CoefficientByteLengthOutOfBounds {
            min_bytes: MERKLE_U64LE_BYTES,
            max_bytes: MAX_FIELD_FRAME_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        over_outcome,
        Err(EndianBoundaryError::CoefficientByteLengthOutOfBounds {
            min_bytes: MERKLE_U64LE_BYTES,
            max_bytes: MAX_FIELD_FRAME_BYTES,
            actual_bytes: 2_097_153,
        })
    );
} // little_endian_u64_coeffs_try_new_refuses_empty_and_over_max_byte_buffers

/// Covers: CR-04, BS33, BRANCH-LATTICE-LE-UNALIGNED-BYTES
/// Contract: LittleEndianU64Coeffs::try_new refuses non-empty in-bounds buffers whose byte length is not a multiple of 8.
/// Arrange: modulus 17 paired with 7-byte and 15-byte buffers.
/// Act: invoke LittleEndianU64Coeffs::try_new on both unaligned buffers.
/// Assert: returns Err(EndianBoundaryError::UnalignedCoefficientBytes) reporting element_bytes 8 and actual_bytes 7 and 15.
#[test]
fn little_endian_u64_coeffs_try_new_refuses_unaligned_partial_coefficient_bytes() {
    // Arrange
    let seven_params = build_little_endian_u64_coeffs_constructor_params(
        LittleEndianU64CoeffsConstructorParamsOverrides {
            modulus: Some(17),
            little_endian_bytes: Some(vec![0_u8; 7]),
        },
    );
    let fifteen_params = build_little_endian_u64_coeffs_constructor_params(
        LittleEndianU64CoeffsConstructorParamsOverrides {
            modulus: Some(17),
            little_endian_bytes: Some(vec![0_u8; 15]),
        },
    );

    // Act
    let seven_outcome = LittleEndianU64Coeffs::try_new(seven_params);
    let fifteen_outcome = LittleEndianU64Coeffs::try_new(fifteen_params);

    // Assert
    assert_eq!(
        seven_outcome,
        Err(EndianBoundaryError::UnalignedCoefficientBytes {
            element_bytes: MERKLE_U64LE_BYTES,
            actual_bytes: 7,
        })
    );
    assert_eq!(
        fifteen_outcome,
        Err(EndianBoundaryError::UnalignedCoefficientBytes {
            element_bytes: MERKLE_U64LE_BYTES,
            actual_bytes: 15,
        })
    );
} // little_endian_u64_coeffs_try_new_refuses_unaligned_partial_coefficient_bytes

/// Covers: CR-04, BS33, BRANCH-LATTICE-LE-LOWEST-INDEX-EXCEEDS-MODULUS
/// Contract: LittleEndianU64Coeffs::try_new halts at the lowest coefficient index where decoded u64le is >= modulus (including big-endian bytes misinterpreted as little-endian).
/// Arrange: modulus 8_380_417 with 3 coefficients [8_380_416, 8_380_417, 9_000_000] and a second vector putting big-endian 1_u64.to_be_bytes() at index 1.
/// Act: invoke LittleEndianU64Coeffs::try_new on both buffers.
/// Assert: both halt at lowest index 1 with Err(EndianBoundaryError::CoefficientExceedsModulus).
#[test]
fn little_endian_u64_coeffs_try_new_halts_at_lowest_index_reaching_or_exceeding_modulus() {
    // Arrange
    let modulus = 8_380_417_u64;
    let mut exact_mod_at_one = Vec::with_capacity(24);
    exact_mod_at_one.extend_from_slice(&8_380_416_u64.to_le_bytes());
    exact_mod_at_one.extend_from_slice(&modulus.to_le_bytes());
    exact_mod_at_one.extend_from_slice(&9_000_000_u64.to_le_bytes());

    let mut be_misplaced_at_one = Vec::with_capacity(24);
    be_misplaced_at_one.extend_from_slice(&5_u64.to_le_bytes());
    be_misplaced_at_one.extend_from_slice(&1_u64.to_be_bytes());
    be_misplaced_at_one.extend_from_slice(&modulus.to_le_bytes());

    // Act
    let exact_outcome =
        LittleEndianU64Coeffs::try_new(build_little_endian_u64_coeffs_constructor_params(
            LittleEndianU64CoeffsConstructorParamsOverrides {
                modulus: Some(modulus),
                little_endian_bytes: Some(exact_mod_at_one),
            },
        ));
    let be_outcome =
        LittleEndianU64Coeffs::try_new(build_little_endian_u64_coeffs_constructor_params(
            LittleEndianU64CoeffsConstructorParamsOverrides {
                modulus: Some(modulus),
                little_endian_bytes: Some(be_misplaced_at_one),
            },
        ));

    // Assert
    assert_eq!(
        exact_outcome,
        Err(EndianBoundaryError::CoefficientExceedsModulus {
            index: 1,
            modulus,
            actual_coefficient: modulus,
        })
    );
    assert_eq!(
        be_outcome,
        Err(EndianBoundaryError::CoefficientExceedsModulus {
            index: 1,
            modulus,
            actual_coefficient: 0x0100_0000_0000_0000,
        })
    );
} // little_endian_u64_coeffs_try_new_halts_at_lowest_index_reaching_or_exceeding_modulus

/// Covers: XA-01@v2, BS33, BRANCH-LATTICE-LE-VALID
/// Contract: LittleEndianU64Coeffs::try_new admits aligned u64le coefficient vectors strictly below modulus (including minimal modulus 2) and preserves exact le_bytes.
/// Arrange: modulus 2 with binary coefficients [0, 1, 1, 0] and default built LittleEndianU64Coeffs.
/// Act: construct binary_coeffs via LittleEndianU64Coeffs::try_new.
/// Assert: modulus(), coefficients(), and le_bytes() match [0, 1, 1, 0], default builder yields [0, 1] under 8_380_417, and EndianBoundaryError implements Send + Sync + std::error::Error.
#[test]
fn little_endian_u64_coeffs_try_new_admits_canonical_little_endian_coefficients_below_modulus() {
    // Arrange
    let mut raw = Vec::with_capacity(32);
    for coeff in [0_u64, 1, 1, 0] {
        raw.extend_from_slice(&coeff.to_le_bytes());
    }
    let default_built =
        build_little_endian_u64_coeffs(LittleEndianU64CoeffsConstructorParamsOverrides::default());
    fn assert_thread_safe_std_error<E: std::error::Error + Send + Sync + 'static>() {}

    // Act
    assert_thread_safe_std_error::<EndianBoundaryError>();
    let binary_coeffs =
        LittleEndianU64Coeffs::try_new(build_little_endian_u64_coeffs_constructor_params(
            LittleEndianU64CoeffsConstructorParamsOverrides {
                modulus: Some(2),
                little_endian_bytes: Some(raw.clone()),
            },
        ))
        .expect("binary u64le coefficients < 2 are valid");

    // Assert
    assert_eq!(binary_coeffs.modulus(), 2);
    assert_eq!(binary_coeffs.coefficients(), &[0, 1, 1, 0]);
    assert_eq!(binary_coeffs.le_bytes(), raw.as_slice());
    assert_eq!(default_built.modulus(), 8_380_417);
    assert_eq!(default_built.coefficients(), &[0, 1]);
} // little_endian_u64_coeffs_try_new_admits_canonical_little_endian_coefficients_below_modulus
