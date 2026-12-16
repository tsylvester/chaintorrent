//! Unit tests for `CipherSliceProduct` and `CipherSliceView` alignment, group containment, `2^68`/`2^36` counter bounds, and window validation (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdentityError,
    arb_malformed_deployment_id,
};
use protocol_products::piece_geometry::{
    AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, CounterLayout, GroupIndexConstructorParamsOverrides,
    MAX_GROUP_INDEX, PieceGeometryError, build_group_index,
};

use super::interface::{
    AES_CTR_96_32_MAX_COUNTER_VALUE, CIPHER_BLOCK_BYTES, CIPHER_SLICE_V1_PREFIX_BYTES,
    CipherDeclarationError, CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
    CipherSliceProductConstructorParams, CipherSliceReceiptParams, MAX_CIPHER_SLICE_BYTES,
    MAX_CIPHER_SLICE_ENCODED_BYTES, MAX_PIECE_GROUP_SIZE_BYTES,
};
use super::mock::{
    CipherCounterWindowOverrides, CipherSliceViewOverrides,
    RelatedCipherWindowAndSliceSampleOverrides, build_cipher_counter_window,
    build_cipher_slice_view, build_related_cipher_window_and_slice_sample,
};

/// Covers: CR-01, BRANCH-CIPHER-SLICE-ENCODE-FORM-OR-IDENTITY-REFUSAL, BRANCH-CIPHER-SLICE-ENCODE-BOUNDS-ALIGNMENT-OR-OVERFLOW-REFUSAL, BRANCH-CIPHER-SLICE-ENCODE-VALID
/// Contract: `CipherSliceProduct::try_new` refuses form mismatches, malformed `DeploymentId`, empty or `> 4 MiB` payloads, unaligned offsets or non-terminal partial blocks, group-counter mismatches, group overruns, counter overflows, and `2^68`/`2^36` extent overflows, and encodes valid slices into `93 + N`-byte `V1` frames.
/// Arrange: valid `CipherSliceView` plus targeted invalid views exercising every pre-encode guard.
/// Act: invoke `CipherSliceProduct::try_new` on each invalid view and on a valid `32`-byte aligned view.
/// Assert: each invalid view returns its exact `CipherDeclarationError`, and the valid view encodes to `125` bytes (`93 + 32`).
#[test]
fn cipher_slice_product_try_new_enforces_identity_alignment_group_and_counter_bounds() {
    // Arrange
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner;

    let form_pt_64 = CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour;
    let form_pt_96 = CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo;
    let valid_view = build_cipher_slice_view(CipherSliceViewOverrides::default());

    let mut runner = TestRunner::deterministic();
    let bad_dep: DeploymentId =
        arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .expect("malformed deployment_id tree")
            .current();
    let dep_err = bad_dep
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .expect_err("malformed deployment_id fails decode_receipt");

    // Act
    let form_mismatch = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        view: valid_view.clone(),
    });
    let dep_mismatch = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            deployment_id: Some(bad_dep),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let empty_payload = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            slice_bytes: Some(Vec::new()),
            is_final_deployment_slice: Some(true),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let over_max_len = usize::try_from(MAX_CIPHER_SLICE_BYTES + 1).expect("u32 fits in usize");
    let over_max_payload = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            slice_bytes: Some(vec![0x11_u8; over_max_len]),
            is_final_deployment_slice: Some(true),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let unaligned_offset = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            group_byte_offset: Some(4),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let unaligned_non_terminal = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            slice_bytes: Some(vec![0x22_u8; 19]),
            is_final_deployment_slice: Some(false),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let group_counter_mismatch = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(1),
            })),
            group_byte_offset: Some(0),
            starting_block_index: Some(500),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let exceeds_group = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            group_byte_offset: Some(MAX_PIECE_GROUP_SIZE_BYTES),
            starting_block_index: Some(u64::from(MAX_PIECE_GROUP_SIZE_BYTES / 16)),
            slice_bytes: Some(vec![0x33_u8; 16]),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let counter_overflow = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(MAX_GROUP_INDEX / 3),
            })),
            group_byte_offset: Some(16_368),
            starting_block_index: Some(u64::MAX),
            is_final_deployment_slice: Some(true),
            slice_bytes: Some(vec![0x44_u8; 17]),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let extent_overflow_96 = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_96,
        view: build_cipher_slice_view(CipherSliceViewOverrides {
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(4_194_304),
            })),
            group_byte_offset: Some(0),
            starting_block_index: Some(u64::from(AES_CTR_96_32_MAX_COUNTER_VALUE) + 1),
            is_final_deployment_slice: Some(true),
            slice_bytes: Some(vec![0x55_u8; 16]),
            ..CipherSliceViewOverrides::default()
        }),
    });
    let encoded_valid = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: form_pt_64,
        view: valid_view,
    })
    .expect("valid 32-byte slice encodes cleanly");

    // Assert
    assert_eq!(
        form_mismatch,
        Err(CipherDeclarationError::SliceFormMismatch {
            expected_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            actual_form: form_pt_64,
        })
    );
    assert_eq!(
        dep_mismatch,
        Err(CipherDeclarationError::DeploymentIdentity(dep_err))
    );
    assert_eq!(
        empty_payload,
        Err(CipherDeclarationError::EmptySlicePayload)
    );
    assert_eq!(
        over_max_payload,
        Err(CipherDeclarationError::SliceLengthExceedsMaximum {
            max_bytes: MAX_CIPHER_SLICE_BYTES,
            actual_bytes: over_max_len,
        })
    );
    assert_eq!(
        unaligned_offset,
        Err(CipherDeclarationError::GroupOffsetNotBlockAligned {
            block_bytes: CIPHER_BLOCK_BYTES,
            group_byte_offset: 4,
        })
    );
    assert_eq!(
        unaligned_non_terminal,
        Err(CipherDeclarationError::NonTerminalSliceNotBlockAligned {
            block_bytes: CIPHER_BLOCK_BYTES,
            slice_byte_length: 19,
        })
    );
    assert_eq!(
        group_counter_mismatch,
        Err(CipherDeclarationError::GroupCounterOffsetMismatch {
            group_index: 1,
            group_byte_offset: 0,
            starting_block_index: 500,
        })
    );
    assert_eq!(
        exceeds_group,
        Err(CipherDeclarationError::SliceExceedsGroupBounds {
            group_index: 0,
            group_byte_length: MAX_PIECE_GROUP_SIZE_BYTES,
            group_byte_offset: MAX_PIECE_GROUP_SIZE_BYTES,
            slice_byte_length: 16,
        })
    );
    assert_eq!(
        counter_overflow,
        Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            starting_block_index: u64::MAX,
            block_count: 2,
        })
    );
    assert_eq!(
        extent_overflow_96,
        Err(CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            max_addressable_bytes: AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
            actual_end_byte: AES_CTR_96_32_MAX_ADDRESSABLE_BYTES + 16,
        })
    );
    assert_eq!(encoded_valid.form_descriptor(), form_pt_64);
    assert_eq!(
        encoded_valid.encoding.len(),
        CIPHER_SLICE_V1_PREFIX_BYTES + 32
    );
} // cipher_slice_product_try_new_enforces_identity_alignment_group_and_counter_bounds

/// Covers: CR-01, BRANCH-CIPHER-SLICE-DECODE-PRE-PARSE-OR-VERSION-REFUSAL, BRANCH-CIPHER-SLICE-DECODE-HEADER-ALIGNMENT-OR-OVERFLOW-REFUSAL, BRANCH-CIPHER-SLICE-DECODE-VALID, BRANCH-CIPHER-SLICE-VIEW-PROJECTIONS-AND-WINDOW-CHECK
/// Contract: `CipherSliceProduct::decode_receipt` refuses form mismatch, empty/over-ceiling/unsupported-version/truncated frames, wire header disagreements, non-canonical boolean flags, bad identities, alignment/group/counter violations, and decodes valid frames whose `CipherSliceView` projections and `validate_against_window` enforce exact window agreement.
/// Arrange: valid related `(CipherCounterWindow, CipherSliceProduct)` sample alongside targeted wire corruptions and mismatched windows.
/// Act: invoke `decode_receipt` across pre-parse, header, identity, alignment, and valid cases, and query `form_descriptor`, `block_count`, `ending_block_index`, `trailing_partial_block_bytes`, and `validate_against_window`.
/// Assert: every corrupt frame returns its exact `CipherDeclarationError`, valid decode matches the expected `CipherSliceView`, and `validate_against_window` returns `Ok(window)` on match and `CounterLayoutMismatch`, `SliceWindowMismatch`, or `CounterBlockOverflow` on disagreement.
#[test]
fn cipher_slice_decode_receipt_and_view_window_validation_enforce_all_wire_and_counter_rules() {
    // Arrange
    let sample = build_related_cipher_window_and_slice_sample(
        RelatedCipherWindowAndSliceSampleOverrides::default(),
    );
    let form_pt_64 = CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour;
    let receipt_pt_64 = CipherSliceReceiptParams {
        accepted_form: form_pt_64,
    };
    let base = sample.slice_product.clone();

    let empty = CipherSliceProduct {
        form_descriptor: form_pt_64,
        encoding: Vec::new(),
    };
    let over_max = CipherSliceProduct {
        form_descriptor: form_pt_64,
        encoding: vec![1_u8; MAX_CIPHER_SLICE_ENCODED_BYTES + 1],
    };
    let bad_ver = CipherSliceProduct {
        form_descriptor: form_pt_64,
        encoding: vec![9_u8; CIPHER_SLICE_V1_PREFIX_BYTES + 16],
    };
    let truncated = CipherSliceProduct {
        form_descriptor: form_pt_64,
        encoding: vec![1_u8],
    };
    let mut bad_wire_form = base.clone();
    bad_wire_form.encoding[1] =
        CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour.wire_code();
    let mut bad_wire_kind = base.clone();
    bad_wire_kind.encoding[2] = CipherSlicePayloadKind::Ciphertext.wire_code();
    let mut bad_wire_layout = base.clone();
    bad_wire_layout.encoding[3] = CounterLayout::NinetySixIvThirtyTwo.wire_code();
    let mut bad_bool = base.clone();
    bad_bool.encoding[88] = 2_u8;
    let mut bad_declared_len = base.clone();
    bad_declared_len.encoding[89..93].copy_from_slice(&16_u32.to_be_bytes());
    let mut zero_dep = base.clone();
    zero_dep.encoding[4..68].fill(0_u8);
    let mut bad_group = base.clone();
    bad_group.encoding[68..76].copy_from_slice(&(MAX_GROUP_INDEX + 1).to_be_bytes());
    let mut unaligned_off = base.clone();
    unaligned_off.encoding[76..80].copy_from_slice(&3_u32.to_be_bytes());

    let window_96 = build_cipher_counter_window(CipherCounterWindowOverrides {
        initialization_vector: Some(
            protocol_products::compatibility_suite::build_payload_cipher_iv(
                protocol_products::compatibility_suite::PayloadCipherIvOverrides {
                    counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                    bytes: Some(vec![0x77_u8; 12]),
                },
            ),
        ),
        ..CipherCounterWindowOverrides::default()
    });
    let shifted_window = build_cipher_counter_window(CipherCounterWindowOverrides {
        group_byte_offset: Some(16),
        ..CipherCounterWindowOverrides::default()
    });

    // Act
    let wrong_accepted_res = base.decode_receipt(CipherSliceReceiptParams {
        accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
    });
    let empty_res = empty.decode_receipt(receipt_pt_64);
    let over_max_res = over_max.decode_receipt(receipt_pt_64);
    let bad_ver_res = bad_ver.decode_receipt(receipt_pt_64);
    let truncated_res = truncated.decode_receipt(receipt_pt_64);
    let bad_wire_form_res = bad_wire_form.decode_receipt(receipt_pt_64);
    let bad_wire_kind_res = bad_wire_kind.decode_receipt(receipt_pt_64);
    let bad_wire_layout_res = bad_wire_layout.decode_receipt(receipt_pt_64);
    let bad_bool_res = bad_bool.decode_receipt(receipt_pt_64);
    let bad_declared_len_res = bad_declared_len.decode_receipt(receipt_pt_64);
    let zero_dep_res = zero_dep.decode_receipt(receipt_pt_64);
    let bad_group_res = bad_group.decode_receipt(receipt_pt_64);
    let unaligned_off_res = unaligned_off.decode_receipt(receipt_pt_64);
    let decoded = base
        .decode_receipt(receipt_pt_64)
        .expect("valid slice decodes cleanly");
    let decoded_form = decoded.form_descriptor();
    let decoded_blocks = decoded.block_count();
    let decoded_ending = decoded.ending_block_index();
    let decoded_partial = decoded.trailing_partial_block_bytes();
    let valid_window_res = decoded.validate_against_window(&sample.window);
    let window_96_res = decoded.validate_against_window(&window_96);
    let shifted_window_res = decoded.validate_against_window(&shifted_window);
    let mut overflowing_view = decoded.clone();
    overflowing_view.starting_block_index = u64::MAX;
    let overflowing_end_res = overflowing_view.ending_block_index();
    let bad_group_err = PieceGeometryError::GroupIndexExceedsAddressableCeiling {
        max_index: MAX_GROUP_INDEX,
        actual_index: MAX_GROUP_INDEX + 1,
    };

    // Assert
    assert_eq!(
        wrong_accepted_res,
        Err(CipherDeclarationError::SliceFormMismatch {
            expected_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            actual_form: form_pt_64,
        })
    );
    assert_eq!(empty_res, Err(CipherDeclarationError::EmptyProductEncoding));
    assert_eq!(
        over_max_res,
        Err(CipherDeclarationError::ProductEncodingExceedsMaximum {
            max_bytes: MAX_CIPHER_SLICE_ENCODED_BYTES,
            actual_bytes: MAX_CIPHER_SLICE_ENCODED_BYTES + 1,
        })
    );
    assert_eq!(
        bad_ver_res,
        Err(CipherDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 })
    );
    assert_eq!(
        truncated_res,
        Err(CipherDeclarationError::TruncatedProductEncoding {
            min_bytes: CIPHER_SLICE_V1_PREFIX_BYTES,
            actual_bytes: 1,
        })
    );
    assert_eq!(
        bad_wire_form_res,
        Err(CipherDeclarationError::SliceFormMismatch {
            expected_form: form_pt_64,
            actual_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })
    );
    assert_eq!(
        bad_wire_kind_res,
        Err(CipherDeclarationError::SlicePayloadKindMismatch {
            expected_kind: CipherSlicePayloadKind::Plaintext,
            actual_kind: CipherSlicePayloadKind::Ciphertext,
        })
    );
    assert_eq!(
        bad_wire_layout_res,
        Err(CipherDeclarationError::CounterLayoutMismatch {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            actual_layout: CounterLayout::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(
        bad_bool_res,
        Err(CipherDeclarationError::NonCanonicalBooleanFlag { wire_byte: 2_u8 })
    );
    assert_eq!(
        bad_declared_len_res,
        Err(CipherDeclarationError::InvalidProductEncodingLength {
            expected_bytes: CIPHER_SLICE_V1_PREFIX_BYTES + 16,
            actual_bytes: CIPHER_SLICE_V1_PREFIX_BYTES + 32,
        })
    );
    assert_eq!(
        zero_dep_res,
        Err(CipherDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::ZeroDeploymentId
        ))
    );
    assert_eq!(
        bad_group_res,
        Err(CipherDeclarationError::PieceGeometry(bad_group_err))
    );
    assert_eq!(
        unaligned_off_res,
        Err(CipherDeclarationError::GroupOffsetNotBlockAligned {
            block_bytes: CIPHER_BLOCK_BYTES,
            group_byte_offset: 3,
        })
    );

    assert_eq!(decoded_form, form_pt_64);
    assert_eq!(decoded_blocks, Ok(2));
    assert_eq!(decoded_ending, Ok(1));
    assert_eq!(decoded_partial, None);
    assert_eq!(valid_window_res, Ok(sample.window));
    assert_eq!(
        window_96_res,
        Err(CipherDeclarationError::CounterLayoutMismatch {
            expected_layout: CounterLayout::NinetySixIvThirtyTwo,
            actual_layout: CounterLayout::SixtyFourIvSixtyFour,
        })
    );
    assert_eq!(
        shifted_window_res,
        Err(CipherDeclarationError::SliceWindowMismatch {
            expected_starting_block_index: shifted_window.starting_block_index(),
            actual_starting_block_index: decoded.starting_block_index,
            expected_byte_length: shifted_window.slice_byte_length(),
            actual_byte_length: 32,
            expected_is_final: shifted_window.is_final_deployment_slice(),
            actual_is_final: decoded.is_final_deployment_slice,
        })
    );
    assert_eq!(
        overflowing_end_res,
        Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            starting_block_index: u64::MAX,
            block_count: 2,
        })
    );
} // cipher_slice_decode_receipt_and_view_window_validation_enforce_all_wire_and_counter_rules
