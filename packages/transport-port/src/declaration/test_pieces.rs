//! Unit tests for `VerifiedTransportPiece` construction, receipt validation, and verified byte reassembly.

#![allow(clippy::expect_used)]

use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParamsOverrides, MerkleCommitmentError,
    MerkleRootConstructorParamsOverrides, arb_malformed_merkle_verified_slice_product,
    build_decode_merkle_verified_slice_params, build_merkle_root,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, MIN_PIECE_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryError, PieceGeometryProductOverrides,
    PieceGeometryViewOverrides, PieceIndexConstructorParamsOverrides, build_addressable_extent,
    build_piece_geometry, build_piece_geometry_product, build_piece_geometry_view,
    build_piece_index,
};

use super::mock::build_slice_for_target_window;
use super::{
    MAX_VERIFIED_SLICES_PER_PIECE, SwarmObjectTargetOverrides, TransportDeclarationError,
    TransportObjectKind, TransportObjectTargetFormOverrides,
    ValidateVerifiedTransportPieceParamsOverrides, VerifiedTransportPiece,
    VerifiedTransportPieceConstructorParamsOverrides, VerifiedTransportPieceOverrides,
    build_swarm_object_target, build_transport_object_target_form,
    build_validate_verified_transport_piece_params, build_verified_transport_piece,
    build_verified_transport_piece_constructor_params,
};

fn deterministic_runner(seed_byte: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
    )
}

/// Covers: SW-01@v3, SW-06@v2, BRANCH-PIECE-TARGET-OR-INDEX-REFUSAL
/// Contract: VerifiedTransportPiece::try_new and validate_receipt refuse targets failing expected_target_form and refuse piece_index >= piece_count.
/// Arrange: constructor params with mismatched expected_target_form, constructor params with out-of-range piece_index 5 on a 2-piece target, and a valid piece validated against a mismatched expected_target_form.
/// Act: invoke VerifiedTransportPiece::try_new and validate_receipt.
/// Assert: mismatched target form returns Err(TargetFormMismatch) and out-of-range piece_index returns Err(PieceGeometry(PieceIndexOutOfRange)).
#[test]
fn verified_transport_piece_refuses_mismatched_target_form_and_out_of_range_piece_index() {
    // Arrange
    let target = build_swarm_object_target(Default::default());
    let wrong_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        ..Default::default()
    });
    let out_of_range_idx =
        build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(5) });
    let valid_piece = build_verified_transport_piece(Default::default());

    // Act
    let try_new_form_err =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                expected_target_form: Some(wrong_form),
                target: Some(target.clone()),
                ..Default::default()
            },
        ));
    let out_of_range_err =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                expected_target_form: Some(target.form()),
                target: Some(target.clone()),
                piece_index: Some(out_of_range_idx),
                verified_slices: Some(valid_piece.verified_slices().to_vec()),
            },
        ));
    let validate_form_err =
        valid_piece.validate_receipt(build_validate_verified_transport_piece_params(
            &target,
            ValidateVerifiedTransportPieceParamsOverrides {
                expected_target_form: Some(wrong_form),
            },
        ));

    // Assert
    assert_eq!(
        try_new_form_err,
        Err(TransportDeclarationError::TargetFormMismatch {
            expected_form: wrong_form,
            actual_form: target.form(),
        })
    );
    assert_eq!(
        out_of_range_err,
        Err(TransportDeclarationError::PieceGeometry(
            PieceGeometryError::PieceIndexOutOfRange {
                index: 5,
                piece_count: 2,
            }
        ))
    );
    assert_eq!(
        validate_form_err,
        Err(TransportDeclarationError::TargetFormMismatch {
            expected_form: wrong_form,
            actual_form: target.form(),
        })
    );
} // verified_transport_piece_refuses_mismatched_target_form_and_out_of_range_piece_index

/// Covers: SW-01@v3, SW-06@v2, BRANCH-PIECE-SLICE-COUNT-OUT-OF-BOUNDS
/// Contract: VerifiedTransportPiece::try_new rejects empty verified_slices and vectors exceeding MAX_VERIFIED_SLICES_PER_PIECE (16).
/// Arrange: constructor params with 0 verified slices and constructor params with 17 verified slices.
/// Act: invoke VerifiedTransportPiece::try_new on both slice vectors.
/// Assert: returns Err(EmptyVerifiedSliceList) and Err(VerifiedSliceCountExceedsMaximum { actual_count: 17, max_count: 16 }).
#[test]
fn verified_transport_piece_refuses_empty_and_oversized_slice_vectors() {
    // Arrange
    let base_piece = build_verified_transport_piece(Default::default());
    let seventeen_slices =
        vec![base_piece.verified_slices()[0].clone(); MAX_VERIFIED_SLICES_PER_PIECE + 1];

    // Act
    let empty_res =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                verified_slices: Some(Vec::new()),
                ..Default::default()
            },
        ));
    let over_res =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                verified_slices: Some(seventeen_slices),
                ..Default::default()
            },
        ));

    // Assert
    assert_eq!(
        empty_res,
        Err(TransportDeclarationError::EmptyVerifiedSliceList)
    );
    assert_eq!(
        over_res,
        Err(
            TransportDeclarationError::VerifiedSliceCountExceedsMaximum {
                actual_count: MAX_VERIFIED_SLICES_PER_PIECE + 1,
                max_count: MAX_VERIFIED_SLICES_PER_PIECE,
            }
        )
    );
} // verified_transport_piece_refuses_empty_and_oversized_slice_vectors

/// Covers: SW-01@v3, EC-02@v3, BRANCH-PIECE-SLICE-DECODE-OR-ROOT-REFUSAL@v2
/// Contract: VerifiedTransportPiece::try_new refuses malformed MerkleVerifiedSliceProduct frames and slices disagreeing with target on MerkleRoot or total_byte_length.
/// Arrange: a malformed MerkleVerifiedSliceProduct from protocol_products, a slice committed to a different MerkleRoot, and a slice committed to a different total_byte_length.
/// Act: invoke VerifiedTransportPiece::try_new on each slice vector.
/// Assert: malformed slice downcasts to MerkleCommitmentError and root/extent mismatches return Err(VerifiedSliceRootOrExtentDisagreement).
#[test]
fn verified_transport_piece_refuses_malformed_slices_and_root_or_extent_disagreements() {
    // Arrange
    let target = build_swarm_object_target(Default::default());
    let mut runner = deterministic_runner(0x27);
    let malformed_slice =
        arb_malformed_merkle_verified_slice_product(target.form().merkle_verified_slice_form())
            .new_tree(&mut runner)
            .expect("malformed verified_slice strategy builds value tree")
            .current();
    let expected_mal_err = malformed_slice
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(target.form().merkle_verified_slice_form()),
            },
        ))
        .expect_err("malformed verified slice fails receipt decode");
    let min_piece_bytes_usize =
        usize::try_from(MIN_PIECE_SIZE_BYTES).expect("MIN_PIECE_SIZE_BYTES fits usize");
    let other_root_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        object_root: Some(
            protocol_products::merkle_commitment::build_merkle_root_product(
                protocol_products::merkle_commitment::MerkleRootProductConstructorParamsOverrides {
                    form: Some(target.form().merkle_root_form()),
                    view: Some(
                        protocol_products::merkle_commitment::MerkleRootView::Ciphertext {
                            scheme_id: target.form().commitment_scheme_id,
                            root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                                scheme_id: Some(target.form().commitment_scheme_id),
                                bytes: Some([0xAB_u8; 64]),
                            }),
                        },
                    ),
                },
            ),
        ),
        ..Default::default()
    });
    let wrong_root_slice =
        build_slice_for_target_window(&other_root_target, 0, min_piece_bytes_usize, 0x11);
    let other_extent_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        piece_geometry: Some(build_piece_geometry_product(
            PieceGeometryProductOverrides {
                form: Some(target.form().geometry_form),
                view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                    geometry: Some(build_piece_geometry(
                        PieceGeometryConstructorParamsOverrides {
                            addressable_extent: Some(build_addressable_extent(
                                AddressableExtentConstructorParamsOverrides {
                                    counter_layout: Some(
                                        target.form().geometry_form.counter_layout(),
                                    ),
                                    total_bytes: Some(65_536),
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                })),
            },
        )),
        ..Default::default()
    });
    let wrong_extent_slice =
        build_slice_for_target_window(&other_extent_target, 0, min_piece_bytes_usize, 0x11);

    // Act
    let mal_err =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                expected_target_form: Some(target.form()),
                target: Some(target.clone()),
                verified_slices: Some(vec![malformed_slice]),
                ..Default::default()
            },
        ))
        .expect_err("malformed slice refuses piece construction");
    let root_err =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                expected_target_form: Some(target.form()),
                target: Some(target.clone()),
                verified_slices: Some(vec![wrong_root_slice]),
                ..Default::default()
            },
        ));
    let extent_err =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                expected_target_form: Some(target.form()),
                target: Some(target.clone()),
                verified_slices: Some(vec![wrong_extent_slice]),
                ..Default::default()
            },
        ));

    // Assert
    assert_eq!(
        mal_err,
        TransportDeclarationError::MerkleCommitment(expected_mal_err.clone())
    );
    assert_eq!(
        mal_err
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&expected_mal_err)
    );
    assert_eq!(
        root_err,
        Err(
            TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                expected_total_bytes: 32_768,
                actual_total_bytes: 32_768,
            }
        )
    );
    assert_eq!(
        extent_err,
        Err(
            TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                expected_total_bytes: 32_768,
                actual_total_bytes: 65_536,
            }
        )
    );
} // verified_transport_piece_refuses_malformed_slices_and_root_or_extent_disagreements

/// Covers: SW-01@v3, SW-06@v2, BRANCH-PIECE-SLICE-WINDOW-OR-SPAN-REFUSAL, BRANCH-PIECE-VALID-AND-REASSEMBLE@v2
/// Contract: VerifiedTransportPiece refuses gapped, overlapping, wrong-offset, or incomplete slice windows and validates and reassembles contiguous multi-slice piece payloads (including non-leaf-aligned slices carrying boundary-leaf witnesses) in exact slice order, excluding witness bytes.
/// Arrange: gapped and incomplete 4 KiB slices on a 16 KiB piece, four contiguous 4 KiB slices with distinct fill bytes [0x10, 0x20, 0x30, 0x40] covering piece 1, and two non-leaf-aligned slices ([16_384..16_401] + [16_401..32_768]) carrying non-empty boundary-leaf witnesses.
/// Act: invoke VerifiedTransportPiece::try_new, validate_receipt, and reassemble_verified_bytes.
/// Assert: gapped slices return Err(NonContiguousVerifiedSliceWindow), short slices return Err(IncompleteVerifiedPieceSpan), 4 contiguous slices reassemble into the exact 16_384-byte payload, and non-leaf-aligned slices carry non-empty witnesses while reassemble_verified_bytes returns strictly the 16_384 slice_bytes excluding witnesses.
#[test]
fn verified_transport_piece_enforces_contiguous_span_and_reassembles_multi_slice_payloads() {
    // Arrange
    let target = build_swarm_object_target(Default::default());
    let gapped_first = build_slice_for_target_window(&target, 0, 4_096, 0x10);
    let gapped_second = build_slice_for_target_window(&target, 8_192, 4_096, 0x20);
    let piece_one_idx = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let contiguous_four = vec![
        build_slice_for_target_window(&target, 16_384, 4_096, 0x10),
        build_slice_for_target_window(&target, 20_480, 4_096, 0x20),
        build_slice_for_target_window(&target, 24_576, 4_096, 0x30),
        build_slice_for_target_window(&target, 28_672, 4_096, 0x40),
    ];
    let non_aligned_two = vec![
        build_slice_for_target_window(&target, 16_384, 17, 0xA1),
        build_slice_for_target_window(&target, 16_401, 16_367, 0xB2),
    ];

    // Act
    let gap_res =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                expected_target_form: Some(target.form()),
                target: Some(target.clone()),
                verified_slices: Some(vec![gapped_first.clone(), gapped_second]),
                ..Default::default()
            },
        ));
    let short_res =
        VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
            VerifiedTransportPieceConstructorParamsOverrides {
                expected_target_form: Some(target.form()),
                target: Some(target.clone()),
                verified_slices: Some(vec![gapped_first]),
                ..Default::default()
            },
        ));
    let multi_piece = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(target.form()),
        target: Some(target.clone()),
        piece_index: Some(piece_one_idx),
        verified_slices: Some(contiguous_four),
    });
    let non_aligned_piece = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(target.form()),
        target: Some(target.clone()),
        piece_index: Some(piece_one_idx),
        verified_slices: Some(non_aligned_two),
    });
    let view = multi_piece
        .validate_receipt(build_validate_verified_transport_piece_params(
            &target,
            Default::default(),
        ))
        .expect("contiguous multi-slice piece validates cleanly");
    let non_aligned_view = non_aligned_piece
        .validate_receipt(build_validate_verified_transport_piece_params(
            &target,
            Default::default(),
        ))
        .expect("non-leaf-aligned piece validates cleanly");
    let reassembled = multi_piece
        .reassemble_verified_bytes()
        .expect("contiguous multi-slice piece reassembles cleanly");
    let non_aligned_reassembled = non_aligned_piece
        .reassemble_verified_bytes()
        .expect("non-leaf-aligned piece reassembles cleanly");

    // Assert
    assert_eq!(
        gap_res,
        Err(
            TransportDeclarationError::NonContiguousVerifiedSliceWindow {
                expected_slice_start: 4_096,
                actual_slice_start: 8_192,
            }
        )
    );
    assert_eq!(
        short_res,
        Err(TransportDeclarationError::IncompleteVerifiedPieceSpan {
            expected_piece_bytes: MIN_PIECE_SIZE_BYTES,
            actual_verified_bytes: 4_096,
        })
    );
    assert_eq!(view.piece_index, piece_one_idx);
    assert_eq!(view.piece_byte_offset, 16_384);
    assert_eq!(view.piece_byte_length, MIN_PIECE_SIZE_BYTES);
    assert_eq!(view.decoded_slices.len(), 4);
    assert_eq!(
        reassembled.len(),
        usize::try_from(MIN_PIECE_SIZE_BYTES).expect("MIN_PIECE_SIZE_BYTES fits usize")
    );
    assert_eq!(&reassembled[..4_096], &[0x10_u8; 4_096]);
    assert_eq!(&reassembled[4_096..8_192], &[0x20_u8; 4_096]);
    assert_eq!(&reassembled[8_192..12_288], &[0x30_u8; 4_096]);
    assert_eq!(&reassembled[12_288..16_384], &[0x40_u8; 4_096]);
    assert_eq!(
        non_aligned_view.decoded_slices[0]
            .trailing_leaf_suffix_bytes
            .len(),
        4_079
    );
    assert_eq!(
        non_aligned_view.decoded_slices[1]
            .leading_leaf_prefix_bytes
            .len(),
        17
    );
    assert_eq!(
        non_aligned_reassembled.len(),
        usize::try_from(MIN_PIECE_SIZE_BYTES).expect("MIN_PIECE_SIZE_BYTES fits usize")
    );
    assert_eq!(&non_aligned_reassembled[..17], &[0xA1_u8; 17]);
    assert_eq!(&non_aligned_reassembled[17..], &[0xB2_u8; 16_367]);
} // verified_transport_piece_enforces_contiguous_span_and_reassembles_multi_slice_payloads
