//! Unit tests for `VerifiedPieceBatchPayload` and `TransportLocatorTranslationProduct`.

#![allow(clippy::expect_used)]

use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_deployment_id, build_deployment_id_view, build_parameter_set_digest,
    build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParamsOverrides, MerkleCommitmentError,
    MerkleRootConstructorParamsOverrides, arb_malformed_merkle_verified_slice_product,
    build_decode_merkle_verified_slice_params, build_merkle_root,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, MIN_PIECE_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryProductOverrides,
    PieceGeometryViewOverrides, PieceIndexConstructorParamsOverrides, build_addressable_extent,
    build_piece_geometry, build_piece_geometry_product, build_piece_geometry_view,
    build_piece_index,
};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParamsOverrides, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorsError,
    arb_malformed_swarm_locator_product_for_form, build_decode_swarm_locator_params,
};

use super::mock::{
    build_locator_for_target, build_root_leaf_slice_for_target, build_slice_for_target_window,
};
use super::{
    MAX_TRANSPORT_PIECE_BATCH_COUNT, SwarmObjectIdentity, SwarmObjectTargetOverrides,
    TransportDeclarationError, TransportLocatorTranslationConstructorParamsOverrides,
    TransportLocatorTranslationFormOverrides, TransportLocatorTranslationProduct,
    TransportObjectKind, TransportObjectTargetFormOverrides,
    ValidateTransportLocatorTranslationParamsOverrides, VerifiedPieceBatchPayload,
    VerifiedPieceBatchPayloadView, VerifiedTransportPieceOverrides, build_swarm_object_target,
    build_transport_locator_translation_constructor_params,
    build_transport_locator_translation_form, build_transport_locator_translation_product,
    build_transport_object_target_form, build_validate_transport_locator_translation_params,
    build_validate_verified_piece_batch_params, build_verified_transport_piece,
};

/// Covers: SW-01@v2, EC-02@v2, BRANCH-BATCH-EMPTY-OBJECT-MISMATCH-OR-SLICE-REFUSAL, BRANCH-BATCH-PIECES-BOUNDS-OR-ORDER-REFUSAL, BRANCH-BATCH-PAYLOAD-VALID
/// Contract: VerifiedPieceBatchPayload::validate_for_target partitions 0-byte root-leaf objects from non-empty ascending piece batches and rejects malformed root leaves, non-zero root-leaf bytes, empty/oversized batches, and duplicate/descending piece indices.
/// Arrange: a 0-byte target and a 2-piece target paired with EmptyObjectRootLeaf, non-zero slice on 0-byte target, malformed root leaf, empty/1025-piece/descending batches, and valid root-leaf and ascending batch payloads.
/// Act: invoke VerifiedPieceBatchPayload::validate_for_target across all cases.
/// Assert: each invalid batch returns its exact TransportDeclarationError and valid empty and non-empty batches project VerifiedPieceBatchPayloadView.
#[test]
fn verified_piece_batch_payload_enforces_empty_object_root_leaf_and_non_empty_batch_partitioning() {
    // Arrange
    let non_empty_target = build_swarm_object_target(Default::default());
    let empty_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        piece_geometry: Some(build_piece_geometry_product(
            PieceGeometryProductOverrides {
                form: Some(non_empty_target.form().geometry_form),
                view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                    geometry: Some(build_piece_geometry(
                        PieceGeometryConstructorParamsOverrides {
                            addressable_extent: Some(build_addressable_extent(
                                AddressableExtentConstructorParamsOverrides {
                                    counter_layout: Some(
                                        non_empty_target.form().geometry_form.counter_layout(),
                                    ),
                                    total_bytes: Some(0),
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
    let min_piece_bytes_usize =
        usize::try_from(MIN_PIECE_SIZE_BYTES).expect("MIN_PIECE_SIZE_BYTES fits usize");
    let same_root_non_empty = build_swarm_object_target(SwarmObjectTargetOverrides {
        object_root: Some(empty_target.object_root_product().clone()),
        ..Default::default()
    });
    let non_zero_slice_same_root =
        build_slice_for_target_window(&same_root_non_empty, 0, min_piece_bytes_usize, 0x55);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x31_u8; 32]),
    );
    let malformed_root_leaf = arb_malformed_merkle_verified_slice_product(
        empty_target.form().merkle_verified_slice_form(),
    )
    .new_tree(&mut runner)
    .expect("malformed verified_slice strategy builds value tree")
    .current();
    let expected_mal_leaf_err = malformed_root_leaf
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(empty_target.form().merkle_verified_slice_form()),
            },
        ))
        .expect_err("malformed root leaf slice fails receipt decode");
    let other_empty_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        object_root: Some(
            protocol_products::merkle_commitment::build_merkle_root_product(
                protocol_products::merkle_commitment::MerkleRootProductConstructorParamsOverrides {
                    form: Some(empty_target.form().merkle_root_form()),
                    view: Some(
                        protocol_products::merkle_commitment::MerkleRootView::Ciphertext {
                            scheme_id: empty_target.form().commitment_scheme_id,
                            root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                                scheme_id: Some(empty_target.form().commitment_scheme_id),
                                bytes: Some([0xEE_u8; 64]),
                            }),
                        },
                    ),
                },
            ),
        ),
        piece_geometry: Some(empty_target.piece_geometry_product().clone()),
        ..Default::default()
    });

    let piece0 = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(non_empty_target.form()),
        target: Some(non_empty_target.clone()),
        piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
            index: Some(0),
        })),
        verified_slices: None,
    });
    let piece1 = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(non_empty_target.form()),
        target: Some(non_empty_target.clone()),
        piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
            index: Some(1),
        })),
        verified_slices: None,
    });
    let over_batch = vec![piece0.clone(); MAX_TRANSPORT_PIECE_BATCH_COUNT + 1];

    // Act
    let root_leaf_on_non_empty = (VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
        root_leaf_slice: build_root_leaf_slice_for_target(&empty_target),
    })
    .validate_for_target(build_validate_verified_piece_batch_params(
        &non_empty_target,
        Default::default(),
    ));
    let pieces_on_empty = (VerifiedPieceBatchPayload::Pieces {
        pieces: vec![piece0.clone()],
    })
    .validate_for_target(build_validate_verified_piece_batch_params(
        &empty_target,
        Default::default(),
    ));
    let mal_root_leaf_err = (VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
        root_leaf_slice: malformed_root_leaf,
    })
    .validate_for_target(build_validate_verified_piece_batch_params(
        &empty_target,
        Default::default(),
    ))
    .expect_err("malformed root leaf slice refuses batch validation");
    let wrong_root_leaf_res = (VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
        root_leaf_slice: build_root_leaf_slice_for_target(&other_empty_target),
    })
    .validate_for_target(build_validate_verified_piece_batch_params(
        &empty_target,
        Default::default(),
    ));
    let non_zero_leaf_res = (VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
        root_leaf_slice: non_zero_slice_same_root,
    })
    .validate_for_target(build_validate_verified_piece_batch_params(
        &empty_target,
        Default::default(),
    ));
    let empty_batch_res =
        (VerifiedPieceBatchPayload::Pieces { pieces: Vec::new() }).validate_for_target(
            build_validate_verified_piece_batch_params(&non_empty_target, Default::default()),
        );
    let over_batch_res =
        (VerifiedPieceBatchPayload::Pieces { pieces: over_batch }).validate_for_target(
            build_validate_verified_piece_batch_params(&non_empty_target, Default::default()),
        );
    let non_asc_res = (VerifiedPieceBatchPayload::Pieces {
        pieces: vec![piece1.clone(), piece0.clone()],
    })
    .validate_for_target(build_validate_verified_piece_batch_params(
        &non_empty_target,
        Default::default(),
    ));
    let valid_empty_view = (VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
        root_leaf_slice: build_root_leaf_slice_for_target(&empty_target),
    })
    .validate_for_target(build_validate_verified_piece_batch_params(
        &empty_target,
        Default::default(),
    ))
    .expect("valid empty-object root leaf batch validates cleanly");
    let valid_pieces_view = (VerifiedPieceBatchPayload::Pieces {
        pieces: vec![piece0, piece1],
    })
    .validate_for_target(build_validate_verified_piece_batch_params(
        &non_empty_target,
        Default::default(),
    ))
    .expect("valid ascending piece batch validates cleanly");

    // Assert
    assert_eq!(
        root_leaf_on_non_empty,
        Err(TransportDeclarationError::NonEmptyObjectRequiresPieceBatch)
    );
    assert_eq!(
        pieces_on_empty,
        Err(
            TransportDeclarationError::EmptyObjectRequiresRootLeafPayload {
                actual_piece_count: 1,
            }
        )
    );
    assert_eq!(
        mal_root_leaf_err,
        TransportDeclarationError::MerkleCommitment(expected_mal_leaf_err.clone())
    );
    assert_eq!(
        mal_root_leaf_err
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&expected_mal_leaf_err)
    );
    assert_eq!(
        wrong_root_leaf_res,
        Err(
            TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                expected_total_bytes: 0,
                actual_total_bytes: 0,
            }
        )
    );
    assert_eq!(
        non_zero_leaf_res,
        Err(
            TransportDeclarationError::NonZeroPayloadOnEmptyObjectRootLeaf {
                actual_bytes: min_piece_bytes_usize,
            }
        )
    );
    assert_eq!(
        empty_batch_res,
        Err(TransportDeclarationError::EmptyPieceBatch)
    );
    assert_eq!(
        over_batch_res,
        Err(TransportDeclarationError::PieceBatchCountExceedsMaximum {
            actual_count: MAX_TRANSPORT_PIECE_BATCH_COUNT + 1,
            max_count: MAX_TRANSPORT_PIECE_BATCH_COUNT,
        })
    );
    assert_eq!(
        non_asc_res,
        Err(TransportDeclarationError::NonAscendingPieceBatchOrder {
            previous_piece_index: 1,
            offending_piece_index: 0,
        })
    );
    assert!(matches!(
        valid_empty_view,
        VerifiedPieceBatchPayloadView::EmptyObjectRootLeaf { .. }
    ));
    assert!(matches!(
        valid_pieces_view,
        VerifiedPieceBatchPayloadView::Pieces { ref pieces } if pieces.len() == 2
    ));
} // verified_piece_batch_payload_enforces_empty_object_root_leaf_and_non_empty_batch_partitioning

/// Covers: SW-01@v2, EC-02@v2, BRANCH-TRANSLATION-FORM-OR-DEPENDENCY-REFUSAL, BRANCH-TRANSLATION-TARGET-BINDING-DISAGREEMENT, BRANCH-TRANSLATION-PRODUCT-VALID
/// Contract: TransportLocatorTranslationProduct enforces translation form parity, propagates target and SwarmLocatorProduct decode refusals, and enforces exact (scope, deployment_id, parameter_set_digest, MerkleRoot) binding across ciphertext and header-sidecar targets.
/// Arrange: valid translation product, mismatched accepted_form, malformed locator product, and a sidecar target paired with another parameter set's sidecar locator.
/// Act: invoke TransportLocatorTranslationProduct::try_new and validate_receipt.
/// Assert: mismatched form returns Err(LocatorTranslationFormMismatch), malformed locator downcasts to SwarmLocatorsError, cross-parameter-set sidecar locator returns Err(LocatorTargetBindingDisagreement), and valid translation returns Ok(TransportLocatorTranslationView).
#[test]
fn transport_locator_translation_product_enforces_form_decode_and_target_identity_binding() {
    // Arrange
    let valid_prod = build_transport_locator_translation_product(Default::default());
    let wrong_form =
        build_transport_locator_translation_form(TransportLocatorTranslationFormOverrides {
            locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
            ..Default::default()
        });
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x39_u8; 32]),
    );
    let mal_loc =
        arb_malformed_swarm_locator_product_for_form(valid_prod.form().swarm_locator_form())
            .new_tree(&mut runner)
            .expect("malformed swarm_locator strategy builds value tree")
            .current();
    let expected_mal_loc_err = mal_loc
        .decode_receipt(build_decode_swarm_locator_params(
            DecodeSwarmLocatorParamsOverrides {
                accepted_form: Some(valid_prod.form().swarm_locator_form()),
            },
        ))
        .expect_err("malformed swarm locator fails receipt decode");

    let sidecar_target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides {
            object_kind: Some(TransportObjectKind::HeaderSidecar),
            ..Default::default()
        });
    let sidecar_a = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(sidecar_target_form),
        ..Default::default()
    });
    let sidecar_b = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(sidecar_target_form),
        identity: Some(SwarmObjectIdentity::HeaderSidecar {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides {
                view: Some(build_deployment_id_view(
                    DeploymentIdViewOverrides::default(),
                )),
                ..Default::default()
            }),
            parameter_set_digest: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides {
                    view: Some(build_parameter_set_digest_view(
                        ParameterSetDigestViewOverrides {
                            bytes: Some([0xCC_u8; 64]),
                        },
                    )),
                    ..Default::default()
                },
            ),
        }),
        object_root: Some(sidecar_a.object_root_product().clone()),
        piece_geometry: Some(sidecar_a.piece_geometry_product().clone()),
    });
    let wrong_param_set_locator = build_locator_for_target(
        &sidecar_b,
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        0x22,
    );
    let sidecar_translation_form =
        build_transport_locator_translation_form(TransportLocatorTranslationFormOverrides {
            target_form: Some(sidecar_target_form),
            locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
            swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        });

    // Act
    let form_mismatch =
        valid_prod.validate_receipt(build_validate_transport_locator_translation_params(
            ValidateTransportLocatorTranslationParamsOverrides {
                accepted_form: Some(wrong_form),
            },
        ));
    let mal_loc_err = TransportLocatorTranslationProduct::try_new(
        build_transport_locator_translation_constructor_params(
            TransportLocatorTranslationConstructorParamsOverrides {
                locator: Some(mal_loc),
                ..Default::default()
            },
        ),
    )
    .expect_err("malformed swarm locator refuses translation product construction");
    let cross_param_res = TransportLocatorTranslationProduct::try_new(
        build_transport_locator_translation_constructor_params(
            TransportLocatorTranslationConstructorParamsOverrides {
                form: Some(sidecar_translation_form),
                target: Some(sidecar_a),
                locator: Some(wrong_param_set_locator),
            },
        ),
    );
    let valid_view = valid_prod
        .validate_receipt(build_validate_transport_locator_translation_params(
            ValidateTransportLocatorTranslationParamsOverrides {
                accepted_form: Some(valid_prod.form()),
            },
        ))
        .expect("valid translation product receipt validates cleanly");

    // Assert
    assert_eq!(
        form_mismatch,
        Err(TransportDeclarationError::LocatorTranslationFormMismatch {
            expected_form: wrong_form,
            actual_form: valid_prod.form(),
        })
    );
    assert_eq!(
        mal_loc_err,
        TransportDeclarationError::SwarmLocators(expected_mal_loc_err.clone())
    );
    assert_eq!(
        mal_loc_err
            .source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&expected_mal_loc_err)
    );
    assert_eq!(
        cross_param_res,
        Err(TransportDeclarationError::LocatorTargetBindingDisagreement)
    );
    assert_eq!(valid_view.form, valid_prod.form());
    assert_eq!(
        valid_view.target.object_root,
        valid_prod.target().decoded_root()
    );
} // transport_locator_translation_product_enforces_form_decode_and_target_identity_binding
