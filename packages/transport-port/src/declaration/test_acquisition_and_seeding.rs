//! Unit tests for `PieceAcquisitionTransferEnvelope` selection/peer checks and `ObjectSeedingTransferEnvelope`.

#![allow(clippy::expect_used)]

use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, PieceGeometryConstructorParamsOverrides,
    PieceGeometryError, PieceGeometryProductOverrides, PieceGeometryViewOverrides,
    PieceIndexConstructorParamsOverrides, build_addressable_extent, build_piece_geometry,
    build_piece_geometry_product, build_piece_geometry_view, build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerViewOverrides, DecodeCandidatePeerParamsOverrides, DiscoverySourceId,
    SwarmCodecKind, SwarmLocatorKind, SwarmLocatorsError,
    arb_malformed_candidate_peer_product_for_form, build_candidate_peer_product,
    build_candidate_peer_view, build_decode_candidate_peer_params,
};

use super::mock::{build_candidate_peer_for_target, build_outboard_for_target};
use super::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_PIECE_BATCH_COUNT,
    ObjectSeedingEnvelopeConstructorParamsOverrides, ObjectSeedingTransferEnvelope,
    ObjectSeedingTransferEnvelopeOverrides, PieceAcquisitionEnvelopeConstructorParamsOverrides,
    PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope, SwarmObjectTargetOverrides,
    TransportDeclarationError, TransportTransferEnvelopeForm,
    ValidateObjectSeedingEnvelopeParamsOverrides, ValidatePieceAcquisitionEnvelopeParamsOverrides,
    VerifiedPieceBatchPayload, VerifiedTransportPieceOverrides,
    build_object_seeding_envelope_constructor_params, build_object_seeding_transfer_envelope,
    build_piece_acquisition_envelope_constructor_params, build_piece_acquisition_transfer_envelope,
    build_swarm_object_target, build_validate_object_seeding_envelope_params,
    build_validate_piece_acquisition_envelope_params, build_verified_transport_piece,
};

fn seeded_runner(seed_byte: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
    )
}

/// Covers: SW-01@v2, SW-06@v2, EC-02@v2, BRANCH-ACQUIRE-ENVELOPE-SELECTION-REFUSAL, BRANCH-ACQUIRE-ENVELOPE-PEER-SET-REFUSAL, BRANCH-ACQUIRE-ENVELOPE-VALID
/// Contract: PieceAcquisitionTransferEnvelope enforces empty/non-empty selection partitioning, ascending in-range missing-piece bounds, and bounded root-matched deduplicated candidate peers, and projects PieceAcquisitionEnvelopeView.
/// Arrange: invalid selections (EmptyObjectRootLeaf on non-empty, MissingPieces on 0-byte, empty/1025-element/out-of-range/non-ascending indices), invalid peer sets (257 peers, malformed peer, wrong-root peer, duplicate deduplication key across Dht and Pex), and a valid multi-homed acquisition envelope.
/// Act: invoke PieceAcquisitionTransferEnvelope::try_new and validate_receipt across all cases.
/// Assert: each invalid selection or peer set returns its exact TransportDeclarationError and valid multi-homed acquisition returns Ok(PieceAcquisitionEnvelopeView).
#[test]
fn piece_acquisition_envelope_enforces_resumable_selection_candidate_peer_deduplication_and_valid_projection()
 {
    // Arrange
    let base = build_piece_acquisition_transfer_envelope(Default::default());
    let empty_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        piece_geometry: Some(build_piece_geometry_product(
            PieceGeometryProductOverrides {
                form: Some(base.target().form().geometry_form),
                view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                    geometry: Some(build_piece_geometry(
                        PieceGeometryConstructorParamsOverrides {
                            addressable_extent: Some(build_addressable_extent(
                                AddressableExtentConstructorParamsOverrides {
                                    counter_layout: Some(
                                        base.target().form().geometry_form.counter_layout(),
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
    let idx0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let idx1 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let idx9 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(9) });
    let max_batch_u64 =
        u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT).expect("piece batch ceiling fits u64");
    let over_max_indices: Vec<_> = (0_u64..=max_batch_u64)
        .map(|i| build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(i) }))
        .collect();
    let over_max_peer_port =
        u16::try_from(MAX_TRANSPORT_CANDIDATE_PEERS + 1).expect("candidate peer ceiling fits u16");
    let over_max_peers: Vec<_> = (1_u16..=over_max_peer_port)
        .map(|port| {
            build_candidate_peer_for_target(
                base.target(),
                CandidatePeerPolicy::GlobalUnicastAdmitted,
                SwarmCodecKind::FieldFrame,
                port,
                DiscoverySourceId::Dht,
            )
        })
        .collect();
    let peer_form = base
        .form()
        .candidate_peer_form()
        .expect("acquisition envelope form projects candidate peer form");
    let mut runner = seeded_runner(0x63);
    let malformed_peer = arb_malformed_candidate_peer_product_for_form(peer_form)
        .new_tree(&mut runner)
        .expect("malformed candidate_peer strategy builds value tree")
        .current();
    let expected_mal_peer_err = malformed_peer
        .decode_receipt(build_decode_candidate_peer_params(
            DecodeCandidatePeerParamsOverrides {
                accepted_form: Some(peer_form),
            },
        ))
        .expect_err("malformed candidate peer fails receipt decode");
    let wrong_root_peer =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(peer_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Tracker),
                object_root: Some(protocol_products::merkle_commitment::build_merkle_root(
                    protocol_products::merkle_commitment::MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(base.target().form().commitment_scheme_id),
                        bytes: Some([0x7E_u8; 64]),
                    },
                )),
                endpoint: None,
            })),
        });
    let dht_peer = build_candidate_peer_for_target(
        base.target(),
        CandidatePeerPolicy::GlobalUnicastAdmitted,
        SwarmCodecKind::FieldFrame,
        6_881,
        DiscoverySourceId::Dht,
    );
    let pex_duplicate_endpoint_peer = build_candidate_peer_for_target(
        base.target(),
        CandidatePeerPolicy::GlobalUnicastAdmitted,
        SwarmCodecKind::FieldFrame,
        6_881,
        DiscoverySourceId::Pex,
    );

    // Act
    let root_leaf_on_non_empty = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                selection: Some(PieceAcquisitionSelection::EmptyObjectRootLeaf),
                ..Default::default()
            },
        ),
    );
    let missing_on_empty = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                target: Some(empty_target),
                selection: Some(PieceAcquisitionSelection::MissingPieces {
                    piece_indices: vec![idx0],
                }),
                ..Default::default()
            },
        ),
    );
    let empty_selection = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                selection: Some(PieceAcquisitionSelection::MissingPieces {
                    piece_indices: Vec::new(),
                }),
                ..Default::default()
            },
        ),
    );
    let over_selection = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                selection: Some(PieceAcquisitionSelection::MissingPieces {
                    piece_indices: over_max_indices,
                }),
                ..Default::default()
            },
        ),
    );
    let oob_selection = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                selection: Some(PieceAcquisitionSelection::MissingPieces {
                    piece_indices: vec![idx9],
                }),
                ..Default::default()
            },
        ),
    );
    let non_asc_selection = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                selection: Some(PieceAcquisitionSelection::MissingPieces {
                    piece_indices: vec![idx1, idx0],
                }),
                ..Default::default()
            },
        ),
    );
    let over_peers_res = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                candidate_peers: Some(over_max_peers),
                ..Default::default()
            },
        ),
    );
    let mal_peer_err = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                candidate_peers: Some(vec![malformed_peer]),
                ..Default::default()
            },
        ),
    )
    .expect_err("malformed candidate peer refuses acquisition envelope construction");
    let root_peer_res = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                candidate_peers: Some(vec![wrong_root_peer]),
                ..Default::default()
            },
        ),
    );
    let dup_peer_res = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                candidate_peers: Some(vec![dht_peer, pex_duplicate_endpoint_peer]),
                ..Default::default()
            },
        ),
    );
    let valid_view = base
        .validate_receipt(build_validate_piece_acquisition_envelope_params(
            ValidatePieceAcquisitionEnvelopeParamsOverrides {
                accepted_form: Some(base.form()),
            },
        ))
        .expect("valid acquisition envelope validates cleanly");

    // Assert
    assert_eq!(
        root_leaf_on_non_empty,
        Err(TransportDeclarationError::NonEmptyObjectRequiresPieceBatch)
    );
    assert_eq!(
        missing_on_empty,
        Err(
            TransportDeclarationError::EmptyObjectRequiresRootLeafPayload {
                actual_piece_count: 1,
            }
        )
    );
    assert_eq!(
        empty_selection,
        Err(TransportDeclarationError::EmptyMissingPieceSelection)
    );
    assert_eq!(
        over_selection,
        Err(
            TransportDeclarationError::MissingPieceSelectionExceedsMaximum {
                actual_count: MAX_TRANSPORT_PIECE_BATCH_COUNT + 1,
                max_count: MAX_TRANSPORT_PIECE_BATCH_COUNT,
            }
        )
    );
    assert_eq!(
        oob_selection,
        Err(TransportDeclarationError::PieceGeometry(
            PieceGeometryError::PieceIndexOutOfRange {
                index: 9,
                piece_count: 2,
            }
        ))
    );
    assert_eq!(
        non_asc_selection,
        Err(
            TransportDeclarationError::NonAscendingMissingPieceSelection {
                previous_piece_index: 1,
                offending_piece_index: 0,
            }
        )
    );
    assert_eq!(
        over_peers_res,
        Err(
            TransportDeclarationError::CandidatePeerCountExceedsMaximum {
                actual_count: MAX_TRANSPORT_CANDIDATE_PEERS + 1,
                max_count: MAX_TRANSPORT_CANDIDATE_PEERS,
            }
        )
    );
    assert_eq!(
        mal_peer_err,
        TransportDeclarationError::SwarmLocators(expected_mal_peer_err.clone())
    );
    assert_eq!(
        mal_peer_err
            .source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&expected_mal_peer_err)
    );
    assert_eq!(
        root_peer_res,
        Err(TransportDeclarationError::CandidatePeerRootDisagreement)
    );
    assert_eq!(
        dup_peer_res,
        Err(TransportDeclarationError::DuplicateCandidatePeerEndpoint)
    );
    assert_eq!(valid_view.locators.len(), 1);
    assert_eq!(valid_view.candidate_peers.len(), 1);
} // piece_acquisition_envelope_enforces_resumable_selection_candidate_peer_deduplication_and_valid_projection

/// Covers: SW-01@v2, SW-06@v2, BRANCH-SEED-ENVELOPE-REFUSAL, BRANCH-SEED-ENVELOPE-VALID
/// Contract: ObjectSeedingTransferEnvelope refuses mismatched forms, ObservedUnfiltered policy, invalid locators/outboard/payload/peers, and admits full or resumed incremental verified batches.
/// Arrange: wrong-form, ObservedUnfiltered, empty-locator, mismatched-outboard, empty-batch, and duplicate-peer seeding fixtures alongside a valid incremental 1-of-2 piece seeding envelope.
/// Act: invoke ObjectSeedingTransferEnvelope::try_new and validate_receipt across all cases.
/// Assert: each invalid seeding input returns its exact TransportDeclarationError and incremental verified seeding returns Ok(ObjectSeedingEnvelopeView).
#[test]
fn object_seeding_envelope_refuses_invalid_inputs_and_admits_resumed_verified_batches() {
    // Arrange
    let valid_seed = build_object_seeding_transfer_envelope(Default::default());
    let wrong_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: valid_seed.target().form(),
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let unfiltered_form = TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form: valid_seed.target().form(),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::ObservedUnfiltered,
    };
    let empty_seed_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        piece_geometry: Some(build_piece_geometry_product(
            PieceGeometryProductOverrides {
                form: Some(valid_seed.target().form().geometry_form),
                view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                    geometry: Some(build_piece_geometry(
                        PieceGeometryConstructorParamsOverrides {
                            addressable_extent: Some(build_addressable_extent(
                                AddressableExtentConstructorParamsOverrides {
                                    counter_layout: Some(
                                        valid_seed.target().form().geometry_form.counter_layout(),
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
    let mismatched_outboard = build_outboard_for_target(&empty_seed_target);
    let dup_peer_a = build_candidate_peer_for_target(
        valid_seed.target(),
        CandidatePeerPolicy::GlobalUnicastAdmitted,
        SwarmCodecKind::FieldFrame,
        6_881,
        DiscoverySourceId::Dht,
    );
    let dup_peer_b = build_candidate_peer_for_target(
        valid_seed.target(),
        CandidatePeerPolicy::GlobalUnicastAdmitted,
        SwarmCodecKind::FieldFrame,
        6_881,
        DiscoverySourceId::Pex,
    );
    let single_resumed_piece = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(valid_seed.target().form()),
        target: Some(valid_seed.target().clone()),
        piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
            index: Some(1),
        })),
        verified_slices: None,
    });

    // Act
    let form_err = valid_seed.validate_receipt(build_validate_object_seeding_envelope_params(
        ValidateObjectSeedingEnvelopeParamsOverrides {
            accepted_form: Some(wrong_form),
        },
    ));
    let unfiltered_err =
        ObjectSeedingTransferEnvelope::try_new(build_object_seeding_envelope_constructor_params(
            ObjectSeedingEnvelopeConstructorParamsOverrides {
                form: Some(unfiltered_form),
                target: Some(valid_seed.target().clone()),
                locators: Some(valid_seed.locators().to_vec()),
                outboard: Some(valid_seed.outboard().clone()),
                verified_payload: Some(valid_seed.verified_payload().clone()),
                candidate_peers: Some(Vec::new()),
            },
        ));
    let empty_loc_err =
        ObjectSeedingTransferEnvelope::try_new(build_object_seeding_envelope_constructor_params(
            ObjectSeedingEnvelopeConstructorParamsOverrides {
                locators: Some(Vec::new()),
                ..Default::default()
            },
        ));
    let mismatched_ob_err =
        ObjectSeedingTransferEnvelope::try_new(build_object_seeding_envelope_constructor_params(
            ObjectSeedingEnvelopeConstructorParamsOverrides {
                outboard: Some(mismatched_outboard),
                ..Default::default()
            },
        ));
    let empty_batch_err =
        ObjectSeedingTransferEnvelope::try_new(build_object_seeding_envelope_constructor_params(
            ObjectSeedingEnvelopeConstructorParamsOverrides {
                verified_payload: Some(VerifiedPieceBatchPayload::Pieces { pieces: Vec::new() }),
                ..Default::default()
            },
        ));
    let dup_peer_err =
        ObjectSeedingTransferEnvelope::try_new(build_object_seeding_envelope_constructor_params(
            ObjectSeedingEnvelopeConstructorParamsOverrides {
                candidate_peers: Some(vec![dup_peer_a, dup_peer_b]),
                ..Default::default()
            },
        ));
    let incremental_seed =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            target: Some(valid_seed.target().clone()),
            verified_payload: Some(VerifiedPieceBatchPayload::Pieces {
                pieces: vec![single_resumed_piece],
            }),
            ..Default::default()
        });
    let incremental_view = incremental_seed
        .validate_receipt(build_validate_object_seeding_envelope_params(
            ValidateObjectSeedingEnvelopeParamsOverrides {
                accepted_form: Some(incremental_seed.form()),
            },
        ))
        .expect("resumed incremental seeding envelope validates cleanly");

    // Assert
    assert_eq!(
        form_err,
        Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: wrong_form,
            actual_form: valid_seed.form(),
        })
    );
    assert_eq!(
        unfiltered_err,
        Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)
    );
    assert_eq!(
        empty_loc_err,
        Err(TransportDeclarationError::EmptyLocatorSet)
    );
    assert_eq!(
        mismatched_ob_err,
        Err(
            TransportDeclarationError::OutboardRootOrExtentDisagreement {
                expected_total_bytes: valid_seed.target().total_byte_length(),
                actual_total_bytes: 0,
            }
        )
    );
    assert_eq!(
        empty_batch_err,
        Err(TransportDeclarationError::EmptyPieceBatch)
    );
    assert_eq!(
        dup_peer_err,
        Err(TransportDeclarationError::DuplicateCandidatePeerEndpoint)
    );
    assert_eq!(incremental_view.target.geometry.piece_count(), 2);
} // object_seeding_envelope_refuses_invalid_inputs_and_admits_resumed_verified_batches
