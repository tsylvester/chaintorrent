//! Unit tests for `RootToLocatorTranslationEnvelope` and `PieceAcquisitionTransferEnvelope` form, policy, and locator-set refusals.

#![allow(clippy::expect_used)]

use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParamsOverrides, MerkleCommitmentError,
    arb_malformed_merkle_outboard_product, build_decode_merkle_outboard_params,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, MIN_PIECE_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryProductOverrides,
    PieceGeometryViewOverrides, PieceIndexConstructorParamsOverrides, build_addressable_extent,
    build_piece_geometry, build_piece_geometry_product, build_piece_geometry_view,
    build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, DecodeSwarmLocatorParamsOverrides, SwarmCodecKind, SwarmLocatorKind,
    SwarmLocatorsError, arb_malformed_swarm_locator_product_for_form,
    build_decode_swarm_locator_params,
};

use super::mock::{build_locator_for_target, build_outboard_for_target};
use super::{
    MAX_TRANSPORT_LOCATOR_SET_COUNT, PieceAcquisitionEnvelopeConstructorParamsOverrides,
    PieceAcquisitionTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParamsOverrides,
    RootToLocatorTranslationEnvelopeOverrides, SwarmObjectTargetOverrides,
    TransportDeclarationError, TransportTransferEnvelopeForm,
    ValidatePieceAcquisitionEnvelopeParamsOverrides, ValidateRootToLocatorEnvelopeParamsOverrides,
    VerifiedPieceBatchPayload, VerifiedTransportPieceOverrides,
    build_piece_acquisition_envelope_constructor_params, build_piece_acquisition_transfer_envelope,
    build_root_to_locator_translation_envelope,
    build_root_to_locator_translation_envelope_constructor_params, build_swarm_object_target,
    build_validate_piece_acquisition_envelope_params,
    build_validate_root_to_locator_envelope_params, build_verified_transport_piece,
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

/// Covers: SW-01@v3, EC-02@v3, BRANCH-TRANSLATION-ENVELOPE-FORM-OR-OUTBOARD-REFUSAL, BRANCH-TRANSLATION-ENVELOPE-INCOMPLETE-OR-HINT-REFUSAL, BRANCH-TRANSLATION-ENVELOPE-VALID
/// Contract: RootToLocatorTranslationEnvelope enforces form equality, outboard root/extent parity, relay hint rules across BitTorrentV1 and MerkleStreamNative, and complete piece coverage.
/// Arrange: valid translation envelopes (BitTorrentV1, MerkleStreamNative, and 0-byte EmptyObjectRootLeaf) alongside wrong-form, malformed/mismatched-outboard, forbidden-hint, invalid-IP-hint, and incomplete-piece fixtures.
/// Act: invoke RootToLocatorTranslationEnvelope::try_new and validate_receipt across all cases.
/// Assert: valid envelopes return Ok views while each violated invariant returns its exact TransportDeclarationError and downcasts upstream sources.
#[test]
fn root_to_locator_translation_envelope_enforces_form_outboard_complete_pieces_and_relay_hints() {
    // Arrange
    let valid_bt = build_root_to_locator_translation_envelope(Default::default());
    let wrong_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: valid_bt.target().form(),
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    let mut runner = seeded_runner(0x41);
    let malformed_outboard =
        arb_malformed_merkle_outboard_product(valid_bt.target().form().merkle_outboard_form())
            .new_tree(&mut runner)
            .expect("malformed outboard strategy builds value tree")
            .current();
    let expected_ob_err = malformed_outboard
        .decode_receipt(build_decode_merkle_outboard_params(
            DecodeMerkleOutboardParamsOverrides {
                accepted_form: Some(valid_bt.target().form().merkle_outboard_form()),
            },
        ))
        .expect_err("malformed outboard fails receipt decode");
    let other_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        piece_geometry: Some(build_piece_geometry_product(
            PieceGeometryProductOverrides {
                form: Some(valid_bt.target().form().geometry_form),
                view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                    geometry: Some(build_piece_geometry(
                        PieceGeometryConstructorParamsOverrides {
                            addressable_extent: Some(build_addressable_extent(
                                AddressableExtentConstructorParamsOverrides {
                                    counter_layout: Some(
                                        valid_bt.target().form().geometry_form.counter_layout(),
                                    ),
                                    total_bytes: Some(u128::from(MIN_PIECE_SIZE_BYTES)),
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
    let mismatched_outboard = build_outboard_for_target(&other_target);
    let incomplete_piece = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(valid_bt.target().form()),
        target: Some(valid_bt.target().clone()),
        piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
            index: Some(0),
        })),
        verified_slices: None,
    });
    let merkle_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: valid_bt.target().form(),
        emitted_locator_kind: SwarmLocatorKind::MerkleStreamNative,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let empty_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        piece_geometry: Some(build_piece_geometry_product(
            PieceGeometryProductOverrides {
                form: Some(valid_bt.target().form().geometry_form),
                view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                    geometry: Some(build_piece_geometry(
                        PieceGeometryConstructorParamsOverrides {
                            addressable_extent: Some(build_addressable_extent(
                                AddressableExtentConstructorParamsOverrides {
                                    counter_layout: Some(
                                        valid_bt.target().form().geometry_form.counter_layout(),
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
    let expected_ip_err = SwarmLocatorsError::ForbiddenPeerEndpointInLocator;

    // Act
    let receipt_mismatch =
        valid_bt.validate_receipt(build_validate_root_to_locator_envelope_params(
            ValidateRootToLocatorEnvelopeParamsOverrides {
                accepted_form: Some(wrong_form),
            },
        ));
    let malformed_ob_err = RootToLocatorTranslationEnvelope::try_new(
        build_root_to_locator_translation_envelope_constructor_params(
            RootToLocatorTranslationEnvelopeConstructorParamsOverrides {
                outboard: Some(malformed_outboard),
                ..Default::default()
            },
        ),
    )
    .expect_err("malformed outboard refuses translation envelope construction");
    let mismatched_ob_res = RootToLocatorTranslationEnvelope::try_new(
        build_root_to_locator_translation_envelope_constructor_params(
            RootToLocatorTranslationEnvelopeConstructorParamsOverrides {
                outboard: Some(mismatched_outboard),
                ..Default::default()
            },
        ),
    );
    let bt_hint_res = RootToLocatorTranslationEnvelope::try_new(
        build_root_to_locator_translation_envelope_constructor_params(
            RootToLocatorTranslationEnvelopeConstructorParamsOverrides {
                relay_hint_uri: Some(Some(String::from("https://relay.chaintorrent.example:443"))),
                ..Default::default()
            },
        ),
    );
    let ip_err = RootToLocatorTranslationEnvelope::try_new(
        build_root_to_locator_translation_envelope_constructor_params(
            RootToLocatorTranslationEnvelopeConstructorParamsOverrides {
                form: Some(merkle_form),
                target: Some(valid_bt.target().clone()),
                relay_hint_uri: Some(Some(String::from("https://1.1.1.1:443"))),
                ..Default::default()
            },
        ),
    )
    .expect_err("raw IP relay hint refuses MerkleStreamNative translation envelope");
    let incomplete_res = RootToLocatorTranslationEnvelope::try_new(
        build_root_to_locator_translation_envelope_constructor_params(
            RootToLocatorTranslationEnvelopeConstructorParamsOverrides {
                verified_payload: Some(VerifiedPieceBatchPayload::Pieces {
                    pieces: vec![incomplete_piece],
                }),
                ..Default::default()
            },
        ),
    );
    let valid_merkle =
        build_root_to_locator_translation_envelope(RootToLocatorTranslationEnvelopeOverrides {
            form: Some(merkle_form),
            target: Some(valid_bt.target().clone()),
            ..Default::default()
        });
    let valid_empty =
        build_root_to_locator_translation_envelope(RootToLocatorTranslationEnvelopeOverrides {
            target: Some(empty_target),
            ..Default::default()
        });

    // Assert
    assert_eq!(
        receipt_mismatch,
        Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: wrong_form,
            actual_form: valid_bt.form(),
        })
    );
    assert_eq!(
        malformed_ob_err,
        TransportDeclarationError::MerkleCommitment(expected_ob_err.clone())
    );
    assert_eq!(
        malformed_ob_err
            .source()
            .and_then(|src| src.downcast_ref::<MerkleCommitmentError>()),
        Some(&expected_ob_err)
    );
    assert_eq!(
        mismatched_ob_res,
        Err(
            TransportDeclarationError::OutboardRootOrExtentDisagreement {
                expected_total_bytes: valid_bt.target().total_byte_length(),
                actual_total_bytes: u64::from(MIN_PIECE_SIZE_BYTES),
            }
        )
    );
    assert_eq!(
        bt_hint_res,
        Err(TransportDeclarationError::RelayHintForbiddenOnBitTorrentLocator)
    );
    assert_eq!(
        ip_err,
        TransportDeclarationError::SwarmLocators(expected_ip_err.clone())
    );
    assert_eq!(
        ip_err
            .source()
            .and_then(|src| src.downcast_ref::<SwarmLocatorsError>()),
        Some(&expected_ip_err)
    );
    assert_eq!(
        incomplete_res,
        Err(
            TransportDeclarationError::TranslationRequiresCompleteObjectPieces {
                expected_piece_count: 2,
                actual_piece_count: 1,
            }
        )
    );
    assert_eq!(
        valid_merkle.relay_hint_uri(),
        Some("https://relay.chaintorrent.example:443")
    );
    assert!(
        valid_empty
            .validate_receipt(build_validate_root_to_locator_envelope_params(
                ValidateRootToLocatorEnvelopeParamsOverrides {
                    accepted_form: Some(valid_empty.form()),
                },
            ))
            .is_ok()
    );
} // root_to_locator_translation_envelope_enforces_form_outboard_complete_pieces_and_relay_hints

/// Covers: SW-01@v3, EC-02@v3, BRANCH-ACQUIRE-ENVELOPE-FORM-OR-POLICY-REFUSAL, BRANCH-ACQUIRE-ENVELOPE-LOCATOR-SET-REFUSAL
/// Contract: PieceAcquisitionTransferEnvelope refuses mismatched forms, ObservedUnfiltered peer policy, empty/oversized/duplicate locator sets, malformed locators, and locator target-binding disagreements.
/// Arrange: valid acquisition envelope plus wrong-form, ObservedUnfiltered, empty/9-element/duplicate locator vectors, malformed locator product, and wrong-target locator product.
/// Act: invoke PieceAcquisitionTransferEnvelope::try_new and validate_receipt across all cases.
/// Assert: each refusal returns its exact TransportDeclarationError and malformed locator downcasts to SwarmLocatorsError.
#[test]
fn piece_acquisition_envelope_refuses_mismatched_form_unfiltered_policy_and_invalid_locator_sets() {
    // Arrange
    let valid_acq = build_piece_acquisition_transfer_envelope(Default::default());
    let wrong_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: valid_acq.target().form(),
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let unfiltered_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: valid_acq.target().form(),
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::ObservedUnfiltered,
    };
    let loc_a = valid_acq.locators()[0].clone();
    let mut nine_locs = Vec::new();
    for tag in 1_u8..=9_u8 {
        nine_locs.push(build_locator_for_target(
            valid_acq.target(),
            SwarmLocatorKind::BitTorrentV1,
            SwarmCodecKind::FieldFrame,
            tag,
        ));
    }
    let mut runner = seeded_runner(0x52);
    let malformed_loc =
        arb_malformed_swarm_locator_product_for_form(valid_acq.form().locator_form())
            .new_tree(&mut runner)
            .expect("malformed swarm_locator strategy builds value tree")
            .current();
    let expected_loc_err = malformed_loc
        .decode_receipt(build_decode_swarm_locator_params(
            DecodeSwarmLocatorParamsOverrides {
                accepted_form: Some(valid_acq.form().locator_form()),
            },
        ))
        .expect_err("malformed swarm locator fails receipt decode");
    let other_root_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        object_root: Some(protocol_products::merkle_commitment::build_merkle_root_product(
            protocol_products::merkle_commitment::MerkleRootProductConstructorParamsOverrides {
                form: Some(valid_acq.target().form().merkle_root_form()),
                view: Some(protocol_products::merkle_commitment::MerkleRootView::Ciphertext {
                    scheme_id: valid_acq.target().form().commitment_scheme_id,
                    root: protocol_products::merkle_commitment::build_merkle_root(
                        protocol_products::merkle_commitment::MerkleRootConstructorParamsOverrides {
                            scheme_id: Some(valid_acq.target().form().commitment_scheme_id),
                            bytes: Some([0x99_u8; 64]),
                        },
                    ),
                }),
            },
        )),
        ..Default::default()
    });
    let wrong_target_loc = build_locator_for_target(
        &other_root_target,
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        0x44,
    );

    // Act
    let form_mismatch =
        valid_acq.validate_receipt(build_validate_piece_acquisition_envelope_params(
            ValidatePieceAcquisitionEnvelopeParamsOverrides {
                accepted_form: Some(wrong_form),
            },
        ));
    let unfiltered_res = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                form: Some(unfiltered_form),
                target: Some(valid_acq.target().clone()),
                locators: Some(vec![loc_a.clone()]),
                candidate_peers: Some(Vec::new()),
                ..Default::default()
            },
        ),
    );
    let empty_loc_res = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                locators: Some(Vec::new()),
                ..Default::default()
            },
        ),
    );
    let over_loc_res = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                locators: Some(nine_locs),
                ..Default::default()
            },
        ),
    );
    let dup_loc_res = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                locators: Some(vec![loc_a.clone(), loc_a]),
                ..Default::default()
            },
        ),
    );
    let mal_loc_err = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                locators: Some(vec![malformed_loc]),
                ..Default::default()
            },
        ),
    )
    .expect_err("malformed locator refuses acquisition envelope construction");
    let binding_loc_res = PieceAcquisitionTransferEnvelope::try_new(
        build_piece_acquisition_envelope_constructor_params(
            PieceAcquisitionEnvelopeConstructorParamsOverrides {
                locators: Some(vec![wrong_target_loc]),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        form_mismatch,
        Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: wrong_form,
            actual_form: valid_acq.form(),
        })
    );
    assert_eq!(
        unfiltered_res,
        Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden)
    );
    assert_eq!(
        empty_loc_res,
        Err(TransportDeclarationError::EmptyLocatorSet)
    );
    assert_eq!(
        over_loc_res,
        Err(TransportDeclarationError::LocatorSetExceedsMaximum {
            actual_count: 9,
            max_count: MAX_TRANSPORT_LOCATOR_SET_COUNT,
        })
    );
    assert_eq!(
        dup_loc_res,
        Err(TransportDeclarationError::DuplicateSwarmLocatorInSet)
    );
    assert_eq!(
        mal_loc_err,
        TransportDeclarationError::SwarmLocators(expected_loc_err.clone())
    );
    assert_eq!(
        mal_loc_err
            .source()
            .and_then(|s| s.downcast_ref::<SwarmLocatorsError>()),
        Some(&expected_loc_err)
    );
    assert_eq!(
        binding_loc_res,
        Err(TransportDeclarationError::LocatorTargetBindingDisagreement)
    );
} // piece_acquisition_envelope_refuses_mismatched_form_unfiltered_policy_and_invalid_locator_sets
