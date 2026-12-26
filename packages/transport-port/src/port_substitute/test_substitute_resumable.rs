//! Unit tests for `TransportPortSubstitute::invoke` multi-homed staging, unseeded/missing-piece interruptions, mid-window `DisconnectFault` resumption, cross-`MerkleCodecKind` slice re-encoding, and cumulative target inspection (`SW-01`, `EC-02`).

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParamsOverrides, MerkleCodecKind,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    SliceGeometryParams, build_decode_merkle_verified_slice_params,
    build_merkle_verified_slice_product, build_merkle_verified_slice_view,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, PieceGeometryConstructorParamsOverrides,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides,
    PieceIndexConstructorParamsOverrides, build_addressable_extent, build_piece_geometry,
    build_piece_geometry_product, build_piece_geometry_view, build_piece_index,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    ObjectSeedingTransferEnvelopeOverrides, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelopeOverrides, SwarmObjectIdentity, SwarmObjectTargetOverrides,
    TransportFamilyOutput, TransportIdentifier, TransportObjectKind,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportStagePlanParamsOverrides,
    TransportTransferEnvelope, VerifiedPieceBatchPayload, VerifiedTransportPieceOverrides,
    build_object_seeding_transfer_envelope, build_piece_acquisition_transfer_envelope,
    build_swarm_object_target, build_transport_execution_context,
    build_transport_object_target_form, build_transport_stage_plan_params,
    build_verified_transport_piece,
};
use crate::error::{
    InitialWindowGeometry, InitialWindowProgressParams, TransportError,
    TransportInterruptionReason, TransportNetworkOperationKind, TransportObjectErrorScope,
    TransportResumableTransferInterruptedParams, TransportResumableWindowProgress,
    TransportWindowProgressParams, TransportWindowProgressState, VerifiedWindowPieceCount,
};
use crate::port::{
    ITransportPort, TransportPortParamsOverrides, TransportPortPayloadOverrides,
    build_transport_port_params, build_transport_port_payload,
};

use super::test::drive_bounded_future;
use super::{
    InspectSubstituteTargetParamsOverrides, InspectSubstituteTargetPayloadOverrides,
    SimulatedSwarmObjectKey, TransportDisconnectRuleOverrides,
    TransportPortSubstituteConstructorParamsOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, TransportSubstituteFaultPersistence,
    TransportSubstituteServiceState, build_inspect_substitute_target_params,
    build_inspect_substitute_target_payload, build_transport_disconnect_rule,
    build_transport_port_substitute, build_transport_simulated_swarm,
};

/// Covers: SW-01@v4, EC-02@v4, BRANCH-INVOKE-DISCONNECT-AT-VERIFIED-BOUNDARY@v3, BRANCH-INVOKE-STAGE-VERIFIED-OBJECT-FOR-SEEDING@v3, BRANCH-INVOKE-ACQUIRE-UNSEEDED-OR-MISSING-PIECE-INTERRUPTED@v3, BRANCH-INVOKE-ACQUIRE-VERIFIED-PIECES-SUCCESS@v4, BRANCH-SUBSTITUTE-INSPECT-TARGET-STAGED-OR-VERIFIED
/// Contract: TransportPortSubstitute::invoke interrupts unseeded or missing-piece acquisitions with NoReachableCandidatePeers (committing any leading verified prefix), interrupts DisconnectFault transfers at a verified piece boundary, stages multi-piece objects across multi-homed locators, re-encodes verified slices across MerkleCodecKind callers while preserving non-empty boundary-leaf witness bytes (leading_leaf_prefix_bytes and trailing_leaf_suffix_bytes), and projects exact cumulative progress via inspect_target_state.
/// Arrange: a shared TransportSimulatedSwarm across seeder and leecher substitutes and a 3-piece Ciphertext object staged incrementally across FieldFrame (with non-leaf-aligned sub-leaf slices carrying distinct trailing_leaf_suffix_bytes and leading_leaf_prefix_bytes on piece 1) and EvmAbi and acquired under EvmAbi with a OneShot DisconnectFault after 1 verified piece.
/// Act: attempt unseeded acquisition, stage piece 0 under FieldFrame, attempt full 3-piece acquisition (committing piece 0 and interrupting at missing piece 1), stage non-leaf-aligned piece 1 under FieldFrame and piece 2 under EvmAbi with a second compatible locator, trigger DisconnectFault on a fresh leecher acquiring [0, 1, 2] (committing piece 0), and resume missing [1, 2] under EvmAbi.
/// Assert: every interruption returns whole-equal ResumableTransferInterrupted under PreEffectFailure with exact resumption cursor, resumed EvmAbi acquisition re-encodes FieldFrame piece 1 to EvmAbi preserving exact leading_leaf_prefix_bytes and trailing_leaf_suffix_bytes while reassemble_verified_bytes excludes witness bytes and remaining_unfetched_piece_count == 0, and inspect_target_state reports exact staged piece count, deduplicated multi-homed locators, locally verified piece indices, false locally_verified_empty_root_leaf, and recorded invocation count.
#[test]
fn invoke_stages_acquires_interrupts_and_resumes_multi_homed_and_empty_swarm_objects() {
    // Arrange
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let seeder =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        });
    let partial_leecher =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        });
    let disconnect_leecher =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides {
                    reason: Some(TransportInterruptionReason::PeerDisconnected),
                    verified_pieces_before_interruption: Some(1),
                    persistence: Some(TransportSubstituteFaultPersistence::OneShot),
                }),
            )),
            simulated_swarm: Some(swarm),
            ..Default::default()
        });

    let exec_ctx = build_transport_execution_context(Default::default());
    let key = exec_ctx.idempotency_key;
    let p0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let p1 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let p2 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(2) });

    let field_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::RootScopedCiphertext),
        merkle_codec_kind: Some(MerkleCodecKind::FieldFrame),
        ..Default::default()
    });
    let three_piece_geometry = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(field_form.geometry_form),
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(build_piece_geometry(
                PieceGeometryConstructorParamsOverrides {
                    addressable_extent: Some(build_addressable_extent(
                        AddressableExtentConstructorParamsOverrides {
                            counter_layout: Some(field_form.geometry_form.counter_layout()),
                            total_bytes: Some(49_152),
                        },
                    )),
                    ..Default::default()
                },
            )),
        })),
    });
    let field_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(field_form),
        piece_geometry: Some(three_piece_geometry.clone()),
        ..Default::default()
    });
    let evm_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(build_transport_object_target_form(
            TransportObjectTargetFormOverrides {
                object_kind: Some(TransportObjectKind::DeploymentCiphertext),
                merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
                ..Default::default()
            },
        )),
        piece_geometry: Some(three_piece_geometry),
        ..Default::default()
    });

    let seed_field_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(field_target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let seed_field_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(seed_field_plan),
    });
    let piece_p0_field = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(field_target.form()),
        target: Some(field_target.clone()),
        piece_index: Some(p0),
        verified_slices: None,
    });
    let seed_p0_env =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            form: Some(seed_field_plan.expected_input_form()),
            target: Some(field_target.clone()),
            verified_payload: Some(VerifiedPieceBatchPayload::Pieces {
                pieces: vec![piece_p0_field],
            }),
            candidate_peers: Some(Vec::new()),
            ..Default::default()
        });
    let loc_bt_root = seed_p0_env.locators()[0].clone();

    let acquire_field_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(field_target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let acquire_field_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(acquire_field_plan),
    });
    let full_acquire_field_env =
        build_piece_acquisition_transfer_envelope(PieceAcquisitionTransferEnvelopeOverrides {
            form: Some(acquire_field_plan.expected_input_form()),
            target: Some(field_target.clone()),
            locators: Some(vec![loc_bt_root.clone()]),
            selection: Some(PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p0, p1, p2],
            }),
            candidate_peers: Some(Vec::new()),
        });
    let field_slice_form = field_target.form().merkle_verified_slice_form();
    let scheme_id = field_slice_form.scheme_id();
    let p1_first_proof_len = scheme_id
        .expected_slice_proof_byte_length(SliceGeometryParams {
            total_byte_length: 49_152,
            first_leaf_index: 4,
            last_leaf_index: 4,
        })
        .expect("p1 leading sub-leaf proof length computes");
    let mut p1_first_proof = vec![0x63_u8; p1_first_proof_len];
    p1_first_proof[..8].copy_from_slice(&49_152_u64.to_le_bytes());
    let p1_second_proof_len = scheme_id
        .expected_slice_proof_byte_length(SliceGeometryParams {
            total_byte_length: 49_152,
            first_leaf_index: 4,
            last_leaf_index: 7,
        })
        .expect("p1 trailing sub-leaf proof length computes");
    let mut p1_second_proof = vec![0x63_u8; p1_second_proof_len];
    p1_second_proof[..8].copy_from_slice(&49_152_u64.to_le_bytes());
    let expected_p1_trailing_witness = vec![0xC7_u8; 4_079];
    let expected_p1_leading_witness = vec![0x5A_u8; 17];
    let p1_slice_leading =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(field_slice_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(scheme_id),
                    disclosure_mode: Some(field_slice_form.disclosure_mode()),
                    root: Some(field_target.decoded_root()),
                    total_byte_length: Some(49_152),
                    slice_start: Some(16_384),
                    first_leaf_index: Some(4),
                    spanned_leaf_count: Some(1),
                    final_leaf_byte_length: Some(4_096),
                    proof_bytes: Some(p1_first_proof),
                    slice_bytes: Some(vec![0xA1_u8; 17]),
                    leading_leaf_prefix_bytes: Some(Vec::new()),
                    trailing_leaf_suffix_bytes: Some(expected_p1_trailing_witness.clone()),
                },
            )),
        });
    let p1_slice_trailing =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(field_slice_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(scheme_id),
                    disclosure_mode: Some(field_slice_form.disclosure_mode()),
                    root: Some(field_target.decoded_root()),
                    total_byte_length: Some(49_152),
                    slice_start: Some(16_401),
                    first_leaf_index: Some(4),
                    spanned_leaf_count: Some(4),
                    final_leaf_byte_length: Some(4_096),
                    proof_bytes: Some(p1_second_proof),
                    slice_bytes: Some(vec![0xB2_u8; 16_367]),
                    leading_leaf_prefix_bytes: Some(expected_p1_leading_witness.clone()),
                    trailing_leaf_suffix_bytes: Some(Vec::new()),
                },
            )),
        });
    let piece_p1_field = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(field_target.form()),
        target: Some(field_target.clone()),
        piece_index: Some(p1),
        verified_slices: Some(vec![p1_slice_leading, p1_slice_trailing]),
    });
    let seed_p1_env =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            form: Some(seed_field_plan.expected_input_form()),
            target: Some(field_target.clone()),
            locators: Some(vec![loc_bt_root.clone()]),
            verified_payload: Some(VerifiedPieceBatchPayload::Pieces {
                pieces: vec![piece_p1_field],
            }),
            candidate_peers: Some(Vec::new()),
            ..Default::default()
        });
    let seed_evm_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(evm_target.form()),
        locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
        swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        ..Default::default()
    });
    let piece_p2_evm = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(evm_target.form()),
        target: Some(evm_target.clone()),
        piece_index: Some(p2),
        verified_slices: None,
    });
    let seed_p2_env =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            form: Some(seed_evm_plan.expected_input_form()),
            target: Some(evm_target.clone()),
            verified_payload: Some(VerifiedPieceBatchPayload::Pieces {
                pieces: vec![piece_p2_evm],
            }),
            candidate_peers: Some(Vec::new()),
            ..Default::default()
        });
    let loc_native_deploy = seed_p2_env.locators()[0].clone();
    let acquire_evm_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(evm_target.form()),
        locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
        swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        ..Default::default()
    });
    let acquire_evm_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(acquire_evm_plan),
    });
    let acquire_evm_all =
        build_piece_acquisition_transfer_envelope(PieceAcquisitionTransferEnvelopeOverrides {
            form: Some(acquire_evm_plan.expected_input_form()),
            target: Some(evm_target.clone()),
            locators: Some(vec![loc_native_deploy.clone()]),
            selection: Some(PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p0, p1, p2],
            }),
            candidate_peers: Some(Vec::new()),
        });
    let acquire_evm_resume =
        build_piece_acquisition_transfer_envelope(PieceAcquisitionTransferEnvelopeOverrides {
            form: Some(acquire_evm_plan.expected_input_form()),
            target: Some(evm_target.clone()),
            locators: Some(vec![loc_native_deploy.clone()]),
            selection: Some(PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![p1, p2],
            }),
            candidate_peers: Some(Vec::new()),
        });

    // Act
    // Acquire before seeding -> NoReachableCandidatePeers at PieceIndex(0).
    let unseeded_err: TransportError = drive_bounded_future(partial_leecher.invoke(
        acquire_field_port_params,
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
                full_acquire_field_env.clone(),
            )),
        }),
    ))
    .expect_err("unseeded object acquisition must interrupt");

    // Stage leading piece under FieldFrame and BitTorrentV1.
    let staged_p0_out = drive_bounded_future(seeder.invoke(
        seed_field_port_params,
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                seed_p0_env,
            )),
        }),
    ))
    .expect("staging piece 0 succeeds");

    // Acquire all three pieces when only leading piece is seeded -> commits piece 0, interrupts at PieceIndex(1).
    let partial_missing_err = drive_bounded_future(partial_leecher.invoke(
        acquire_field_port_params,
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
                full_acquire_field_env,
            )),
        }),
    ))
    .expect_err("partially seeded object must interrupt at missing piece 1");
    let partial_leecher_snap = partial_leecher.inspect_target_state(
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
        build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
            target: Some(field_target.clone()),
        }),
    );

    // Stage remaining pieces across FieldFrame and EvmAbi + MerkleStreamNative onto the shared root-keyed object.
    let _ = drive_bounded_future(seeder.invoke(
        seed_field_port_params,
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                seed_p1_env,
            )),
        }),
    ))
    .expect("staging piece 1 under FieldFrame succeeds");
    let staged_p12_out = drive_bounded_future(seeder.invoke(
        build_transport_port_params(TransportPortParamsOverrides {
            plan_params: Some(seed_evm_plan),
        }),
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                seed_p2_env,
            )),
        }),
    ))
    .expect("staging piece 2 succeeds");

    // DisconnectFault on disconnect_leecher acquiring all pieces under EvmAbi -> commits piece 0, interrupts at PieceIndex(1), then resumes missing pieces.
    let disconnect_err = drive_bounded_future(disconnect_leecher.invoke(
        acquire_evm_port_params,
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
                acquire_evm_all,
            )),
        }),
    ))
    .expect_err("OneShot DisconnectFault must interrupt after 1 verified piece");
    let resumed_out = drive_bounded_future(disconnect_leecher.invoke(
        acquire_evm_port_params,
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
                acquire_evm_resume,
            )),
        }),
    ))
    .expect("resumed missing-piece acquisition succeeds after OneShot reset");

    let final_3piece_snap = disconnect_leecher.inspect_target_state(
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
        build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
            target: Some(evm_target.clone()),
        }),
    );

    // Assert
    let root_scope = TransportObjectErrorScope::RootScopedCiphertext {
        object_root: field_target.decoded_root(),
    };
    assert_eq!(
        unseeded_err,
        TransportError::resumable_transfer_interrupted(
            TransportResumableTransferInterruptedParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                idempotency_key: Some(key),
                network_operation_kind: TransportNetworkOperationKind::AcquireVerifiedPieces,
                object_scope: root_scope.clone(),
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                reason: TransportInterruptionReason::NoReachableCandidatePeers,
                progress: TransportResumableWindowProgress::from_initial_geometry(
                    InitialWindowProgressParams {
                        geometry_form: field_target.form().geometry_form,
                        window: InitialWindowGeometry::NonEmpty {
                            first_missing_piece_index: p0,
                            additional_pieces_after_first: 2,
                        },
                    },
                ),
            }
        )
    );
    let TransportFamilyOutput::ObjectStagedForSeeding(s0) = staged_p0_out else {
        panic!("expected ObjectStagedForSeeding");
    };
    assert_eq!(s0.staged_piece_count(), 1);
    assert!(!s0.complete_object_staged());

    let expected_partial_progress =
        TransportResumableWindowProgress::from_window_state(TransportWindowProgressParams {
            geometry_form: field_target.form().geometry_form,
            state: TransportWindowProgressState::MissingPiecesRemain {
                verified_pieces: VerifiedWindowPieceCount::WindowCount(1),
                next_missing_piece_index: p1,
                additional_pieces_beyond_floor: 1,
            },
        });
    assert_eq!(
        partial_missing_err,
        TransportError::resumable_transfer_interrupted(
            TransportResumableTransferInterruptedParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                idempotency_key: Some(key),
                network_operation_kind: TransportNetworkOperationKind::AcquireVerifiedPieces,
                object_scope: root_scope,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                reason: TransportInterruptionReason::NoReachableCandidatePeers,
                progress: expected_partial_progress,
            }
        )
    );
    assert_eq!(
        partial_leecher_snap.locally_verified_piece_indices,
        BTreeSet::from([p0])
    );

    let TransportFamilyOutput::ObjectStagedForSeeding(s12) = staged_p12_out else {
        panic!("expected ObjectStagedForSeeding");
    };
    assert_eq!(s12.staged_piece_count(), 3);
    assert!(s12.complete_object_staged());

    let deploy_scope = match evm_target.identity() {
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            TransportObjectErrorScope::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: evm_target.decoded_root(),
            }
        }
        SwarmObjectIdentity::HeaderSidecar { .. } | SwarmObjectIdentity::RootScopedCiphertext => {
            panic!("evm_target is DeploymentCiphertext");
        }
    };
    assert_eq!(
        disconnect_err,
        TransportError::resumable_transfer_interrupted(
            TransportResumableTransferInterruptedParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                idempotency_key: Some(key),
                network_operation_kind: TransportNetworkOperationKind::AcquireVerifiedPieces,
                object_scope: deploy_scope,
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                reason: TransportInterruptionReason::PeerDisconnected,
                progress: expected_partial_progress,
            }
        )
    );

    let TransportFamilyOutput::VerifiedPiecesAcquired(acq_resumed) = resumed_out else {
        panic!("expected VerifiedPiecesAcquired");
    };
    assert_eq!(acq_resumed.remaining_unfetched_piece_count(), 0);
    let VerifiedPieceBatchPayload::Pieces { pieces } = acq_resumed.verified_payload() else {
        panic!("expected Pieces batch");
    };
    assert_eq!(pieces.len(), 2);
    assert_eq!(pieces[0].piece_index(), p1);
    assert_eq!(pieces[0].verified_slices().len(), 2);
    assert_eq!(
        pieces[0].verified_slices()[0].form().codec_kind(),
        MerkleCodecKind::EvmAbi
    );
    assert_eq!(
        pieces[0].verified_slices()[1].form().codec_kind(),
        MerkleCodecKind::EvmAbi
    );
    let evm_slice_form = evm_target.form().merkle_verified_slice_form();
    let decoded_p1_s0 = pieces[0].verified_slices()[0]
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(evm_slice_form),
            },
        ))
        .expect("re-encoded EvmAbi sub-leaf slice 0 decodes cleanly");
    let decoded_p1_s1 = pieces[0].verified_slices()[1]
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(evm_slice_form),
            },
        ))
        .expect("re-encoded EvmAbi sub-leaf slice 1 decodes cleanly");
    assert!(decoded_p1_s0.view.leading_leaf_prefix_bytes.is_empty());
    assert_eq!(
        decoded_p1_s0.view.trailing_leaf_suffix_bytes,
        expected_p1_trailing_witness
    );
    assert_eq!(
        decoded_p1_s1.view.leading_leaf_prefix_bytes,
        expected_p1_leading_witness
    );
    assert!(decoded_p1_s1.view.trailing_leaf_suffix_bytes.is_empty());
    let reassembled_p1 = pieces[0]
        .reassemble_verified_bytes()
        .expect("re-encoded EvmAbi piece 1 reassembles cleanly");
    assert_eq!(reassembled_p1.len(), 16_384);
    assert_eq!(&reassembled_p1[..17], &[0xA1_u8; 17]);
    assert_eq!(&reassembled_p1[17..], &[0xB2_u8; 16_367]);
    assert_eq!(pieces[1].piece_index(), p2);

    assert_eq!(
        final_3piece_snap.object_key,
        SimulatedSwarmObjectKey::from_target(&field_target)
    );
    assert!(final_3piece_snap.staged_in_swarm);
    assert_eq!(final_3piece_snap.staged_piece_count, 3);
    assert!(final_3piece_snap.complete_object_staged);
    assert_eq!(
        final_3piece_snap.registered_locators,
        vec![loc_bt_root, loc_native_deploy]
    );
    assert_eq!(
        final_3piece_snap.locally_verified_piece_indices,
        BTreeSet::from([p0, p1, p2])
    );
    assert!(!final_3piece_snap.locally_verified_empty_root_leaf);
    assert_eq!(final_3piece_snap.recorded_invocation_count, 2);
} // invoke_stages_acquires_interrupts_and_resumes_multi_homed_and_empty_swarm_objects
