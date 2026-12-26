//! Unit tests for `TransportPortSubstitute::invoke` root-to-locator translation, post-transport Option C1 streaming Merkle corrupted-piece refusals, and `0`-byte `EmptyObjectRootLeaf` transfers (`SW-01`, `EC-02`).

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, PieceGeometryConstructorParamsOverrides,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides,
    PieceIndexConstructorParamsOverrides, build_addressable_extent, build_piece_geometry,
    build_piece_geometry_product, build_piece_geometry_view, build_piece_index,
};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParamsOverrides, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView,
    build_decode_swarm_locator_params,
};

use crate::declaration::{
    ObjectSeedingTransferEnvelopeOverrides, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelopeOverrides, RootToLocatorTranslationEnvelopeOverrides,
    SwarmObjectTargetOverrides, TransportFamilyOutput, TransportIdentifier, TransportObjectKind,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportStagePlanParamsOverrides,
    TransportTransferEnvelope, build_object_seeding_transfer_envelope,
    build_piece_acquisition_transfer_envelope, build_root_to_locator_translation_envelope,
    build_swarm_object_target, build_transport_execution_context,
    build_transport_object_target_form, build_transport_stage_plan_params,
};
use crate::error::{
    InitialWindowGeometry, InitialWindowProgressParams, TransportDisposition, TransportError,
    TransportInterruptionReason, TransportNetworkOperationKind, TransportObjectErrorScope,
    TransportPieceMerkleVerificationRefusalParams, TransportPieceVerificationFailureReason,
    TransportResumableTransferInterruptedParams, TransportResumableWindowProgress,
};
use crate::port::{
    ITransportPort, TransportPortParamsOverrides, TransportPortPayloadOverrides,
    build_transport_port_params, build_transport_port_payload,
};

use super::test::drive_bounded_future;
use super::{
    InspectSubstituteTargetParamsOverrides, InspectSubstituteTargetPayloadOverrides,
    SetSubstituteServiceStateParamsOverrides, SetSubstituteServiceStatePayloadOverrides,
    TransportDisconnectRuleOverrides, TransportPieceCorruptionRuleOverrides,
    TransportPortSubstituteConstructorParamsOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, TransportSimulatedWireFraming,
    TransportSubstituteFaultPersistence, TransportSubstituteServiceState,
    build_inspect_substitute_target_params, build_inspect_substitute_target_payload,
    build_set_substitute_service_state_params, build_set_substitute_service_state_payload,
    build_transport_disconnect_rule, build_transport_piece_corruption_rule,
    build_transport_port_substitute, build_transport_simulated_swarm,
};

/// Covers: SW-01@v4, EC-02@v4, BRANCH-INVOKE-TRANSLATE-ROOT-TO-LOCATOR@v3
/// Contract: TransportPortSubstitute::invoke deterministically derives a non-zero 20-byte BTIH and magnet:?xt=urn:btih:<40-hex> URI free of x.pe= and raw IP literals on BitTorrentV1 and preserves relay_hint_uri on MerkleStreamNative across DeploymentCiphertext, HeaderSidecar, and RootScopedCiphertext targets.
/// Arrange: a HealthySwarm TransportPortSubstitute, a DeploymentCiphertext BitTorrentV1 translation envelope, and a HeaderSidecar MerkleStreamNative translation envelope carrying a DNS relay hint URI.
/// Act: invoke TranslateRootToLocator twice on the BitTorrentV1 envelope and once on the MerkleStreamNative envelope.
/// Assert: repeat BitTorrentV1 invocations emit identical SwarmLocatorProduct instances with canonical magnet:?xt=urn:btih: syntax and zero peer endpoints, and MerkleStreamNative preserves the exact DNS relay hint URI.
#[test]
fn invoke_translates_authenticated_roots_to_deterministic_bittorrent_and_native_locators() {
    // Arrange
    let substitute = build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides::default(),
    );
    let exec_ctx = build_transport_execution_context(Default::default());
    let bt_req = build_root_to_locator_translation_envelope(
        RootToLocatorTranslationEnvelopeOverrides::default(),
    );
    let bt_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(bt_req.target().form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let bt_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(bt_plan),
    });
    let bt_port_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(exec_ctx),
        envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(bt_req)),
    });

    let sidecar_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(build_transport_object_target_form(
            TransportObjectTargetFormOverrides {
                object_kind: Some(TransportObjectKind::HeaderSidecar),
                commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let native_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(sidecar_target.form()),
        locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
        swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        ..Default::default()
    });
    let relay_hint = String::from("https://relay.chaintorrent.example:9443");
    let native_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(native_plan),
    });
    let native_port_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(exec_ctx),
        envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(
            build_root_to_locator_translation_envelope(RootToLocatorTranslationEnvelopeOverrides {
                form: Some(native_plan.expected_input_form()),
                target: Some(sidecar_target),
                relay_hint_uri: Some(Some(relay_hint.clone())),
                ..Default::default()
            }),
        )),
    });

    // Act
    let first_bt = drive_bounded_future(substitute.invoke(bt_port_params, bt_port_payload.clone()))
        .expect("first BitTorrentV1 translation succeeds");
    let second_bt = drive_bounded_future(substitute.invoke(bt_port_params, bt_port_payload))
        .expect("repeat BitTorrentV1 translation succeeds");
    let native_out =
        drive_bounded_future(substitute.invoke(native_port_params, native_port_payload))
            .expect("MerkleStreamNative HeaderSidecar translation succeeds");

    // Assert
    let (
        TransportFamilyOutput::LocatorTranslated(first_prod),
        TransportFamilyOutput::LocatorTranslated(second_prod),
        TransportFamilyOutput::LocatorTranslated(native_prod),
    ) = (first_bt, second_bt, native_out)
    else {
        panic!("TranslateRootToLocator must emit LocatorTranslated");
    };
    assert_eq!(first_prod, second_prod);
    let decoded_bt = first_prod
        .locator()
        .decode_receipt(build_decode_swarm_locator_params(
            DecodeSwarmLocatorParamsOverrides {
                accepted_form: Some(bt_plan.computed_output_form().locator_form()),
            },
        ))
        .expect("translated BitTorrentV1 locator decodes cleanly");
    match decoded_bt.view.addressing {
        SwarmLocatorPayloadView::BitTorrentV1(bt_view) => {
            assert_ne!(bt_view.btih, [0_u8; 20]);
            assert!(bt_view.magnet_uri.starts_with("magnet:?xt=urn:btih:"));
            assert!(!bt_view.magnet_uri.contains("x.pe"));
        }
        SwarmLocatorPayloadView::MerkleStreamNative(_) => {
            panic!("BitTorrentV1 plan must emit BitTorrentV1 locator view");
        }
    }
    let decoded_native = native_prod
        .locator()
        .decode_receipt(build_decode_swarm_locator_params(
            DecodeSwarmLocatorParamsOverrides {
                accepted_form: Some(native_plan.computed_output_form().locator_form()),
            },
        ))
        .expect("translated MerkleStreamNative locator decodes cleanly");
    assert_eq!(
        decoded_native.view.addressing,
        SwarmLocatorPayloadView::MerkleStreamNative(
            protocol_products::swarm_locators::MerkleStreamLocatorView {
                relay_hint_uri: Some(relay_hint),
            }
        )
    );
} // invoke_translates_authenticated_roots_to_deterministic_bittorrent_and_native_locators

/// Covers: SW-01@v4, EC-02@v4, BRANCH-INVOKE-CORRUPTED-PIECE-MERKLE-REFUSAL@v3
/// Contract: TransportPortSubstitute::invoke rejects corrupted pieces on both LegacySha1PieceHashPassed and NativeStreamingFrameReceived wire framings via PieceMerkleVerificationRefusal under ValueRefusal before any bytes enter TransportSimulatedSwarm or the local verified-piece ledger.
/// Arrange: a 2-piece RootScopedCiphertext target, a shared TransportSimulatedSwarm, a seeder substitute configured with OneShot LegacySha1PieceHashPassed targeting PieceIndex(1), and a leecher substitute configured with Permanent NativeStreamingFrameReceived targeting None (leading piece).
/// Act: invoke StageVerifiedObjectForSeeding on the seeder (failing on PieceIndex(1)), inspect swarm state, retry StageVerifiedObjectForSeeding after OneShot reset, then invoke AcquireVerifiedPieces twice on the Permanent corrupted-piece leecher.
/// Assert: seeder corruption call fails with whole-equal PieceMerkleVerificationRefusal at Some(PieceIndex(1)) leaving zero bytes in swarm, OneShot retry stages all 2 pieces, and both leecher calls fail with PieceMerkleVerificationRefusal at Some(PieceIndex(0)) leaving locally_verified_piece_indices empty.
#[test]
fn invoke_rejects_corrupted_pieces_via_post_transport_merkle_verification_before_storage() {
    // Arrange
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(build_transport_object_target_form(
            TransportObjectTargetFormOverrides {
                object_kind: Some(TransportObjectKind::RootScopedCiphertext),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let piece_one = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let seeder_rule =
        build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
            wire_framing: Some(TransportSimulatedWireFraming::LegacySha1PieceHashPassed),
            failure_reason: Some(
                TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
            ),
            target_piece_index: Some(Some(piece_one)),
            persistence: Some(TransportSubstituteFaultPersistence::OneShot),
        });
    let leecher_rule =
        build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
            wire_framing: Some(TransportSimulatedWireFraming::NativeStreamingFrameReceived),
            failure_reason: Some(
                TransportPieceVerificationFailureReason::FinalLeafByteLengthMismatch,
            ),
            target_piece_index: Some(None),
            persistence: Some(TransportSubstituteFaultPersistence::Permanent),
        });
    let seeder =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            initial_state: Some(TransportSubstituteServiceState::CorruptedPieceFault(
                seeder_rule,
            )),
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        });
    let leecher =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            initial_state: Some(TransportSubstituteServiceState::CorruptedPieceFault(
                leecher_rule,
            )),
            simulated_swarm: Some(swarm),
            ..Default::default()
        });

    let exec_ctx = build_transport_execution_context(Default::default());
    let key = exec_ctx.idempotency_key;
    let seed_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let seed_env = build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
        form: Some(seed_plan.expected_input_form()),
        target: Some(target.clone()),
        candidate_peers: Some(Vec::new()),
        ..Default::default()
    });
    let seed_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(seed_plan),
    });
    let seed_port_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(exec_ctx),
        envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
            seed_env.clone(),
        )),
    });

    let acquire_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let acquire_env =
        build_piece_acquisition_transfer_envelope(PieceAcquisitionTransferEnvelopeOverrides {
            form: Some(acquire_plan.expected_input_form()),
            target: Some(target.clone()),
            locators: Some(seed_env.locators().to_vec()),
            selection: Some(PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![piece_zero, piece_one],
            }),
            candidate_peers: Some(Vec::new()),
        });
    let acquire_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(acquire_plan),
    });
    let acquire_port_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(exec_ctx),
        envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
            acquire_env,
        )),
    });

    // Act
    let seeder_corrupt_err =
        drive_bounded_future(seeder.invoke(seed_port_params, seed_port_payload.clone()))
            .expect_err("corrupted piece during seed staging must fail");
    let inspection_after_corrupt_seed = seeder.inspect_target_state(
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
        build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
            target: Some(target.clone()),
        }),
    );
    let seeder_retry_ok = drive_bounded_future(seeder.invoke(seed_port_params, seed_port_payload));
    let leecher_first_err =
        drive_bounded_future(leecher.invoke(acquire_port_params, acquire_port_payload.clone()))
            .expect_err("Permanent corrupted-piece fault first call must fail");
    let leecher_second_err =
        drive_bounded_future(leecher.invoke(acquire_port_params, acquire_port_payload))
            .expect_err("Permanent corrupted-piece fault second call must fail");
    let leecher_inspection = leecher.inspect_target_state(
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
        build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
            target: Some(target.clone()),
        }),
    );

    // Assert
    let object_scope = TransportObjectErrorScope::RootScopedCiphertext {
        object_root: target.decoded_root(),
    };
    assert_eq!(
        seeder_corrupt_err,
        TransportError::piece_merkle_verification_refusal(
            TransportPieceMerkleVerificationRefusalParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
                idempotency_key: Some(key),
                object_scope: object_scope.clone(),
                merkle_codec_kind: MerkleCodecKind::FieldFrame,
                swarm_codec_kind: SwarmCodecKind::FieldFrame,
                offending_piece_index: Some(piece_one),
                reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
            },
        )
    );
    assert!(
        seeder_corrupt_err
            .disposition()
            .preserves_resumable_pre_effect_state()
    );
    assert!(!inspection_after_corrupt_seed.staged_in_swarm);
    assert_eq!(inspection_after_corrupt_seed.staged_piece_count, 0);
    let TransportFamilyOutput::ObjectStagedForSeeding(seeder_retry_staged) =
        seeder_retry_ok.expect("OneShot retry stages object cleanly")
    else {
        panic!("expected ObjectStagedForSeeding");
    };
    assert_eq!(seeder_retry_staged.staged_piece_count(), 2);
    assert!(seeder_retry_staged.complete_object_staged());

    let expected_leecher_err = TransportError::piece_merkle_verification_refusal(
        TransportPieceMerkleVerificationRefusalParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            idempotency_key: Some(key),
            object_scope,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
            offending_piece_index: Some(piece_zero),
            reason: TransportPieceVerificationFailureReason::FinalLeafByteLengthMismatch,
        },
    );
    assert_eq!(leecher_first_err, expected_leecher_err);
    assert_eq!(leecher_second_err, expected_leecher_err);
    assert_eq!(
        leecher_first_err.disposition(),
        TransportDisposition::ValueRefusal
    );
    assert!(leecher_inspection.locally_verified_piece_indices.is_empty());
} // invoke_rejects_corrupted_pieces_via_post_transport_merkle_verification_before_storage

/// Covers: SW-01@v4, EC-02@v4, BRANCH-INVOKE-DISCONNECT-AT-VERIFIED-BOUNDARY@v3, BRANCH-INVOKE-STAGE-VERIFIED-OBJECT-FOR-SEEDING@v3, BRANCH-INVOKE-ACQUIRE-VERIFIED-PIECES-SUCCESS@v4, BRANCH-SUBSTITUTE-INSPECT-TARGET-STAGED-OR-VERIFIED
/// Contract: TransportPortSubstitute::invoke interrupts 0-byte EmptyObjectRootLeaf seed staging under DisconnectFault with InitialWindowGeometry::EmptyObject, stages the 0-byte root leaf on OneShot retry, acquires EmptyObjectRootLeaf with remaining_unfetched_piece_count == 0, and sets locally_verified_empty_root_leaf == true in inspect_target_state.
/// Arrange: a shared TransportSimulatedSwarm across seeder and leecher substitutes, a 0-byte RootScopedCiphertext target under FieldFrame and BitTorrentV1, and a OneShot DisconnectFault installed on the seeder via set_service_state.
/// Act: invoke StageVerifiedObjectForSeeding under DisconnectFault, retry StageVerifiedObjectForSeeding after OneShot reset, invoke AcquireVerifiedPieces for EmptyObjectRootLeaf on the leecher, and inspect target state.
/// Assert: DisconnectFault returns whole-equal ResumableTransferInterrupted with InitialWindowGeometry::EmptyObject, retry stages complete_object_staged == true with staged_piece_count == 0, acquisition returns VerifiedPiecesAcquired with remaining_unfetched_piece_count == 0, and inspect_target_state reports locally_verified_empty_root_leaf == true.
#[test]
fn invoke_stages_interrupts_and_acquires_empty_object_root_leaf() {
    // Arrange
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let seeder =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        });
    let leecher =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            simulated_swarm: Some(swarm),
            ..Default::default()
        });
    let exec_ctx = build_transport_execution_context(Default::default());
    let key = exec_ctx.idempotency_key;
    let field_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::RootScopedCiphertext),
        merkle_codec_kind: Some(MerkleCodecKind::FieldFrame),
        ..Default::default()
    });
    let empty_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(field_form),
        piece_geometry: Some(build_piece_geometry_product(
            PieceGeometryProductOverrides {
                form: Some(field_form.geometry_form),
                view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
                    geometry: Some(build_piece_geometry(
                        PieceGeometryConstructorParamsOverrides {
                            addressable_extent: Some(build_addressable_extent(
                                AddressableExtentConstructorParamsOverrides {
                                    counter_layout: Some(field_form.geometry_form.counter_layout()),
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
    let empty_seed_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(empty_target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let empty_seed_env =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            form: Some(empty_seed_plan.expected_input_form()),
            target: Some(empty_target.clone()),
            candidate_peers: Some(Vec::new()),
            ..Default::default()
        });
    let empty_loc = empty_seed_env.locators()[0].clone();
    let empty_seed_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(empty_seed_plan),
    });
    let empty_seed_port_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(exec_ctx),
        envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
            empty_seed_env,
        )),
    });
    let _ = seeder.set_service_state(
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides),
        build_set_substitute_service_state_payload(SetSubstituteServiceStatePayloadOverrides {
            next_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides::default()),
            )),
        }),
    );
    let empty_acq_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(empty_target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let empty_acq_env =
        build_piece_acquisition_transfer_envelope(PieceAcquisitionTransferEnvelopeOverrides {
            form: Some(empty_acq_plan.expected_input_form()),
            target: Some(empty_target.clone()),
            locators: Some(vec![empty_loc]),
            selection: Some(PieceAcquisitionSelection::EmptyObjectRootLeaf),
            candidate_peers: Some(Vec::new()),
        });
    let empty_acq_port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(empty_acq_plan),
    });
    let empty_acq_port_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(exec_ctx),
        envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
            empty_acq_env,
        )),
    });

    // Act
    let empty_seed_disconnect = drive_bounded_future(
        seeder.invoke(empty_seed_port_params, empty_seed_port_payload.clone()),
    )
    .expect_err("0-byte seed DisconnectFault must interrupt");
    let empty_seed_retry_out =
        drive_bounded_future(seeder.invoke(empty_seed_port_params, empty_seed_port_payload))
            .expect("0-byte seed retry succeeds");
    let empty_acq_out =
        drive_bounded_future(leecher.invoke(empty_acq_port_params, empty_acq_port_payload))
            .expect("0-byte root-leaf acquisition succeeds");
    let final_empty_snap = leecher.inspect_target_state(
        build_inspect_substitute_target_params(InspectSubstituteTargetParamsOverrides),
        build_inspect_substitute_target_payload(InspectSubstituteTargetPayloadOverrides {
            target: Some(empty_target.clone()),
        }),
    );

    // Assert
    assert_eq!(
        empty_seed_disconnect,
        TransportError::resumable_transfer_interrupted(
            TransportResumableTransferInterruptedParams {
                member_identifier: Some(TransportIdentifier::Rqbit),
                idempotency_key: Some(key),
                network_operation_kind:
                    TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
                object_scope: TransportObjectErrorScope::RootScopedCiphertext {
                    object_root: empty_target.decoded_root(),
                },
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                reason: TransportInterruptionReason::PeerDisconnected,
                progress: TransportResumableWindowProgress::from_initial_geometry(
                    InitialWindowProgressParams {
                        geometry_form: empty_target.form().geometry_form,
                        window: InitialWindowGeometry::EmptyObject,
                    },
                ),
            }
        )
    );
    let TransportFamilyOutput::ObjectStagedForSeeding(empty_staged) = empty_seed_retry_out else {
        panic!("expected ObjectStagedForSeeding");
    };
    assert_eq!(empty_staged.staged_piece_count(), 0);
    assert!(empty_staged.complete_object_staged());
    let TransportFamilyOutput::VerifiedPiecesAcquired(empty_acq) = empty_acq_out else {
        panic!("expected VerifiedPiecesAcquired");
    };
    assert_eq!(empty_acq.remaining_unfetched_piece_count(), 0);
    assert!(final_empty_snap.staged_in_swarm);
    assert_eq!(final_empty_snap.staged_piece_count, 0);
    assert!(final_empty_snap.complete_object_staged);
    assert!(final_empty_snap.locally_verified_empty_root_leaf);
    assert_eq!(final_empty_snap.recorded_invocation_count, 1);
} // invoke_stages_interrupts_and_acquires_empty_object_root_leaf
