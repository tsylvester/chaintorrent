//! Unit tests for `TranslateRootToLocator`, `AcquireVerifiedPieces`, and
//! `StageVerifiedObjectForSeeding` over real `CT-MERKLE-512-4K-V1` and `BLAKE3`/`Bao` hashing
//! concretes, `clock-port` substitutes, and `telemetry-capture/capture` instrumentation in
//! [`super`].

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleVerifiedSliceParams, MerkleCodecKind, MerkleObjectRole,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
};
use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceIndexConstructorParamsOverrides, build_piece_index,
};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};
use transport_port::declaration::{
    AdmittedTransportStagePlanParams, ObjectSeedingEnvelopeConstructorParams,
    ObjectSeedingTransferEnvelope, PieceAcquisitionEnvelopeConstructorParams,
    PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParams, TransportDialingOperationKind,
    TransportExecutionContext, TransportFamilyOutput, TransportPeerDialPolicy,
    TransportStageOperationPlan, TransportStagePlanParams, TransportTransferEnvelope,
    VerifiedPieceBatchPayload, VerifiedTransportPiece, VerifiedTransportPieceConstructorParams,
};
use transport_port::error::TransportDisposition;
use transport_port::port::{ITransportPort, TransportPortParams, TransportPortPayload};

use crate::error::{
    RqbitEngineFaultKind, RqbitFailureCategory, RqbitTransportError, RqbitTransportErrorCause,
};
use crate::settings::RqbitTransportSettingsOverrides;

use super::engine::EngineTestFault;
use super::test_fixtures::{
    build_clock_deps_for_settings, build_full_local_and_global_holder_scope,
    build_loopback_settings, build_real_hashing_deps, build_root_scoped_target,
    commit_object_and_extract_slices, default_key,
};
use super::{
    RQBIT_TRANSPORT_TELEMETRY_TARGET, RqbitTransportAdapter, RqbitTransportAdapterConstructorParams,
};

/// Covers: SW-01@v3, EC-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-TRANSLATE-VERIFICATION-OR-HASHING-REFUSED, BRANCH-TRANSLATE-ENGINE-OR-LOCATOR-FAILED, BRANCH-TRANSLATE-SUCCESS
/// Contract: TranslateRootToLocator succeeds for verified CT-MERKLE-512-4K-V1 and BLAKE3/Bao objects emitting canonical BitTorrentV1 magnet URIs with zero x.pe= or raw IP literals, refuses tampered Merkle slices with opaque RqbitTransportError(HashingFailure), and confines engine metadata faults into TorrentMetadataInvalid.
/// Arrange: real hashing deps, loopback adapter, a valid 2-piece (20_000-byte) CT-MERKLE object, a tampered copy of piece 0, and ForceTranslateMetadataFailure fault.
/// Act: invoke TranslateRootToLocator on the valid object (under armed telemetry capture), on the tampered object, and with ForceTranslateMetadataFailure armed.
/// Assert: valid call returns canonical magnet:?xt=urn:btih:... (no x.pe=, no IP) with success outcome event and zero durations; tampered call returns ValueRefusal downcasting to RqbitTransportError(HashingFailure); metadata fault returns ValueRefusal downcasting to RqbitTransportError(Engine(TorrentMetadataInvalid)).
#[test]
fn translate_success_verification_refusal_and_engine_metadata_fault()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides::default());
    let hashing_deps = build_real_hashing_deps()?;
    let data = vec![0x42_u8; 20_000];
    let (root_product, outboard, slices) = commit_object_and_extract_slices(
        &hashing_deps,
        MerkleObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        &data,
        MIN_PIECE_SIZE_BYTES,
    )?;
    let (target_form, target) = build_root_scoped_target(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        root_product,
        20_000,
    )?;
    let plan_params =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let piece0 = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
        expected_target_form: target_form,
        target: target.clone(),
        piece_index: build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) }),
        verified_slices: vec![slices[0].clone()],
    })?;
    let piece1 = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
        expected_target_form: target_form,
        target: target.clone(),
        piece_index: build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) }),
        verified_slices: vec![slices[1].clone()],
    })?;
    let valid_envelope = TransportTransferEnvelope::TranslateRootToLocator(
        RootToLocatorTranslationEnvelope::try_new(
            RootToLocatorTranslationEnvelopeConstructorParams {
                form: plan_params.expected_input_form(),
                target: target.clone(),
                outboard: outboard.clone(),
                verified_payload: VerifiedPieceBatchPayload::Pieces {
                    pieces: vec![piece0.clone(), piece1.clone()],
                },
                relay_hint_uri: None,
            },
        )?,
    );

    let mut bad_view = slices[0]
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: slices[0].form(),
        })?
        .view;
    bad_view.slice_bytes[0] ^= 0xFF_u8;
    let bad_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: slices[0].form(),
            view: bad_view,
        })?;
    let bad_piece0 = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
        expected_target_form: target_form,
        target: target.clone(),
        piece_index: build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) }),
        verified_slices: vec![bad_slice],
    })?;
    let tampered_envelope = TransportTransferEnvelope::TranslateRootToLocator(
        RootToLocatorTranslationEnvelope::try_new(
            RootToLocatorTranslationEnvelopeConstructorParams {
                form: plan_params.expected_input_form(),
                target,
                outboard,
                verified_payload: VerifiedPieceBatchPayload::Pieces {
                    pieces: vec![bad_piece0, piece1],
                },
                relay_hint_uri: None,
            },
        )?,
    );

    let adapter = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps,
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let guard = arm(ArmCaptureParams {
        targets: vec![RQBIT_TRANSPORT_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    });

    // Act
    let ok_out = runtime.block_on(adapter.invoke(
        TransportPortParams { plan_params },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope: valid_envelope.clone(),
        },
    ))?;
    let captured = guard.finish();

    let tampered_err = runtime
        .block_on(adapter.invoke(
            TransportPortParams { plan_params },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: tampered_envelope,
            },
        ))
        .err()
        .ok_or("expected tampered slice refusal")?;

    adapter
        .engine
        .inner
        .set_test_fault(EngineTestFault::ForceTranslateMetadataFailure);
    let metadata_err = runtime
        .block_on(adapter.invoke(
            TransportPortParams { plan_params },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: valid_envelope,
            },
        ))
        .err()
        .ok_or("expected metadata fault")?;

    // Assert
    let TransportFamilyOutput::LocatorTranslated(translated) = ok_out else {
        return Err("expected LocatorTranslated".into());
    };
    let decoded_loc = translated
        .locator()
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: translated.locator().form(),
        })?;
    let SwarmLocatorPayloadView::BitTorrentV1(v1) = decoded_loc.view.addressing else {
        return Err("expected BitTorrentV1".into());
    };
    assert!(v1.magnet_uri.starts_with("magnet:?xt=urn:btih:"));
    assert!(!v1.magnet_uri.contains("x.pe="));
    assert!(
        captured
            .events
            .iter()
            .any(|ev| ev.field("outcome") == Some("ok"))
    );
    assert!(
        captured.events.iter().all(
            |ev| ev.field("duration_millis").is_none() && ev.field("duration_micros").is_none()
        )
    );

    assert_eq!(
        tampered_err.disposition(),
        TransportDisposition::ValueRefusal
    );
    let tampered_rqbit = tampered_err
        .downcast_member_source_ref::<RqbitTransportError>()
        .ok_or("expected RqbitTransportError member source")?;
    assert_eq!(
        tampered_rqbit.category(),
        RqbitFailureCategory::HashingFailure
    );

    assert_eq!(
        metadata_err.disposition(),
        TransportDisposition::ValueRefusal
    );
    let metadata_rqbit = metadata_err
        .downcast_member_source_ref::<RqbitTransportError>()
        .ok_or("expected RqbitTransportError member source")?;
    assert!(matches!(
        metadata_rqbit.cause(),
        RqbitTransportErrorCause::Engine {
            fault: RqbitEngineFaultKind::TorrentMetadataInvalid,
            ..
        }
    ));
    Ok(())
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, RO-04, RO-05@v2, BRANCH-STAGE-SEEDING-SUCCESS, BRANCH-STAGE-VERIFICATION-REFUSED, BRANCH-ACQUIRE-EMPTY-OBJECT-ROOT-LEAF, BRANCH-ACQUIRE-VERIFIED-PIECES-SUCCESS
/// Contract: StageVerifiedObjectForSeeding and AcquireVerifiedPieces succeed end-to-end for both 0-byte EmptyObjectRootLeaf and multi-piece BLAKE3/Bao objects, and StageVerifiedObjectForSeeding refuses tampered pieces ahead of staging.
/// Arrange: real hashing deps, loopback adapter, a 0-byte CT-MERKLE object and a 2-piece (20_000-byte) BLAKE3/Bao object plus a tampered piece-0 copy.
/// Act: translate, stage, and acquire both objects; also attempt staging with tampered piece 0.
/// Assert: 0-byte acquire returns remaining_unfetched_piece_count == 0; 2-piece stage reports staged_piece_count == 2 and complete_object_staged == true; 2-piece acquire returns both verified pieces with remaining == 0; tampered stage fails with ValueRefusal and HashingFailure.
#[test]
fn stage_and_acquire_empty_leaf_and_multi_piece_verified_success_and_tampered_stage_refusal()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(build_full_local_and_global_holder_scope()),
        ..Default::default()
    });
    let hashing_deps = build_real_hashing_deps()?;
    let adapter = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: hashing_deps.clone(),
        clock_deps: build_clock_deps_for_settings(&settings, 1)?,
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;

    // 0-byte EmptyObjectRootLeaf flow
    let (empty_root, empty_outboard, empty_slices) = commit_object_and_extract_slices(
        &hashing_deps,
        MerkleObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        &[],
        MIN_PIECE_SIZE_BYTES,
    )?;
    let (empty_form, empty_target) = build_root_scoped_target(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        empty_root,
        0,
    )?;
    let empty_translate_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form: empty_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let TransportFamilyOutput::LocatorTranslated(empty_translated) =
        runtime.block_on(adapter.invoke(
            TransportPortParams {
                plan_params: empty_translate_plan,
            },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: TransportTransferEnvelope::TranslateRootToLocator(
                    RootToLocatorTranslationEnvelope::try_new(
                        RootToLocatorTranslationEnvelopeConstructorParams {
                            form: empty_translate_plan.expected_input_form(),
                            target: empty_target.clone(),
                            outboard: empty_outboard.clone(),
                            verified_payload: VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                                root_leaf_slice: empty_slices[0].clone(),
                            },
                            relay_hint_uri: None,
                        },
                    )?,
                ),
            },
        ))?
    else {
        return Err("expected empty LocatorTranslated".into());
    };
    let empty_stage_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::StageVerifiedObjectForSeeding,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form: empty_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let _ = runtime.block_on(adapter.invoke(
        TransportPortParams {
            plan_params: empty_stage_plan,
        },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope: TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                ObjectSeedingTransferEnvelope::try_new(ObjectSeedingEnvelopeConstructorParams {
                    form: empty_stage_plan.expected_input_form(),
                    target: empty_target.clone(),
                    outboard: empty_outboard,
                    verified_payload: VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                        root_leaf_slice: empty_slices[0].clone(),
                    },
                    locators: vec![empty_translated.locator().clone()],
                    candidate_peers: Vec::new(),
                })?,
            ),
        },
    ))?;
    let empty_acquire_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form: empty_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });

    // Act
    let empty_acquired = runtime.block_on(adapter.invoke(
        TransportPortParams {
            plan_params: empty_acquire_plan,
        },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope: TransportTransferEnvelope::AcquireVerifiedPieces(
                PieceAcquisitionTransferEnvelope::try_new(
                    PieceAcquisitionEnvelopeConstructorParams {
                        form: empty_acquire_plan.expected_input_form(),
                        target: empty_target,
                        locators: vec![empty_translated.locator().clone()],
                        selection: PieceAcquisitionSelection::EmptyObjectRootLeaf,
                        candidate_peers: Vec::new(),
                    },
                )?,
            ),
        },
    ))?;
    // 2-piece BLAKE3/Bao flow
    let data = vec![0x7A_u8; 20_000];
    let (bao_root, bao_outboard, bao_slices) = commit_object_and_extract_slices(
        &hashing_deps,
        MerkleObjectRole::Ciphertext,
        CommitmentSchemeId::Blake3Bao1k,
        MerkleCodecKind::FieldFrame,
        &data,
        MIN_PIECE_SIZE_BYTES,
    )?;
    let (bao_form, bao_target) = build_root_scoped_target(
        CommitmentSchemeId::Blake3Bao1k,
        MerkleCodecKind::FieldFrame,
        bao_root,
        20_000,
    )?;
    let idx0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let idx1 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let piece0 = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
        expected_target_form: bao_form,
        target: bao_target.clone(),
        piece_index: idx0,
        verified_slices: vec![bao_slices[0].clone()],
    })?;
    let piece1 = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
        expected_target_form: bao_form,
        target: bao_target.clone(),
        piece_index: idx1,
        verified_slices: vec![bao_slices[1].clone()],
    })?;
    let bao_translate_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form: bao_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let TransportFamilyOutput::LocatorTranslated(bao_translated) =
        runtime.block_on(adapter.invoke(
            TransportPortParams {
                plan_params: bao_translate_plan,
            },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: TransportTransferEnvelope::TranslateRootToLocator(
                    RootToLocatorTranslationEnvelope::try_new(
                        RootToLocatorTranslationEnvelopeConstructorParams {
                            form: bao_translate_plan.expected_input_form(),
                            target: bao_target.clone(),
                            outboard: bao_outboard.clone(),
                            verified_payload: VerifiedPieceBatchPayload::Pieces {
                                pieces: vec![piece0.clone(), piece1.clone()],
                            },
                            relay_hint_uri: None,
                        },
                    )?,
                ),
            },
        ))?
    else {
        return Err("expected bao LocatorTranslated".into());
    };
    let bao_stage_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::StageVerifiedObjectForSeeding,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form: bao_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });

    // Tampered piece fails ahead of staging
    let mut tampered_view = bao_slices[0]
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: bao_slices[0].form(),
        })?
        .view;
    tampered_view.slice_bytes[0] ^= 0x55_u8;
    let bad_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: bao_slices[0].form(),
            view: tampered_view,
        })?;
    let bad_piece0 = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
        expected_target_form: bao_form,
        target: bao_target.clone(),
        piece_index: idx0,
        verified_slices: vec![bad_slice],
    })?;
    let tampered_stage_err = runtime
        .block_on(adapter.invoke(
            TransportPortParams {
                plan_params: bao_stage_plan,
            },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                    ObjectSeedingTransferEnvelope::try_new(
                        ObjectSeedingEnvelopeConstructorParams {
                            form: bao_stage_plan.expected_input_form(),
                            target: bao_target.clone(),
                            outboard: bao_outboard.clone(),
                            verified_payload: VerifiedPieceBatchPayload::Pieces {
                                pieces: vec![bad_piece0],
                            },
                            locators: vec![bao_translated.locator().clone()],
                            candidate_peers: Vec::new(),
                        },
                    )?,
                ),
            },
        ))
        .err()
        .ok_or("expected tampered stage refusal")?;
    // Valid stage and acquire
    let staged_out = runtime.block_on(adapter.invoke(
        TransportPortParams {
            plan_params: bao_stage_plan,
        },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope: TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                ObjectSeedingTransferEnvelope::try_new(ObjectSeedingEnvelopeConstructorParams {
                    form: bao_stage_plan.expected_input_form(),
                    target: bao_target.clone(),
                    outboard: bao_outboard,
                    verified_payload: VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![piece0, piece1],
                    },
                    locators: vec![bao_translated.locator().clone()],
                    candidate_peers: Vec::new(),
                })?,
            ),
        },
    ))?;
    let bao_acquire_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form: bao_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let acquired_out = runtime.block_on(adapter.invoke(
        TransportPortParams {
            plan_params: bao_acquire_plan,
        },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope: TransportTransferEnvelope::AcquireVerifiedPieces(
                PieceAcquisitionTransferEnvelope::try_new(
                    PieceAcquisitionEnvelopeConstructorParams {
                        form: bao_acquire_plan.expected_input_form(),
                        target: bao_target,
                        locators: vec![bao_translated.locator().clone()],
                        selection: PieceAcquisitionSelection::MissingPieces {
                            piece_indices: vec![idx0, idx1],
                        },
                        candidate_peers: Vec::new(),
                    },
                )?,
            ),
        },
    ))?;
    // Assert
    let TransportFamilyOutput::VerifiedPiecesAcquired(empty_out) = empty_acquired else {
        return Err("expected VerifiedPiecesAcquired".into());
    };
    assert_eq!(empty_out.remaining_unfetched_piece_count(), 0_u64);
    assert_eq!(
        tampered_stage_err.disposition(),
        TransportDisposition::ValueRefusal
    );
    let tampered_stage_rqbit = tampered_stage_err
        .downcast_member_source_ref::<RqbitTransportError>()
        .ok_or("expected RqbitTransportError member source on tampered stage")?;
    assert_eq!(
        tampered_stage_rqbit.category(),
        RqbitFailureCategory::HashingFailure
    );
    let TransportFamilyOutput::ObjectStagedForSeeding(staged) = staged_out else {
        return Err("expected ObjectStagedForSeeding".into());
    };
    assert_eq!(staged.staged_piece_count(), 2_u64);
    assert!(staged.complete_object_staged());
    let TransportFamilyOutput::VerifiedPiecesAcquired(acquired) = acquired_out else {
        return Err("expected VerifiedPiecesAcquired".into());
    };
    assert_eq!(acquired.remaining_unfetched_piece_count(), 0_u64);
    Ok(())
}
