//! Unit tests for peer-connection bounds, post-SHA-1 Merkle corruption rejection,
//! bounded exponential-backoff retries, and resumable transfer interruption in [`super`].

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole};
use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceIndexConstructorParamsOverrides, build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerView, DiscoverySourceId, Ipv4PeerEndpoint,
    SwarmCodecKind, SwarmLocatorKind,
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

use crate::error::{RqbitFailureCategory, RqbitTransportError};
use crate::settings::RqbitTransportSettingsOverrides;

use super::engine::EngineTestFault;
use super::test_fixtures::{
    build_clock_deps_for_settings, build_loopback_settings, build_real_hashing_deps,
    build_root_scoped_target, commit_object_and_extract_slices, default_key,
};
use super::{
    RQBIT_TRANSPORT_TELEMETRY_TARGET, RqbitTransportAdapter, RqbitTransportAdapterConstructorParams,
};

fn build_global_candidate_peers(
    root: protocol_products::merkle_commitment::MerkleRoot,
    scheme_id: CommitmentSchemeId,
    count: u8,
) -> Result<Vec<CandidatePeerProduct>, Box<dyn std::error::Error>> {
    let mut peers = Vec::new();
    for idx in 1_u8..=count {
        let peer = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
            form: CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            view: CandidatePeerView {
                source_id: DiscoverySourceId::Dht,
                object_root: root,
                endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                    octets: [1, 1, 1, idx],
                    port: 6881_u16.saturating_add(u16::from(idx)),
                }),
            },
        })?;
        peers.push(peer);
    }
    Ok(peers)
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-ACQUIRE-PEER-BOUND-AND-MERKLE-REJECTED, BRANCH-ACQUIRE-RETRY-BACKOFF-AND-INTERRUPTION, BRANCH-STAGE-RETRY-BACKOFF-OR-ENGINE-INTERRUPTION
/// Contract: AcquireVerifiedPieces emits setting-named peer-bound events and rejects post-SHA-1 Merkle-corrupt pieces with ValueRefusal + HashingFailure, and both AcquireVerifiedPieces and StageVerifiedObjectForSeeding execute bounded exponential-backoff wait_clock_retry emitting retry and deadline events before halting cleanly at verified piece boundaries.
/// Arrange: loopback adapter with max_peer_connections_per_object == 1, call_deadline_millis == 2_000, retry_initial_backoff_millis == 250, retry_backoff_ceiling_millis == 500, max_retry_attempts == 2, 3 candidate peers, a tight-deadline adapter (call_deadline_millis == 1_000, retry_initial_backoff_millis == 1_000, max_retry_attempts == 1), and armed telemetry-capture guards.
/// Act: (1) stage 2-piece object and acquire with CorruptAcquiredPiece { piece_index: Some(1) } and 3 candidate peers; (2) acquire with DisconnectAfterVerifiedPieces { verified_before_disconnect: 1 }; (3) stage with ForceStageEngineInterruption; (4) acquire on the tight-deadline adapter to trigger CallDeadlineElapsed.
/// Assert: (1) emits max_peer_connections_per_object bound event and rejects piece 1 with ValueRefusal downcasting to RqbitTransportError(HashingFailure); (2) and (3) emit retry_backoff events naming retry_initial_backoff_millis / retry_backoff_ceiling_millis / max_retry_attempts and return PreEffectFailure downcasting to RqbitTransportError with resumable_progress(); (4) emits deadline_elapsed event naming call_deadline_millis and returns PreEffectFailure.
#[test]
fn acquire_and_stage_peer_bounds_merkle_rejection_retry_backoff_and_interruption()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let settings = build_loopback_settings(RqbitTransportSettingsOverrides {
        max_peer_connections_per_object: Some(1),
        max_total_peer_connections: Some(2),
        call_deadline_millis: Some(2_000),
        retry_initial_backoff_millis: Some(250),
        retry_backoff_ceiling_millis: Some(500),
        max_retry_attempts: Some(2),
        ..Default::default()
    });
    let hashing_deps = build_real_hashing_deps()?;
    let adapter = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: settings.clone(),
        hashing_deps: hashing_deps.clone(),
        clock_deps: build_clock_deps_for_settings(&settings, 50)?,
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;

    let data = vec![0x51_u8; 20_000];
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
    let idx0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let idx1 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let piece0 = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
        expected_target_form: target_form,
        target: target.clone(),
        piece_index: idx0,
        verified_slices: vec![slices[0].clone()],
    })?;
    let piece1 = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
        expected_target_form: target_form,
        target: target.clone(),
        piece_index: idx1,
        verified_slices: vec![slices[1].clone()],
    })?;
    let translate_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::TranslateRootToLocator,
            target_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let TransportFamilyOutput::LocatorTranslated(translated) = runtime.block_on(adapter.invoke(
        TransportPortParams {
            plan_params: translate_plan,
        },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope: TransportTransferEnvelope::TranslateRootToLocator(
                RootToLocatorTranslationEnvelope::try_new(
                    RootToLocatorTranslationEnvelopeConstructorParams {
                        form: translate_plan.expected_input_form(),
                        target: target.clone(),
                        outboard: outboard.clone(),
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
        return Err("expected LocatorTranslated".into());
    };
    let stage_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::StageVerifiedObjectForSeeding,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let stage_envelope = TransportTransferEnvelope::StageVerifiedObjectForSeeding(
        ObjectSeedingTransferEnvelope::try_new(ObjectSeedingEnvelopeConstructorParams {
            form: stage_plan.expected_input_form(),
            target: target.clone(),
            outboard,
            verified_payload: VerifiedPieceBatchPayload::Pieces {
                pieces: vec![piece0, piece1],
            },
            locators: vec![translated.locator().clone()],
            candidate_peers: Vec::new(),
        })?,
    );
    let _ = runtime.block_on(adapter.invoke(
        TransportPortParams {
            plan_params: stage_plan,
        },
        TransportPortPayload {
            execution_context: TransportExecutionContext {
                idempotency_key: default_key(),
            },
            envelope: stage_envelope.clone(),
        },
    ))?;

    let acquire_plan =
        TransportStagePlanParams::from_operation_plan(AdmittedTransportStagePlanParams {
            operation_plan: TransportStageOperationPlan::Dialing {
                operation_kind: TransportDialingOperationKind::AcquireVerifiedPieces,
                peer_dial_policy: TransportPeerDialPolicy::GlobalUnicastAdmitted,
            },
            target_form,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let candidate_peers = build_global_candidate_peers(
        target.decoded_root(),
        CommitmentSchemeId::CtMerkle512_4kV1,
        3,
    )?;
    let acquire_envelope = TransportTransferEnvelope::AcquireVerifiedPieces(
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: acquire_plan.expected_input_form(),
            target,
            locators: vec![translated.locator().clone()],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![idx0, idx1],
            },
            candidate_peers,
        })?,
    );

    // Act 1: peer bound reached + post-SHA-1 Merkle rejection
    let guard_corrupt = arm(ArmCaptureParams {
        targets: vec![RQBIT_TRANSPORT_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    });
    adapter
        .engine
        .inner
        .set_test_fault(EngineTestFault::CorruptAcquiredPiece {
            piece_index: Some(1),
        });
    let corrupt_err = runtime
        .block_on(adapter.invoke(
            TransportPortParams {
                plan_params: acquire_plan,
            },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: acquire_envelope.clone(),
            },
        ))
        .err()
        .ok_or("expected Merkle corruption refusal")?;
    let captured_corrupt = guard_corrupt.finish();

    // Act 2: disconnect retry backoff & resumable interruption
    let guard_retry = arm(ArmCaptureParams {
        targets: vec![RQBIT_TRANSPORT_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    });
    adapter
        .engine
        .inner
        .set_test_fault(EngineTestFault::DisconnectAfterVerifiedPieces {
            verified_before_disconnect: 1,
        });
    let disconnect_err = runtime
        .block_on(adapter.invoke(
            TransportPortParams {
                plan_params: acquire_plan,
            },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: acquire_envelope.clone(),
            },
        ))
        .err()
        .ok_or("expected resumable transfer interruption")?;
    let captured_retry = guard_retry.finish();

    // Act 3: stage retry backoff & interruption
    let guard_stage_retry = arm(ArmCaptureParams {
        targets: vec![RQBIT_TRANSPORT_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    });
    adapter
        .engine
        .inner
        .set_test_fault(EngineTestFault::ForceStageEngineInterruption);
    let stage_int_err = runtime
        .block_on(adapter.invoke(
            TransportPortParams {
                plan_params: stage_plan,
            },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: stage_envelope,
            },
        ))
        .err()
        .ok_or("expected stage interruption")?;
    let captured_stage_retry = guard_stage_retry.finish();

    // Act 4: tight-deadline elapsed event
    let tight_settings = build_loopback_settings(RqbitTransportSettingsOverrides {
        call_deadline_millis: Some(1_000),
        retry_initial_backoff_millis: Some(1_000),
        retry_backoff_ceiling_millis: Some(1_000),
        max_retry_attempts: Some(1),
        ..Default::default()
    });
    let tight_adapter = RqbitTransportAdapter::try_new(RqbitTransportAdapterConstructorParams {
        settings: tight_settings.clone(),
        hashing_deps,
        clock_deps: build_clock_deps_for_settings(&tight_settings, 50)?,
    })?;
    let guard_deadline = arm(ArmCaptureParams {
        targets: vec![RQBIT_TRANSPORT_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    });
    let deadline_err = runtime
        .block_on(tight_adapter.invoke(
            TransportPortParams {
                plan_params: acquire_plan,
            },
            TransportPortPayload {
                execution_context: TransportExecutionContext {
                    idempotency_key: default_key(),
                },
                envelope: acquire_envelope,
            },
        ))
        .err()
        .ok_or("expected call deadline elapsed")?;
    let captured_deadline = guard_deadline.finish();

    // Assert
    assert_eq!(
        corrupt_err.disposition(),
        TransportDisposition::ValueRefusal
    );
    let corrupt_rqbit = corrupt_err
        .downcast_member_source_ref::<RqbitTransportError>()
        .ok_or("expected RqbitTransportError on Merkle corruption")?;
    assert_eq!(
        corrupt_rqbit.category(),
        RqbitFailureCategory::HashingFailure
    );
    assert!(captured_corrupt.events.iter().any(|ev| {
        ev.field("event_kind") == Some("bound_reached")
            && ev.field("setting") == Some("max_peer_connections_per_object")
    }));

    assert_eq!(
        disconnect_err.disposition(),
        TransportDisposition::PreEffectFailure
    );
    let disconnect_rqbit = disconnect_err
        .downcast_member_source_ref::<RqbitTransportError>()
        .ok_or("expected RqbitTransportError on disconnect")?;
    let progress = disconnect_rqbit
        .resumable_progress()
        .ok_or("expected resumable_progress on disconnect")?;
    assert_eq!(progress.verified_piece_count(), 1_u64);
    assert_eq!(progress.next_missing_piece_index(), Some(idx1));
    assert!(captured_retry.events.iter().any(|ev| {
        ev.field("event_kind") == Some("retry_backoff")
            && ev.field("setting_initial") == Some("retry_initial_backoff_millis")
            && ev.field("setting_ceiling") == Some("retry_backoff_ceiling_millis")
            && ev.field("setting_max_attempts") == Some("max_retry_attempts")
    }));

    assert_eq!(
        stage_int_err.disposition(),
        TransportDisposition::PreEffectFailure
    );
    let stage_rqbit = stage_int_err
        .downcast_member_source_ref::<RqbitTransportError>()
        .ok_or("expected RqbitTransportError on stage interruption")?;
    assert!(stage_rqbit.resumable_progress().is_some());
    assert!(captured_stage_retry.events.iter().any(|ev| {
        ev.field("event_kind") == Some("retry_backoff")
            && ev.field("setting_initial") == Some("retry_initial_backoff_millis")
            && ev.field("setting_ceiling") == Some("retry_backoff_ceiling_millis")
            && ev.field("setting_max_attempts") == Some("max_retry_attempts")
    }));

    assert_eq!(
        deadline_err.disposition(),
        TransportDisposition::PreEffectFailure
    );
    assert!(captured_deadline.events.iter().any(|ev| {
        ev.field("event_kind") == Some("deadline_elapsed")
            && ev.field("setting") == Some("call_deadline_millis")
    }));
    Ok(())
}
