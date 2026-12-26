//! Corruption/interruption-resume violation and end-to-end verification tests for `run_transport_port_contract` over `TransportPortSubstitute` (`SW-01`, `EC-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    build_deployment_id, build_deployment_id_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::{
    PieceGeometryForm, PieceIndexConstructorParamsOverrides, build_piece_index,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::call::{TransportCallDepsOverrides, build_transport_call_deps};
use crate::declaration::{
    TransportDeclarationOverrides, TransportFormSampleParamsOverrides, TransportIdentifier,
    TransportObjectKind, TransportOperationKind, TransportStagePlanParamsOverrides,
    build_transport_declaration, build_transport_form_sample_params,
    build_transport_stage_plan_params,
};
use crate::error::{
    TransportDisposition, TransportError, TransportInterruptionReason,
    TransportNetworkOperationKind, TransportObjectErrorScope,
    TransportPieceMerkleVerificationRefusalParams, TransportPieceVerificationFailureReason,
    TransportResumableTransferInterruptedParams, TransportResumableWindowProgress,
    TransportWindowProgressParams, TransportWindowProgressState, VerifiedWindowPieceCount,
};
use crate::port::SharedTransportPort;

use super::test::drive_bounded_future;
use super::test_defective_port::{ScriptedDefectMode, ScriptedDefectivePort};
use super::{
    RunTransportPortContractDepsOverrides, RunTransportPortContractParamsOverrides,
    RunTransportPortContractPayloadOverrides, TransportDisconnectRuleOverrides,
    TransportPieceCorruptionRuleOverrides, TransportPortContractPhase,
    TransportPortContractViolation, TransportPortSubstituteConstructorParamsOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, TransportSimulatedWireFraming,
    TransportSubstituteFaultPersistence, TransportSubstituteServiceState,
    build_run_transport_port_contract_deps, build_run_transport_port_contract_params,
    build_run_transport_port_contract_payload, build_transport_disconnect_rule,
    build_transport_piece_corruption_rule, build_transport_port_substitute,
    build_transport_simulated_swarm, run_transport_port_contract,
};

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-VERIFIED@v4
/// Contract: run_transport_port_contract verifies producer and consumer contracts, TranslateRootToLocator determinism and ciphertext-versus-sidecar target isolation, multi-homed compatible-locator shared-object retrieval, incremental multi-window staging and acquisition, direct least-authority holder-scope and receipt gating, post-transport streaming Merkle corrupted-piece refusal, and interrupted-window PreEffectFailure resumption over TransportPortSubstitute.
/// Arrange: a multi-protocol Rqbit declaration admitting DeploymentCiphertext, HeaderSidecar, and RootScopedCiphertext across BitTorrentV1 and MerkleStreamNative, executed both in single-substitute in-place mode (peer_seed_port: None) and in companion seeder/leecher mode sharing one TransportSimulatedSwarm (peer_seed_port: Some).
/// Act: execute run_transport_port_contract across both in-place and companion-seeded TransportPortSubstitute topologies.
/// Assert: both runs return Ok(RunTransportPortContractSuccessReturn) with positive verified counts across producer, consumer, translation determinism, multi-homed object sharing, incremental windows, corrupted-piece Merkle refusals, resumable interruptions, and holder-scope refusals.
#[test]
fn run_transport_port_contract_verifies_substitute_in_place_and_across_shared_peer_swarm() {
    // Arrange
    let declaration = build_transport_declaration(TransportDeclarationOverrides {
        identifier: Some(TransportIdentifier::Rqbit),
        accepted_object_kinds: Some(BTreeSet::from([
            TransportObjectKind::DeploymentCiphertext,
            TransportObjectKind::HeaderSidecar,
            TransportObjectKind::RootScopedCiphertext,
        ])),
        accepted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        accepted_locator_kinds: Some(BTreeSet::from([
            SwarmLocatorKind::BitTorrentV1,
            SwarmLocatorKind::MerkleStreamNative,
        ])),
        accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
        accepted_swarm_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        accepted_geometry_forms: Some(BTreeSet::from([PieceGeometryForm::ALL[0]])),
        accepted_peer_dial_policies: Some(BTreeSet::from([
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ])),
        ..Default::default()
    });
    let params =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            declaration: Some(declaration.clone()),
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(1),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload = build_run_transport_port_contract_payload(
        RunTransportPortContractPayloadOverrides::default(),
    );

    let in_place_swarm =
        build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let in_place_subject: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            simulated_swarm: Some(in_place_swarm.clone()),
            ..Default::default()
        },
    ));
    let in_place_corrupt: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(TransportSubstituteServiceState::CorruptedPieceFault(
                build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
                    wire_framing: Some(TransportSimulatedWireFraming::LegacySha1PieceHashPassed),
                    persistence: Some(TransportSubstituteFaultPersistence::Permanent),
                    ..Default::default()
                }),
            )),
            simulated_swarm: Some(in_place_swarm.clone()),
            ..Default::default()
        },
    ));
    let in_place_interrupt: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides {
                    verified_pieces_before_interruption: Some(1),
                    persistence: Some(TransportSubstituteFaultPersistence::OneShot),
                    ..Default::default()
                }),
            )),
            simulated_swarm: Some(in_place_swarm.clone()),
            ..Default::default()
        },
    ));
    let in_place_narrowed: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(params.narrowed_holder_scope.clone())),
            simulated_swarm: Some(in_place_swarm),
            ..Default::default()
        },
    ));
    let in_place_deps = build_run_transport_port_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, in_place_subject)]),
            TransportCallDepsOverrides,
        ),
        in_place_corrupt,
        in_place_interrupt,
        in_place_narrowed,
        RunTransportPortContractDepsOverrides::default(),
    );

    let shared_swarm =
        build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let peer_seeder: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            simulated_swarm: Some(shared_swarm.clone()),
            ..Default::default()
        },
    ));
    let peer_leecher: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            simulated_swarm: Some(shared_swarm.clone()),
            ..Default::default()
        },
    ));
    let peer_corrupt: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(TransportSubstituteServiceState::CorruptedPieceFault(
                build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
                    wire_framing: Some(TransportSimulatedWireFraming::NativeStreamingFrameReceived),
                    persistence: Some(TransportSubstituteFaultPersistence::Permanent),
                    ..Default::default()
                }),
            )),
            simulated_swarm: Some(shared_swarm.clone()),
            ..Default::default()
        },
    ));
    let peer_interrupt: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides {
                    verified_pieces_before_interruption: Some(1),
                    persistence: Some(TransportSubstituteFaultPersistence::OneShot),
                    ..Default::default()
                }),
            )),
            simulated_swarm: Some(shared_swarm.clone()),
            ..Default::default()
        },
    ));
    let peer_narrowed: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration),
            holder_scope: Some(Some(params.narrowed_holder_scope.clone())),
            simulated_swarm: Some(shared_swarm),
            ..Default::default()
        },
    ));
    let peer_deps = build_run_transport_port_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, peer_leecher)]),
            TransportCallDepsOverrides,
        ),
        peer_corrupt,
        peer_interrupt,
        peer_narrowed,
        RunTransportPortContractDepsOverrides {
            peer_seed_port: Some(Some(peer_seeder)),
        },
    );

    // Act
    let in_place_summary = drive_bounded_future(run_transport_port_contract(
        &in_place_deps,
        params.clone(),
        payload.clone(),
    ))
    .expect("in-place TransportPortSubstitute passes full port contract");
    let peer_summary =
        drive_bounded_future(run_transport_port_contract(&peer_deps, params, payload))
            .expect("seeder/leecher TransportPortSubstitute pair passes full port contract");

    // Assert
    for summary in [in_place_summary, peer_summary] {
        assert_eq!(summary.identifier, TransportIdentifier::Rqbit);
        assert_eq!(summary.producer_summary.verified_admitted_form_count, 18);
        assert!(summary.consumer_summary.verified_accepted_sample_count >= 18);
        assert!(summary.verified_translation_determinism_count >= 2);
        assert!(summary.verified_multi_homed_object_count >= 2);
        assert!(summary.verified_incremental_window_count >= 2);
        assert!(summary.verified_piece_corruption_refusal_count >= 1);
        assert!(summary.verified_resumable_interruption_count >= 1);
        assert!(summary.verified_holder_scope_refusal_count >= 3);
    }
} // run_transport_port_contract_verifies_substitute_in_place_and_across_shared_peer_swarm

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v4
/// Contract: run_transport_port_contract fails closed when corrupted_piece_port accepts a corrupted piece or misclassifies its refusal outside ValueRefusal PieceMerkleVerificationRefusal, or when interrupted_transfer_port fails to interrupt, misclassifies its interruption outside PreEffectFailure, or reports invalid TransportResumableWindowProgress.
/// Arrange: narrowed Rqbit declaration, healthy subject and narrowed-scope ports, and a five-case table of defective corruption and interruption collaborator configurations paired with whole expected TransportPortContractViolation outcomes.
/// Act: execute run_transport_port_contract across all five corruption and interruption-resume violation cases.
/// Assert: every case returns its exact whole-equal Err(TransportPortContractViolation).
#[test]
fn run_transport_port_contract_detects_piece_corruption_and_interruption_resume_violations() {
    // Arrange
    let declaration = build_transport_declaration(TransportDeclarationOverrides {
        accepted_object_kinds: Some(BTreeSet::from([TransportObjectKind::DeploymentCiphertext])),
        accepted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        accepted_merkle_codecs: Some(BTreeSet::from([MerkleCodecKind::FieldFrame])),
        accepted_swarm_codecs: Some(BTreeSet::from([SwarmCodecKind::FieldFrame])),
        accepted_geometry_forms: Some(BTreeSet::from([PieceGeometryForm::ALL[0]])),
        accepted_peer_dial_policies: Some(BTreeSet::from([
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ])),
        ..Default::default()
    });
    let params =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            declaration: Some(declaration.clone()),
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(1),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload = build_run_transport_port_contract_payload(
        RunTransportPortContractPayloadOverrides::default(),
    );
    let key = payload.execution_context.idempotency_key;
    let p0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let p1 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let narrowed_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            holder_scope: Some(Some(params.narrowed_holder_scope.clone())),
            ..Default::default()
        },
    ));
    let permanent_corrupt_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            initial_state: Some(TransportSubstituteServiceState::CorruptedPieceFault(
                build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
                    persistence: Some(TransportSubstituteFaultPersistence::Permanent),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    ));
    let unused_interrupt_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides::default()),
            )),
            ..Default::default()
        },
    ));
    let sw1 = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let sw2 = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let sw3 = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let sw4 = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let sw5 = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let acquire_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());

    let cases = [
        (
            "BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v2:lax_corrupt_port",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(build_transport_port_substitute(
                            TransportPortSubstituteConstructorParamsOverrides {
                                declaration: Some(declaration.clone()),
                                simulated_swarm: Some(sw1.clone()),
                                ..Default::default()
                            },
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                Arc::new(build_transport_port_substitute(
                    TransportPortSubstituteConstructorParamsOverrides {
                        simulated_swarm: Some(sw1),
                        ..Default::default()
                    },
                )),
                Arc::clone(&unused_interrupt_port),
                Arc::clone(&narrowed_port),
                RunTransportPortContractDepsOverrides::default(),
            ),
            TransportPortContractViolation::ExpectedPortRefusalAccepted {
                phase: TransportPortContractPhase::CorruptedPieceMerkleRefusal,
                stage_plan_params: Box::new(acquire_plan),
                output_form: acquire_plan.computed_output_form(),
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v2:wrong_corrupt_disposition",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(build_transport_port_substitute(
                            TransportPortSubstituteConstructorParamsOverrides {
                                declaration: Some(declaration.clone()),
                                simulated_swarm: Some(sw2.clone()),
                                ..Default::default()
                            },
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                Arc::new(build_transport_port_substitute(
                    TransportPortSubstituteConstructorParamsOverrides {
                        initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                            build_transport_disconnect_rule(
                                TransportDisconnectRuleOverrides::default(),
                            ),
                        )),
                        simulated_swarm: Some(sw2),
                        ..Default::default()
                    },
                )),
                unused_interrupt_port,
                Arc::clone(&narrowed_port),
                RunTransportPortContractDepsOverrides::default(),
            ),
            TransportPortContractViolation::UnexpectedPortRefusalShape {
                phase: TransportPortContractPhase::CorruptedPieceMerkleRefusal,
                expected_disposition: TransportDisposition::ValueRefusal,
                actual_disposition: TransportDisposition::PreEffectFailure,
                error: Box::new(TransportError::resumable_transfer_interrupted(
                    TransportResumableTransferInterruptedParams {
                        member_identifier: Some(TransportIdentifier::Rqbit),
                        idempotency_key: Some(key),
                        network_operation_kind:
                            TransportNetworkOperationKind::AcquireVerifiedPieces,
                        object_scope: TransportObjectErrorScope::DeploymentCiphertext {
                            deployment_id: build_deployment_id(
                                DeploymentIdConstructorParamsOverrides {
                                    view: Some(build_deployment_id_view(
                                        DeploymentIdViewOverrides {
                                            bytes: Some([0x71_u8; BYTES64_IDENTIFIER_BYTES]),
                                        },
                                    )),
                                    ..Default::default()
                                },
                            ),
                            object_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                                bytes: Some([0xF1_u8; 64]),
                                ..Default::default()
                            }),
                        },
                        locator_kind: SwarmLocatorKind::BitTorrentV1,
                        reason: TransportInterruptionReason::PeerDisconnected,
                        progress: TransportResumableWindowProgress::from_window_state(
                            TransportWindowProgressParams {
                                geometry_form: PieceGeometryForm::ALL[0],
                                state: TransportWindowProgressState::MissingPiecesRemain {
                                    verified_pieces: VerifiedWindowPieceCount::WindowCount(1),
                                    next_missing_piece_index: p1,
                                    additional_pieces_beyond_floor: 0,
                                },
                            },
                        ),
                    },
                )),
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v2:non_interrupting_port",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(build_transport_port_substitute(
                            TransportPortSubstituteConstructorParamsOverrides {
                                declaration: Some(declaration.clone()),
                                simulated_swarm: Some(sw3.clone()),
                                ..Default::default()
                            },
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                Arc::clone(&permanent_corrupt_port),
                Arc::new(build_transport_port_substitute(
                    TransportPortSubstituteConstructorParamsOverrides {
                        simulated_swarm: Some(sw3),
                        ..Default::default()
                    },
                )),
                Arc::clone(&narrowed_port),
                RunTransportPortContractDepsOverrides::default(),
            ),
            TransportPortContractViolation::ExpectedPortRefusalAccepted {
                phase: TransportPortContractPhase::InterruptionAndMissingWindowResume,
                stage_plan_params: Box::new(acquire_plan),
                output_form: acquire_plan.computed_output_form(),
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v2:wrong_interrupt_disposition",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(build_transport_port_substitute(
                            TransportPortSubstituteConstructorParamsOverrides {
                                declaration: Some(declaration.clone()),
                                simulated_swarm: Some(sw4.clone()),
                                ..Default::default()
                            },
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                Arc::clone(&permanent_corrupt_port),
                Arc::new(build_transport_port_substitute(
                    TransportPortSubstituteConstructorParamsOverrides {
                        initial_state: Some(TransportSubstituteServiceState::CorruptedPieceFault(
                            build_transport_piece_corruption_rule(
                                TransportPieceCorruptionRuleOverrides {
                                    persistence: Some(
                                        TransportSubstituteFaultPersistence::Permanent,
                                    ),
                                    ..Default::default()
                                },
                            ),
                        )),
                        simulated_swarm: Some(sw4),
                        ..Default::default()
                    },
                )),
                Arc::clone(&narrowed_port),
                RunTransportPortContractDepsOverrides::default(),
            ),
            TransportPortContractViolation::UnexpectedPortRefusalShape {
                phase: TransportPortContractPhase::InterruptionAndMissingWindowResume,
                expected_disposition: TransportDisposition::PreEffectFailure,
                actual_disposition: TransportDisposition::ValueRefusal,
                error: Box::new(TransportError::piece_merkle_verification_refusal(
                    TransportPieceMerkleVerificationRefusalParams {
                        member_identifier: Some(TransportIdentifier::Rqbit),
                        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
                        idempotency_key: Some(key),
                        object_scope: TransportObjectErrorScope::DeploymentCiphertext {
                            deployment_id: build_deployment_id(
                                DeploymentIdConstructorParamsOverrides {
                                    view: Some(build_deployment_id_view(
                                        DeploymentIdViewOverrides {
                                            bytes: Some([0x75_u8; BYTES64_IDENTIFIER_BYTES]),
                                        },
                                    )),
                                    ..Default::default()
                                },
                            ),
                            object_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                                bytes: Some([0xF5_u8; 64]),
                                ..Default::default()
                            }),
                        },
                        merkle_codec_kind: MerkleCodecKind::FieldFrame,
                        swarm_codec_kind: SwarmCodecKind::FieldFrame,
                        offending_piece_index: Some(p0),
                        reason:
                            TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
                    },
                )),
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v2:invalid_window_progress",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(build_transport_port_substitute(
                            TransportPortSubstituteConstructorParamsOverrides {
                                declaration: Some(declaration),
                                simulated_swarm: Some(sw5.clone()),
                                ..Default::default()
                            },
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                permanent_corrupt_port,
                Arc::new(ScriptedDefectivePort::new(
                    build_transport_port_substitute(
                        TransportPortSubstituteConstructorParamsOverrides {
                            simulated_swarm: Some(sw5),
                            ..Default::default()
                        },
                    ),
                    ScriptedDefectMode::InterruptWithAllPiecesVerifiedProgress,
                )),
                narrowed_port,
                RunTransportPortContractDepsOverrides::default(),
            ),
            TransportPortContractViolation::InterruptedWindowProgressInvalid {
                identifier: TransportIdentifier::Rqbit,
                progress: TransportResumableWindowProgress::from_window_state(
                    TransportWindowProgressParams {
                        geometry_form: PieceGeometryForm::ALL[0],
                        state: TransportWindowProgressState::AllPiecesVerified {
                            verified_piece_count: 5,
                        },
                    },
                ),
            },
        ),
    ];

    for (case_name, case_deps, expected_violation) in cases {
        // Act
        let outcome = drive_bounded_future(run_transport_port_contract(
            &case_deps,
            params.clone(),
            payload.clone(),
        ));

        // Assert
        assert_eq!(outcome, Err(expected_violation), "case: {case_name}");
    }
} // run_transport_port_contract_detects_piece_corruption_and_interruption_resume_violations
