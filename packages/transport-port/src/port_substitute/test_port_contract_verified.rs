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
    TransportDeclaration, TransportDeclarationOverrides, TransportFormSampleParamsOverrides,
    TransportIdentifier, TransportObjectKind, TransportOperationKind,
    TransportStagePlanParamsOverrides, build_transport_declaration,
    build_transport_form_sample_params, build_transport_stage_plan_params,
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
    RunTransportPortContractDeps, RunTransportPortContractDepsOverrides,
    RunTransportPortContractParams, RunTransportPortContractParamsOverrides,
    RunTransportPortContractPayload, RunTransportPortContractPayloadOverrides,
    RunTransportPortContractSuccessReturn, TransportDisconnectRuleOverrides,
    TransportPieceCorruptionRuleOverrides, TransportPortContractPhase,
    TransportPortContractViolation, TransportPortSubstituteConstructorParamsOverrides,
    TransportSimulatedSwarm, TransportSimulatedSwarmConstructorParamsOverrides,
    TransportSimulatedWireFraming, TransportSubstituteFaultPersistence,
    TransportSubstituteServiceState, build_run_transport_port_contract_deps,
    build_run_transport_port_contract_params, build_run_transport_port_contract_payload,
    build_transport_disconnect_rule, build_transport_piece_corruption_rule,
    build_transport_port_substitute, build_transport_simulated_swarm, run_transport_port_contract,
};

fn build_one_sample_contract_inputs(
    declaration: TransportDeclaration,
) -> (
    RunTransportPortContractParams,
    RunTransportPortContractPayload,
) {
    let params =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            declaration: Some(declaration),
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
    (params, payload)
}

fn build_multi_protocol_contract_inputs() -> (
    TransportDeclaration,
    RunTransportPortContractParams,
    RunTransportPortContractPayload,
) {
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
    let (params, payload) = build_one_sample_contract_inputs(declaration.clone());
    (declaration, params, payload)
}

fn assert_full_contract_summary(summary: RunTransportPortContractSuccessReturn) {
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

struct NarrowedFaultFixture {
    declaration: TransportDeclaration,
    params: RunTransportPortContractParams,
    payload: RunTransportPortContractPayload,
    swarm: TransportSimulatedSwarm,
    permanent_corrupt_port: SharedTransportPort,
    unused_interrupt_port: SharedTransportPort,
    narrowed_port: SharedTransportPort,
}

fn build_ciphertext_scope(dep_fill: u8, root_fill: u8) -> TransportObjectErrorScope {
    TransportObjectErrorScope::DeploymentCiphertext {
        deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides {
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([dep_fill; BYTES64_IDENTIFIER_BYTES]),
            })),
            ..Default::default()
        }),
        object_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
            bytes: Some([root_fill; 64]),
            ..Default::default()
        }),
    }
}

fn build_fault_port(
    state: TransportSubstituteServiceState,
    swarm: Option<TransportSimulatedSwarm>,
) -> SharedTransportPort {
    Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            initial_state: Some(state),
            simulated_swarm: swarm,
            ..Default::default()
        },
    ))
}

fn build_narrowed_fault_fixture() -> NarrowedFaultFixture {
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
    let (params, payload) = build_one_sample_contract_inputs(declaration.clone());
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let permanent_corrupt_port = build_fault_port(
        TransportSubstituteServiceState::CorruptedPieceFault(
            build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
                persistence: Some(TransportSubstituteFaultPersistence::Permanent),
                ..Default::default()
            }),
        ),
        None,
    );
    let unused_interrupt_port = build_fault_port(
        TransportSubstituteServiceState::DisconnectFault(build_transport_disconnect_rule(
            TransportDisconnectRuleOverrides::default(),
        )),
        None,
    );
    let narrowed_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            holder_scope: Some(Some(params.narrowed_holder_scope.clone())),
            ..Default::default()
        },
    ));
    NarrowedFaultFixture {
        declaration,
        params,
        payload,
        swarm,
        permanent_corrupt_port,
        unused_interrupt_port,
        narrowed_port,
    }
}

fn build_fault_case_deps(
    fixture: &NarrowedFaultFixture,
    corrupt_port: SharedTransportPort,
    interrupt_port: SharedTransportPort,
) -> RunTransportPortContractDeps {
    build_run_transport_port_contract_deps(
        build_transport_call_deps(
            From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                TransportIdentifier::Rqbit,
                Arc::new(build_transport_port_substitute(
                    TransportPortSubstituteConstructorParamsOverrides {
                        declaration: Some(fixture.declaration.clone()),
                        simulated_swarm: Some(fixture.swarm.clone()),
                        ..Default::default()
                    },
                )),
            )]),
            TransportCallDepsOverrides,
        ),
        corrupt_port,
        interrupt_port,
        Arc::clone(&fixture.narrowed_port),
        RunTransportPortContractDepsOverrides::default(),
    )
}

fn build_multi_protocol_deps(
    declaration: &TransportDeclaration,
    params: &RunTransportPortContractParams,
    wire_framing: TransportSimulatedWireFraming,
    with_peer_seeder: bool,
) -> RunTransportPortContractDeps {
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let subject: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        },
    ));
    let peer_seed_port = if with_peer_seeder {
        let seeder: SharedTransportPort = Arc::new(build_transport_port_substitute(
            TransportPortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration.clone()),
                simulated_swarm: Some(swarm.clone()),
                ..Default::default()
            },
        ));
        Some(Some(seeder))
    } else {
        None
    };
    let corrupt: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(TransportSubstituteServiceState::CorruptedPieceFault(
                build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
                    wire_framing: Some(wire_framing),
                    persistence: Some(TransportSubstituteFaultPersistence::Permanent),
                    ..Default::default()
                }),
            )),
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        },
    ));
    let interrupt: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides {
                    verified_pieces_before_interruption: Some(1),
                    persistence: Some(TransportSubstituteFaultPersistence::OneShot),
                    ..Default::default()
                }),
            )),
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        },
    ));
    let narrowed: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(params.narrowed_holder_scope.clone())),
            simulated_swarm: Some(swarm),
            ..Default::default()
        },
    ));
    build_run_transport_port_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, subject)]),
            TransportCallDepsOverrides,
        ),
        corrupt,
        interrupt,
        narrowed,
        RunTransportPortContractDepsOverrides { peer_seed_port },
    )
}

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-VERIFIED@v4
/// Contract: run_transport_port_contract verifies producer and consumer contracts, TranslateRootToLocator determinism and ciphertext-versus-sidecar target isolation, multi-homed compatible-locator shared-object retrieval, incremental multi-window staging and acquisition, direct least-authority holder-scope and receipt gating, post-transport streaming Merkle corrupted-piece refusal, and interrupted-window PreEffectFailure resumption over TransportPortSubstitute in single-substitute in-place mode.
/// Arrange: a multi-protocol Rqbit declaration admitting DeploymentCiphertext, HeaderSidecar, and RootScopedCiphertext across BitTorrentV1 and MerkleStreamNative in single-substitute in-place mode (peer_seed_port: None).
/// Act: execute run_transport_port_contract against the in-place TransportPortSubstitute topology.
/// Assert: run returns Ok(RunTransportPortContractSuccessReturn) with positive verified counts across all contract phases.
#[test]
fn run_transport_port_contract_verifies_substitute_in_place() {
    // Arrange
    let (declaration, params, payload) = build_multi_protocol_contract_inputs();
    let in_place_deps = build_multi_protocol_deps(
        &declaration,
        &params,
        TransportSimulatedWireFraming::LegacySha1PieceHashPassed,
        false,
    );

    // Act
    let in_place_summary =
        drive_bounded_future(run_transport_port_contract(&in_place_deps, params, payload))
            .expect("in-place TransportPortSubstitute passes full port contract");

    // Assert
    assert_full_contract_summary(in_place_summary);
} // run_transport_port_contract_verifies_substitute_in_place

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-VERIFIED@v4
/// Contract: run_transport_port_contract verifies all contract phases over a companion seeder/leecher TransportPortSubstitute pair sharing one TransportSimulatedSwarm.
/// Arrange: a multi-protocol Rqbit declaration admitting DeploymentCiphertext, HeaderSidecar, and RootScopedCiphertext across BitTorrentV1 and MerkleStreamNative in companion seeder/leecher mode (peer_seed_port: Some).
/// Act: execute run_transport_port_contract against the companion-seeded TransportPortSubstitute topology.
/// Assert: run returns Ok(RunTransportPortContractSuccessReturn) with positive verified counts across all contract phases.
#[test]
fn run_transport_port_contract_verifies_substitute_across_shared_peer_swarm() {
    // Arrange
    let (declaration, params, payload) = build_multi_protocol_contract_inputs();
    let peer_deps = build_multi_protocol_deps(
        &declaration,
        &params,
        TransportSimulatedWireFraming::NativeStreamingFrameReceived,
        true,
    );

    // Act
    let peer_summary =
        drive_bounded_future(run_transport_port_contract(&peer_deps, params, payload))
            .expect("seeder/leecher TransportPortSubstitute pair passes full port contract");

    // Assert
    assert_full_contract_summary(peer_summary);
} // run_transport_port_contract_verifies_substitute_across_shared_peer_swarm

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v4
/// Contract: run_transport_port_contract fails closed with ExpectedPortRefusalAccepted when corrupted_piece_port accepts a corrupted piece instead of refusing it.
/// Arrange: narrowed Rqbit declaration, healthy subject and narrowed-scope ports, and a healthy corrupted_piece_port sharing the same swarm.
/// Act: execute run_transport_port_contract against the lax corrupted_piece_port configuration.
/// Assert: outcome returns whole-equal Err(ExpectedPortRefusalAccepted) for CorruptedPieceMerkleRefusal.
#[test]
fn run_transport_port_contract_detects_lax_corrupted_piece_port_violation() {
    // Arrange
    let fixture = build_narrowed_fault_fixture();
    let acquire_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());
    let deps = build_fault_case_deps(
        &fixture,
        Arc::new(build_transport_port_substitute(
            TransportPortSubstituteConstructorParamsOverrides {
                simulated_swarm: Some(fixture.swarm.clone()),
                ..Default::default()
            },
        )),
        Arc::clone(&fixture.unused_interrupt_port),
    );

    // Act
    let outcome = drive_bounded_future(run_transport_port_contract(
        &deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert_eq!(
        outcome,
        Err(
            TransportPortContractViolation::ExpectedPortRefusalAccepted {
                phase: TransportPortContractPhase::CorruptedPieceMerkleRefusal,
                stage_plan_params: Box::new(acquire_plan),
                output_form: acquire_plan.computed_output_form(),
            }
        )
    );
} // run_transport_port_contract_detects_lax_corrupted_piece_port_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v4
/// Contract: run_transport_port_contract fails closed with UnexpectedPortRefusalShape when corrupted_piece_port misclassifies its refusal outside ValueRefusal PieceMerkleVerificationRefusal.
/// Arrange: narrowed Rqbit declaration and a corrupted_piece_port configured with DisconnectFault instead of CorruptedPieceFault.
/// Act: execute run_transport_port_contract against the misclassified corrupted_piece_port configuration.
/// Assert: outcome returns whole-equal Err(UnexpectedPortRefusalShape) for CorruptedPieceMerkleRefusal.
#[test]
fn run_transport_port_contract_detects_wrong_corrupted_piece_disposition_violation() {
    // Arrange
    let fixture = build_narrowed_fault_fixture();
    let key = fixture.payload.execution_context.idempotency_key;
    let p1 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let deps = build_fault_case_deps(
        &fixture,
        build_fault_port(
            TransportSubstituteServiceState::DisconnectFault(build_transport_disconnect_rule(
                TransportDisconnectRuleOverrides::default(),
            )),
            Some(fixture.swarm.clone()),
        ),
        Arc::clone(&fixture.unused_interrupt_port),
    );

    // Act
    let outcome = drive_bounded_future(run_transport_port_contract(
        &deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert_eq!(
        outcome,
        Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
            phase: TransportPortContractPhase::CorruptedPieceMerkleRefusal,
            expected_disposition: TransportDisposition::ValueRefusal,
            actual_disposition: TransportDisposition::PreEffectFailure,
            error: Box::new(TransportError::resumable_transfer_interrupted(
                TransportResumableTransferInterruptedParams {
                    member_identifier: Some(TransportIdentifier::Rqbit),
                    idempotency_key: Some(key),
                    network_operation_kind: TransportNetworkOperationKind::AcquireVerifiedPieces,
                    object_scope: build_ciphertext_scope(0x71_u8, 0xF1_u8),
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
        })
    );
} // run_transport_port_contract_detects_wrong_corrupted_piece_disposition_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v4
/// Contract: run_transport_port_contract fails closed with ExpectedPortRefusalAccepted when interrupted_transfer_port fails to interrupt a transfer.
/// Arrange: narrowed Rqbit declaration, permanent corrupted_piece_port, and a healthy non-interrupting interrupted_transfer_port.
/// Act: execute run_transport_port_contract against the non-interrupting transfer port configuration.
/// Assert: outcome returns whole-equal Err(ExpectedPortRefusalAccepted) for InterruptionAndMissingWindowResume.
#[test]
fn run_transport_port_contract_detects_non_interrupting_transfer_port_violation() {
    // Arrange
    let fixture = build_narrowed_fault_fixture();
    let acquire_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());
    let deps = build_fault_case_deps(
        &fixture,
        Arc::clone(&fixture.permanent_corrupt_port),
        Arc::new(build_transport_port_substitute(
            TransportPortSubstituteConstructorParamsOverrides {
                simulated_swarm: Some(fixture.swarm.clone()),
                ..Default::default()
            },
        )),
    );

    // Act
    let outcome = drive_bounded_future(run_transport_port_contract(
        &deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert_eq!(
        outcome,
        Err(
            TransportPortContractViolation::ExpectedPortRefusalAccepted {
                phase: TransportPortContractPhase::InterruptionAndMissingWindowResume,
                stage_plan_params: Box::new(acquire_plan),
                output_form: acquire_plan.computed_output_form(),
            }
        )
    );
} // run_transport_port_contract_detects_non_interrupting_transfer_port_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v4
/// Contract: run_transport_port_contract fails closed with UnexpectedPortRefusalShape when interrupted_transfer_port misclassifies its interruption outside PreEffectFailure.
/// Arrange: narrowed Rqbit declaration, permanent corrupted_piece_port, and an interrupted_transfer_port configured with CorruptedPieceFault.
/// Act: execute run_transport_port_contract against the misclassified interruption port configuration.
/// Assert: outcome returns whole-equal Err(UnexpectedPortRefusalShape) for InterruptionAndMissingWindowResume.
#[test]
fn run_transport_port_contract_detects_wrong_interruption_disposition_violation() {
    // Arrange
    let fixture = build_narrowed_fault_fixture();
    let key = fixture.payload.execution_context.idempotency_key;
    let p0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let deps = build_fault_case_deps(
        &fixture,
        Arc::clone(&fixture.permanent_corrupt_port),
        build_fault_port(
            TransportSubstituteServiceState::CorruptedPieceFault(
                build_transport_piece_corruption_rule(TransportPieceCorruptionRuleOverrides {
                    persistence: Some(TransportSubstituteFaultPersistence::Permanent),
                    ..Default::default()
                }),
            ),
            Some(fixture.swarm.clone()),
        ),
    );

    // Act
    let outcome = drive_bounded_future(run_transport_port_contract(
        &deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert_eq!(
        outcome,
        Err(TransportPortContractViolation::UnexpectedPortRefusalShape {
            phase: TransportPortContractPhase::InterruptionAndMissingWindowResume,
            expected_disposition: TransportDisposition::PreEffectFailure,
            actual_disposition: TransportDisposition::ValueRefusal,
            error: Box::new(TransportError::piece_merkle_verification_refusal(
                TransportPieceMerkleVerificationRefusalParams {
                    member_identifier: Some(TransportIdentifier::Rqbit),
                    operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
                    idempotency_key: Some(key),
                    object_scope: build_ciphertext_scope(0x75_u8, 0xF5_u8),
                    merkle_codec_kind: MerkleCodecKind::FieldFrame,
                    swarm_codec_kind: SwarmCodecKind::FieldFrame,
                    offending_piece_index: Some(p0),
                    reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
                },
            )),
        })
    );
} // run_transport_port_contract_detects_wrong_interruption_disposition_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-CORRUPTION-OR-RESUME-VIOLATION@v4
/// Contract: run_transport_port_contract fails closed with InterruptedWindowProgressInvalid when interrupted_transfer_port reports AllPiecesVerified progress on an interrupted transfer.
/// Arrange: narrowed Rqbit declaration, permanent corrupted_piece_port, and an InterruptWithAllPiecesVerifiedProgress scripted interrupted_transfer_port.
/// Act: execute run_transport_port_contract against the invalid-progress interruption port configuration.
/// Assert: outcome returns whole-equal Err(InterruptedWindowProgressInvalid).
#[test]
fn run_transport_port_contract_detects_invalid_interrupted_window_progress_violation() {
    // Arrange
    let fixture = build_narrowed_fault_fixture();
    let deps = build_fault_case_deps(
        &fixture,
        Arc::clone(&fixture.permanent_corrupt_port),
        Arc::new(ScriptedDefectivePort::new(
            build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
                simulated_swarm: Some(fixture.swarm.clone()),
                ..Default::default()
            }),
            ScriptedDefectMode::InterruptWithAllPiecesVerifiedProgress,
        )),
    );

    // Act
    let outcome = drive_bounded_future(run_transport_port_contract(
        &deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert_eq!(
        outcome,
        Err(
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
            }
        )
    );
} // run_transport_port_contract_detects_invalid_interrupted_window_progress_violation
