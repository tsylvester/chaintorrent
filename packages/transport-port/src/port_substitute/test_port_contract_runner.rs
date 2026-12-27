//! Unit and port-contract tests for `run_transport_port_contract` across translation/multi-homed violations and incremental/holder-scope gate violations (`SW-01`, `EC-02`).

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorViewOverrides, CandidatePeerPolicy, SwarmCodecKind,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorTargetView, SwarmLocatorViewOverrides, build_bit_torrent_v1_locator_view,
    build_swarm_locator_product, build_swarm_locator_view,
};

use crate::call::{TransportCallDepsOverrides, build_transport_call_deps};
use crate::declaration::{
    SwarmObjectIdentity, SwarmObjectTargetOverrides, TransportDeclaration,
    TransportDeclarationOverrides, TransportFormSampleParamsOverrides, TransportIdentifier,
    TransportObjectKind, TransportOperationKind, TransportStagePlanParamsOverrides,
    build_swarm_object_target, build_transport_declaration, build_transport_form_sample_params,
    build_transport_stage_plan_params,
};
use crate::error::{
    SyntheticTransportMemberError, TransportDisposition, TransportError,
    TransportMemberSourceErrorParams, build_synthetic_transport_member_error,
};
use crate::port::SharedTransportPort;

use super::test::drive_bounded_future;
use super::test_defective_port::{ScriptedDefectMode, ScriptedDefectivePort};
use super::{
    RunTransportPortContractDeps, RunTransportPortContractDepsOverrides,
    RunTransportPortContractParams, RunTransportPortContractParamsOverrides,
    RunTransportPortContractPayload, RunTransportPortContractPayloadOverrides,
    TransportDisconnectRuleOverrides, TransportPieceCorruptionRuleOverrides,
    TransportPortContractPhase, TransportPortContractViolation,
    TransportPortSubstituteConstructorParamsOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, TransportSubstituteServiceState,
    build_run_transport_port_contract_deps, build_run_transport_port_contract_params,
    build_run_transport_port_contract_payload, build_transport_disconnect_rule,
    build_transport_piece_corruption_rule, build_transport_port_substitute,
    build_transport_simulated_swarm, run_transport_port_contract,
};

struct NarrowedContractFixture {
    declaration: TransportDeclaration,
    params: RunTransportPortContractParams,
    payload: RunTransportPortContractPayload,
    corrupt_port: SharedTransportPort,
    interrupt_port: SharedTransportPort,
    narrowed_port: SharedTransportPort,
}

fn build_narrowed_contract_fixture() -> NarrowedContractFixture {
    let declaration = build_transport_declaration(TransportDeclarationOverrides {
        identifier: Some(TransportIdentifier::Rqbit),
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
    let corrupt_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(TransportSubstituteServiceState::CorruptedPieceFault(
                build_transport_piece_corruption_rule(
                    TransportPieceCorruptionRuleOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    ));
    let interrupt_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides::default()),
            )),
            ..Default::default()
        },
    ));
    let narrowed_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(params.narrowed_holder_scope.clone())),
            ..Default::default()
        },
    ));
    NarrowedContractFixture {
        declaration,
        params,
        payload,
        corrupt_port,
        interrupt_port,
        narrowed_port,
    }
}

fn build_scripted_subject_deps(
    fixture: &NarrowedContractFixture,
    mode: ScriptedDefectMode,
) -> RunTransportPortContractDeps {
    build_run_transport_port_contract_deps(
        build_transport_call_deps(
            From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                TransportIdentifier::Rqbit,
                Arc::new(ScriptedDefectivePort::new(
                    build_transport_port_substitute(
                        TransportPortSubstituteConstructorParamsOverrides {
                            declaration: Some(fixture.declaration.clone()),
                            ..Default::default()
                        },
                    ),
                    mode,
                )),
            )]),
            TransportCallDepsOverrides,
        ),
        Arc::clone(&fixture.corrupt_port),
        Arc::clone(&fixture.interrupt_port),
        Arc::clone(&fixture.narrowed_port),
        RunTransportPortContractDepsOverrides::default(),
    )
}

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-TRANSLATION-OR-MULTI-HOMED-VIOLATION@v4
/// Contract: run_transport_port_contract halts with whole-equal NonDeterministicRootToLocatorTranslation when repeat TranslateRootToLocator calls diverge, and ScriptedDefectMode::ALL ascends strictly.
/// Arrange: narrowed Rqbit declaration, deterministic sample_params (samples_per_form = 1), ScriptedDefectMode::ALL, and a NonDeterministicTranslationPostConsumer defective subject port.
/// Act: inspect ScriptedDefectMode::ALL ordering and execute run_transport_port_contract against the defective subject configuration.
/// Assert: ScriptedDefectMode::ALL ascends strictly and non-deterministic translation returns whole-equal Err(NonDeterministicRootToLocatorTranslation).
#[test]
fn run_transport_port_contract_detects_nondeterministic_translation_violation() {
    // Arrange
    let fixture = build_narrowed_contract_fixture();
    let nondet_deps = build_scripted_subject_deps(
        &fixture,
        ScriptedDefectMode::NonDeterministicTranslationPostConsumer,
    );
    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        ..Default::default()
    });
    let base_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(translate_plan.target_form()),
        ..Default::default()
    });
    let SwarmObjectIdentity::DeploymentCiphertext { ref deployment_id } = *base_target.identity()
    else {
        panic!("translate sample target is DeploymentCiphertext");
    };
    let sample_locator_target = SwarmLocatorTargetView::DeploymentCiphertext {
        deployment_id: deployment_id.clone(),
        object_root: base_target.decoded_root(),
    };
    let sample_locator_form = translate_plan.computed_output_form().locator_form();
    let expected_initial_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(sample_locator_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(sample_locator_target.clone()),
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some([0x41_u8; BTIH_V1_BYTE_LENGTH]),
                        magnet_uri: None,
                    }),
                )),
            })),
        });
    let expected_repeated_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(sample_locator_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(sample_locator_target),
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some([0x42_u8; BTIH_V1_BYTE_LENGTH]),
                        magnet_uri: None,
                    }),
                )),
            })),
        });

    // Act
    let nondet_res = drive_bounded_future(run_transport_port_contract(
        &nondet_deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert!(
        ScriptedDefectMode::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(
        nondet_res,
        Err(
            TransportPortContractViolation::NonDeterministicRootToLocatorTranslation {
                identifier: TransportIdentifier::Rqbit,
                initial_locator: Box::new(expected_initial_locator),
                repeated_locator: Box::new(expected_repeated_locator),
            }
        )
    );
} // run_transport_port_contract_detects_nondeterministic_translation_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-TRANSLATION-OR-MULTI-HOMED-VIOLATION@v4
/// Contract: run_transport_port_contract halts with whole-equal MultiHomedObjectDivergence when multi-homed compatible locators bound to one bytes64-root-keyed object yield divergent piece bytes.
/// Arrange: narrowed Rqbit declaration, deterministic sample_params (samples_per_form = 1), and a DivergeMultiHomedPieceBytesPostConsumer defective subject port.
/// Act: execute run_transport_port_contract against the defective multi-homed subject configuration.
/// Assert: multi-homed byte divergence returns whole-equal Err(MultiHomedObjectDivergence).
#[test]
fn run_transport_port_contract_detects_multi_homed_object_divergence_violation() {
    // Arrange
    let fixture = build_narrowed_contract_fixture();
    let diverge_deps = build_scripted_subject_deps(
        &fixture,
        ScriptedDefectMode::DivergeMultiHomedPieceBytesPostConsumer,
    );
    let expected_multi_homed_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xC1_u8; 64]),
    });

    // Act
    let diverge_res = drive_bounded_future(run_transport_port_contract(
        &diverge_deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    assert_eq!(
        diverge_res,
        Err(TransportPortContractViolation::MultiHomedObjectDivergence {
            identifier: TransportIdentifier::Rqbit,
            expected_root: Box::new(expected_multi_homed_root),
            actual_root: Box::new(expected_multi_homed_root),
        })
    );
} // run_transport_port_contract_detects_multi_homed_object_divergence_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v4
/// Contract: run_transport_port_contract halts with whole-equal IncrementalStagingProgressInconsistent on inconsistent incremental seed-staging counts.
/// Arrange: narrowed Rqbit declaration, deterministic sample_params (samples_per_form = 1), and a CorruptIncrementalStagingPostConsumer subject port.
/// Act: execute run_transport_port_contract against the corrupt incremental-staging subject port.
/// Assert: outcome returns whole-equal Err(IncrementalStagingProgressInconsistent).
#[test]
fn run_transport_port_contract_detects_corrupt_incremental_staging_violation() {
    // Arrange
    let fixture = build_narrowed_contract_fixture();
    let deps = build_scripted_subject_deps(
        &fixture,
        ScriptedDefectMode::CorruptIncrementalStagingPostConsumer,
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
            TransportPortContractViolation::IncrementalStagingProgressInconsistent {
                identifier: TransportIdentifier::Rqbit,
                expected_staged_count: 1,
                actual_staged_count: 3,
                complete_object_staged: true,
            }
        )
    );
} // run_transport_port_contract_detects_corrupt_incremental_staging_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v4
/// Contract: run_transport_port_contract halts with whole-equal IncrementalAcquisitionRemainingCountInvalid on invalid sequential missing-piece remaining counts.
/// Arrange: narrowed Rqbit declaration, deterministic sample_params (samples_per_form = 1), and a CorruptIncrementalAcquisitionPostConsumer subject port.
/// Act: execute run_transport_port_contract against the corrupt incremental-acquisition subject port.
/// Assert: outcome returns whole-equal Err(IncrementalAcquisitionRemainingCountInvalid).
#[test]
fn run_transport_port_contract_detects_corrupt_incremental_acquisition_violation() {
    // Arrange
    let fixture = build_narrowed_contract_fixture();
    let deps = build_scripted_subject_deps(
        &fixture,
        ScriptedDefectMode::CorruptIncrementalAcquisitionPostConsumer,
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
            TransportPortContractViolation::IncrementalAcquisitionRemainingCountInvalid {
                identifier: TransportIdentifier::Rqbit,
                expected_remaining: 1,
                actual_remaining: 0,
            }
        )
    );
} // run_transport_port_contract_detects_corrupt_incremental_acquisition_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v4
/// Contract: run_transport_port_contract halts with whole-equal ExpectedPortRefusalAccepted when narrowed_scope_port accepts a disallowed direct narrowed holder-scope call.
/// Arrange: narrowed Rqbit declaration, healthy subject port, and a lax narrowed_scope_port with holder_scope: None sharing one TransportSimulatedSwarm.
/// Act: execute run_transport_port_contract against the lax narrowed_scope_port configuration.
/// Assert: outcome returns whole-equal Err(ExpectedPortRefusalAccepted) for HolderScopeAndDirectPortGate.
#[test]
fn run_transport_port_contract_detects_lax_narrowed_scope_gate_violation() {
    // Arrange
    let fixture = build_narrowed_contract_fixture();
    let lax_swarm =
        build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let acquire_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());
    let deps = build_run_transport_port_contract_deps(
        build_transport_call_deps(
            From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                TransportIdentifier::Rqbit,
                Arc::new(build_transport_port_substitute(
                    TransportPortSubstituteConstructorParamsOverrides {
                        declaration: Some(fixture.declaration),
                        simulated_swarm: Some(lax_swarm.clone()),
                        ..Default::default()
                    },
                )),
            )]),
            TransportCallDepsOverrides,
        ),
        fixture.corrupt_port,
        fixture.interrupt_port,
        Arc::new(build_transport_port_substitute(
            TransportPortSubstituteConstructorParamsOverrides {
                holder_scope: Some(None),
                simulated_swarm: Some(lax_swarm),
                ..Default::default()
            },
        )),
        RunTransportPortContractDepsOverrides::default(),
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
                phase: TransportPortContractPhase::HolderScopeAndDirectPortGate,
                stage_plan_params: Box::new(acquire_plan),
                output_form: acquire_plan.computed_output_form(),
            }
        )
    );
} // run_transport_port_contract_detects_lax_narrowed_scope_gate_violation

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v4
/// Contract: run_transport_port_contract halts with whole-equal UnexpectedPortRefusalShape and intact Error::source delegation when narrowed_scope_port misclassifies a direct holder-scope refusal as PreEffectFailure.
/// Arrange: narrowed Rqbit declaration, healthy subject port, and a MisclassifyDirectRefusalAsPreEffectFailure narrowed_scope_port sharing one TransportSimulatedSwarm.
/// Act: execute run_transport_port_contract and recover the opaque member source via Error::source.
/// Assert: Error::source recovers SyntheticTransportMemberError and outcome matches whole-equal Err(UnexpectedPortRefusalShape).
#[test]
fn run_transport_port_contract_detects_misclassified_narrowed_scope_gate_violation() {
    // Arrange
    let fixture = build_narrowed_contract_fixture();
    let key = fixture.payload.execution_context.idempotency_key;
    let wrong_shape_swarm =
        build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let expected_synthetic = build_synthetic_transport_member_error(Default::default());
    let deps = build_run_transport_port_contract_deps(
        build_transport_call_deps(
            From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                TransportIdentifier::Rqbit,
                Arc::new(build_transport_port_substitute(
                    TransportPortSubstituteConstructorParamsOverrides {
                        declaration: Some(fixture.declaration),
                        simulated_swarm: Some(wrong_shape_swarm.clone()),
                        ..Default::default()
                    },
                )),
            )]),
            TransportCallDepsOverrides,
        ),
        fixture.corrupt_port,
        fixture.interrupt_port,
        Arc::new(ScriptedDefectivePort::new(
            build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
                simulated_swarm: Some(wrong_shape_swarm),
                ..Default::default()
            }),
            ScriptedDefectMode::MisclassifyDirectRefusalAsPreEffectFailure,
        )),
        RunTransportPortContractDepsOverrides::default(),
    );

    // Act
    let outcome = drive_bounded_future(run_transport_port_contract(
        &deps,
        fixture.params,
        fixture.payload,
    ));

    // Assert
    let observed = outcome.expect_err("misclassified scope gate must fail");
    let recovered = observed
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("UnexpectedPortRefusalShape exposes TransportError source");
    assert_eq!(
        recovered.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&expected_synthetic)
    );
    assert_eq!(
        observed,
        TransportPortContractViolation::UnexpectedPortRefusalShape {
            phase: TransportPortContractPhase::HolderScopeAndDirectPortGate,
            expected_disposition: TransportDisposition::ValueRefusal,
            actual_disposition: TransportDisposition::PreEffectFailure,
            error: Box::new(TransportError::from_member_source(
                TransportMemberSourceErrorParams {
                    disposition: TransportDisposition::PreEffectFailure,
                    member_identifier: TransportIdentifier::Rqbit,
                    operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
                    idempotency_key: Some(key),
                    source: Box::new(expected_synthetic),
                },
            )),
        }
    );
} // run_transport_port_contract_detects_misclassified_narrowed_scope_gate_violation
