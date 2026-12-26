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
    SwarmObjectIdentity, TransportDeclarationOverrides, TransportFormSampleParamsOverrides,
    TransportIdentifier, TransportObjectKind, TransportOperationKind,
    TransportStagePlanParamsOverrides, build_transport_declaration,
    build_transport_form_sample_params, build_transport_stage_plan_params,
    build_transport_transfer_envelope_form_samples,
};
use crate::error::{
    SyntheticTransportMemberError, TransportDisposition, TransportError,
    TransportMemberSourceErrorParams, build_synthetic_transport_member_error,
};
use crate::port::SharedTransportPort;

use super::test::drive_bounded_future;
use super::test_defective_port::{ScriptedDefectMode, ScriptedDefectivePort};
use super::{
    RunTransportPortContractDepsOverrides, RunTransportPortContractParamsOverrides,
    RunTransportPortContractPayloadOverrides, TransportDisconnectRuleOverrides,
    TransportPieceCorruptionRuleOverrides, TransportPortContractPhase,
    TransportPortContractViolation, TransportPortSubstituteConstructorParamsOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, TransportSubstituteServiceState,
    build_run_transport_port_contract_deps, build_run_transport_port_contract_params,
    build_run_transport_port_contract_payload, build_transport_disconnect_rule,
    build_transport_piece_corruption_rule, build_transport_port_substitute,
    build_transport_simulated_swarm, run_transport_port_contract,
};

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-TRANSLATION-OR-MULTI-HOMED-VIOLATION@v4
/// Contract: run_transport_port_contract halts with whole-equal NonDeterministicRootToLocatorTranslation when repeat TranslateRootToLocator calls diverge and halts with whole-equal MultiHomedObjectDivergence when multi-homed compatible locators bound to one bytes64-root-keyed object yield divergent piece bytes.
/// Arrange: narrowed Rqbit declaration, deterministic sample_params (samples_per_form = 1), ScriptedDefectMode::ALL, and two post-consumer defective subject ports (NonDeterministicTranslationPostConsumer and DivergeMultiHomedPieceBytesPostConsumer).
/// Act: inspect ScriptedDefectMode::ALL ordering and execute run_transport_port_contract against both defective subject configurations.
/// Assert: ScriptedDefectMode::ALL ascends strictly, non-deterministic translation returns whole-equal Err(NonDeterministicRootToLocatorTranslation), and multi-homed byte divergence returns whole-equal Err(MultiHomedObjectDivergence).
#[test]
fn run_transport_port_contract_detects_translation_and_multi_homed_violations() {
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

    let corrupt_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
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
            initial_state: Some(TransportSubstituteServiceState::DisconnectFault(
                build_transport_disconnect_rule(TransportDisconnectRuleOverrides::default()),
            )),
            ..Default::default()
        },
    ));
    let narrowed_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            holder_scope: Some(Some(params.narrowed_holder_scope.clone())),
            ..Default::default()
        },
    ));

    let nondet_deps = build_run_transport_port_contract_deps(
        build_transport_call_deps(
            From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                TransportIdentifier::Rqbit,
                Arc::new(ScriptedDefectivePort::new(
                    build_transport_port_substitute(
                        TransportPortSubstituteConstructorParamsOverrides {
                            declaration: Some(declaration.clone()),
                            ..Default::default()
                        },
                    ),
                    ScriptedDefectMode::NonDeterministicTranslationPostConsumer,
                )),
            )]),
            TransportCallDepsOverrides,
        ),
        Arc::clone(&corrupt_port),
        Arc::clone(&interrupt_port),
        Arc::clone(&narrowed_port),
        RunTransportPortContractDepsOverrides::default(),
    );

    let diverge_deps = build_run_transport_port_contract_deps(
        build_transport_call_deps(
            From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                TransportIdentifier::Rqbit,
                Arc::new(ScriptedDefectivePort::new(
                    build_transport_port_substitute(
                        TransportPortSubstituteConstructorParamsOverrides {
                            declaration: Some(declaration),
                            ..Default::default()
                        },
                    ),
                    ScriptedDefectMode::DivergeMultiHomedPieceBytesPostConsumer,
                )),
            )]),
            TransportCallDepsOverrides,
        ),
        corrupt_port,
        interrupt_port,
        narrowed_port,
        RunTransportPortContractDepsOverrides::default(),
    );

    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        ..Default::default()
    });
    let first_sample = build_transport_transfer_envelope_form_samples(
        translate_plan.expected_input_form(),
        params.sample_params,
    )
    .into_iter()
    .next()
    .expect("translate form sample corpus non-empty");
    let SwarmObjectIdentity::DeploymentCiphertext { ref deployment_id } =
        *first_sample.target().identity()
    else {
        panic!("translate sample target is DeploymentCiphertext");
    };
    let sample_locator_target = SwarmLocatorTargetView::DeploymentCiphertext {
        deployment_id: deployment_id.clone(),
        object_root: first_sample.target().decoded_root(),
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
    let expected_multi_homed_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xC1_u8; 64]),
    });

    // Act
    let nondet_res = drive_bounded_future(run_transport_port_contract(
        &nondet_deps,
        params.clone(),
        payload.clone(),
    ));
    let diverge_res =
        drive_bounded_future(run_transport_port_contract(&diverge_deps, params, payload));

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
    assert_eq!(
        diverge_res,
        Err(TransportPortContractViolation::MultiHomedObjectDivergence {
            identifier: TransportIdentifier::Rqbit,
            expected_root: Box::new(expected_multi_homed_root),
            actual_root: Box::new(expected_multi_homed_root),
        })
    );
} // run_transport_port_contract_detects_translation_and_multi_homed_violations

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v4
/// Contract: run_transport_port_contract halts on inconsistent incremental seed-staging counts, invalid sequential missing-piece remaining counts, and lax or misclassified direct narrowed holder-scope gates.
/// Arrange: narrowed Rqbit declaration, deterministic sample_params (samples_per_form = 1), and a four-case table of incremental and scope-gate defect configurations paired with whole expected TransportPortContractViolation outcomes.
/// Act: execute run_transport_port_contract over each row and recover the opaque member source on the misclassified scope-gate row.
/// Assert: every row returns its whole-equal Err(TransportPortContractViolation) and Error::source recovers SyntheticTransportMemberError on UnexpectedPortRefusalShape.
#[test]
fn run_transport_port_contract_detects_incremental_and_scope_gate_violations() {
    // Arrange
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
    let key = payload.execution_context.idempotency_key;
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
    let lax_swarm =
        build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let wrong_shape_swarm =
        build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let acquire_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());
    let expected_synthetic = build_synthetic_transport_member_error(Default::default());

    let cases = [
        (
            "BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v2:corrupt_incremental_staging",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(ScriptedDefectivePort::new(
                            build_transport_port_substitute(
                                TransportPortSubstituteConstructorParamsOverrides {
                                    declaration: Some(declaration.clone()),
                                    ..Default::default()
                                },
                            ),
                            ScriptedDefectMode::CorruptIncrementalStagingPostConsumer,
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                Arc::clone(&corrupt_port),
                Arc::clone(&interrupt_port),
                Arc::clone(&narrowed_port),
                RunTransportPortContractDepsOverrides::default(),
            ),
            TransportPortContractViolation::IncrementalStagingProgressInconsistent {
                identifier: TransportIdentifier::Rqbit,
                expected_staged_count: 1,
                actual_staged_count: 3,
                complete_object_staged: true,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v2:corrupt_incremental_acquisition",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(ScriptedDefectivePort::new(
                            build_transport_port_substitute(
                                TransportPortSubstituteConstructorParamsOverrides {
                                    declaration: Some(declaration.clone()),
                                    ..Default::default()
                                },
                            ),
                            ScriptedDefectMode::CorruptIncrementalAcquisitionPostConsumer,
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                Arc::clone(&corrupt_port),
                Arc::clone(&interrupt_port),
                narrowed_port,
                RunTransportPortContractDepsOverrides::default(),
            ),
            TransportPortContractViolation::IncrementalAcquisitionRemainingCountInvalid {
                identifier: TransportIdentifier::Rqbit,
                expected_remaining: 1,
                actual_remaining: 0,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v2:lax_narrowed_scope",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(build_transport_port_substitute(
                            TransportPortSubstituteConstructorParamsOverrides {
                                declaration: Some(declaration.clone()),
                                simulated_swarm: Some(lax_swarm.clone()),
                                ..Default::default()
                            },
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                Arc::clone(&corrupt_port),
                Arc::clone(&interrupt_port),
                Arc::new(build_transport_port_substitute(
                    TransportPortSubstituteConstructorParamsOverrides {
                        holder_scope: Some(None),
                        simulated_swarm: Some(lax_swarm),
                        ..Default::default()
                    },
                )),
                RunTransportPortContractDepsOverrides::default(),
            ),
            TransportPortContractViolation::ExpectedPortRefusalAccepted {
                phase: TransportPortContractPhase::HolderScopeAndDirectPortGate,
                stage_plan_params: Box::new(acquire_plan),
                output_form: acquire_plan.computed_output_form(),
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-INCREMENTAL-OR-SCOPE-GATE-VIOLATION@v2:misclassified_narrowed_scope",
            build_run_transport_port_contract_deps(
                build_transport_call_deps(
                    From::<[(TransportIdentifier, SharedTransportPort); 1]>::from([(
                        TransportIdentifier::Rqbit,
                        Arc::new(build_transport_port_substitute(
                            TransportPortSubstituteConstructorParamsOverrides {
                                declaration: Some(declaration),
                                simulated_swarm: Some(wrong_shape_swarm.clone()),
                                ..Default::default()
                            },
                        )),
                    )]),
                    TransportCallDepsOverrides,
                ),
                corrupt_port,
                interrupt_port,
                Arc::new(ScriptedDefectivePort::new(
                    build_transport_port_substitute(
                        TransportPortSubstituteConstructorParamsOverrides {
                            simulated_swarm: Some(wrong_shape_swarm),
                            ..Default::default()
                        },
                    ),
                    ScriptedDefectMode::MisclassifyDirectRefusalAsPreEffectFailure,
                )),
                RunTransportPortContractDepsOverrides::default(),
            ),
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
                        source: Box::new(expected_synthetic.clone()),
                    },
                )),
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
        if matches!(
            expected_violation,
            TransportPortContractViolation::UnexpectedPortRefusalShape { .. }
        ) {
            let observed = outcome.expect_err("misclassified scope gate must fail");
            let recovered = observed
                .source()
                .and_then(|src| src.downcast_ref::<TransportError>())
                .expect("UnexpectedPortRefusalShape exposes TransportError source");
            assert_eq!(
                recovered.downcast_member_source_ref::<SyntheticTransportMemberError>(),
                Some(&expected_synthetic),
                "case: {case_name}"
            );
            assert_eq!(observed, expected_violation, "case: {case_name}");
        } else {
            assert_eq!(outcome, Err(expected_violation), "case: {case_name}");
        }
    }
} // run_transport_port_contract_detects_incremental_and_scope_gate_violations
