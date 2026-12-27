//! Unit tests for `TransportPortContractViolation` secret-free `Display`, `std::error::Error::source` delegation and local `None`, `run_transport_port_contract` precondition refusals, and producer/consumer contract violation propagation (`SW-01`, `EC-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorViewOverrides, CandidatePeerPolicy, SwarmCodecKind,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorViewOverrides, build_bit_torrent_v1_locator_view, build_swarm_locator_product,
    build_swarm_locator_view,
};

use crate::acceptance::TransportCompositionRefusal;
use crate::call::{
    TransportCallDepsOverrides, TransportContractPhase, TransportContractViolation,
    build_transport_call_deps,
};
use crate::declaration::{
    TransportDeclarationError, TransportDeclarationOverrides, TransportFormSampleParamsOverrides,
    TransportHolderScopeOverrides, TransportIdentifier, TransportObjectKind,
    TransportOperationKind, TransportStagePlanParamsOverrides, build_transport_declaration,
    build_transport_form_sample_params, build_transport_holder_scope,
    build_transport_stage_plan_params,
};
use crate::error::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides, TransportDisposition,
    TransportError, TransportMemberSourceErrorParams, TransportMemberSourceErrorParamsOverrides,
    TransportResumableWindowProgressConstructorParamsOverrides,
    build_synthetic_transport_member_error, build_transport_member_source_error_params,
    build_transport_resumable_window_progress,
};
use crate::port::SharedTransportPort;

use super::test::drive_bounded_future;
use super::{
    RunTransportPortContractDepsOverrides, RunTransportPortContractParamsOverrides,
    RunTransportPortContractPayloadOverrides, TransportMemberSourceFaultConfigOverrides,
    TransportPortContractPhase, TransportPortContractViolation,
    TransportPortSubstituteConstructorParamsOverrides, TransportSubstituteDomain,
    TransportSubstituteFaultPersistence, TransportSubstituteServiceState,
    build_run_transport_port_contract_deps, build_run_transport_port_contract_params,
    build_run_transport_port_contract_payload, build_transport_member_source_fault_config,
    build_transport_port_substitute, run_transport_port_contract,
};

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-VIOLATION-DISPLAY-SECRET-FREE, BRANCH-PORT-VIOLATION-SOURCE-DELEGATE, BRANCH-PORT-VIOLATION-SOURCE-LOCAL
/// Contract: TransportPortContractViolation formats all nineteen variants with canonical secret-free identifier and phase spellings via Display, returns None from Error::source on all fourteen local variants, and exposes wrapped cause references unchanged across all five delegating variants.
/// Arrange: all fourteen local TransportPortContractViolation variants and all five delegating variants (ProducerOrConsumerContract, AcceptanceRejectedAdmittedPortForm, PortOperationFailed, PortOutputValidationFailed, and UnexpectedPortRefusalShape) carrying a SyntheticTransportMemberError inside TransportError.
/// Act: format every variant through Display, check Error::source on all nineteen variants, and downcast the wrapped causes.
/// Assert: every Display string is non-empty and carries canonical snake-case identifier or phase names, all fourteen local variants return None from source(), and all five delegating variants recover their exact inner error types including SyntheticTransportMemberError.
#[test]
fn port_contract_violation_formats_secret_free_diagnostics_and_exposes_intact_error_sources() {
    // Arrange
    let stage_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());
    let loc_a =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides::default());
    let loc_b = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                    btih: Some([0x77_u8; BTIH_V1_BYTE_LENGTH]),
                    magnet_uri: None,
                }),
            )),
            ..Default::default()
        })),
        ..Default::default()
    });
    let root_a = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x11_u8; 64]),
        ..Default::default()
    });
    let root_b = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x22_u8; 64]),
        ..Default::default()
    });
    let progress = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides::default(),
    );

    let local_variants = [
        (
            TransportPortContractViolation::UnknownIdentifierName {
                domain: TransportSubstituteDomain::PortContractPhase,
                unrecognized_name: String::from("bad_phase"),
            },
            "port_contract_phase",
        ),
        (
            TransportPortContractViolation::UnknownWireCode {
                domain: TransportSubstituteDomain::WireFraming,
                wire_code: 0_u8,
            },
            "wire_framing",
        ),
        (
            TransportPortContractViolation::DeclarationIdentifierMismatch {
                expected_identifier: TransportIdentifier::Rqbit,
                declared_identifier: TransportIdentifier::Rqbit,
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::ZeroSamplesPerFormConfigured {
                identifier: TransportIdentifier::Rqbit,
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::SubjectMemberMissingFromCallDeps {
                identifier: TransportIdentifier::Rqbit,
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::NarrowedHolderScopeDoesNotRestrictDeclaration {
                identifier: TransportIdentifier::Rqbit,
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::NoNetworkFormAdmittedForPortVerification {
                identifier: TransportIdentifier::Rqbit,
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::NonDeterministicRootToLocatorTranslation {
                identifier: TransportIdentifier::Rqbit,
                initial_locator: Box::new(loc_a),
                repeated_locator: Box::new(loc_b),
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::MultiHomedObjectDivergence {
                identifier: TransportIdentifier::Rqbit,
                expected_root: Box::new(root_a),
                actual_root: Box::new(root_b),
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::IncrementalStagingProgressInconsistent {
                identifier: TransportIdentifier::Rqbit,
                expected_staged_count: 1,
                actual_staged_count: 3,
                complete_object_staged: true,
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::IncrementalAcquisitionRemainingCountInvalid {
                identifier: TransportIdentifier::Rqbit,
                expected_remaining: 2,
                actual_remaining: 0,
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::ExpectedPortRefusalAccepted {
                phase: TransportPortContractPhase::HolderScopeAndDirectPortGate,
                stage_plan_params: Box::new(stage_plan),
                output_form: stage_plan.computed_output_form(),
            },
            "holder_scope_and_direct_port_gate",
        ),
        (
            TransportPortContractViolation::InterruptedWindowProgressInvalid {
                identifier: TransportIdentifier::Rqbit,
                progress,
            },
            "rqbit",
        ),
        (
            TransportPortContractViolation::CheckedCounterOverflow {
                phase: TransportPortContractPhase::MultiHomedSharedObjectTransfer,
            },
            "multi_homed_shared_object_transfer",
        ),
    ];

    let inner_contract = TransportContractViolation::ZeroSamplesPerFormConfigured {
        identifier: TransportIdentifier::Rqbit,
    };
    let inner_refusal = TransportCompositionRefusal::ZeroProvenanceLineageId;
    let inner_decl = TransportDeclarationError::OutputTargetMismatch;
    let synthetic =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("delegated_cause_check"),
            detail_code: Some(8_123),
        });
    let op_transport_err = TransportError::from_member_source(
        build_transport_member_source_error_params(TransportMemberSourceErrorParamsOverrides {
            source: Some(Box::new(synthetic.clone())),
            ..Default::default()
        }),
    );
    let shape_transport_err = TransportError::from_member_source(
        build_transport_member_source_error_params(TransportMemberSourceErrorParamsOverrides {
            source: Some(Box::new(synthetic.clone())),
            ..Default::default()
        }),
    );

    let delegated_contract =
        TransportPortContractViolation::ProducerOrConsumerContract(Box::new(inner_contract));
    let delegated_acceptance = TransportPortContractViolation::AcceptanceRejectedAdmittedPortForm {
        phase: TransportPortContractPhase::RootTranslationAndObjectIsolation,
        stage_plan_params: Box::new(stage_plan),
        refusal: Box::new(inner_refusal.clone()),
    };
    let delegated_op = TransportPortContractViolation::PortOperationFailed {
        phase: TransportPortContractPhase::IncrementalStagingAndWindowAcquisition,
        stage_plan_params: Box::new(stage_plan),
        error: Box::new(op_transport_err),
    };
    let delegated_validation = TransportPortContractViolation::PortOutputValidationFailed {
        phase: TransportPortContractPhase::MultiHomedSharedObjectTransfer,
        error: Box::new(inner_decl.clone()),
    };
    let delegated_shape = TransportPortContractViolation::UnexpectedPortRefusalShape {
        phase: TransportPortContractPhase::CorruptedPieceMerkleRefusal,
        expected_disposition: TransportDisposition::ValueRefusal,
        actual_disposition: TransportDisposition::PreEffectFailure,
        error: Box::new(shape_transport_err),
    };

    // Act
    let local_renderings_and_sources: Vec<_> = local_variants
        .iter()
        .map(|(local, expected_name)| {
            (format!("{local}"), *expected_name, local.source().is_none())
        })
        .collect();
    let delegated_contract_text = format!("{delegated_contract}");
    let recovered_contract = delegated_contract
        .source()
        .and_then(|src| src.downcast_ref::<TransportContractViolation>());
    let delegated_acceptance_text = format!("{delegated_acceptance}");
    let recovered_acceptance = delegated_acceptance
        .source()
        .and_then(|src| src.downcast_ref::<TransportCompositionRefusal>());
    let delegated_op_text = format!("{delegated_op}");
    let recovered_op_err = delegated_op
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("PortOperationFailed delegates source to TransportError");
    let delegated_validation_text = format!("{delegated_validation}");
    let recovered_validation = delegated_validation
        .source()
        .and_then(|src| src.downcast_ref::<TransportDeclarationError>());
    let delegated_shape_text = format!("{delegated_shape}");
    let recovered_shape_err = delegated_shape
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("UnexpectedPortRefusalShape delegates source to TransportError");

    // Assert
    for (rendered, expected_name, has_no_source) in local_renderings_and_sources {
        assert!(!rendered.is_empty());
        assert!(rendered.contains(expected_name));
        assert!(has_no_source);
    }

    assert!(delegated_contract_text.contains("producer_and_consumer_contracts"));
    assert!(delegated_contract_text.contains("rqbit"));
    assert_eq!(
        recovered_contract,
        Some(&TransportContractViolation::ZeroSamplesPerFormConfigured {
            identifier: TransportIdentifier::Rqbit,
        })
    );

    assert!(delegated_acceptance_text.contains("root_translation_and_object_isolation"));
    assert_eq!(recovered_acceptance, Some(&inner_refusal));

    assert!(delegated_op_text.contains("incremental_staging_and_window_acquisition"));
    assert_eq!(
        recovered_op_err.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&synthetic)
    );

    assert!(delegated_validation_text.contains("multi_homed_shared_object_transfer"));
    assert_eq!(recovered_validation, Some(&inner_decl));

    assert!(delegated_shape_text.contains("corrupted_piece_merkle_refusal"));
    assert_eq!(
        recovered_shape_err.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&synthetic)
    );
} // port_contract_violation_formats_secret_free_diagnostics_and_exposes_intact_error_sources

fn build_narrowed_precondition_declaration() -> crate::declaration::TransportDeclaration {
    build_transport_declaration(TransportDeclarationOverrides {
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
    })
}

fn build_wired_healthy_deps(
    healthy_port: &SharedTransportPort,
) -> super::RunTransportPortContractDeps {
    build_run_transport_port_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, Arc::clone(healthy_port))]),
            TransportCallDepsOverrides,
        ),
        Arc::clone(healthy_port),
        Arc::clone(healthy_port),
        Arc::clone(healthy_port),
        RunTransportPortContractDepsOverrides::default(),
    )
}

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-PRECONDITION-REFUSAL@v3, BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-FAILURE@v3
/// Contract: run_transport_port_contract fails closed under PreconditionAndScopeCheck on zero samples_per_form, unwired subject members, vacuous narrowed holder scopes, or holder scopes excluding network operations, and wraps producer contract failures intact inside ProducerOrConsumerContract.
/// Arrange: narrowed Rqbit declaration, empty and wired RunTransportPortContractDeps, a vacuous narrowed_holder_scope permitting all declaration forms, a TranslationOnly active holder_scope excluding network transfers, and a Permanent OpaqueMemberSourceFault subject port failing producer dispatch.
/// Act: invoke run_transport_port_contract across all four invalid precondition configurations and the producer failure configuration.
/// Assert: precondition probes return whole-equal ZeroSamplesPerFormConfigured, SubjectMemberMissingFromCallDeps, NarrowedHolderScopeDoesNotRestrictDeclaration, and NoNetworkFormAdmittedForPortVerification, and the producer failure probe returns whole-equal ProducerOrConsumerContract preserving nested SyntheticTransportMemberError downcasting.
#[test]
fn run_transport_port_contract_refuses_invalid_preconditions_and_surfaces_producer_failure() {
    // Arrange
    let declaration = build_narrowed_precondition_declaration();
    let healthy_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            ..Default::default()
        },
    ));
    let empty_deps = build_run_transport_port_contract_deps(
        build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides),
        Arc::clone(&healthy_port),
        Arc::clone(&healthy_port),
        Arc::clone(&healthy_port),
        RunTransportPortContractDepsOverrides::default(),
    );
    let wired_deps = build_wired_healthy_deps(&healthy_port);
    let payload = build_run_transport_port_contract_payload(
        RunTransportPortContractPayloadOverrides::default(),
    );

    let zero_sample_params =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            declaration: Some(declaration.clone()),
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(0),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let one_sample = build_transport_form_sample_params(TransportFormSampleParamsOverrides {
        samples_per_form: Some(1),
        ..Default::default()
    });
    let valid_params =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            declaration: Some(declaration.clone()),
            sample_params: Some(one_sample),
            ..Default::default()
        });
    let vacuous_narrowed_params =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            declaration: Some(declaration.clone()),
            narrowed_holder_scope: Some(build_transport_holder_scope(
                TransportHolderScopeOverrides::default(),
            )),
            sample_params: Some(one_sample),
            ..Default::default()
        });
    let translation_only_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::TranslateRootToLocator,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([TransportObjectKind::DeploymentCiphertext])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        allowed_peer_dial_policies: Some(BTreeSet::new()),
    });
    let acquire_only_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::AcquireVerifiedPieces,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([TransportObjectKind::DeploymentCiphertext])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        allowed_peer_dial_policies: Some(BTreeSet::from([
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ])),
    });
    let no_network_params =
        build_run_transport_port_contract_params(RunTransportPortContractParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(translation_only_scope)),
            narrowed_holder_scope: Some(acquire_only_scope),
            sample_params: Some(one_sample),
            ..Default::default()
        });

    let synthetic =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("producer_failure_probe"),
            detail_code: Some(3_303),
        });
    let failing_subject: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration),
            initial_state: Some(TransportSubstituteServiceState::OpaqueMemberSourceFault(
                build_transport_member_source_fault_config(
                    TransportMemberSourceFaultConfigOverrides {
                        member_error: Some(synthetic.clone()),
                        persistence: Some(TransportSubstituteFaultPersistence::Permanent),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        },
    ));
    let failing_producer_deps = build_run_transport_port_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, failing_subject)]),
            TransportCallDepsOverrides,
        ),
        Arc::clone(&healthy_port),
        Arc::clone(&healthy_port),
        healthy_port,
        RunTransportPortContractDepsOverrides::default(),
    );
    let key = payload.execution_context.idempotency_key;
    let expected_translate_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            ..Default::default()
        });

    // Act
    let zero_res = drive_bounded_future(run_transport_port_contract(
        &wired_deps,
        zero_sample_params,
        payload.clone(),
    ));
    let missing_res = drive_bounded_future(run_transport_port_contract(
        &empty_deps,
        valid_params.clone(),
        payload.clone(),
    ));
    let vacuous_res = drive_bounded_future(run_transport_port_contract(
        &wired_deps,
        vacuous_narrowed_params,
        payload.clone(),
    ));
    let no_network_res = drive_bounded_future(run_transport_port_contract(
        &wired_deps,
        no_network_params,
        payload.clone(),
    ));
    let producer_fail_res = drive_bounded_future(run_transport_port_contract(
        &failing_producer_deps,
        valid_params,
        payload,
    ));

    // Assert
    assert_eq!(
        zero_res,
        Err(
            TransportPortContractViolation::ZeroSamplesPerFormConfigured {
                identifier: TransportIdentifier::Rqbit,
            }
        )
    );
    assert_eq!(
        missing_res,
        Err(
            TransportPortContractViolation::SubjectMemberMissingFromCallDeps {
                identifier: TransportIdentifier::Rqbit,
            }
        )
    );
    assert_eq!(
        vacuous_res,
        Err(
            TransportPortContractViolation::NarrowedHolderScopeDoesNotRestrictDeclaration {
                identifier: TransportIdentifier::Rqbit,
            }
        )
    );
    assert_eq!(
        no_network_res,
        Err(
            TransportPortContractViolation::NoNetworkFormAdmittedForPortVerification {
                identifier: TransportIdentifier::Rqbit,
            }
        )
    );

    let producer_err =
        producer_fail_res.expect_err("failing subject port must fail producer phase");
    let recovered_contract_violation = producer_err
        .source()
        .and_then(|src| src.downcast_ref::<TransportContractViolation>())
        .expect("ProducerOrConsumerContract delegates source to TransportContractViolation");
    let recovered_transport = recovered_contract_violation
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("producer contract violation exposes TransportError source");
    assert_eq!(
        recovered_transport.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&synthetic)
    );
    assert_eq!(
        producer_err,
        TransportPortContractViolation::ProducerOrConsumerContract(Box::new(
            TransportContractViolation::AcceptedDispatchFailed {
                phase: TransportContractPhase::ProducerDispatch,
                stage_plan_params: Box::new(expected_translate_plan),
                error: Box::new(TransportError::from_member_source(
                    TransportMemberSourceErrorParams {
                        disposition: TransportDisposition::PreEffectFailure,
                        member_identifier: TransportIdentifier::Rqbit,
                        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
                        idempotency_key: Some(key),
                        source: Box::new(synthetic),
                    },
                )),
            },
        ))
    );
} // run_transport_port_contract_refuses_invalid_preconditions_and_surfaces_producer_failure

/// Covers: SW-01@v4, EC-02@v4, BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-FAILURE@v3
/// Contract: run_transport_port_contract wraps consumer contract fingerprinting failures intact inside ProducerOrConsumerContract.
/// Arrange: narrowed Rqbit declaration, wired healthy RunTransportPortContractDeps, and an empty fingerprint_digest_key payload failing consumer fingerprinting.
/// Act: invoke run_transport_port_contract with the empty fingerprint_digest_key payload.
/// Assert: outcome returns whole-equal ProducerOrConsumerContract wrapping FingerprintComputationFailed(SecretWrapper(EmptyDigestKey)).
#[test]
fn run_transport_port_contract_surfaces_consumer_fingerprint_failure() {
    // Arrange
    let declaration = build_narrowed_precondition_declaration();
    let healthy_port: SharedTransportPort = Arc::new(build_transport_port_substitute(
        TransportPortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            ..Default::default()
        },
    ));
    let wired_deps = build_wired_healthy_deps(&healthy_port);
    let valid_params =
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
    let empty_fp_key_payload =
        build_run_transport_port_contract_payload(RunTransportPortContractPayloadOverrides {
            fingerprint_digest_key: Some(Vec::new()),
            ..Default::default()
        });

    // Act
    let consumer_fail_res = drive_bounded_future(run_transport_port_contract(
        &wired_deps,
        valid_params,
        empty_fp_key_payload,
    ));

    // Assert
    assert_eq!(
        consumer_fail_res,
        Err(TransportPortContractViolation::ProducerOrConsumerContract(
            Box::new(TransportContractViolation::FingerprintComputationFailed {
                identifier: TransportIdentifier::Rqbit,
                error: Box::new(TransportDeclarationError::SecretWrapper(
                    SecretWrapperError::EmptyDigestKey
                )),
            })
        ))
    );
} // run_transport_port_contract_surfaces_consumer_fingerprint_failure
