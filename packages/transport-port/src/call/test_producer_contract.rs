//! Unit tests for `run_transport_producer_contract` precondition refusals, pre-run acceptance, fixture-staging, dispatch, and output-conformance violations, and full admitted-form verification (`SW-01`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::TransportCompositionRefusal;
use crate::declaration::{
    SwarmObjectIdentity, SwarmObjectTargetOverrides, TransportDeclarationError,
    TransportDeclarationOverrides, TransportExecutionContextOverrides, TransportFamilyOutput,
    TransportFinalityProfile, TransportFormSampleParamsOverrides, TransportHolderScopeOverrides,
    TransportIdentifier, TransportLocatorTranslationProductOverrides, TransportObjectKind,
    TransportOperationKind, TransportStagePlanParamsOverrides, build_swarm_object_target,
    build_transport_declaration, build_transport_execution_context,
    build_transport_form_sample_params, build_transport_holder_scope,
    build_transport_locator_translation_product, build_transport_stage_plan_params,
    build_verified_seed_staging_output,
};
use crate::error::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides, TransportDisposition,
    TransportError, TransportMemberSourceErrorParams, build_synthetic_transport_member_error,
};
use crate::port::SharedTransportPort;

use super::test::{
    ConformantTestTransportPort, TestPortBehavior, drive_bounded_future,
    synthesize_locator_for_target,
};
use super::{
    RunTransportProducerContractDepsOverrides, RunTransportProducerContractParamsOverrides,
    RunTransportProducerContractPayloadOverrides, TransportCallDepsOverrides,
    TransportContractPhase, TransportContractViolation, build_run_transport_producer_contract_deps,
    build_run_transport_producer_contract_params, build_run_transport_producer_contract_payload,
    build_transport_call_deps, run_transport_producer_contract,
};

/// Covers: SW-01@v4, BRANCH-PRODUCER-CONTRACT-PRECONDITION-REFUSAL
/// Contract: run_transport_producer_contract refuses zero samples_per_form with ZeroSamplesPerFormConfigured and disjoint (declaration, holder_scope) capability sets with NoAdmittedStageForms before claiming producer conformance.
/// Arrange: empty call deps, zero-sample RunTransportProducerContractParams, and disjoint RunTransportProducerContractParams where declaration accepts only BitTorrentV1 while holder_scope permits only MerkleStreamNative.
/// Act: invoke run_transport_producer_contract on both misconfigured parameter sets.
/// Assert: zero-sample configuration returns Err(ZeroSamplesPerFormConfigured) and disjoint capability configuration returns Err(NoAdmittedStageForms).
#[test]
fn run_transport_producer_contract_refuses_invalid_preconditions() {
    // Arrange
    let deps = build_run_transport_producer_contract_deps(
        build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides),
        RunTransportProducerContractDepsOverrides::default(),
    );
    let payload = build_run_transport_producer_contract_payload(
        RunTransportProducerContractPayloadOverrides::default(),
    );
    let zero_sample_params =
        build_run_transport_producer_contract_params(RunTransportProducerContractParamsOverrides {
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(0),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let disjoint_params =
        build_run_transport_producer_contract_params(RunTransportProducerContractParamsOverrides {
            declaration: Some(build_transport_declaration(TransportDeclarationOverrides {
                accepted_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
                ..Default::default()
            })),
            holder_scope: Some(Some(build_transport_holder_scope(
                TransportHolderScopeOverrides {
                    allowed_locator_kinds: Some(BTreeSet::from([
                        SwarmLocatorKind::MerkleStreamNative,
                    ])),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });

    // Act
    let zero_outcome = drive_bounded_future(run_transport_producer_contract(
        &deps,
        zero_sample_params,
        payload.clone(),
    ));
    let disjoint_outcome = drive_bounded_future(run_transport_producer_contract(
        &deps,
        disjoint_params,
        payload,
    ));

    // Assert
    assert_eq!(
        zero_outcome,
        Err(TransportContractViolation::ZeroSamplesPerFormConfigured {
            identifier: TransportIdentifier::Rqbit,
        })
    );
    assert_eq!(
        disjoint_outcome,
        Err(TransportContractViolation::NoAdmittedStageForms {
            identifier: TransportIdentifier::Rqbit,
        })
    );
} // run_transport_producer_contract_refuses_invalid_preconditions

/// Covers: SW-01@v4, BRANCH-PRODUCER-CONTRACT-DISPATCH-OR-OUTPUT-VIOLATION@v2
/// Contract: run_transport_producer_contract halts at the first pre-run acceptance refusal, peer-seeder fixture failure, producer dispatch failure, emitted output form disagreement, or output conformance rejection carrying the intact cause under its TransportContractPhase.
/// Arrange: narrowed single-form AcquireVerifiedPieces and TranslateRootToLocator producer contract parameters paired with SagaRun execution scope, a failing peer_seed_port, a failing member port, a wrong-form-emitting port, and a cross-target-emitting port.
/// Act: invoke run_transport_producer_contract across all five violation scenarios.
/// Assert: returns AdmittedFormRejectedByAcceptance(PreRunAcceptance), AcceptedDispatchFailed(FixturePreparation), AcceptedDispatchFailed(ProducerDispatch) preserving SyntheticTransportMemberError downcasting, EmittedOutputFormDisagreement(ProducerOutputConformance), and OutputConformanceRejected(ProducerOutputConformance).
#[test]
fn run_transport_producer_contract_surfaces_acceptance_fixture_dispatch_and_output_violations() {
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
    let translate_only_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::TranslateRootToLocator,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([TransportObjectKind::DeploymentCiphertext])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        allowed_peer_dial_policies: Some(BTreeSet::new()),
    });
    let one_sample = build_transport_form_sample_params(TransportFormSampleParamsOverrides {
        samples_per_form: Some(1),
        ..Default::default()
    });
    let acquire_params =
        build_run_transport_producer_contract_params(RunTransportProducerContractParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(acquire_only_scope.clone())),
            sample_params: Some(one_sample),
            ..Default::default()
        });
    let translate_params =
        build_run_transport_producer_contract_params(RunTransportProducerContractParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(translate_only_scope.clone())),
            sample_params: Some(one_sample),
            ..Default::default()
        });
    let default_payload = build_run_transport_producer_contract_payload(
        RunTransportProducerContractPayloadOverrides::default(),
    );
    let saga_run_payload = build_run_transport_producer_contract_payload(
        RunTransportProducerContractPayloadOverrides {
            execution_context: Some(build_transport_execution_context(
                TransportExecutionContextOverrides {
                    idempotency_key: Some(build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(IdempotencyScopeKind::SagaRun),
                            ..Default::default()
                        },
                    )),
                },
            )),
            ..Default::default()
        },
    );

    let conformant_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration.clone(),
        Some(acquire_only_scope.clone()),
        TestPortBehavior::Conformant,
    ));
    let failing_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration.clone(),
        None,
        TestPortBehavior::FailWithSyntheticMemberError {
            disposition: TransportDisposition::PreEffectFailure,
            detail_code: 5_105,
        },
    ));
    let fixed_seeded_output = TransportFamilyOutput::ObjectStagedForSeeding(
        build_verified_seed_staging_output(Default::default()),
    );
    let wrong_form_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration.clone(),
        Some(acquire_only_scope),
        TestPortBehavior::EmitFixedOutput(Box::new(fixed_seeded_output.clone())),
    ));
    let alt_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        identity: Some(SwarmObjectIdentity::DeploymentCiphertext {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides {
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([0xD4_u8; 64]),
                })),
                ..Default::default()
            }),
        }),
        ..Default::default()
    });
    let cross_target_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration,
        Some(translate_only_scope),
        TestPortBehavior::EmitFixedOutput(Box::new(TransportFamilyOutput::LocatorTranslated(
            build_transport_locator_translation_product(
                TransportLocatorTranslationProductOverrides {
                    target: Some(alt_target.clone()),
                    locator: Some(synthesize_locator_for_target(
                        &alt_target,
                        SwarmLocatorKind::BitTorrentV1,
                        SwarmCodecKind::FieldFrame,
                        None,
                        0x66,
                    )),
                    ..Default::default()
                },
            ),
        ))),
    ));

    let conformant_deps = build_run_transport_producer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, Arc::clone(&conformant_port))]),
            TransportCallDepsOverrides,
        ),
        RunTransportProducerContractDepsOverrides::default(),
    );
    let broken_fixture_deps = build_run_transport_producer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, conformant_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportProducerContractDepsOverrides {
            peer_seed_port: Some(Some(Arc::clone(&failing_port))),
        },
    );
    let broken_dispatch_deps = build_run_transport_producer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, failing_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportProducerContractDepsOverrides::default(),
    );
    let wrong_form_deps = build_run_transport_producer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, wrong_form_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportProducerContractDepsOverrides::default(),
    );
    let cross_target_deps = build_run_transport_producer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, cross_target_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportProducerContractDepsOverrides::default(),
    );

    let idempotency_key = default_payload.execution_context.idempotency_key;
    let expected_acquire_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());
    let expected_translate_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            peer_dial_policy: Some(None),
            ..Default::default()
        });

    // Act
    let pre_run_res = drive_bounded_future(run_transport_producer_contract(
        &conformant_deps,
        acquire_params.clone(),
        saga_run_payload,
    ));
    let fixture_res = drive_bounded_future(run_transport_producer_contract(
        &broken_fixture_deps,
        acquire_params.clone(),
        default_payload.clone(),
    ));
    let dispatch_res = drive_bounded_future(run_transport_producer_contract(
        &broken_dispatch_deps,
        acquire_params.clone(),
        default_payload.clone(),
    ));
    let form_res = drive_bounded_future(run_transport_producer_contract(
        &wrong_form_deps,
        acquire_params,
        default_payload.clone(),
    ));
    let conformance_res = drive_bounded_future(run_transport_producer_contract(
        &cross_target_deps,
        translate_params,
        default_payload,
    ));

    // Assert
    assert_eq!(
        pre_run_res,
        Err(
            TransportContractViolation::AdmittedFormRejectedByAcceptance {
                phase: TransportContractPhase::PreRunAcceptance,
                stage_plan_params: Box::new(expected_acquire_plan),
                refusal: Box::new(TransportCompositionRefusal::UnsupportedExecutionScope {
                    member: TransportIdentifier::Rqbit,
                    execution_scope: IdempotencyScopeKind::SagaRun,
                    finality_profile: TransportFinalityProfile::NonIrreversible,
                }),
            }
        )
    );

    let expected_member_err =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("synthetic_adapter_reset"),
            detail_code: Some(5_105),
        });
    let expected_fixture_transport_err =
        TransportError::from_member_source(TransportMemberSourceErrorParams {
            disposition: TransportDisposition::PreEffectFailure,
            member_identifier: TransportIdentifier::Rqbit,
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: Some(idempotency_key),
            source: Box::new(expected_member_err.clone()),
        });
    let actual_fixture_err =
        fixture_res.expect_err("failing peer_seed_port must fail fixture preparation");
    assert_eq!(
        actual_fixture_err,
        TransportContractViolation::AcceptedDispatchFailed {
            phase: TransportContractPhase::FixturePreparation,
            stage_plan_params: Box::new(expected_translate_plan),
            error: Box::new(expected_fixture_transport_err),
        }
    );
    let recovered_fixture_transport_err = actual_fixture_err
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("AcceptedDispatchFailed exposes TransportError source");
    assert_eq!(
        recovered_fixture_transport_err
            .downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&expected_member_err)
    );

    let expected_dispatch_transport_err =
        TransportError::from_member_source(TransportMemberSourceErrorParams {
            disposition: TransportDisposition::PreEffectFailure,
            member_identifier: TransportIdentifier::Rqbit,
            operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
            idempotency_key: Some(idempotency_key),
            source: Box::new(expected_member_err.clone()),
        });
    let actual_dispatch_err =
        dispatch_res.expect_err("failing member port must fail producer dispatch");
    assert_eq!(
        actual_dispatch_err,
        TransportContractViolation::AcceptedDispatchFailed {
            phase: TransportContractPhase::ProducerDispatch,
            stage_plan_params: Box::new(expected_acquire_plan),
            error: Box::new(expected_dispatch_transport_err),
        }
    );
    let recovered_dispatch_transport_err = actual_dispatch_err
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("AcceptedDispatchFailed exposes TransportError source");
    assert_eq!(
        recovered_dispatch_transport_err
            .downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&expected_member_err)
    );

    assert_eq!(
        form_res,
        Err(TransportContractViolation::EmittedOutputFormDisagreement {
            phase: TransportContractPhase::ProducerOutputConformance,
            expected_form: expected_acquire_plan.computed_output_form(),
            actual_form: fixed_seeded_output.form(),
        })
    );

    assert_eq!(
        conformance_res,
        Err(TransportContractViolation::OutputConformanceRejected {
            phase: TransportContractPhase::ProducerOutputConformance,
            output_form: expected_translate_plan.computed_output_form(),
            error: Box::new(TransportDeclarationError::OutputTargetMismatch),
        })
    );
} // run_transport_producer_contract_surfaces_acceptance_fixture_dispatch_and_output_violations

/// Covers: SW-01@v4, BRANCH-PRODUCER-CONTRACT-VERIFIED@v2
/// Contract: run_transport_producer_contract verifies pre-run acceptance, in-place fixture staging, call_transport dispatch, output receipt validation, and request-to-output conformance across all admitted cohesive operations under peer_seed_port: None.
/// Arrange: narrowed Rqbit TransportDeclaration admitting three stage configurations (TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding), samples_per_form = 1, a conformant member port with peer_seed_port: None, and a global-unicast seed_peer_endpoints payload.
/// Act: invoke run_transport_producer_contract under peer_seed_port: None.
/// Assert: returns Ok(RunTransportProducerContractSuccessReturn) with identifier Rqbit, verified_admitted_form_count == 3, and verified_output_sample_count == 14.
#[test]
fn run_transport_producer_contract_verifies_admitted_forms_in_place() {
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
        build_run_transport_producer_contract_params(RunTransportProducerContractParamsOverrides {
            declaration: Some(declaration.clone()),
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(1),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload = build_run_transport_producer_contract_payload(
        RunTransportProducerContractPayloadOverrides::default(),
    );
    let member_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration,
        None,
        TestPortBehavior::Conformant,
    ));
    let in_place_deps = build_run_transport_producer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, member_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportProducerContractDepsOverrides::default(),
    );

    // Act
    let in_place_outcome = drive_bounded_future(run_transport_producer_contract(
        &in_place_deps,
        params,
        payload,
    ));

    // Assert
    let in_place_summary =
        in_place_outcome.expect("in-place conformant producer passes contract runner");
    assert_eq!(in_place_summary.identifier, TransportIdentifier::Rqbit);
    assert_eq!(in_place_summary.verified_admitted_form_count, 3);
    assert_eq!(in_place_summary.verified_output_sample_count, 14);
} // run_transport_producer_contract_verifies_admitted_forms_in_place

/// Covers: SW-01@v4, BRANCH-PRODUCER-CONTRACT-VERIFIED@v2
/// Contract: run_transport_producer_contract verifies pre-run acceptance, companion-seeder fixture staging, call_transport dispatch, output receipt validation, and request-to-output conformance across all admitted cohesive operations under peer_seed_port: Some.
/// Arrange: narrowed Rqbit TransportDeclaration admitting three stage configurations (TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding), samples_per_form = 1, conformant member and companion seeder ports, and a global-unicast seed_peer_endpoints payload.
/// Act: invoke run_transport_producer_contract under peer_seed_port: Some(seeder_port).
/// Assert: returns Ok(RunTransportProducerContractSuccessReturn) with identifier Rqbit, verified_admitted_form_count == 3, and verified_output_sample_count == 14, and the companion seeder port is invoked during fixture staging.
#[test]
fn run_transport_producer_contract_verifies_admitted_forms_with_companion_seeder() {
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
        build_run_transport_producer_contract_params(RunTransportProducerContractParamsOverrides {
            declaration: Some(declaration.clone()),
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(1),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload = build_run_transport_producer_contract_payload(
        RunTransportProducerContractPayloadOverrides::default(),
    );
    let member_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration.clone(),
        None,
        TestPortBehavior::Conformant,
    ));
    let seeder_impl =
        ConformantTestTransportPort::new(declaration, None, TestPortBehavior::Conformant);
    let seeder_calls = seeder_impl.invocation_count();
    let seeder_port: SharedTransportPort = Arc::new(seeder_impl);
    let seeded_deps = build_run_transport_producer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, member_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportProducerContractDepsOverrides {
            peer_seed_port: Some(Some(seeder_port)),
        },
    );

    // Act
    let seeded_outcome = drive_bounded_future(run_transport_producer_contract(
        &seeded_deps,
        params,
        payload,
    ));

    // Assert
    let seeded_summary =
        seeded_outcome.expect("companion-seeded conformant producer passes contract runner");
    assert_eq!(seeded_summary.identifier, TransportIdentifier::Rqbit);
    assert_eq!(seeded_summary.verified_admitted_form_count, 3);
    assert_eq!(seeded_summary.verified_output_sample_count, 14);
    assert!(seeder_calls.load(Ordering::SeqCst) > 0);
} // run_transport_producer_contract_verifies_admitted_forms_with_companion_seeder
