//! Unit tests for `run_transport_consumer_contract` precondition, accepted-dispatch, and fingerprint failures, unaccepted/out-of-bounds/malformed leak and disposition detection, and full consumer contract verification (`SW-01`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::acceptance::TransportCompositionRefusal;
use crate::declaration::{
    TransportDeclarationError, TransportDeclarationOverrides, TransportExecutionContextOverrides,
    TransportFinalityProfile, TransportFormSampleParamsOverrides, TransportHolderScopeOverrides,
    TransportIdentifier, TransportObjectKind, TransportObjectTargetFormOverrides,
    TransportOperationKind, TransportStagePlanParamsOverrides, build_transport_declaration,
    build_transport_execution_context, build_transport_form_sample_params,
    build_transport_holder_scope, build_transport_object_target_form,
    build_transport_stage_plan_params,
};
use crate::error::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides, TransportDisposition,
    TransportError, TransportMemberSourceErrorParams, build_synthetic_transport_member_error,
};
use crate::port::SharedTransportPort;

use super::test::{ConformantTestTransportPort, TestPortBehavior, drive_bounded_future};
use super::{
    RunTransportConsumerContractDepsOverrides, RunTransportConsumerContractParamsOverrides,
    RunTransportConsumerContractPayloadOverrides, TransportCallDepsOverrides,
    TransportContractPhase, TransportContractViolation, build_run_transport_consumer_contract_deps,
    build_run_transport_consumer_contract_params, build_run_transport_consumer_contract_payload,
    build_transport_call_deps, run_transport_consumer_contract,
};

/// Covers: SW-01@v4, BRANCH-CONSUMER-CONTRACT-PRECONDITION-OR-ACCEPTED-FAILURE@v2
/// Contract: run_transport_consumer_contract refuses zero samples_per_form, disjoint (declaration, holder_scope) matrices, pre-run acceptance refusals, fixture-preparation failures, accepted-dispatch failures, and secret-safe fingerprint computation failures.
/// Arrange: narrowed AcquireVerifiedPieces consumer contract parameters paired with zero samples, disjoint locator scopes, SagaRun execution scope, a failing peer_seed_port, a failing call_deps member port, and an empty fingerprint_digest_key.
/// Act: invoke run_transport_consumer_contract across all six failure scenarios.
/// Assert: returns ZeroSamplesPerFormConfigured, NoAdmittedStageForms, AdmittedFormRejectedByAcceptance(PreRunAcceptance), AcceptedDispatchFailed(FixturePreparation), AcceptedDispatchFailed(ConsumerAcceptedDispatch) preserving SyntheticTransportMemberError downcasting, and FingerprintComputationFailed(SecretWrapper(EmptyDigestKey)).
#[test]
fn run_transport_consumer_contract_refuses_preconditions_accepted_failures_and_bad_fingerprints() {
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
    let one_sample = build_transport_form_sample_params(TransportFormSampleParamsOverrides {
        samples_per_form: Some(1),
        ..Default::default()
    });
    let valid_params =
        build_run_transport_consumer_contract_params(RunTransportConsumerContractParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(acquire_only_scope.clone())),
            sample_params: Some(one_sample),
            ..Default::default()
        });
    let zero_params =
        build_run_transport_consumer_contract_params(RunTransportConsumerContractParamsOverrides {
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(0),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let disjoint_params =
        build_run_transport_consumer_contract_params(RunTransportConsumerContractParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(build_transport_holder_scope(
                TransportHolderScopeOverrides {
                    allowed_locator_kinds: Some(BTreeSet::from([
                        SwarmLocatorKind::MerkleStreamNative,
                    ])),
                    ..Default::default()
                },
            ))),
            sample_params: Some(one_sample),
            ..Default::default()
        });

    let valid_payload = build_run_transport_consumer_contract_payload(
        RunTransportConsumerContractPayloadOverrides::default(),
    );
    let saga_payload = build_run_transport_consumer_contract_payload(
        RunTransportConsumerContractPayloadOverrides {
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
    let empty_fp_key_payload = build_run_transport_consumer_contract_payload(
        RunTransportConsumerContractPayloadOverrides {
            fingerprint_digest_key: Some(Vec::new()),
            ..Default::default()
        },
    );

    let conformant_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration.clone(),
        Some(acquire_only_scope),
        TestPortBehavior::Conformant,
    ));
    let failing_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration,
        None,
        TestPortBehavior::FailWithSyntheticMemberError {
            disposition: TransportDisposition::PreEffectFailure,
            detail_code: 6_208,
        },
    ));

    let conformant_deps = build_run_transport_consumer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, Arc::clone(&conformant_port))]),
            TransportCallDepsOverrides,
        ),
        RunTransportConsumerContractDepsOverrides::default(),
    );
    let failing_fixture_deps = build_run_transport_consumer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, conformant_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportConsumerContractDepsOverrides {
            peer_seed_port: Some(Some(Arc::clone(&failing_port))),
        },
    );
    let failing_dispatch_deps = build_run_transport_consumer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, failing_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportConsumerContractDepsOverrides::default(),
    );

    let idempotency_key = valid_payload.execution_context.idempotency_key;
    let expected_acquire_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides::default());
    let expected_translate_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            peer_dial_policy: Some(None),
            ..Default::default()
        });

    // Act
    let zero_res = drive_bounded_future(run_transport_consumer_contract(
        &conformant_deps,
        zero_params,
        valid_payload.clone(),
    ));
    let disjoint_res = drive_bounded_future(run_transport_consumer_contract(
        &conformant_deps,
        disjoint_params,
        valid_payload.clone(),
    ));
    let saga_res = drive_bounded_future(run_transport_consumer_contract(
        &conformant_deps,
        valid_params.clone(),
        saga_payload,
    ));
    let fixture_res = drive_bounded_future(run_transport_consumer_contract(
        &failing_fixture_deps,
        valid_params.clone(),
        valid_payload.clone(),
    ));
    let dispatch_res = drive_bounded_future(run_transport_consumer_contract(
        &failing_dispatch_deps,
        valid_params.clone(),
        valid_payload,
    ));
    let fp_res = drive_bounded_future(run_transport_consumer_contract(
        &conformant_deps,
        valid_params,
        empty_fp_key_payload,
    ));

    // Assert
    assert_eq!(
        zero_res,
        Err(TransportContractViolation::ZeroSamplesPerFormConfigured {
            identifier: TransportIdentifier::Rqbit,
        })
    );
    assert_eq!(
        disjoint_res,
        Err(TransportContractViolation::NoAdmittedStageForms {
            identifier: TransportIdentifier::Rqbit,
        })
    );
    assert_eq!(
        saga_res,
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
            detail_code: Some(6_208),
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
        dispatch_res.expect_err("failing member port must fail consumer accepted dispatch");
    assert_eq!(
        actual_dispatch_err,
        TransportContractViolation::AcceptedDispatchFailed {
            phase: TransportContractPhase::ConsumerAcceptedDispatch,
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
        fp_res,
        Err(TransportContractViolation::FingerprintComputationFailed {
            identifier: TransportIdentifier::Rqbit,
            error: Box::new(TransportDeclarationError::SecretWrapper(
                SecretWrapperError::EmptyDigestKey,
            )),
        })
    );
} // run_transport_consumer_contract_refuses_preconditions_accepted_failures_and_bad_fingerprints

/// Covers: SW-01@v4, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OR-BOUNDARY-OR-MALFORMED-LEAK
/// Contract: run_transport_consumer_contract fails with InvalidPayloadAcceptedByPort when a port accepts an unaccepted, out-of-bounds, or malformed input, and fails with WrongRefusalDisposition when a port classifies such an input outside TransportDisposition::ValueRefusal.
/// Arrange: narrowed Rqbit TransportDeclaration (excluding HeaderSidecar and RootScopedCiphertext), one port bypassing capability/receipt refusals, and one port misclassifying refusals as PreEffectFailure.
/// Act: invoke run_transport_consumer_contract against both defective ports.
/// Assert: the permissive port fails with Err(InvalidPayloadAcceptedByPort) and the misclassifying port fails with Err(WrongRefusalDisposition) expecting ValueRefusal and observing PreEffectFailure while preserving SyntheticTransportMemberError downcasting.
#[test]
fn run_transport_consumer_contract_detects_accepted_invalid_payloads_and_wrong_dispositions() {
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
    let translate_only_scope = build_transport_holder_scope(TransportHolderScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            TransportOperationKind::TranslateRootToLocator,
        ])),
        allowed_object_kinds: Some(BTreeSet::from([TransportObjectKind::DeploymentCiphertext])),
        allowed_locator_kinds: Some(BTreeSet::from([SwarmLocatorKind::BitTorrentV1])),
        allowed_peer_dial_policies: Some(BTreeSet::new()),
    });
    let params =
        build_run_transport_consumer_contract_params(RunTransportConsumerContractParamsOverrides {
            declaration: Some(declaration.clone()),
            holder_scope: Some(Some(translate_only_scope.clone())),
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(1),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload = build_run_transport_consumer_contract_payload(
        RunTransportConsumerContractPayloadOverrides::default(),
    );

    let leaky_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration.clone(),
        Some(translate_only_scope.clone()),
        TestPortBehavior::AcceptInvalidPayloadWithFallbackOutput,
    ));
    let wrong_disp_port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        declaration,
        Some(translate_only_scope),
        TestPortBehavior::MisclassifyRefusalAsPreEffectFailure,
    ));

    let leaky_deps = build_run_transport_consumer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, leaky_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportConsumerContractDepsOverrides::default(),
    );
    let wrong_disp_deps = build_run_transport_consumer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, wrong_disp_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportConsumerContractDepsOverrides::default(),
    );

    let idempotency_key = payload.execution_context.idempotency_key;
    let expected_unaccepted_plan =
        build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            target_form: Some(build_transport_object_target_form(
                TransportObjectTargetFormOverrides {
                    object_kind: Some(TransportObjectKind::HeaderSidecar),
                    ..Default::default()
                },
            )),
            peer_dial_policy: Some(None),
            ..Default::default()
        });
    let expected_misclassified_member_err =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("misclassified_refusal"),
            detail_code: Some(9_999),
        });
    let expected_wrong_disp_transport_err =
        TransportError::from_member_source(TransportMemberSourceErrorParams {
            disposition: TransportDisposition::PreEffectFailure,
            member_identifier: TransportIdentifier::Rqbit,
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: Some(idempotency_key),
            source: Box::new(expected_misclassified_member_err.clone()),
        });

    // Act
    let leaky_res = drive_bounded_future(run_transport_consumer_contract(
        &leaky_deps,
        params.clone(),
        payload.clone(),
    ));
    let wrong_disp_res = drive_bounded_future(run_transport_consumer_contract(
        &wrong_disp_deps,
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        leaky_res,
        Err(TransportContractViolation::InvalidPayloadAcceptedByPort {
            phase: TransportContractPhase::ConsumerUnacceptedFormRefusal,
            stage_plan_params: Box::new(expected_unaccepted_plan),
            output_form: expected_unaccepted_plan.computed_output_form(),
        })
    );

    let actual_wrong_disp_err =
        wrong_disp_res.expect_err("misclassified refusal disposition must fail consumer contract");
    assert_eq!(
        actual_wrong_disp_err,
        TransportContractViolation::WrongRefusalDisposition {
            phase: TransportContractPhase::ConsumerUnacceptedFormRefusal,
            expected_disposition: TransportDisposition::ValueRefusal,
            actual_disposition: TransportDisposition::PreEffectFailure,
            error: Box::new(expected_wrong_disp_transport_err),
        }
    );
    let recovered_wrong_disp_transport_err = actual_wrong_disp_err
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("WrongRefusalDisposition exposes TransportError source");
    assert_eq!(
        recovered_wrong_disp_transport_err
            .downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&expected_misclassified_member_err)
    );
} // run_transport_consumer_contract_detects_accepted_invalid_payloads_and_wrong_dispositions

/// Covers: SW-01@v4, BRANCH-CONSUMER-CONTRACT-VERIFIED@v2
/// Contract: run_transport_consumer_contract verifies accepted multi-input and exact-bound samples across StageExecution and InnerFamilyCall, secret-safe InputFingerprint determinism and separation, unaccepted closed descriptor/scope/identifier refusals, out-of-bounds ValueRefusal cases, and persisted regression plus seeded malformed ValueRefusal cases.
/// Arrange: narrowed Rqbit TransportDeclaration admitting three stage forms (TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding) while leaving remaining closed descriptor variants unaccepted, conformant member and companion seeder ports, samples_per_form = 1, and default secret-bearing fingerprinting payload.
/// Act: invoke run_transport_consumer_contract.
/// Assert: returns Ok(RunTransportConsumerContractSuccessReturn) with identifier Rqbit, verified_accepted_sample_count == 14, verified_exact_bound_sample_count == 11, and nonzero unaccepted, out-of-bounds, malformed, and fingerprint check counts, with companion seeder invocations recorded.
#[test]
fn run_transport_consumer_contract_verifies_accepted_bounds_refusals_and_secret_fingerprints() {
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
        build_run_transport_consumer_contract_params(RunTransportConsumerContractParamsOverrides {
            declaration: Some(declaration.clone()),
            sample_params: Some(build_transport_form_sample_params(
                TransportFormSampleParamsOverrides {
                    samples_per_form: Some(1),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload = build_run_transport_consumer_contract_payload(
        RunTransportConsumerContractPayloadOverrides::default(),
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

    let deps = build_run_transport_consumer_contract_deps(
        build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, member_port)]),
            TransportCallDepsOverrides,
        ),
        RunTransportConsumerContractDepsOverrides {
            peer_seed_port: Some(Some(seeder_port)),
        },
    );

    // Act
    let outcome = drive_bounded_future(run_transport_consumer_contract(&deps, params, payload));

    // Assert
    let summary = outcome.expect("conformant consumer passes contract runner");
    assert_eq!(summary.identifier, TransportIdentifier::Rqbit);
    assert_eq!(summary.verified_accepted_sample_count, 14);
    assert_eq!(summary.verified_exact_bound_sample_count, 11);
    assert!(summary.verified_unaccepted_refusal_count > 0);
    assert!(summary.verified_out_of_bounds_refusal_count > 0);
    assert!(summary.verified_malformed_refusal_count > 0);
    assert!(summary.verified_fingerprint_check_count > 0);
    assert!(seeder_calls.load(Ordering::SeqCst) > 0);
} // run_transport_consumer_contract_verifies_accepted_bounds_refusals_and_secret_fingerprints
