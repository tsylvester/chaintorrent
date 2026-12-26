//! Unit and contract-runner tests for [`super::run_signature_producer_contract`] covering precondition/fixture validation, synchronous `ValueTree` shrinking on output violations, and full pass sweeps (`CR-03`, `S40`, `X33`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::thread;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::acceptance::SignatureEmittedOutputForm;
use crate::declaration::{
    DigitalSignatureFormDescriptor, SignatureIdentifier,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageReceiptParams, SigningKeyFormDescriptor, SingleUseSigningMaterial,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyFormDescriptor, VerifyingKeyReceiptParams,
    VerifyingKeyViewOverrides, arb_malformed_verifying_key_product,
    build_signature_message_product, build_verifying_key_product, build_verifying_key_view,
};
use crate::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureVerifyCause,
};
use crate::port::ISignaturePort;

use super::interface_contract::TestUnitReturn;
use super::mock_shrinking::{contract_exec_key, draw_seeded_value};
use super::test::poll_ready;
use super::test_reference_port::{
    ReferenceFaultMode, ReferenceMemberError, ReferenceSignaturePort, build_all_members_call_deps,
    declaration_for_identifier, keypair_fixtures_for_declaration,
};
use super::{
    MAX_SIGNATURE_CONTRACT_PROPTEST_CASES, SignatureCallDepsOverrides, SignatureContractCheckKind,
    SignatureContractKeypairFixtureOverrides, SignatureContractRegressionCase,
    SignatureContractRunnerParamsOverrides, SignatureContractViolation,
    SignatureProducerContractPayloadOverrides, SignatureProducerRegressionCaseOverrides,
    SignatureProducerRegressionSample, build_signature_call_deps,
    build_signature_contract_keypair_fixture, build_signature_contract_runner_params,
    build_signature_producer_contract_payload, build_signature_producer_regression_case,
    run_signature_producer_contract,
};

/// Covers: CR-03@v4, BRANCH-PRODUCER-CONTRACT-PRECONDITION-OR-FIXTURE-INVALID
/// Contract: run_signature_producer_contract refuses zero or oversize proptest_cases_per_form, unregistered target members, incomplete or extra keypair_fixtures keys, malformed fixture encodings (reason: Some), and cross-product key-commitment mismatches (reason: None) ahead of contract sample execution.
/// Arrange: valid deps and runner params paired with each invalid precondition or fixture variation.
/// Act: invoke run_signature_producer_contract on each invalid case.
/// Assert: each case resolves to its exact SignatureContractViolation variant.
#[test]
fn producer_contract_runner_refuses_invalid_preconditions_and_keypair_fixtures() -> TestUnitReturn {
    // Arrange
    let deps = build_all_members_call_deps();
    let empty_deps = build_signature_call_deps(SignatureCallDepsOverrides::default());
    let decl = declaration_for_identifier(SignatureIdentifier::Ed25519);
    let valid_fixtures = keypair_fixtures_for_declaration(&decl);

    let zero_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(decl.clone()),
            proptest_cases_per_form: Some(0),
            deterministic_seed: None,
        });
    let over_max_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(decl.clone()),
            proptest_cases_per_form: Some(MAX_SIGNATURE_CONTRACT_PROPTEST_CASES.saturating_add(1)),
            deterministic_seed: None,
        });
    let valid_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(decl),
            proptest_cases_per_form: Some(2),
            deterministic_seed: None,
        });

    let malformed_vk = draw_seeded_value([0x77_u8; 32], || {
        arb_malformed_verifying_key_product(VerifyingKeyFormDescriptor::Ed25519)
    })
    .ok_or("expected malformed verifying key sample")?;
    let expected_malformed_vk_err = malformed_vk
        .decode_receipt(VerifyingKeyReceiptParams {
            accepted_form: VerifyingKeyFormDescriptor::Ed25519,
        })
        .err()
        .ok_or("expected malformed verifying key decode failure")?;
    let base_ed_fixture = valid_fixtures
        .get(&SigningKeyFormDescriptor::Ed25519IdentitySeed)
        .ok_or("missing Ed25519 fixture")?
        .clone();
    let mut malformed_fixtures = BTreeMap::new();
    malformed_fixtures.insert(
        SigningKeyFormDescriptor::Ed25519IdentitySeed,
        build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
            signing_key_params: Some(base_ed_fixture.signing_key_params.clone()),
            verifying_key: Some(malformed_vk),
        }),
    );

    let mismatched_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::Ed25519),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(protocol_products::key_commitment::SignatureSchemeId::Ed25519),
            usage_isolation: None,
            key_commitment: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            composite_component_commitments: Some(None),
            public_key_bytes: None,
        })),
    });
    let mut mismatch_commitment_fixtures = BTreeMap::new();
    mismatch_commitment_fixtures.insert(
        SigningKeyFormDescriptor::Ed25519IdentitySeed,
        build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
            signing_key_params: Some(base_ed_fixture.signing_key_params),
            verifying_key: Some(mismatched_vk),
        }),
    );

    let valid_payload =
        build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
            keypair_fixtures: Some(valid_fixtures),
            regression_cases: None,
        });
    let empty_fixtures_payload =
        build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
            keypair_fixtures: Some(BTreeMap::new()),
            regression_cases: None,
        });
    let malformed_payload =
        build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
            keypair_fixtures: Some(malformed_fixtures),
            regression_cases: None,
        });
    let mismatch_payload =
        build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
            keypair_fixtures: Some(mismatch_commitment_fixtures),
            regression_cases: None,
        });

    // Act
    let zero_res = poll_ready(run_signature_producer_contract(
        &deps,
        zero_params,
        valid_payload.clone(),
    ))?;
    let over_res = poll_ready(run_signature_producer_contract(
        &deps,
        over_max_params,
        valid_payload.clone(),
    ))?;
    let unreg_res = poll_ready(run_signature_producer_contract(
        &empty_deps,
        valid_params.clone(),
        valid_payload,
    ))?;
    let set_mismatch_res = poll_ready(run_signature_producer_contract(
        &deps,
        valid_params.clone(),
        empty_fixtures_payload,
    ))?;
    let malformed_fix_res = poll_ready(run_signature_producer_contract(
        &deps,
        valid_params.clone(),
        malformed_payload,
    ))?;
    let commitment_fix_res = poll_ready(run_signature_producer_contract(
        &deps,
        valid_params,
        mismatch_payload,
    ))?;

    // Assert
    assert_eq!(
        zero_res,
        Err(SignatureContractViolation::InvalidProptestCasesPerForm {
            requested_cases: 0,
            max_cases: MAX_SIGNATURE_CONTRACT_PROPTEST_CASES,
        })
    );
    assert_eq!(
        over_res,
        Err(SignatureContractViolation::InvalidProptestCasesPerForm {
            requested_cases: MAX_SIGNATURE_CONTRACT_PROPTEST_CASES.saturating_add(1),
            max_cases: MAX_SIGNATURE_CONTRACT_PROPTEST_CASES,
        })
    );
    assert_eq!(
        unreg_res,
        Err(SignatureContractViolation::UnregisteredTargetMember {
            identifier: SignatureIdentifier::Ed25519,
        })
    );
    assert_eq!(
        set_mismatch_res,
        Err(SignatureContractViolation::KeypairFixtureSetMismatch {
            expected_forms: BTreeSet::from([SigningKeyFormDescriptor::Ed25519IdentitySeed]),
            supplied_forms: BTreeSet::new(),
        })
    );
    assert_eq!(
        malformed_fix_res,
        Err(SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            reason: Some(expected_malformed_vk_err),
        })
    );
    assert_eq!(
        commitment_fix_res,
        Err(SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            reason: None,
        })
    );
    Ok(())
} // producer_contract_runner_refuses_invalid_preconditions_and_keypair_fixtures

/// Covers: CR-03@v4, BRANCH-PRODUCER-CONTRACT-OUTPUT-VIOLATION
/// Contract: run_signature_producer_contract detects call failures, wrong output form descriptors, and broken commitment inheritance, synchronously shrinking failing proptest samples via ValueTree::{simplify, complicate} into Some(SignatureContractRegressionCase::Producer(...)).
/// Arrange: Ed25519 ReferenceSignaturePort instances configured with FailSignWhenMessageAtLeastBytes(600), FailVerifyWhenMessageAtLeastBytes(600), EmitWrongSchemeSignatureOutput, and EmitCorruptSignatureWireBytes.
/// Act: invoke run_signature_producer_contract against each faulty member.
/// Assert: failing Sign and Verify message-length faults shrink via ValueTree::{simplify, complicate} to minimized Producer regression cases with message_bytes.len() == 600, and wrong-scheme and corrupt-commitment faults report EmittedOutputConformanceFailed carrying Some(Producer(...)).
#[test]
fn producer_contract_runner_detects_and_synchronously_shrinks_output_violations() -> TestUnitReturn
{
    // Arrange
    let decl = declaration_for_identifier(SignatureIdentifier::Ed25519);
    let fixtures = keypair_fixtures_for_declaration(&decl);
    let runner_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(decl.clone()),
            proptest_cases_per_form: Some(8),
            deterministic_seed: Some([0x42_u8; 32]),
        });
    let payload =
        build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
            keypair_fixtures: Some(fixtures.clone()),
            regression_cases: None,
        });

    let fail_sign_port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
        declaration: decl.clone(),
        fault_mode: ReferenceFaultMode::FailSignWhenMessageAtLeastBytes(600),
    });
    let sign_members = BTreeMap::from([(SignatureIdentifier::Ed25519, fail_sign_port)]);
    let fail_sign_deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(sign_members),
    });

    let fail_ver_port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
        declaration: decl.clone(),
        fault_mode: ReferenceFaultMode::FailVerifyWhenMessageAtLeastBytes(600),
    });
    let ver_members = BTreeMap::from([(SignatureIdentifier::Ed25519, fail_ver_port)]);
    let fail_ver_deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(ver_members),
    });

    let wrong_form_port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
        declaration: decl.clone(),
        fault_mode: ReferenceFaultMode::EmitWrongSchemeSignatureOutput,
    });
    let wrong_members = BTreeMap::from([(SignatureIdentifier::Ed25519, wrong_form_port)]);
    let wrong_form_deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(wrong_members),
    });

    let bad_inherit_port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
        declaration: decl,
        fault_mode: ReferenceFaultMode::EmitCorruptSignatureWireBytes,
    });
    let inherit_members = BTreeMap::from([(SignatureIdentifier::Ed25519, bad_inherit_port)]);
    let bad_inherit_deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(inherit_members),
    });

    // Act
    let fail_sign_err = poll_ready(run_signature_producer_contract(
        &fail_sign_deps,
        runner_params.clone(),
        payload.clone(),
    ))?
    .err()
    .ok_or("expected Sign failure violation")?;

    let fail_ver_err = poll_ready(run_signature_producer_contract(
        &fail_ver_deps,
        runner_params.clone(),
        payload.clone(),
    ))?
    .err()
    .ok_or("expected Verify failure violation")?;

    let wrong_form_err = poll_ready(run_signature_producer_contract(
        &wrong_form_deps,
        runner_params.clone(),
        payload.clone(),
    ))?
    .err()
    .ok_or("expected wrong emitted form violation")?;

    let bad_inherit_err = poll_ready(run_signature_producer_contract(
        &bad_inherit_deps,
        runner_params,
        payload,
    ))?
    .err()
    .ok_or("expected broken inheritance violation")?;

    // Assert
    let SignatureContractViolation::UnexpectedCallFailure {
        check_kind: sign_kind,
        error: sign_call_err,
        shrunk_regression: Some(SignatureContractRegressionCase::Producer(sign_shrunk)),
    } = fail_sign_err
    else {
        return Err("expected shrunk Producer Sign UnexpectedCallFailure".into());
    };
    assert_eq!(
        sign_kind,
        SignatureContractCheckKind::ProducerSignOutputConformance
    );
    let SignatureProducerRegressionSample::Sign {
        signing_key_form: shrunk_sign_key_form,
        use_single_use_custody,
        message: shrunk_sign_msg,
    } = sign_shrunk.sample
    else {
        return Err("expected Sign sample in shrunk regression".into());
    };
    let expected_sign_su = if use_single_use_custody {
        let ed_fix = fixtures
            .get(&shrunk_sign_key_form)
            .ok_or("missing Ed25519 fixture")?;
        let su = SingleUseSigningMaterial::try_new(ed_fix.signing_key_params.clone())?;
        Some(su)
    } else {
        None
    };
    let sign_exec_key = contract_exec_key(shrunk_sign_key_form.wire_code());
    let expected_sign_stage_key = sign_exec_key.into_stage_idempotency_key();
    let expected_sign_err = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::Ed25519,
        stage_idempotency_key: Some(expected_sign_stage_key),
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::PreEffectFailure,
            cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                ReferenceMemberError::SimulatedHedgedEntropyFailure,
            )),
            unconsumed_signing_material: expected_sign_su,
        },
    });
    assert_eq!(*sign_call_err, expected_sign_err);
    assert_eq!(
        sign_call_err.downcast_member_source::<ReferenceMemberError>(),
        Some(&ReferenceMemberError::SimulatedHedgedEntropyFailure)
    );
    let shrunk_sign_view = shrunk_sign_msg.decode_receipt(SignatureMessageReceiptParams {
        accepted_form: shrunk_sign_msg.form_descriptor(),
    })?;
    assert_eq!(shrunk_sign_view.message_bytes.len(), 600);

    let SignatureContractViolation::UnexpectedCallFailure {
        check_kind: ver_kind,
        error: ver_call_err,
        shrunk_regression: Some(SignatureContractRegressionCase::Producer(ver_shrunk)),
    } = fail_ver_err
    else {
        return Err("expected shrunk Producer Verify UnexpectedCallFailure".into());
    };
    assert_eq!(
        ver_kind,
        SignatureContractCheckKind::ProducerVerifyReceiptConformance
    );
    let SignatureProducerRegressionSample::Verify {
        signing_key_form: shrunk_ver_key_form,
        message: shrunk_ver_msg,
    } = ver_shrunk.sample
    else {
        return Err("expected Verify sample in shrunk regression".into());
    };
    let ver_exec_key = contract_exec_key(shrunk_ver_key_form.wire_code().wrapping_add(1));
    let expected_ver_stage_key = ver_exec_key.into_stage_idempotency_key();
    let expected_ver_err = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::Ed25519,
        stage_idempotency_key: Some(expected_ver_stage_key),
        classification: SignatureErrorClassification::Verify {
            disposition: SignatureDisposition::PreEffectFailure,
            cause: SignatureVerifyCause::MemberSource(Box::new(
                ReferenceMemberError::SimulatedHedgedEntropyFailure,
            )),
        },
    });
    assert_eq!(*ver_call_err, expected_ver_err);
    assert_eq!(
        ver_call_err.downcast_member_source::<ReferenceMemberError>(),
        Some(&ReferenceMemberError::SimulatedHedgedEntropyFailure)
    );
    let shrunk_ver_view = shrunk_ver_msg.decode_receipt(SignatureMessageReceiptParams {
        accepted_form: shrunk_ver_msg.form_descriptor(),
    })?;
    assert_eq!(shrunk_ver_view.message_bytes.len(), 600);

    let SignatureContractViolation::EmittedOutputConformanceFailed {
        check_kind: wrong_kind,
        expected_form: wrong_expected_form,
        actual_form: wrong_actual_form,
        reason: wrong_reason,
        shrunk_regression: Some(SignatureContractRegressionCase::Producer(wrong_shrunk)),
    } = wrong_form_err
    else {
        return Err("expected shrunk Producer EmittedOutputConformanceFailed".into());
    };
    assert_eq!(
        wrong_kind,
        SignatureContractCheckKind::ProducerSignOutputConformance
    );
    assert_eq!(
        wrong_expected_form,
        SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::Ed25519)
    );
    assert_eq!(
        wrong_actual_form,
        SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::MlDsa87)
    );
    assert_eq!(wrong_reason, None);
    assert_eq!(
        wrong_shrunk.sample.check_kind(),
        SignatureContractCheckKind::ProducerSignOutputConformance
    );

    let SignatureContractViolation::EmittedOutputConformanceFailed {
        check_kind: inherit_kind,
        expected_form: inherit_expected_form,
        actual_form: inherit_actual_form,
        reason: inherit_reason,
        shrunk_regression: Some(SignatureContractRegressionCase::Producer(inherit_shrunk)),
    } = bad_inherit_err
    else {
        return Err("expected shrunk Producer inheritance EmittedOutputConformanceFailed".into());
    };
    assert_eq!(
        inherit_kind,
        SignatureContractCheckKind::ProducerSignOutputConformance
    );
    assert_eq!(
        inherit_expected_form,
        SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::Ed25519)
    );
    assert_eq!(
        inherit_actual_form,
        SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::Ed25519)
    );
    assert_eq!(inherit_reason, None);
    assert_eq!(
        inherit_shrunk.sample.check_kind(),
        SignatureContractCheckKind::ProducerSignOutputConformance
    );
    Ok(())
} // producer_contract_runner_detects_and_synchronously_shrinks_output_violations

/// Covers: CR-03@v4, BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_signature_producer_contract executes Send futures across persisted regressions (with duplicate entries permitted) and seeded proptest Sign (Persistent + SingleUse) and Verify samples across PQ, composite, secp256k1, and NIST members, accumulating counters via saturating_add.
/// Arrange: SignatureCallDeps registering all eight reference members, persisted duplicate Sign and Verify regression cases for MlDsa87, and runner configs for MlDsa87, CompositeMlDsa87P384, Secp256k1, and P256.
/// Act: invoke run_signature_producer_contract on a spawned thread for MlDsa87 and on the test thread for CompositeMlDsa87P384, Secp256k1, and P256.
/// Assert: MlDsa87 records replayed_regressions == 3 with verified_sign_outputs >= 2 and verified_verification_receipts >= 1, and CompositeMlDsa87P384, Secp256k1, and P256 each pass with matching member_identifier, replayed_regressions == 0, and positive verified_sign_outputs and verified_verification_receipts counts.
#[test]
fn producer_contract_runner_passes_across_pq_composite_and_classical_members() -> TestUnitReturn {
    // Arrange
    let deps = Arc::new(build_all_members_call_deps());
    let mldsa_decl = declaration_for_identifier(SignatureIdentifier::MlDsa87);
    let mldsa_fixtures = keypair_fixtures_for_declaration(&mldsa_decl);
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext),
        view: None,
    });
    let sign_reg =
        build_signature_producer_regression_case(SignatureProducerRegressionCaseOverrides {
            plan_params: None,
            sample: Some(SignatureProducerRegressionSample::Sign {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                use_single_use_custody: true,
                message: msg.clone(),
            }),
        });
    let ver_reg =
        build_signature_producer_regression_case(SignatureProducerRegressionCaseOverrides {
            plan_params: None,
            sample: Some(SignatureProducerRegressionSample::Verify {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                message: msg,
            }),
        });
    let mldsa_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(mldsa_decl),
            proptest_cases_per_form: Some(2),
            deterministic_seed: Some([0x19_u8; 32]),
        });
    let mldsa_payload =
        build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
            keypair_fixtures: Some(mldsa_fixtures),
            regression_cases: Some(vec![sign_reg.clone(), sign_reg, ver_reg]),
        });

    // Act
    let worker_deps = Arc::clone(&deps);
    let mldsa_summary = thread::spawn(move || {
        poll_ready(run_signature_producer_contract(
            &worker_deps,
            mldsa_params,
            mldsa_payload,
        ))
    })
    .join()
    .map_err(|_| "producer worker thread panicked")???;

    let mut member_summaries = Vec::new();
    for id in [
        SignatureIdentifier::CompositeMlDsa87P384,
        SignatureIdentifier::Secp256k1,
        SignatureIdentifier::P256,
    ] {
        let decl = declaration_for_identifier(id);
        let fixtures = keypair_fixtures_for_declaration(&decl);
        let member_params =
            build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
                declaration: Some(decl),
                proptest_cases_per_form: Some(2),
                deterministic_seed: Some([0x2A_u8; 32]),
            });
        let member_payload =
            build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
                keypair_fixtures: Some(fixtures),
                regression_cases: None,
            });
        let summary = poll_ready(run_signature_producer_contract(
            &deps,
            member_params,
            member_payload,
        ))??;
        member_summaries.push((id, summary));
    }

    // Assert
    for (id, summary) in member_summaries {
        assert_eq!(summary.member_identifier, id);
        assert_eq!(summary.replayed_regressions, 0);
        assert!(summary.verified_sign_outputs > 0);
        assert!(summary.verified_verification_receipts > 0);
    }
    assert_eq!(
        mldsa_summary.member_identifier,
        SignatureIdentifier::MlDsa87
    );
    assert_eq!(mldsa_summary.replayed_regressions, 3);
    assert!(mldsa_summary.verified_sign_outputs >= 2);
    assert!(mldsa_summary.verified_verification_receipts >= 1);
    Ok(())
} // producer_contract_runner_passes_across_pq_composite_and_classical_members
