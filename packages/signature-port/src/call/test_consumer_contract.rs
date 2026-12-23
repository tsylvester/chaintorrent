//! Unit and contract-runner tests for [`super::run_signature_consumer_contract`] covering precondition/fixture validation, acceptance/refusal violations with synchronous shrinking, and full pass sweeps (`CR-03`, `LC08`, `S40`, `X33`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::thread;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::acceptance::SignatureEmittedOutputForm;
use crate::declaration::{
    DigitalSignatureFormDescriptor, SignatureByteWidthBoundsConstructorParamsOverrides,
    SignatureContextPolicy, SignatureIdentifier, SignatureInputSlot,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageReceiptParams, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureSignInputSlot, SignatureStagePlanParamsInputOverrides, SigningKeyFormDescriptor,
    SigningKeyReceiptParams, SingleUseSigningMaterial, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyFormDescriptor, VerifyingKeyReceiptParams, VerifyingKeyViewOverrides,
    arb_malformed_signing_key_product, arb_malformed_verifying_key_product,
    build_signature_byte_width_bounds, build_signature_message_product,
    build_signature_message_view, build_signature_stage_plan_params, build_verifying_key_product,
    build_verifying_key_view,
};
use crate::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureRefusalDetail,
};
use crate::port::ISignaturePort;

use super::interface_contract::{TestPollReturn, TestUnitReturn};
use super::mock_shrinking::{contract_exec_key, draw_seeded_value};
use super::test::poll_ready;
use super::test_reference_port::{
    ReferenceFaultMode, ReferenceMemberError, ReferenceSignaturePort, build_all_members_call_deps,
    declaration_for_identifier, keypair_fixtures_for_declaration,
};
use super::{
    MAX_SIGNATURE_CONTRACT_PROPTEST_CASES, SignatureCallDeps, SignatureCallDepsOverrides,
    SignatureConsumerContractPayload, SignatureConsumerContractPayloadOverrides,
    SignatureConsumerContractReturn, SignatureConsumerRegressionCaseOverrides,
    SignatureConsumerRegressionSample, SignatureContractCheckKind,
    SignatureContractKeypairFixtureOverrides, SignatureContractRegressionCase,
    SignatureContractRunnerParams, SignatureContractRunnerParamsOverrides,
    SignatureContractViolation, build_signature_call_deps,
    build_signature_consumer_contract_payload, build_signature_consumer_regression_case,
    build_signature_contract_keypair_fixture, build_signature_contract_runner_params,
    run_signature_consumer_contract,
};

fn eval_consumer_contract(
    deps: &SignatureCallDeps,
    params: SignatureContractRunnerParams,
    payload: SignatureConsumerContractPayload,
) -> TestPollReturn<SignatureConsumerContractReturn> {
    poll_ready(run_signature_consumer_contract(deps, params, payload))
}

fn expect_consumer_violation(
    deps: &SignatureCallDeps,
    params: SignatureContractRunnerParams,
    payload: SignatureConsumerContractPayload,
) -> TestPollReturn<SignatureContractViolation> {
    let err = eval_consumer_contract(deps, params, payload)?
        .err()
        .ok_or("expected consumer contract violation")?;
    Ok(err)
}

/// Covers: CR-03@v2, BRANCH-CONSUMER-CONTRACT-PRECONDITION-OR-FIXTURE-INVALID
/// Contract: run_signature_consumer_contract refuses zero or oversize proptest_cases_per_form, unregistered target members, incomplete or extra keypair_fixtures keys, malformed fixture encodings (reason: Some), and cross-product commitment mismatches (reason: None) ahead of consumer contract execution.
/// Arrange: valid deps and Secp256k1 declaration paired with each invalid precondition or fixture variation.
/// Act: invoke run_signature_consumer_contract on each invalid case.
/// Assert: each case resolves to its exact SignatureContractViolation variant.
#[test]
fn consumer_contract_runner_refuses_invalid_preconditions_and_keypair_fixtures() -> TestUnitReturn {
    // Arrange
    let deps = build_all_members_call_deps();
    let empty_deps = build_signature_call_deps(SignatureCallDepsOverrides::default());
    let decl = declaration_for_identifier(SignatureIdentifier::Secp256k1);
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

    let malformed_vk = draw_seeded_value([0x88_u8; 32], || {
        arb_malformed_verifying_key_product(VerifyingKeyFormDescriptor::Secp256k1)
    })
    .ok_or("expected malformed secp256k1 verifying key")?;
    let expected_malformed_vk_err = malformed_vk
        .decode_receipt(VerifyingKeyReceiptParams {
            accepted_form: VerifyingKeyFormDescriptor::Secp256k1,
        })
        .err()
        .ok_or("expected malformed secp256k1 verifying key decode failure")?;
    let base_secp_fixture = valid_fixtures
        .get(&SigningKeyFormDescriptor::Secp256k1IdentityScalar)
        .ok_or("missing Secp256k1 fixture")?
        .clone();
    let mut malformed_fixtures = BTreeMap::new();
    malformed_fixtures.insert(
        SigningKeyFormDescriptor::Secp256k1IdentityScalar,
        build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
            signing_key_params: Some(base_secp_fixture.signing_key_params.clone()),
            verifying_key: Some(malformed_vk),
        }),
    );

    let mismatched_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::Secp256k1),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(protocol_products::key_commitment::SignatureSchemeId::Secp256k1),
            usage_isolation: None,
            key_commitment: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
            composite_component_commitments: Some(None),
            public_key_bytes: None,
        })),
    });
    let mut mismatch_fixtures = BTreeMap::new();
    mismatch_fixtures.insert(
        SigningKeyFormDescriptor::Secp256k1IdentityScalar,
        build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
            signing_key_params: Some(base_secp_fixture.signing_key_params),
            verifying_key: Some(mismatched_vk),
        }),
    );

    let valid_payload =
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(valid_fixtures),
            regression_cases: None,
        });
    let empty_payload =
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(BTreeMap::new()),
            regression_cases: None,
        });
    let malformed_payload =
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(malformed_fixtures),
            regression_cases: None,
        });
    let mismatch_payload =
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(mismatch_fixtures),
            regression_cases: None,
        });

    // Act
    let zero_res = eval_consumer_contract(&deps, zero_params, valid_payload.clone())?;
    let over_res = eval_consumer_contract(&deps, over_max_params, valid_payload.clone())?;
    let unreg_res = eval_consumer_contract(&empty_deps, valid_params.clone(), valid_payload)?;
    let key_set_res = eval_consumer_contract(&deps, valid_params.clone(), empty_payload)?;
    let bad_fix_res = eval_consumer_contract(&deps, valid_params.clone(), malformed_payload)?;
    let commit_fix_res = eval_consumer_contract(&deps, valid_params, mismatch_payload)?;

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
            identifier: SignatureIdentifier::Secp256k1,
        })
    );
    assert_eq!(
        key_set_res,
        Err(SignatureContractViolation::KeypairFixtureSetMismatch {
            expected_forms: BTreeSet::from([SigningKeyFormDescriptor::Secp256k1IdentityScalar]),
            supplied_forms: BTreeSet::new(),
        })
    );
    assert_eq!(
        bad_fix_res,
        Err(SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
            reason: Some(expected_malformed_vk_err),
        })
    );
    assert_eq!(
        commit_fix_res,
        Err(SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
            reason: None,
        })
    );
    Ok(())
} // consumer_contract_runner_refuses_invalid_preconditions_and_keypair_fixtures

/// Covers: CR-03@v2, BRANCH-CONSUMER-CONTRACT-ACCEPTANCE-OR-REFUSAL-VIOLATION
/// Contract: run_signature_consumer_contract detects accepted-path failures, outside-bound acceptances, malformed-encoding acceptances, wrong refusal dispositions, and lost SingleUseSigningMaterial recovery, synchronously shrinking failing proptest draws into Some(SignatureContractRegressionCase::Consumer(...)).
/// Arrange: Ed25519 ReferenceSignaturePort instances configured with FailSignWhenMessageAtLeastBytes(4), AcceptOutsideContextBounds, AcceptMalformedInputsWithDefaultOutput, ReturnPreEffectOnMalformedInsteadOfValueRefusal, and DropSingleUseMaterialOnSignRefusal.
/// Act: invoke run_signature_consumer_contract against each faulty member.
/// Assert: each faulty member resolves to the exact expected SignatureContractViolation carrying Some(SignatureContractRegressionCase::Consumer(...)) where shrinkable.
#[test]
fn consumer_contract_runner_detects_and_shrinks_acceptance_bounds_and_refusal_violations()
-> TestUnitReturn {
    // Arrange
    let decl = declaration_for_identifier(SignatureIdentifier::Ed25519);
    let fixtures = keypair_fixtures_for_declaration(&decl);
    let params = build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
        declaration: Some(decl.clone()),
        proptest_cases_per_form: Some(6),
        deterministic_seed: Some([0x61_u8; 32]),
    });
    let payload =
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(fixtures.clone()),
            regression_cases: None,
        });
    let fault_modes = [
        ReferenceFaultMode::FailSignWhenMessageAtLeastBytes(4),
        ReferenceFaultMode::AcceptOutsideContextBounds,
        ReferenceFaultMode::AcceptMalformedInputsWithDefaultOutput,
        ReferenceFaultMode::ReturnPreEffectOnMalformedInsteadOfValueRefusal,
        ReferenceFaultMode::DropSingleUseMaterialOnSignRefusal,
    ];
    let [acc_deps, bnd_deps, mal_deps, dsp_deps, drp_deps] = fault_modes.map(|fault_mode| {
        let port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
            declaration: decl.clone(),
            fault_mode,
        });
        let members = BTreeMap::from([(SignatureIdentifier::Ed25519, port)]);
        build_signature_call_deps(SignatureCallDepsOverrides {
            members: Some(members),
        })
    });

    // Act
    let accepted_fail_err = expect_consumer_violation(&acc_deps, params.clone(), payload.clone())?;
    let bounds_accept_err = expect_consumer_violation(&bnd_deps, params.clone(), payload.clone())?;
    let malformed_accept_err =
        expect_consumer_violation(&mal_deps, params.clone(), payload.clone())?;
    let wrong_disp_err = expect_consumer_violation(&dsp_deps, params.clone(), payload.clone())?;
    let dropped_su_err = expect_consumer_violation(&drp_deps, params, payload)?;

    // Assert
    let SignatureContractViolation::UnexpectedCallFailure {
        check_kind: accepted_kind,
        error: accepted_call_err,
        shrunk_regression: Some(SignatureContractRegressionCase::Consumer(accepted_shrunk)),
    } = accepted_fail_err
    else {
        return Err("expected shrunk Consumer UnexpectedCallFailure".into());
    };
    assert_eq!(
        accepted_kind,
        SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds
    );
    let SignatureConsumerRegressionSample::AcceptedSign {
        signing_key_form: accepted_key_form,
        use_single_use_custody: accepted_su_flag,
        message: accepted_shrunk_msg,
    } = accepted_shrunk.sample
    else {
        return Err("expected AcceptedSign sample in shrunk regression".into());
    };
    let expected_accepted_su = if accepted_su_flag {
        let ed_fix = fixtures
            .get(&accepted_key_form)
            .ok_or("missing Ed25519 fixture")?;
        let su = SingleUseSigningMaterial::try_new(ed_fix.signing_key_params.clone())?;
        Some(su)
    } else {
        None
    };
    let accepted_exec_key = contract_exec_key(accepted_key_form.wire_code());
    let expected_accepted_stage_key = accepted_exec_key.into_stage_idempotency_key();
    let expected_accepted_err = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::Ed25519,
        stage_idempotency_key: Some(expected_accepted_stage_key),
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::PreEffectFailure,
            cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                ReferenceMemberError::SimulatedHedgedEntropyFailure,
            )),
            unconsumed_signing_material: expected_accepted_su,
        },
    });
    assert_eq!(*accepted_call_err, expected_accepted_err);
    assert_eq!(
        accepted_call_err.downcast_member_source::<ReferenceMemberError>(),
        Some(&ReferenceMemberError::SimulatedHedgedEntropyFailure)
    );
    let accepted_receipt_params = SignatureMessageReceiptParams {
        accepted_form: accepted_shrunk_msg.form_descriptor(),
    };
    let accepted_shrunk_view = accepted_shrunk_msg.decode_receipt(accepted_receipt_params)?;
    assert!(accepted_shrunk_view.message_bytes.len() >= 4);

    for (unexpected_ok_err, expected_phase) in [
        (
            bounds_accept_err,
            SignatureContractCheckKind::ConsumerOutsideDeclaredBounds,
        ),
        (
            malformed_accept_err,
            SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues,
        ),
    ] {
        let SignatureContractViolation::ExpectedRefusalSucceeded {
            check_kind,
            operation,
            emitted_form,
            shrunk_regression: Some(SignatureContractRegressionCase::Consumer(shrunk)),
        } = unexpected_ok_err
        else {
            return Err("expected shrunk Consumer ExpectedRefusalSucceeded".into());
        };
        assert_eq!(check_kind, expected_phase);
        assert_eq!(operation, SignatureOperationKind::Sign);
        assert_eq!(
            emitted_form,
            SignatureEmittedOutputForm::DigitalSignature(DigitalSignatureFormDescriptor::Ed25519)
        );
        assert_eq!(shrunk.sample.check_kind(), expected_phase);
    }

    let SignatureContractViolation::RefusalContractMismatch {
        check_kind: disp_kind,
        expected_disposition: disp_expected,
        expected_refusal_detail: disp_detail,
        expected_single_use_recovery: disp_exp_su,
        single_use_recovered: disp_rec_su,
        actual_error: disp_actual_err,
        shrunk_regression: Some(SignatureContractRegressionCase::Consumer(disp_shrunk)),
    } = wrong_disp_err
    else {
        return Err("expected shrunk malformed RefusalContractMismatch".into());
    };
    assert_eq!(
        disp_kind,
        SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues
    );
    assert_eq!(disp_expected, SignatureDisposition::ValueRefusal);
    assert_eq!(disp_detail, None);
    assert!(!disp_exp_su);
    assert!(!disp_rec_su);
    let SignatureConsumerRegressionSample::MalformedSigningKey {
        product: shrunk_bad_sk,
        message: _shrunk_msg,
    } = disp_shrunk.sample
    else {
        return Err("expected MalformedSigningKey sample in shrunk regression".into());
    };
    let sk_receipt_params = SigningKeyReceiptParams {
        accepted_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
    };
    let expected_sk_decode_err = shrunk_bad_sk
        .decode_receipt(sk_receipt_params)
        .err()
        .ok_or("expected malformed signing key decode failure")?;
    let disp_exec_key = contract_exec_key(0x52);
    let expected_disp_stage_key = disp_exec_key.into_stage_idempotency_key();
    let expected_disp_member_err =
        ReferenceMemberError::ReceiptDecodeFailed(expected_sk_decode_err.to_string());
    let expected_disp_sig_err = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::Ed25519,
        stage_idempotency_key: Some(expected_disp_stage_key),
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::PreEffectFailure,
            cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                expected_disp_member_err.clone(),
            )),
            unconsumed_signing_material: None,
        },
    });
    assert_eq!(*disp_actual_err, expected_disp_sig_err);
    assert_eq!(
        disp_actual_err.downcast_member_source::<ReferenceMemberError>(),
        Some(&expected_disp_member_err)
    );

    let dropped_exec_key = contract_exec_key(0x31);
    let expected_dropped_stage_key = dropped_exec_key.into_stage_idempotency_key();
    let expected_dropped_actual_err = SignatureError::new(SignatureErrorParams {
        member_identifier: SignatureIdentifier::Ed25519,
        stage_idempotency_key: Some(expected_dropped_stage_key),
        classification: SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::ValueRefusal,
            cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                expected_slot: SignatureSignInputSlot::SigningKey,
            },
            unconsumed_signing_material: None,
        },
    });
    assert_eq!(
        dropped_su_err,
        SignatureContractViolation::RefusalContractMismatch {
            check_kind: SignatureContractCheckKind::ConsumerUnacceptedFormDescriptors,
            expected_disposition: SignatureDisposition::ValueRefusal,
            expected_refusal_detail: Some(SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::SigningKey,
            }),
            expected_single_use_recovery: true,
            single_use_recovered: false,
            actual_error: Box::new(expected_dropped_actual_err),
            shrunk_regression: None,
        }
    );
    Ok(())
} // consumer_contract_runner_detects_and_shrinks_acceptance_bounds_and_refusal_violations

/// Covers: CR-03@v2, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS@v2
/// Contract: run_signature_consumer_contract executes Send futures across persisted consumer regressions (accepted, outside-bounds, and malformed with duplicates) and full consumer phases across PQ, composite, secp256k1 (X33), and P256 (LC08) members, accumulating all five counters via saturating_add.
/// Arrange: SignatureCallDeps registering all eight reference members, persisted consumer regressions for Secp256k1, and runner configs for MlDsa87, CompositeMlDsa87P384, Secp256k1, and P256.
/// Act: invoke run_signature_consumer_contract on a spawned thread for Secp256k1 and on the test thread for MlDsa87, CompositeMlDsa87P384, and P256.
/// Assert: Secp256k1 records replayed_regressions == 4 and the other three members record replayed_regressions == 0, with all four members passing with matching member_identifier and positive counts across accepted cases, unaccepted descriptor refusals, bound checks, and malformed/invalid refusals.
#[test]
fn consumer_contract_runner_passes_across_pq_composite_secp256k1_and_nist_members() -> TestUnitReturn
{
    // Arrange
    let deps = Arc::new(build_all_members_call_deps());
    let secp_decl = declaration_for_identifier(SignatureIdentifier::Secp256k1);
    let secp_fixtures = keypair_fixtures_for_declaration(&secp_decl);

    let accepted_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent),
            view: None,
        });
    let accepted_reg =
        build_signature_consumer_regression_case(SignatureConsumerRegressionCaseOverrides {
            plan_params: None,
            sample: Some(SignatureConsumerRegressionSample::AcceptedSign {
                signing_key_form: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
                use_single_use_custody: true,
                message: accepted_msg.clone(),
            }),
        });
    let short_ctx_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(
                        crate::declaration::SignatureLayerRole::BaseChainAccountAndIntent,
                    ),
                    context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                    domain_context: Some(b"short".to_vec()),
                    replay_binding: None,
                    message_bytes: Some(b"outside-bounds-intent".to_vec()),
                },
            )),
        });
    let tight_bounds_plan =
        build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
            operation: Some(SignatureOperationKind::Sign),
            layer_role: Some(crate::declaration::SignatureLayerRole::BaseChainAccountAndIntent),
            context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
            declared_context_bounds: Some(build_signature_byte_width_bounds(
                SignatureByteWidthBoundsConstructorParamsOverrides {
                    min_bytes: Some(10),
                    max_bytes: Some(32),
                },
            )),
            required_replay_mode: Some(
                crate::declaration::SignatureLayerRole::BaseChainAccountAndIntent
                    .required_replay_keying_mode(),
            ),
            disallowed_component_commitments: None,
        });
    let outside_reg =
        build_signature_consumer_regression_case(SignatureConsumerRegressionCaseOverrides {
            plan_params: Some(tight_bounds_plan),
            sample: Some(SignatureConsumerRegressionSample::OutsideBoundsSign {
                signing_key_form: SigningKeyFormDescriptor::Secp256k1IdentityScalar,
                use_single_use_custody: true,
                message: short_ctx_msg,
            }),
        });
    let malformed_sk = draw_seeded_value([0x99_u8; 32], || {
        arb_malformed_signing_key_product(SigningKeyFormDescriptor::Secp256k1IdentityScalar)
    })
    .ok_or("expected malformed secp256k1 signing key")?;
    let malformed_reg =
        build_signature_consumer_regression_case(SignatureConsumerRegressionCaseOverrides {
            plan_params: None,
            sample: Some(SignatureConsumerRegressionSample::MalformedSigningKey {
                product: malformed_sk,
                message: accepted_msg,
            }),
        });

    let secp_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(secp_decl),
            proptest_cases_per_form: Some(2),
            deterministic_seed: Some([0x3B_u8; 32]),
        });
    let secp_payload =
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(secp_fixtures),
            regression_cases: Some(vec![
                accepted_reg.clone(),
                accepted_reg,
                outside_reg,
                malformed_reg,
            ]),
        });

    // Act
    let worker_deps = Arc::clone(&deps);
    let secp_summary = thread::spawn(move || {
        poll_ready(run_signature_consumer_contract(
            &worker_deps,
            secp_params,
            secp_payload,
        ))
    })
    .join()
    .map_err(|_| "consumer worker thread panicked")???;

    let mut member_summaries = Vec::new();
    for id in [
        SignatureIdentifier::MlDsa87,
        SignatureIdentifier::CompositeMlDsa87P384,
        SignatureIdentifier::P256,
    ] {
        let decl = declaration_for_identifier(id);
        let fixtures = keypair_fixtures_for_declaration(&decl);
        let member_params =
            build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
                declaration: Some(decl),
                proptest_cases_per_form: Some(1),
                deterministic_seed: Some([0x4C_u8; 32]),
            });
        let member_payload =
            build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
                keypair_fixtures: Some(fixtures),
                regression_cases: None,
            });
        let summary = eval_consumer_contract(&deps, member_params, member_payload)??;
        member_summaries.push((id, summary));
    }

    // Assert
    for (id, summary) in member_summaries {
        assert_eq!(summary.member_identifier, id);
        assert_eq!(summary.replayed_regressions, 0);
        assert!(summary.verified_accepted_cases > 0);
        assert!(summary.verified_unaccepted_descriptor_refusals > 0);
        assert!(summary.verified_bound_checks > 0);
        assert!(summary.verified_malformed_and_invalid_refusals > 0);
    }
    assert_eq!(
        secp_summary.member_identifier,
        SignatureIdentifier::Secp256k1
    );
    assert_eq!(secp_summary.replayed_regressions, 4);
    assert!(secp_summary.verified_accepted_cases > 2);
    assert!(secp_summary.verified_unaccepted_descriptor_refusals > 0);
    assert!(secp_summary.verified_bound_checks > 1);
    assert!(secp_summary.verified_malformed_and_invalid_refusals > 1);
    Ok(())
} // consumer_contract_runner_passes_across_pq_composite_secp256k1_and_nist_members
