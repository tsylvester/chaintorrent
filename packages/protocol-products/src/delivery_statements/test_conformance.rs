//! Unit and form-conformance tests for `arb_*` form and relation builders, `arb_malformed_*` and `arb_mismatched_*` shrinking generators, and [`run_delivery_statements_conformance`].

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use canonical_codec::field_frame::CanonicalCodecError;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
    DeliveryProofReceiptParamsOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct,
    DeliveryStatementReceiptParamsOverrides, DeliveryStatementsConformanceCheck,
    DeliveryStatementsConformanceDepsOverrides, DeliveryStatementsConformanceError,
    DeliveryStatementsConformanceFn, DeliveryStatementsConformanceParamsOverrides,
    DeliveryStatementsConformancePayloadOverrides,
    DeliveryStatementsConformanceSuccessReturnOverrides, DeliveryStatementsError,
    DeliveryStatementsProductSample, DeliveryStatementsRegressionCaseOverrides,
    RelatedDeliveryStatementProofPairOverrides, arb_delivery_proof_product,
    arb_delivery_statement_product, arb_malformed_delivery_proof_product,
    arb_malformed_delivery_statement_product, arb_mismatched_delivery_statement_proof_pair,
    arb_related_delivery_statement_proof_pair, build_delivery_proof_product,
    build_delivery_proof_receipt_params, build_delivery_statement_product,
    build_delivery_statement_receipt_params, build_delivery_statements_conformance_deps,
    build_delivery_statements_conformance_params, build_delivery_statements_conformance_payload,
    build_delivery_statements_conformance_success_return,
    build_delivery_statements_regression_case, build_related_delivery_statement_proof_pair,
    mock_run_delivery_statements_conformance, run_delivery_statements_conformance,
};

const CONFORMANCE_SEED: [u8; 32] = [0x5B_u8; 32];

/// Covers: CD-01, CD-02, CR-09, S32, XA-01, BRANCH-PROPTEST-VALID-FORM-AND-RELATION-BUILDERS, BRANCH-PROPTEST-MALFORMED-AND-MISMATCHED-GENERATORS
/// Contract: arb_delivery_statement_product, arb_delivery_proof_product, and arb_related_delivery_statement_proof_pair emit samples that always pass decode_receipt, while arb_malformed_delivery_statement_product, arb_malformed_delivery_proof_product, and arb_mismatched_delivery_statement_proof_pair emit samples that always fail decode_receipt.
/// Arrange: seeded proptest Config (12 cases for aggregate valid strategies; 4 cases per form across all 14 statement forms and 10 proof forms for malformed and mismatched strategies).
/// Act: execute TestRunner::run over all valid form/relation builders and all malformed/mismatched generators.
/// Assert: every valid strategy run completes Ok(()) and every malformed and mismatched strategy run across all 14 statement forms and 10 proof forms completes Ok(()).
#[test]
fn arb_valid_and_malformed_statement_proof_and_relation_strategies_satisfy_decode_receipt_contracts()
 {
    // Arrange
    let valid_config = Config {
        cases: 12,
        failure_persistence: None,
        ..Config::default()
    };
    let per_form_config = Config {
        cases: 4,
        failure_persistence: None,
        ..Config::default()
    };

    // Act
    let r_valid_stmt = TestRunner::new_with_rng(
        valid_config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_delivery_statement_product(), |stmt| {
        stmt.decode_receipt(build_delivery_statement_receipt_params(
            DeliveryStatementReceiptParamsOverrides {
                accepted_form: Some(stmt.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let r_valid_proof = TestRunner::new_with_rng(
        valid_config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_delivery_proof_product(), |proof| {
        proof
            .decode_receipt(build_delivery_proof_receipt_params(
                None,
                DeliveryProofReceiptParamsOverrides {
                    accepted_form: Some(proof.form_descriptor()),
                },
            ))
            .map(|_| ())
            .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let r_valid_pair = TestRunner::new_with_rng(
        valid_config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_related_delivery_statement_proof_pair(), |pair| {
        pair.proof
            .decode_receipt(build_delivery_proof_receipt_params(
                Some(&pair.statement),
                DeliveryProofReceiptParamsOverrides {
                    accepted_form: Some(pair.proof.form_descriptor()),
                },
            ))
            .map(|_| ())
            .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let bad_stmt_runs = DeliveryStatementFormDescriptor::ALL.map(|form| {
        TestRunner::new_with_rng(
            per_form_config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
        )
        .run(&arb_malformed_delivery_statement_product(form), |stmt| {
            if stmt.form_descriptor() != form
                || stmt
                    .decode_receipt(build_delivery_statement_receipt_params(
                        DeliveryStatementReceiptParamsOverrides {
                            accepted_form: Some(form),
                        },
                    ))
                    .is_ok()
            {
                return Err(TestCaseError::fail("accepted malformed statement"));
            }
            Ok(())
        })
    });

    let bad_proof_runs = DeliveryProofFormDescriptor::ALL.map(|form| {
        TestRunner::new_with_rng(
            per_form_config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
        )
        .run(&arb_malformed_delivery_proof_product(form), |proof| {
            if proof.form_descriptor() != form
                || proof
                    .decode_receipt(build_delivery_proof_receipt_params(
                        None,
                        DeliveryProofReceiptParamsOverrides {
                            accepted_form: Some(form),
                        },
                    ))
                    .is_ok()
            {
                return Err(TestCaseError::fail("accepted malformed proof"));
            }
            Ok(())
        })
    });

    let bad_pair_runs = DeliveryStatementFormDescriptor::ALL.map(|form| {
        TestRunner::new_with_rng(
            per_form_config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
        )
        .run(
            &arb_mismatched_delivery_statement_proof_pair(form),
            |pair| {
                if pair
                    .proof
                    .decode_receipt(build_delivery_proof_receipt_params(
                        Some(&pair.statement),
                        DeliveryProofReceiptParamsOverrides {
                            accepted_form: Some(pair.proof.form_descriptor()),
                        },
                    ))
                    .is_ok()
                {
                    return Err(TestCaseError::fail(
                        "accepted mismatched (statement, proof) pair",
                    ));
                }
                Ok(())
            },
        )
    });

    // Assert
    assert_eq!(r_valid_stmt, Ok(()));
    assert_eq!(r_valid_proof, Ok(()));
    assert_eq!(r_valid_pair, Ok(()));
    for run in bad_stmt_runs {
        assert_eq!(run, Ok(()));
    }
    for run in bad_proof_runs {
        assert_eq!(run, Ok(()));
    }
    for run in bad_pair_runs {
        assert_eq!(run, Ok(()));
    }
} // arb_valid_and_malformed_statement_proof_and_relation_strategies_satisfy_decode_receipt_contracts

/// Covers: CD-01, CD-02, CR-09, S32, XA-01, BRANCH-FORM-CONFORMANCE-SUCCESS, BRANCH-FORM-CONFORMANCE-VIOLATION
/// Contract: run_delivery_statements_conformance satisfies DeliveryStatementsConformanceFn, replays persisted regressions and boundary/CD-08 fixtures ahead of seeded proptest cases across all 14 statement forms and 10 proof forms, and returns exact DeliveryStatementsConformanceError variants with non-empty Display text on decode failure, EntitlementScope grant-refusal violation, or malformed/mismatched acceptance.
/// Arrange: conformance deps/params (proptest_cases: 2), valid 3-case regression payload (statement, proof, related pair), three violating regression payloads (empty statement under DeliveryStatementValidRoundTrip, valid Mint EntitlementScope statement under EntitlementScopeGrantRefusal, and valid proof under DeliveryProofMalformedRefusal), synthetic NonDeterministicReencode error value, and mock_run_delivery_statements_conformance.
/// Act: execute run_delivery_statements_conformance over valid and violating payloads, invoke mock_run_delivery_statements_conformance, and inspect DeliveryStatementsConformanceCheck::ALL and all four DeliveryStatementsConformanceError variants.
/// Assert: DeliveryStatementsConformanceCheck::ALL exposes 7 distinct spellings, valid run returns exact cases_verified (3 + 50 + (14 * 4 + 10 * 2) * 2 = 205), mock function returns built default success, violating runs return exact whole ValidSampleDecodeFailed, EntitlementScopeGrantViolation, and MalformedOrMismatchedSampleAccepted errors, and all 4 conformance error variants compare equal and format non-empty Display text.
#[test]
fn run_delivery_statements_conformance_verifies_all_forms_and_detects_contract_violations() {
    // Arrange
    let runner_fn: DeliveryStatementsConformanceFn = run_delivery_statements_conformance;
    let mock_fn: DeliveryStatementsConformanceFn = mock_run_delivery_statements_conformance;
    let deps =
        build_delivery_statements_conformance_deps(DeliveryStatementsConformanceDepsOverrides);
    let params = build_delivery_statements_conformance_params(
        DeliveryStatementsConformanceParamsOverrides {
            proptest_cases: Some(2),
            seed: Some(CONFORMANCE_SEED),
        },
    );

    let valid_payload = build_delivery_statements_conformance_payload(
        DeliveryStatementsConformancePayloadOverrides {
            regression_cases: Some(vec![
                build_delivery_statements_regression_case(
                    DeliveryStatementsRegressionCaseOverrides::default(),
                ),
                build_delivery_statements_regression_case(
                    DeliveryStatementsRegressionCaseOverrides {
                        check: Some(
                            DeliveryStatementsConformanceCheck::DeliveryProofValidRoundTrip,
                        ),
                        sample: Some(DeliveryStatementsProductSample::DeliveryProof(
                            build_delivery_proof_product(
                                DeliveryProofConstructorParamsOverrides::default(),
                            ),
                        )),
                    },
                ),
                build_delivery_statements_regression_case(
                    DeliveryStatementsRegressionCaseOverrides {
                        check: Some(
                            DeliveryStatementsConformanceCheck::RelatedStatementProofPairValid,
                        ),
                        sample: Some(DeliveryStatementsProductSample::StatementProofPair(
                            build_related_delivery_statement_proof_pair(
                                RelatedDeliveryStatementProofPairOverrides::default(),
                            ),
                        )),
                    },
                ),
            ]),
        },
    );

    let bad_valid_case =
        build_delivery_statements_regression_case(DeliveryStatementsRegressionCaseOverrides {
            check: Some(DeliveryStatementsConformanceCheck::DeliveryStatementValidRoundTrip),
            sample: Some(DeliveryStatementsProductSample::DeliveryStatement(
                DeliveryStatementProduct {
                    form_descriptor:
                        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                    encoding: Vec::new(),
                },
            )),
        });

    let bad_grant_case =
        build_delivery_statements_regression_case(DeliveryStatementsRegressionCaseOverrides {
            check: Some(DeliveryStatementsConformanceCheck::EntitlementScopeGrantRefusal),
            sample: Some(DeliveryStatementsProductSample::DeliveryStatement(
                build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
                    ),
                    view: None,
                }),
            )),
        });

    let bad_malformed_case =
        build_delivery_statements_regression_case(DeliveryStatementsRegressionCaseOverrides {
            check: Some(DeliveryStatementsConformanceCheck::DeliveryProofMalformedRefusal),
            sample: Some(DeliveryStatementsProductSample::DeliveryProof(
                build_delivery_proof_product(DeliveryProofConstructorParamsOverrides::default()),
            )),
        });

    let non_det_error = DeliveryStatementsConformanceError::NonDeterministicReencode {
        check: DeliveryStatementsConformanceCheck::DeliveryProofValidRoundTrip,
        minimized_regression: Box::new(bad_malformed_case.clone()),
        first_byte_length: 256,
        second_byte_length: 288,
    };

    // Act
    let check_names: HashSet<&'static str> = DeliveryStatementsConformanceCheck::ALL
        .into_iter()
        .map(DeliveryStatementsConformanceCheck::name)
        .collect();
    let success_outcome = runner_fn(&deps, params, valid_payload.clone());
    let mock_outcome = mock_fn(&deps, params, valid_payload);
    let decode_fail_outcome = runner_fn(
        &deps,
        params,
        build_delivery_statements_conformance_payload(
            DeliveryStatementsConformancePayloadOverrides {
                regression_cases: Some(vec![bad_valid_case.clone()]),
            },
        ),
    );
    let grant_fail_outcome = runner_fn(
        &deps,
        params,
        build_delivery_statements_conformance_payload(
            DeliveryStatementsConformancePayloadOverrides {
                regression_cases: Some(vec![bad_grant_case.clone()]),
            },
        ),
    );
    let malformed_accept_outcome = runner_fn(
        &deps,
        params,
        build_delivery_statements_conformance_payload(
            DeliveryStatementsConformancePayloadOverrides {
                regression_cases: Some(vec![bad_malformed_case.clone()]),
            },
        ),
    );

    // Assert
    assert_eq!(check_names.len(), 7);
    assert_eq!(
        success_outcome,
        Ok(build_delivery_statements_conformance_success_return(
            DeliveryStatementsConformanceSuccessReturnOverrides {
                cases_verified: Some(205),
            }
        ))
    );
    assert_eq!(
        mock_outcome,
        Ok(build_delivery_statements_conformance_success_return(
            DeliveryStatementsConformanceSuccessReturnOverrides::default(),
        ))
    );

    let expected_decode_err = DeliveryStatementsConformanceError::ValidSampleDecodeFailed {
        check: DeliveryStatementsConformanceCheck::DeliveryStatementValidRoundTrip,
        minimized_regression: Box::new(bad_valid_case),
        error: DeliveryStatementsError::CanonicalCodec(CanonicalCodecError::TruncatedHeader {
            needed_bytes: 896,
            actual_bytes: 0,
        }),
    };
    let expected_grant_err = DeliveryStatementsConformanceError::EntitlementScopeGrantViolation {
        check: DeliveryStatementsConformanceCheck::EntitlementScopeGrantRefusal,
        minimized_regression: Box::new(bad_grant_case),
    };
    let expected_malformed_err =
        DeliveryStatementsConformanceError::MalformedOrMismatchedSampleAccepted {
            check: DeliveryStatementsConformanceCheck::DeliveryProofMalformedRefusal,
            minimized_regression: Box::new(bad_malformed_case),
        };

    assert_eq!(decode_fail_outcome, Err(expected_decode_err.clone()));
    assert_eq!(grant_fail_outcome, Err(expected_grant_err.clone()));
    assert_eq!(
        malformed_accept_outcome,
        Err(expected_malformed_err.clone())
    );
    assert_eq!(non_det_error, non_det_error.clone());

    assert!(!expected_decode_err.to_string().is_empty());
    assert!(!expected_grant_err.to_string().is_empty());
    assert!(!expected_malformed_err.to_string().is_empty());
    assert!(!non_det_error.to_string().is_empty());
} // run_delivery_statements_conformance_verifies_all_forms_and_detects_contract_violations
