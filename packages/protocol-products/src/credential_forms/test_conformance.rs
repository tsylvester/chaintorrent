//! Unit and product-form conformance tests for `arb_*` valid form builders, `arb_malformed_*` shrinking generators, `run_credential_forms_conformance`, and `mock_run_credential_forms_conformance`.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use canonical_codec::field_frame::CanonicalCodecError;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::mock_malformed::wrap_raw_single_use_bytes;
use super::{
    CredentialFormsConformanceCheck, CredentialFormsConformanceDepsOverrides,
    CredentialFormsConformanceError, CredentialFormsConformanceFn,
    CredentialFormsConformanceParamsOverrides, CredentialFormsConformancePayloadOverrides,
    CredentialFormsConformanceSuccessReturnOverrides, CredentialFormsError,
    CredentialFormsProductSample, CredentialFormsRegressionCaseOverrides,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor,
    CredentialProductReceiptParamsOverrides, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretProductReceiptParamsOverrides,
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductReceiptParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    ReissueWitnessProductReceiptParamsOverrides, SingleUseCredentialProduct,
    SingleUseCredentialProductReceiptParamsOverrides, arb_credential_product,
    arb_issuance_secret_product, arb_malformed_credential_product,
    arb_malformed_issuance_secret_product, arb_malformed_parameter_set_product,
    arb_malformed_reissue_witness_product, arb_malformed_single_use_credential_product,
    arb_parameter_set_product, arb_reissue_witness_product, arb_single_use_credential_product,
    build_credential_forms_conformance_deps, build_credential_forms_conformance_params,
    build_credential_forms_conformance_payload, build_credential_forms_conformance_success_return,
    build_credential_forms_regression_case, build_credential_product,
    build_credential_product_receipt_params, build_issuance_secret_product,
    build_issuance_secret_product_receipt_params, build_parameter_set_product_receipt_params,
    build_reissue_witness_product, build_reissue_witness_product_receipt_params,
    build_single_use_credential_product_receipt_params, mock_run_credential_forms_conformance,
    run_credential_forms_conformance,
};

const CONFORMANCE_SEED: [u8; 32] = [0x7A_u8; 32];

/// Covers: CD-08, CR-07, CR-08, XA-01, BRANCH-PROPTEST-VALID-FORM-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS
/// Contract: every multi-sample seeded arb_* form builder across all five product wrappers emits samples passing borrow-decoding decode_receipt, and every shrinking arb_malformed_* generator emits samples refused by decode_receipt.
/// Arrange: seeded proptest TestRunner instances (16 cases per strategy) over arb_* and arb_malformed_* across ParameterSetProduct, IssuanceSecretProduct, CredentialProduct, SingleUseCredentialProduct, and ReissueWitnessProduct.
/// Act: execute TestRunner::run over all five valid form strategies and malformed strategies across representative lattice, BLS12-381, BN254, and AlternativeD form descriptors.
/// Assert: every valid strategy sample passes decode_receipt and every malformed strategy sample fails decode_receipt.
#[test]
fn arb_valid_and_malformed_strategies_satisfy_decode_receipt_conformance_across_all_five_products()
{
    // Arrange
    let config = Config {
        cases: 16,
        failure_persistence: None,
        ..Config::default()
    };

    // Act
    let valid_param = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_parameter_set_product(), |p| {
        p.decode_receipt(build_parameter_set_product_receipt_params(
            ParameterSetProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_issuance = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_issuance_secret_product(), |p| {
        p.decode_receipt(build_issuance_secret_product_receipt_params(
            IssuanceSecretProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_cred = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_credential_product(), |p| {
        p.decode_receipt(build_credential_product_receipt_params(
            CredentialProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_su_cred = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_single_use_credential_product(), |p| {
        p.decode_receipt(build_single_use_credential_product_receipt_params(
            SingleUseCredentialProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_witness = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_reissue_witness_product(), |p| {
        p.decode_receipt(build_reissue_witness_product_receipt_params(
            ReissueWitnessProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let bad_param = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_parameter_set_product(
            ParameterSetFormDescriptor::AlternativeDDualEntitlement,
        ),
        |p| match p.decode_receipt(build_parameter_set_product_receipt_params(
            ParameterSetProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed parameter set")),
        },
    );
    let bad_issuance = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_issuance_secret_product(IssuanceSecretFormDescriptor::C12MpAsset),
        |p| match p.decode_receipt(build_issuance_secret_product_receipt_params(
            IssuanceSecretProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed issuance secret")),
        },
    );
    let bad_cred = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_credential_product(
            CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        |p| match p.decode_receipt(build_credential_product_receipt_params(
            CredentialProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed credential")),
        },
    );
    let bad_su_cred = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_single_use_credential_product(
            CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
        ),
        |p| match p.decode_receipt(build_single_use_credential_product_receipt_params(
            SingleUseCredentialProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail(
                "accepted malformed single-use credential",
            )),
        },
    );
    let bad_witness = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_reissue_witness_product(
            ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer,
        ),
        |p| match p.decode_receipt(build_reissue_witness_product_receipt_params(
            ReissueWitnessProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed reissue witness")),
        },
    );

    // Assert
    assert!(valid_param.is_ok());
    assert!(valid_issuance.is_ok());
    assert!(valid_cred.is_ok());
    assert!(valid_su_cred.is_ok());
    assert!(valid_witness.is_ok());
    assert!(bad_param.is_ok());
    assert!(bad_issuance.is_ok());
    assert!(bad_cred.is_ok());
    assert!(bad_su_cred.is_ok());
    assert!(bad_witness.is_ok());
} // arb_valid_and_malformed_strategies_satisfy_decode_receipt_conformance_across_all_five_products

/// Covers: CD-08, CR-07, CR-08, XA-01, BRANCH-FORM-CONFORMANCE-SUCCESS, BRANCH-FORM-CONFORMANCE-VIOLATION
/// Contract: run_credential_forms_conformance verifies persisted regressions, deterministic boundary extremes, and seeded proptest round-trip/refusal pairs across all 30 form variants of the five products, and returns typed CredentialFormsConformanceError on decode failure, custody-class violation, CD-08 grant-scope violation, or malformed sample acceptance.
/// Arrange: conformance deps/params (4 cases per form), valid persisted regressions across all five products, and four violating regressions (truncated valid ParameterSetProduct, MemoryOnly-wrapped IssuanceSecretProduct, AssetScoped-wrapped EntitlementScope SingleUseCredentialProduct, and valid CredentialProduct replayed under CredentialMalformedRefusal), plus mock_run_credential_forms_conformance typed as CredentialFormsConformanceFn.
/// Act: execute run_credential_forms_conformance over valid regressions and over each violating regression payload, and invoke mock_run_credential_forms_conformance.
/// Assert: CredentialFormsConformanceCheck::ALL exposes 10 distinct spellings, valid conformance succeeds with exact expected cases_verified count, each violating regression returns its exact CredentialFormsConformanceError variant, and mock_run_credential_forms_conformance returns built default success.
#[test]
fn run_credential_forms_conformance_replays_regressions_and_detects_decode_custody_grant_and_malformed_violations()
 {
    // Arrange
    let deps = build_credential_forms_conformance_deps(CredentialFormsConformanceDepsOverrides);
    let params =
        build_credential_forms_conformance_params(CredentialFormsConformanceParamsOverrides {
            proptest_cases: Some(4),
            seed: Some(CONFORMANCE_SEED),
        });
    let valid_payload =
        build_credential_forms_conformance_payload(CredentialFormsConformancePayloadOverrides {
            regression_cases: Some(vec![
                build_credential_forms_regression_case(
                    CredentialFormsRegressionCaseOverrides::default(),
                ),
                build_credential_forms_regression_case(CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip),
                    sample: Some(CredentialFormsProductSample::IssuanceSecret(
                        build_issuance_secret_product(
                            IssuanceSecretProductConstructorParamsOverrides::default(),
                        ),
                    )),
                }),
                build_credential_forms_regression_case(CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::ReissueWitnessValidRoundTrip),
                    sample: Some(CredentialFormsProductSample::ReissueWitness(
                        build_reissue_witness_product(
                            ReissueWitnessProductConstructorParamsOverrides::default(),
                        ),
                    )),
                }),
            ]),
        });

    let bad_decode_payload =
        build_credential_forms_conformance_payload(CredentialFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::ParameterSetValidRoundTrip),
                    sample: Some(CredentialFormsProductSample::ParameterSet(
                        ParameterSetProduct {
                            form_descriptor: ParameterSetFormDescriptor::C12MpAsset,
                            encoding: vec![0_u8; 16],
                        },
                    )),
                },
            )]),
        });

    let seed_issuance =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides::default());
    let custody_violation_issuance = IssuanceSecretProduct {
        form_descriptor: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            seed_issuance.encoding.expose_secret_bytes().to_vec(),
        ),
    };
    let expected_custody_sample = IssuanceSecretProduct {
        form_descriptor: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            seed_issuance.encoding.expose_secret_bytes().to_vec(),
        ),
    };
    let bad_custody_payload =
        build_credential_forms_conformance_payload(CredentialFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip),
                    sample: Some(CredentialFormsProductSample::IssuanceSecret(
                        custody_violation_issuance,
                    )),
                },
            )]),
        });

    let seed_cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement),
        view: None,
    });
    let grant_violation_su = SingleUseCredentialProduct {
        form_descriptor: CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::DecryptedCredential,
            seed_cred.encoding.expose_secret_bytes().to_vec(),
        ),
    };
    let expected_grant_sample = SingleUseCredentialProduct {
        form_descriptor: CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::DecryptedCredential,
            seed_cred.encoding.expose_secret_bytes().to_vec(),
        ),
    };
    let bad_grant_payload =
        build_credential_forms_conformance_payload(CredentialFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::SingleUseCredentialValidRoundTrip),
                    sample: Some(CredentialFormsProductSample::SingleUseCredential(
                        grant_violation_su,
                    )),
                },
            )]),
        });

    let valid_cred_for_malformed =
        build_credential_product(CredentialProductConstructorParamsOverrides::default());
    let expected_malformed_cred = valid_cred_for_malformed.clone();
    let bad_malformed_payload =
        build_credential_forms_conformance_payload(CredentialFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::CredentialMalformedRefusal),
                    sample: Some(CredentialFormsProductSample::Credential(
                        valid_cred_for_malformed,
                    )),
                },
            )]),
        });

    let mock_fn: CredentialFormsConformanceFn = mock_run_credential_forms_conformance;
    let empty_payload = build_credential_forms_conformance_payload(
        CredentialFormsConformancePayloadOverrides::default(),
    );

    // Act
    let check_names: Vec<&'static str> = CredentialFormsConformanceCheck::ALL
        .into_iter()
        .map(CredentialFormsConformanceCheck::name)
        .collect();
    let valid_outcome = run_credential_forms_conformance(&deps, params, valid_payload);
    let decode_err = run_credential_forms_conformance(&deps, params, bad_decode_payload);
    let custody_err = run_credential_forms_conformance(&deps, params, bad_custody_payload);
    let grant_err = run_credential_forms_conformance(&deps, params, bad_grant_payload);
    let malformed_err = run_credential_forms_conformance(&deps, params, bad_malformed_payload);
    let mock_outcome = mock_fn(&deps, params, empty_payload);

    // Assert
    assert_eq!(check_names.len(), 10);
    // 3 replayed regressions + 40 in-folder boundary cases + 36 form pairs * (4 valid + 4 malformed) = 331
    assert_eq!(
        valid_outcome,
        Ok(build_credential_forms_conformance_success_return(
            CredentialFormsConformanceSuccessReturnOverrides {
                cases_verified: Some(331),
            }
        ))
    );
    assert_eq!(
        decode_err,
        Err(CredentialFormsConformanceError::ValidSampleDecodeFailed {
            check: CredentialFormsConformanceCheck::ParameterSetValidRoundTrip,
            minimized_regression: Box::new(build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::ParameterSetValidRoundTrip),
                    sample: Some(CredentialFormsProductSample::ParameterSet(
                        ParameterSetProduct {
                            form_descriptor: ParameterSetFormDescriptor::C12MpAsset,
                            encoding: vec![0_u8; 16],
                        },
                    )),
                }
            )),
            error: CredentialFormsError::CanonicalCodec(CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 16,
            }),
        })
    );
    assert_eq!(
        custody_err,
        Err(CredentialFormsConformanceError::CustodyClassViolation {
            check: CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip,
            minimized_regression: Box::new(build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip),
                    sample: Some(CredentialFormsProductSample::IssuanceSecret(
                        expected_custody_sample,
                    )),
                }
            )),
        })
    );
    assert_eq!(
        grant_err,
        Err(CredentialFormsConformanceError::GrantScopeViolation {
            check: CredentialFormsConformanceCheck::SingleUseCredentialValidRoundTrip,
            minimized_regression: Box::new(build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::SingleUseCredentialValidRoundTrip,),
                    sample: Some(CredentialFormsProductSample::SingleUseCredential(
                        expected_grant_sample,
                    )),
                }
            )),
        })
    );
    assert_eq!(
        malformed_err,
        Err(CredentialFormsConformanceError::MalformedSampleAccepted {
            check: CredentialFormsConformanceCheck::CredentialMalformedRefusal,
            minimized_regression: Box::new(build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::CredentialMalformedRefusal),
                    sample: Some(CredentialFormsProductSample::Credential(
                        expected_malformed_cred,
                    )),
                }
            )),
        })
    );
    assert_eq!(
        mock_outcome,
        Ok(build_credential_forms_conformance_success_return(
            CredentialFormsConformanceSuccessReturnOverrides::default(),
        ))
    );
} // run_credential_forms_conformance_replays_regressions_and_detects_decode_custody_grant_and_malformed_violations
