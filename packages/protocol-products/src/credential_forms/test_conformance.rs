//! Unit and product-form conformance tests for `arb_*` valid form builders, `arb_malformed_*` shrinking generators, `run_credential_forms_conformance`, and `mock_run_credential_forms_conformance`.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use canonical_codec::field_frame::CanonicalCodecError;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::mock_malformed::prepend_v1_tag;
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

/// Covers: CD-08@v2, CR-07@v2, CR-08@v3, XA-01@v3, BRANCH-PROPTEST-VALID-FORM-BUILDERS@v3, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v3
/// Contract: every multi-sample seeded arb_* form builder across all five product wrappers emits samples passing borrow-decoding decode_receipt, and every shrinking arb_malformed_* generator emits samples refused by decode_receipt.
/// Arrange: seeded proptest TestRunner instances (16 cases per strategy) over arb_* and arb_malformed_* across ParameterSetProduct, IssuanceSecretProduct, CredentialProduct, SingleUseCredentialProduct, and ReissueWitnessProduct.
/// Act: execute TestRunner::run over all five valid form strategies and malformed strategies across representative Category 5, Category 3, BLS12-381, BN254, and AlternativeD form descriptors.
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
        &arb_malformed_issuance_secret_product(IssuanceSecretFormDescriptor::C12MpCat3Asset),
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

/// Covers: CD-08@v2, CR-07@v2, CR-08@v3, XA-01@v3, BRANCH-FORM-CONFORMANCE-SUCCESS@v3, BRANCH-FORM-CONFORMANCE-VIOLATION@v2
/// Contract: run_credential_forms_conformance verifies persisted regressions, deterministic boundary extremes (including 786_432-byte MAX_C12_MP_MATRIX_A_BYTES under 942_401 and 943_617-byte versioned parameter-set ceilings), and seeded proptest round-trip/refusal pairs across all 35 form variants of the five products, and returns typed CredentialFormsConformanceError on decode failure, custody-class violation, CD-08@v2 grant-scope violation, or malformed sample acceptance.
/// Arrange: conformance deps/params (4 cases per form), valid persisted regressions across all five products, and four violating regressions (V1-prefixed truncated ParameterSetProduct, MemoryOnly-wrapped IssuanceSecretProduct, AssetScoped-wrapped Entitlement SingleUseCredentialProduct, and valid CredentialProduct replayed under CredentialMalformedRefusal), plus mock_run_credential_forms_conformance typed as CredentialFormsConformanceFn.
/// Act: execute run_credential_forms_conformance over valid regressions and over each violating regression payload, and invoke mock_run_credential_forms_conformance.
/// Assert: CredentialFormsConformanceCheck::ALL exposes 10 distinct spellings, valid conformance succeeds with exact expected cases_verified count (390), each violating regression returns its exact CredentialFormsConformanceError variant, and mock_run_credential_forms_conformance returns built default success.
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

    let truncated_versioned = prepend_v1_tag(vec![0_u8; 16]);
    let bad_decode_payload =
        build_credential_forms_conformance_payload(CredentialFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_credential_forms_regression_case(
                CredentialFormsRegressionCaseOverrides {
                    check: Some(CredentialFormsConformanceCheck::ParameterSetValidRoundTrip),
                    sample: Some(CredentialFormsProductSample::ParameterSet(
                        ParameterSetProduct {
                            form_descriptor: ParameterSetFormDescriptor::C12MpCat5Asset,
                            encoding: truncated_versioned.clone(),
                        },
                    )),
                },
            )]),
        });

    let seed_issuance =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides::default());
    let seed_issuance_bytes = seed_issuance.encoding.expose_secret_bytes().to_vec();
    let wrong_issuance_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: seed_issuance_bytes.len(),
    };
    let custody_violation_issuance = IssuanceSecretProduct {
        form_descriptor: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: wrong_issuance_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_issuance_form),
                    secret_bytes: Some(seed_issuance_bytes.clone()),
                },
            ))),
        }),
    };
    let expected_custody_sample = IssuanceSecretProduct {
        form_descriptor: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: wrong_issuance_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_issuance_form),
                    secret_bytes: Some(seed_issuance_bytes),
                },
            ))),
        }),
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
    let seed_cred_bytes = seed_cred.encoding.expose_secret_bytes().to_vec();
    let cred_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: seed_cred_bytes.len(),
    };
    let grant_violation_su = SingleUseCredentialProduct {
        form_descriptor: CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: cred_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(cred_secret_form),
                    secret_bytes: Some(seed_cred_bytes.clone()),
                },
            ))),
        }),
    };
    let expected_grant_sample = SingleUseCredentialProduct {
        form_descriptor: CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: cred_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(cred_secret_form),
                    secret_bytes: Some(seed_cred_bytes),
                },
            ))),
        }),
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
    let unique_check_names: BTreeSet<&'static str> = check_names.iter().copied().collect();
    let valid_outcome = run_credential_forms_conformance(&deps, params, valid_payload);
    let decode_err = run_credential_forms_conformance(&deps, params, bad_decode_payload);
    let custody_err = run_credential_forms_conformance(&deps, params, bad_custody_payload);
    let grant_err = run_credential_forms_conformance(&deps, params, bad_grant_payload);
    let malformed_err = run_credential_forms_conformance(&deps, params, bad_malformed_payload);
    let mock_outcome = mock_fn(&deps, params, empty_payload);

    // Assert
    assert_eq!(unique_check_names.len(), 10);
    assert_eq!(
        check_names,
        vec![
            "parameter_set_valid_round_trip",
            "parameter_set_malformed_refusal",
            "issuance_secret_valid_round_trip",
            "issuance_secret_malformed_refusal",
            "credential_valid_round_trip",
            "credential_malformed_refusal",
            "single_use_credential_valid_round_trip",
            "single_use_credential_malformed_refusal",
            "reissue_witness_valid_round_trip",
            "reissue_witness_malformed_refusal",
        ]
    );
    // 3 replayed regressions + 51 in-folder boundary cases + 42 form pairs * (4 valid + 4 malformed) = 390
    assert_eq!(
        valid_outcome,
        Ok(build_credential_forms_conformance_success_return(
            CredentialFormsConformanceSuccessReturnOverrides {
                cases_verified: Some(390),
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
                            form_descriptor: ParameterSetFormDescriptor::C12MpCat5Asset,
                            encoding: truncated_versioned,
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
