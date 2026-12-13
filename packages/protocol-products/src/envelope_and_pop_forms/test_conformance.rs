//! Unit and product-form conformance tests for `arb_*` valid form builders, `arb_malformed_*` shrinking generators, [`run_envelope_forms_conformance`], and [`mock_run_envelope_forms_conformance`].

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use canonical_codec::field_frame::CanonicalCodecError;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::mock_malformed::{wrap_raw_secret_bytes, wrap_raw_single_use_bytes};
use super::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, ELGAMAL_WRAP_COINS_ENCODED_BYTES,
    EnvelopeFormsConformanceCheck, EnvelopeFormsConformanceDepsOverrides,
    EnvelopeFormsConformanceError, EnvelopeFormsConformanceFn,
    EnvelopeFormsConformanceParamsOverrides, EnvelopeFormsConformancePayloadOverrides,
    EnvelopeFormsConformanceSuccessReturn, EnvelopeFormsConformanceSuccessReturnOverrides,
    EnvelopeFormsError, EnvelopeFormsProductSample, EnvelopeFormsRegressionCaseOverrides,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeProductReceiptParamsOverrides, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductReceiptParamsOverrides,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyProductReceiptParamsOverrides, ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    PopStatementProductReceiptParamsOverrides, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsProductReceiptParamsOverrides,
    arb_envelope_product, arb_envelope_public_key_product, arb_envelope_secret_key_product,
    arb_malformed_envelope_product, arb_malformed_envelope_public_key_product,
    arb_malformed_envelope_secret_key_product, arb_malformed_pop_statement_product,
    arb_malformed_wrap_coins_product, arb_pop_statement_product, arb_wrap_coins_product,
    build_envelope_forms_conformance_deps, build_envelope_forms_conformance_params,
    build_envelope_forms_conformance_payload, build_envelope_forms_conformance_success_return,
    build_envelope_forms_regression_case, build_envelope_product,
    build_envelope_product_receipt_params, build_envelope_public_key_product_receipt_params,
    build_envelope_secret_key_product, build_envelope_secret_key_product_receipt_params,
    build_pop_statement_product, build_pop_statement_product_receipt_params,
    build_wrap_coins_product, build_wrap_coins_product_receipt_params,
    mock_run_envelope_forms_conformance, run_envelope_forms_conformance,
};

const CONFORMANCE_SEED: [u8; 32] = [0x6B_u8; 32];

/// Covers: CR-04, IW-05, LC-08, S32, XA-01, BRANCH-PROPTEST-VALID-FORM-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS
/// Contract: every multi-sample seeded arb_* form builder across all five boundary products emits samples passing borrow-decoding decode_receipt, and every shrinking arb_malformed_* generator emits samples refused by decode_receipt.
/// Arrange: seeded proptest TestRunner instances (16 cases per strategy) over arb_* and arb_malformed_* across EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct, EnvelopeProduct, and WrapCoinsProduct.
/// Act: execute TestRunner::run over all five valid form strategies and malformed strategies across representative Module-LWE, BLS12-381, Alternative D, and Q17g pairwise form descriptors.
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
    let valid_pk = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_envelope_public_key_product(), |p| {
        p.decode_receipt(build_envelope_public_key_product_receipt_params(
            EnvelopePublicKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_sk = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_envelope_secret_key_product(), |p| {
        p.decode_receipt(build_envelope_secret_key_product_receipt_params(
            EnvelopeSecretKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_pop = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_pop_statement_product(), |p| {
        p.decode_receipt(build_pop_statement_product_receipt_params(
            PopStatementProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_env = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_envelope_product(), |p| {
        p.decode_receipt(build_envelope_product_receipt_params(
            EnvelopeProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_coins = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_wrap_coins_product(), |p| {
        p.decode_receipt(build_wrap_coins_product_receipt_params(
            WrapCoinsProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let bad_pk = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_envelope_public_key_product(
            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
        ),
        |p| match p.decode_receipt(build_envelope_public_key_product_receipt_params(
            EnvelopePublicKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed public key")),
        },
    );
    let bad_sk = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_envelope_secret_key_product(
            EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
        ),
        |p| match p.decode_receipt(build_envelope_secret_key_product_receipt_params(
            EnvelopeSecretKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed secret key")),
        },
    );
    let bad_pop = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_pop_statement_product(PopStatementFormDescriptor::AlternativeDDualPop),
        |p| match p.decode_receipt(build_pop_statement_product_receipt_params(
            PopStatementProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed pop statement")),
        },
    );
    let bad_env = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_envelope_product(
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
        ),
        |p| match p.decode_receipt(build_envelope_product_receipt_params(
            EnvelopeProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed envelope")),
        },
    );
    let bad_coins = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_wrap_coins_product(WrapCoinsFormDescriptor::AlternativeDDualEntitlement),
        |p| match p.decode_receipt(build_wrap_coins_product_receipt_params(
            WrapCoinsProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed wrap coins")),
        },
    );

    // Assert
    assert!(valid_pk.is_ok());
    assert!(valid_sk.is_ok());
    assert!(valid_pop.is_ok());
    assert!(valid_env.is_ok());
    assert!(valid_coins.is_ok());
    assert!(bad_pk.is_ok());
    assert!(bad_sk.is_ok());
    assert!(bad_pop.is_ok());
    assert!(bad_env.is_ok());
    assert!(bad_coins.is_ok());
} // arb_valid_and_malformed_strategies_satisfy_decode_receipt_conformance_across_all_five_products

/// Covers: CR-04, IW-05, LC-08, S32, XA-01, BRANCH-FORM-CONFORMANCE-SUCCESS, BRANCH-FORM-CONFORMANCE-VIOLATION
/// Contract: run_envelope_forms_conformance verifies persisted regressions, deterministic boundary extremes, and seeded proptest round-trip/refusal pairs across all 34 form variants of the five products, and returns typed EnvelopeFormsConformanceError on decode failure, recipient or pairwise custody-class violation, grant-scope violation, or malformed sample acceptance.
/// Arrange: conformance deps/params (2 cases per form), 5 valid persisted regressions across all five products, and 5 violating regressions (empty EnvelopePublicKeyProduct, MemoryOnly-wrapped recipient EnvelopeSecretKeyProduct, CustodyProtected-wrapped pairwise EnvelopeSecretKeyProduct, AssetScoped-wrapped EntitlementScope WrapCoinsProduct, and valid EnvelopeProduct replayed under EnvelopeMalformedRefusal), plus mock_run_envelope_forms_conformance typed as EnvelopeFormsConformanceFn.
/// Act: execute run_envelope_forms_conformance over valid regressions and over each violating regression payload, and invoke mock_run_envelope_forms_conformance.
/// Assert: EnvelopeFormsConformanceCheck::ALL exposes 10 distinct spellings, valid conformance succeeds with exact expected cases_verified count (5 + 40 + 34 * 2 * 2 = 181), each violating regression returns its exact whole EnvelopeFormsConformanceError variant with non-empty Display text, and mock_run_envelope_forms_conformance returns built default success.
#[test]
fn run_envelope_forms_conformance_replays_regressions_and_detects_decode_custody_grant_and_malformed_violations()
 {
    // Arrange
    let deps = build_envelope_forms_conformance_deps(EnvelopeFormsConformanceDepsOverrides);
    let params = build_envelope_forms_conformance_params(EnvelopeFormsConformanceParamsOverrides {
        proptest_cases: Some(2),
        seed: Some(CONFORMANCE_SEED),
    });
    let valid_payload = build_envelope_forms_conformance_payload(
        EnvelopeFormsConformancePayloadOverrides {
            regression_cases: Some(vec![
                build_envelope_forms_regression_case(
                    EnvelopeFormsRegressionCaseOverrides::default(),
                ),
                build_envelope_forms_regression_case(EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::EnvelopeSecretKey(
                        build_envelope_secret_key_product(
                            EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
                        ),
                    )),
                }),
                build_envelope_forms_regression_case(EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::PopStatementValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::PopStatement(
                        build_pop_statement_product(
                            PopStatementProductConstructorParamsOverrides::default(),
                        ),
                    )),
                }),
                build_envelope_forms_regression_case(EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopeValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::Envelope(
                        build_envelope_product(EnvelopeProductConstructorParamsOverrides::default()),
                    )),
                }),
                build_envelope_forms_regression_case(EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::WrapCoins(
                        build_wrap_coins_product(
                            WrapCoinsProductConstructorParamsOverrides::default(),
                        ),
                    )),
                }),
            ]),
        },
    );

    let bad_decode_payload =
        build_envelope_forms_conformance_payload(EnvelopeFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::EnvelopePublicKey(
                        EnvelopePublicKeyProduct {
                            form_descriptor:
                                EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                            encoding: Vec::new(),
                        },
                    )),
                },
            )]),
        });

    let bad_recipient_custody_payload =
        build_envelope_forms_conformance_payload(EnvelopeFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::EnvelopeSecretKey(
                        EnvelopeSecretKeyProduct {
                            form_descriptor:
                                EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                            encoding: wrap_raw_secret_bytes(
                                SecretMaterialKind::EphemeralPairingSecret,
                                vec![0x11_u8; ELGAMAL_SECRET_KEY_ENCODED_BYTES],
                            ),
                        },
                    )),
                },
            )]),
        });

    let bad_pairwise_custody_payload =
        build_envelope_forms_conformance_payload(EnvelopeFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::EnvelopeSecretKey(
                        EnvelopeSecretKeyProduct {
                            form_descriptor:
                                EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                            encoding: wrap_raw_secret_bytes(
                                SecretMaterialKind::RecipientEnvelopeSecret,
                                vec![0x22_u8; ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES],
                            ),
                        },
                    )),
                },
            )]),
        });

    let bad_grant_payload =
        build_envelope_forms_conformance_payload(EnvelopeFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::WrapCoins(WrapCoinsProduct {
                        form_descriptor:
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        encoding: wrap_raw_single_use_bytes(
                            SingleUseScope::AssetScope,
                            SecretMaterialKind::ProtocolWitness,
                            vec![0x33_u8; ELGAMAL_WRAP_COINS_ENCODED_BYTES],
                        ),
                    })),
                },
            )]),
        });

    let bad_malformed_accepted_payload = build_envelope_forms_conformance_payload(
        EnvelopeFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopeMalformedRefusal),
                    sample: Some(EnvelopeFormsProductSample::Envelope(
                        build_envelope_product(EnvelopeProductConstructorParamsOverrides::default()),
                    )),
                },
            )]),
        },
    );

    let mock_fn: EnvelopeFormsConformanceFn = mock_run_envelope_forms_conformance;

    // Act
    let check_names: HashSet<&'static str> = EnvelopeFormsConformanceCheck::ALL
        .into_iter()
        .map(EnvelopeFormsConformanceCheck::name)
        .collect();
    let ok_outcome = run_envelope_forms_conformance(&deps, params, valid_payload);
    let err_decode = run_envelope_forms_conformance(&deps, params, bad_decode_payload);
    let err_rec_custody =
        run_envelope_forms_conformance(&deps, params, bad_recipient_custody_payload);
    let err_pw_custody =
        run_envelope_forms_conformance(&deps, params, bad_pairwise_custody_payload);
    let err_grant = run_envelope_forms_conformance(&deps, params, bad_grant_payload);
    let err_malformed =
        run_envelope_forms_conformance(&deps, params, bad_malformed_accepted_payload);
    let mock_outcome = mock_fn(
        &deps,
        params,
        build_envelope_forms_conformance_payload(
            EnvelopeFormsConformancePayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(check_names.len(), 10);
    assert_eq!(
        ok_outcome,
        Ok(EnvelopeFormsConformanceSuccessReturn {
            cases_verified: 181,
        })
    );
    assert_eq!(
        err_decode,
        Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
            check: EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::EnvelopePublicKey(
                        EnvelopePublicKeyProduct {
                            form_descriptor:
                                EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                            encoding: Vec::new(),
                        }
                    )),
                }
            )),
            error: EnvelopeFormsError::CanonicalCodec(CanonicalCodecError::TruncatedHeader {
                needed_bytes: 160,
                actual_bytes: 0,
            }),
        })
    );
    assert_eq!(
        err_rec_custody,
        Err(EnvelopeFormsConformanceError::CustodyClassViolation {
            check: EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::EnvelopeSecretKey(
                        EnvelopeSecretKeyProduct {
                            form_descriptor:
                                EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                            encoding: wrap_raw_secret_bytes(
                                SecretMaterialKind::EphemeralPairingSecret,
                                vec![0x11_u8; ELGAMAL_SECRET_KEY_ENCODED_BYTES],
                            ),
                        }
                    )),
                }
            )),
        })
    );
    assert_eq!(
        err_pw_custody,
        Err(EnvelopeFormsConformanceError::CustodyClassViolation {
            check: EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::EnvelopeSecretKey(
                        EnvelopeSecretKeyProduct {
                            form_descriptor:
                                EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                            encoding: wrap_raw_secret_bytes(
                                SecretMaterialKind::RecipientEnvelopeSecret,
                                vec![0x22_u8; ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES],
                            ),
                        }
                    )),
                }
            )),
        })
    );
    assert_eq!(
        err_grant,
        Err(EnvelopeFormsConformanceError::GrantScopeViolation {
            check: EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip),
                    sample: Some(EnvelopeFormsProductSample::WrapCoins(WrapCoinsProduct {
                        form_descriptor:
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        encoding: wrap_raw_single_use_bytes(
                            SingleUseScope::AssetScope,
                            SecretMaterialKind::ProtocolWitness,
                            vec![0x33_u8; ELGAMAL_WRAP_COINS_ENCODED_BYTES],
                        ),
                    })),
                }
            )),
        })
    );
    assert_eq!(
        err_malformed,
        Err(EnvelopeFormsConformanceError::MalformedSampleAccepted {
            check: EnvelopeFormsConformanceCheck::EnvelopeMalformedRefusal,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides {
                    check: Some(EnvelopeFormsConformanceCheck::EnvelopeMalformedRefusal),
                    sample: Some(EnvelopeFormsProductSample::Envelope(
                        build_envelope_product(
                            EnvelopeProductConstructorParamsOverrides::default(),
                        )
                    )),
                }
            )),
        })
    );
    assert!(!err_decode.expect_err("err").to_string().is_empty());
    assert!(!err_rec_custody.expect_err("err").to_string().is_empty());
    assert!(!err_pw_custody.expect_err("err").to_string().is_empty());
    assert!(!err_grant.expect_err("err").to_string().is_empty());
    assert!(!err_malformed.expect_err("err").to_string().is_empty());
    assert_eq!(
        mock_outcome,
        Ok(build_envelope_forms_conformance_success_return(
            EnvelopeFormsConformanceSuccessReturnOverrides::default(),
        ))
    );
} // run_envelope_forms_conformance_replays_regressions_and_detects_decode_custody_grant_and_malformed_violations
