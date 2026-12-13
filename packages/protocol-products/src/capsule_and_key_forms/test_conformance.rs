//! Unit and product-form conformance tests for `arb_*` valid form builders, `arb_malformed_*` shrinking generators, `run_capsule_and_key_forms_conformance`, and `mock_run_capsule_and_key_forms_conformance`.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperError,
};
use canonical_codec::field_frame::CanonicalCodecError;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::mock_malformed::{wrap_raw_secret_bytes, wrap_raw_single_use_bytes};
use super::{
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, CapsuleAndKeyFormsConformanceCheck,
    CapsuleAndKeyFormsConformanceDepsOverrides, CapsuleAndKeyFormsConformanceError,
    CapsuleAndKeyFormsConformanceFn, CapsuleAndKeyFormsConformanceParamsOverrides,
    CapsuleAndKeyFormsConformancePayloadOverrides,
    CapsuleAndKeyFormsConformanceSuccessReturnOverrides, CapsuleAndKeyFormsError,
    CapsuleAndKeyFormsProductSample, CapsuleAndKeyFormsRegressionCaseOverrides,
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParamsOverrides,
    CapsuleProductReceiptParamsOverrides, EncapsulatedKeyFormDescriptor, EncapsulatedKeyProduct,
    EncapsulatedKeyProductConstructorParamsOverrides, EncapsulatedKeyProductReceiptParamsOverrides,
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductReceiptParamsOverrides,
    SidecarEntryFormDescriptor, SidecarEntryProductReceiptParamsOverrides,
    SingleUseEncapsulatedKeyProduct, SingleUseEncapsulatedKeyProductReceiptParamsOverrides,
    SingleUsePieceGroupKeyProductReceiptParamsOverrides, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProductReceiptParamsOverrides, arb_capsule_product,
    arb_encapsulated_key_product, arb_malformed_capsule_product,
    arb_malformed_encapsulated_key_product, arb_malformed_piece_group_key_product,
    arb_malformed_sidecar_entry_product, arb_malformed_single_use_encapsulated_key_product,
    arb_malformed_single_use_piece_group_key_product,
    arb_malformed_wrapped_piece_group_key_product, arb_piece_group_key_product,
    arb_sidecar_entry_product, arb_single_use_encapsulated_key_product,
    arb_single_use_piece_group_key_product, arb_wrapped_piece_group_key_product,
    build_capsule_and_key_forms_conformance_deps, build_capsule_and_key_forms_conformance_params,
    build_capsule_and_key_forms_conformance_payload,
    build_capsule_and_key_forms_conformance_success_return,
    build_capsule_and_key_forms_regression_case, build_capsule_product,
    build_capsule_product_receipt_params, build_encapsulated_key_product,
    build_encapsulated_key_product_receipt_params, build_piece_group_key_product_receipt_params,
    build_sidecar_entry_product_receipt_params,
    build_single_use_encapsulated_key_product_receipt_params,
    build_single_use_piece_group_key_product_receipt_params,
    build_wrapped_piece_group_key_product_receipt_params,
    mock_run_capsule_and_key_forms_conformance, run_capsule_and_key_forms_conformance,
};

const CONFORMANCE_SEED: [u8; 32] = [0x6B_u8; 32];

/// Covers: CR-06, CR-07, CR-08, XA-01, BRANCH-PROPTEST-VALID-FORM-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS
/// Contract: every multi-sample seeded arb_* form builder across all seven product wrappers emits samples passing borrow-decoding decode_receipt, and every shrinking arb_malformed_* generator emits samples refused by decode_receipt.
/// Arrange: seeded proptest TestRunner instances (16 cases per strategy) over all seven valid arb_* strategies and all seven arb_malformed_* generators across lattice, BLS12-381, BN254, AlternativeD, piece-group key, wrapped key, and sidecar entry forms.
/// Act: execute TestRunner::run over all seven valid form strategies and all seven malformed strategies.
/// Assert: all seven valid strategies succeed on every sample and all seven malformed strategies refuse every sample under decode_receipt.
#[test]
fn arb_valid_and_malformed_strategies_satisfy_decode_receipt_conformance_across_all_seven_products()
{
    // Arrange
    let config = Config {
        cases: 16,
        failure_persistence: None,
        ..Config::default()
    };

    // Act
    let valid_cap = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_capsule_product(), |p| {
        p.decode_receipt(build_capsule_product_receipt_params(
            CapsuleProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_ek = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_encapsulated_key_product(), |p| {
        p.decode_receipt(build_encapsulated_key_product_receipt_params(
            EncapsulatedKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_su_ek = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_single_use_encapsulated_key_product(), |p| {
        p.decode_receipt(build_single_use_encapsulated_key_product_receipt_params(
            SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_pgk = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_piece_group_key_product(), |p| {
        p.decode_receipt(build_piece_group_key_product_receipt_params(
            PieceGroupKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_su_pgk = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_single_use_piece_group_key_product(), |p| {
        p.decode_receipt(build_single_use_piece_group_key_product_receipt_params(
            SingleUsePieceGroupKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_wrapped = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_wrapped_piece_group_key_product(), |p| {
        p.decode_receipt(build_wrapped_piece_group_key_product_receipt_params(
            WrappedPieceGroupKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let valid_sidecar = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(&arb_sidecar_entry_product(), |p| {
        p.decode_receipt(build_sidecar_entry_product_receipt_params(
            SidecarEntryProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    let bad_cap = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_capsule_product(CapsuleFormDescriptor::AlternativeDDualEntitlement),
        |p| match p.decode_receipt(build_capsule_product_receipt_params(
            CapsuleProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed capsule")),
        },
    );
    let bad_ek = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_encapsulated_key_product(
            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        |p| match p.decode_receipt(build_encapsulated_key_product_receipt_params(
            EncapsulatedKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed encapsulated key")),
        },
    );
    let bad_su_ek = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_single_use_encapsulated_key_product(
            EncapsulatedKeyFormDescriptor::C12MpAsset,
        ),
        |p| match p.decode_receipt(build_single_use_encapsulated_key_product_receipt_params(
            SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail(
                "accepted malformed single-use encapsulated key",
            )),
        },
    );
    let bad_pgk = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_piece_group_key_product(PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block),
        |p| match p.decode_receipt(build_piece_group_key_product_receipt_params(
            PieceGroupKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed piece-group key")),
        },
    );
    let bad_su_pgk = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_single_use_piece_group_key_product(
            PieceGroupKeyFormDescriptor::Aes256Ctr96Iv32Block,
        ),
        |p| match p.decode_receipt(build_single_use_piece_group_key_product_receipt_params(
            SingleUsePieceGroupKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail(
                "accepted malformed single-use piece-group key",
            )),
        },
    );
    let bad_wrapped = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_wrapped_piece_group_key_product(
            WrappedPieceGroupKeyFormDescriptor::Blake3KeyedAes256Ctr96Iv32Block,
        ),
        |p| match p.decode_receipt(build_wrapped_piece_group_key_product_receipt_params(
            WrappedPieceGroupKeyProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed wrapped key")),
        },
    );
    let bad_sidecar = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_SEED),
    )
    .run(
        &arb_malformed_sidecar_entry_product(
            SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256,
        ),
        |p| match p.decode_receipt(build_sidecar_entry_product_receipt_params(
            SidecarEntryProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("accepted malformed sidecar entry")),
        },
    );

    // Assert
    assert!(valid_cap.is_ok());
    assert!(valid_ek.is_ok());
    assert!(valid_su_ek.is_ok());
    assert!(valid_pgk.is_ok());
    assert!(valid_su_pgk.is_ok());
    assert!(valid_wrapped.is_ok());
    assert!(valid_sidecar.is_ok());
    assert!(bad_cap.is_ok());
    assert!(bad_ek.is_ok());
    assert!(bad_su_ek.is_ok());
    assert!(bad_pgk.is_ok());
    assert!(bad_su_pgk.is_ok());
    assert!(bad_wrapped.is_ok());
    assert!(bad_sidecar.is_ok());
} // arb_valid_and_malformed_strategies_satisfy_decode_receipt_conformance_across_all_seven_products

/// Covers: CR-06, CR-07, CR-08, XA-01, BRANCH-FORM-CONFORMANCE-SUCCESS, BRANCH-FORM-CONFORMANCE-VIOLATION
/// Contract: run_capsule_and_key_forms_conformance verifies persisted regressions, boundary extremes, and seeded proptest round-trip/refusal pairs across all 28 form variants of the seven products, and returns typed CapsuleAndKeyFormsConformanceError on decode failure, CR-07 custody-class violation, single-use scope-mismatch decode failure, or malformed sample acceptance.
/// Arrange: conformance deps/params (2 cases per form), valid persisted regressions, four violating regressions (empty-wire CapsuleProduct, CustodyProtected-wrapped EncapsulatedKeyProduct, AssetScoped-wrapped EntitlementScope SingleUseEncapsulatedKeyProduct, and valid CapsuleProduct replayed under CapsuleMalformedRefusal), and mock_run_capsule_and_key_forms_conformance typed as CapsuleAndKeyFormsConformanceFn.
/// Act: execute run_capsule_and_key_forms_conformance over valid regressions and over each of the four violating regression payloads, and invoke mock_run_capsule_and_key_forms_conformance.
/// Assert: CapsuleAndKeyFormsConformanceCheck::ALL exposes 14 distinct spellings, valid conformance succeeds with exact expected cases_verified count (2 + 38 + (6 + 12 + 4 + 4 + 10) * 2 * 2 = 184), each of the four violating regressions equals its whole expected CapsuleAndKeyFormsConformanceError, and mock_run_capsule_and_key_forms_conformance returns built default success.
#[test]
fn run_capsule_and_key_forms_conformance_replays_regressions_and_detects_decode_custody_and_malformed_violations()
 {
    // Arrange
    let deps =
        build_capsule_and_key_forms_conformance_deps(CapsuleAndKeyFormsConformanceDepsOverrides);
    let params = build_capsule_and_key_forms_conformance_params(
        CapsuleAndKeyFormsConformanceParamsOverrides {
            proptest_cases: Some(2),
            seed: Some(CONFORMANCE_SEED),
        },
    );
    let valid_payload = build_capsule_and_key_forms_conformance_payload(
        CapsuleAndKeyFormsConformancePayloadOverrides {
            regression_cases: Some(vec![
                build_capsule_and_key_forms_regression_case(
                    CapsuleAndKeyFormsRegressionCaseOverrides::default(),
                ),
                build_capsule_and_key_forms_regression_case(
                    CapsuleAndKeyFormsRegressionCaseOverrides {
                        check: Some(
                            CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyValidRoundTrip,
                        ),
                        sample: Some(CapsuleAndKeyFormsProductSample::EncapsulatedKey(
                            build_encapsulated_key_product(
                                EncapsulatedKeyProductConstructorParamsOverrides::default(),
                            ),
                        )),
                    },
                ),
            ]),
        },
    );

    let broken_capsule = CapsuleProduct {
        form_descriptor: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
        encoding: Vec::new(),
    };
    let decode_fail_payload = build_capsule_and_key_forms_conformance_payload(
        CapsuleAndKeyFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_capsule_and_key_forms_regression_case(
                CapsuleAndKeyFormsRegressionCaseOverrides {
                    check: Some(CapsuleAndKeyFormsConformanceCheck::CapsuleValidRoundTrip),
                    sample: Some(CapsuleAndKeyFormsProductSample::Capsule(
                        broken_capsule.clone(),
                    )),
                },
            )]),
        },
    );

    let custody_violating_ek = EncapsulatedKeyProduct {
        form_descriptor: EncapsulatedKeyFormDescriptor::C12MpAsset,
        encoding: wrap_raw_secret_bytes(SecretMaterialKind::WrappingKey, vec![0x77_u8; 192]),
    };
    let custody_fail_payload = build_capsule_and_key_forms_conformance_payload(
        CapsuleAndKeyFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_capsule_and_key_forms_regression_case(
                CapsuleAndKeyFormsRegressionCaseOverrides {
                    check: Some(CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyValidRoundTrip),
                    sample: Some(CapsuleAndKeyFormsProductSample::EncapsulatedKey(
                        custody_violating_ek.clone(),
                    )),
                },
            )]),
        },
    );

    let valid_ek_c12 =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpAsset),
            view: None,
        });
    let canonical_c12 = valid_ek_c12.encoding.expose_secret_bytes().to_vec();
    let canonical_c12_copy = canonical_c12.clone();
    let scope_violating_su = SingleUseEncapsulatedKeyProduct {
        form_descriptor: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::DerivedKeyMaterial,
            canonical_c12,
        ),
    };
    let expected_scope_violating_su = SingleUseEncapsulatedKeyProduct {
        form_descriptor: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::DerivedKeyMaterial,
            canonical_c12_copy,
        ),
    };
    let su_decode_fail_payload = build_capsule_and_key_forms_conformance_payload(
        CapsuleAndKeyFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_capsule_and_key_forms_regression_case(
                CapsuleAndKeyFormsRegressionCaseOverrides {
                    check: Some(
                        CapsuleAndKeyFormsConformanceCheck::SingleUseEncapsulatedKeyValidRoundTrip,
                    ),
                    sample: Some(CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(
                        scope_violating_su,
                    )),
                },
            )]),
        },
    );

    let accepted_valid_cap =
        build_capsule_product(CapsuleProductConstructorParamsOverrides::default());
    let malformed_accepted_payload = build_capsule_and_key_forms_conformance_payload(
        CapsuleAndKeyFormsConformancePayloadOverrides {
            regression_cases: Some(vec![build_capsule_and_key_forms_regression_case(
                CapsuleAndKeyFormsRegressionCaseOverrides {
                    check: Some(CapsuleAndKeyFormsConformanceCheck::CapsuleMalformedRefusal),
                    sample: Some(CapsuleAndKeyFormsProductSample::Capsule(
                        accepted_valid_cap.clone(),
                    )),
                },
            )]),
        },
    );

    let mock_fn: CapsuleAndKeyFormsConformanceFn = mock_run_capsule_and_key_forms_conformance;

    // Act
    let check_names: HashSet<&'static str> = CapsuleAndKeyFormsConformanceCheck::ALL
        .into_iter()
        .map(CapsuleAndKeyFormsConformanceCheck::name)
        .collect();
    let valid_outcome = run_capsule_and_key_forms_conformance(&deps, params, valid_payload);
    let decode_fail_outcome =
        run_capsule_and_key_forms_conformance(&deps, params, decode_fail_payload);
    let custody_fail_outcome =
        run_capsule_and_key_forms_conformance(&deps, params, custody_fail_payload);
    let su_decode_fail_outcome =
        run_capsule_and_key_forms_conformance(&deps, params, su_decode_fail_payload);
    let malformed_accepted_outcome =
        run_capsule_and_key_forms_conformance(&deps, params, malformed_accepted_payload);
    let mock_outcome = mock_fn(
        &deps,
        params,
        build_capsule_and_key_forms_conformance_payload(
            CapsuleAndKeyFormsConformancePayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(CapsuleAndKeyFormsConformanceCheck::ALL.len(), 14);
    assert_eq!(check_names.len(), 14);
    assert_eq!(
        valid_outcome,
        Ok(build_capsule_and_key_forms_conformance_success_return(
            CapsuleAndKeyFormsConformanceSuccessReturnOverrides {
                cases_verified: Some(184),
            },
        ))
    );
    assert_eq!(
        decode_fail_outcome,
        Err(
            CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
                check: CapsuleAndKeyFormsConformanceCheck::CapsuleValidRoundTrip,
                minimized_regression: Box::new(build_capsule_and_key_forms_regression_case(
                    CapsuleAndKeyFormsRegressionCaseOverrides {
                        check: Some(CapsuleAndKeyFormsConformanceCheck::CapsuleValidRoundTrip),
                        sample: Some(CapsuleAndKeyFormsProductSample::Capsule(broken_capsule)),
                    },
                )),
                error: CapsuleAndKeyFormsError::CanonicalCodec(
                    CanonicalCodecError::TruncatedHeader {
                        needed_bytes: 224,
                        actual_bytes: 0,
                    }
                ),
            }
        )
    );
    assert_eq!(
        custody_fail_outcome,
        Err(CapsuleAndKeyFormsConformanceError::CustodyClassViolation {
            check: CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyValidRoundTrip,
            minimized_regression: Box::new(build_capsule_and_key_forms_regression_case(
                CapsuleAndKeyFormsRegressionCaseOverrides {
                    check: Some(CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyValidRoundTrip),
                    sample: Some(CapsuleAndKeyFormsProductSample::EncapsulatedKey(
                        custody_violating_ek,
                    )),
                },
            )),
        })
    );
    let secret_form_192 = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
    };
    assert_eq!(
        su_decode_fail_outcome,
        Err(CapsuleAndKeyFormsConformanceError::ValidSampleDecodeFailed {
            check: CapsuleAndKeyFormsConformanceCheck::SingleUseEncapsulatedKeyValidRoundTrip,
            minimized_regression: Box::new(build_capsule_and_key_forms_regression_case(
                CapsuleAndKeyFormsRegressionCaseOverrides {
                    check: Some(
                        CapsuleAndKeyFormsConformanceCheck::SingleUseEncapsulatedKeyValidRoundTrip,
                    ),
                    sample: Some(CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(
                        expected_scope_violating_su,
                    )),
                },
            )),
            error: CapsuleAndKeyFormsError::SingleUseWrapper(
                SingleUseWrapperError::ReceiptFormMismatch {
                    expected_form: SingleUseFormDescriptor::EntitlementScoped {
                        secret_form: secret_form_192,
                    },
                    actual_form: SingleUseFormDescriptor::AssetScoped {
                        secret_form: secret_form_192,
                    },
                },
            ),
        })
    );
    assert_eq!(
        malformed_accepted_outcome,
        Err(
            CapsuleAndKeyFormsConformanceError::MalformedSampleAccepted {
                check: CapsuleAndKeyFormsConformanceCheck::CapsuleMalformedRefusal,
                minimized_regression: Box::new(build_capsule_and_key_forms_regression_case(
                    CapsuleAndKeyFormsRegressionCaseOverrides {
                        check: Some(CapsuleAndKeyFormsConformanceCheck::CapsuleMalformedRefusal),
                        sample: Some(CapsuleAndKeyFormsProductSample::Capsule(accepted_valid_cap)),
                    },
                )),
            }
        )
    );
    assert_eq!(
        mock_outcome,
        Ok(build_capsule_and_key_forms_conformance_success_return(
            CapsuleAndKeyFormsConformanceSuccessReturnOverrides::default(),
        ))
    );
} // run_capsule_and_key_forms_conformance_replays_regressions_and_detects_decode_custody_and_malformed_violations
