//! Unit and form-conformance tests for `<Product>::keyed_digest`, `arb_*` form builders, `arb_malformed_*` shrinking generators, and `run_deployment_identity_form_conformance`.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParamsOverrides,
    CompatibilitySuiteIdViewOverrides, ContentTermsFormDescriptor,
    ContentTermsProductConstructorParamsOverrides, ContentTermsProductReceiptParamsOverrides,
    DeploymentId, DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParamsOverrides, DeploymentIdViewOverrides,
    DeploymentIdentityConformanceCheck, DeploymentIdentityConformanceDepsOverrides,
    DeploymentIdentityConformanceError, DeploymentIdentityConformanceParamsOverrides,
    DeploymentIdentityConformancePayloadOverrides, DeploymentIdentityConformanceSuccessReturn,
    DeploymentIdentityConformanceSuccessReturnOverrides, DeploymentIdentityError,
    DeploymentIdentityProductSample, DeploymentIdentityRegressionCaseOverrides,
    DigestBytes64PaymentAssetViewOverrides, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, EntitlementIdReceiptParamsOverrides, EntitlementIdView,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    IntervalIndexReceiptParamsOverrides, IntervalIndexViewOverrides,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParamsOverrides,
    ParameterSetDigestViewOverrides, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParamsOverrides, PaymentAssetIdView,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdReceiptParamsOverrides, PrincipalIdView, ProductKeyedDigestParamsOverrides,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    arb_compatibility_suite_id, arb_content_terms_product, arb_deployment_id, arb_entitlement_id,
    arb_interval_index, arb_malformed_compatibility_suite_id, arb_malformed_content_terms_product,
    arb_malformed_deployment_id, arb_malformed_entitlement_id, arb_malformed_interval_index,
    arb_malformed_parameter_set_digest, arb_malformed_payment_asset_id, arb_malformed_principal_id,
    arb_parameter_set_digest, arb_payment_asset_id, arb_principal_id, build_compatibility_suite_id,
    build_compatibility_suite_id_receipt_params, build_compatibility_suite_id_view,
    build_content_terms_product, build_content_terms_product_receipt_params, build_deployment_id,
    build_deployment_id_receipt_params, build_deployment_id_view,
    build_deployment_identity_conformance_deps, build_deployment_identity_conformance_params,
    build_deployment_identity_conformance_payload,
    build_deployment_identity_conformance_success_return,
    build_deployment_identity_regression_case, build_digest_bytes64_payment_asset_view,
    build_entitlement_id, build_entitlement_id_receipt_params, build_interval_index,
    build_interval_index_receipt_params, build_interval_index_view, build_parameter_set_digest,
    build_parameter_set_digest_receipt_params, build_parameter_set_digest_view,
    build_payment_asset_id, build_payment_asset_id_receipt_params, build_principal_id,
    build_principal_id_receipt_params, build_product_keyed_digest_params,
    build_protocol_bytes64_entitlement_view, build_protocol_bytes64_principal_view,
    run_deployment_identity_form_conformance,
};

const CONFORMANCE_TEST_SEED: [u8; 32] = [0x6B_u8; 32];

/// Covers: IC-05, IC-09, LC-10, LI-01, XA-01, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS
/// Contract: keyed_digest across all eight boundary product wrappers rejects caller context > MAX_PRODUCT_DIGEST_CONTEXT_BYTES, propagates SecretWrapperError key-bound refusals unchanged, and emits deterministic 64-byte KMAC256 digests domain-separated by product tag (1..=8) and form wire_code.
/// Arrange: built SecretWrapper, identical [0x55; 64] payloads across all bytes64-capable products plus GenesisZero(0) and UnconstrainedU64(0) IntervalIndex instances (sharing identical 32-zero-byte ABI encoding and product tag 6) and ContentTermsProduct, exact 32768B and oversized 32769B contexts, and empty/oversized digest keys.
/// Act: invoke keyed_digest across all eight product wrappers (including both GenesisZero(0) and UnconstrainedU64(0) IntervalIndex forms) under valid, oversized-context, and invalid-key parameters.
/// Assert: 32769B context returns DigestContextExceedsMaximum, empty/1025B keys return SecretWrapper(EmptyDigestKey / DigestKeyExceedsMaximum), 32768B context succeeds, GenesisZero(0) and UnconstrainedU64(0) IntervalIndex digests differ by form_descriptor.wire_code(), and all eight product wrappers produce 8 mutually distinct 64-byte digests even when sharing identical [0x55; 64] ABI bytes.
#[test]
fn product_keyed_digest_enforces_context_and_key_bounds_and_separates_all_eight_product_tags() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let shared_bytes = [0x55_u8; BYTES64_IDENTIFIER_BYTES];
    let dep = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some(shared_bytes),
        })),
    });
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some(shared_bytes),
            },
        )),
    });
    let param_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some(shared_bytes),
            },
        )),
    });
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some(shared_bytes),
            }),
        )),
    });
    let entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        view: Some(EntitlementIdView::ProtocolBytes64(
            build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
                bytes: Some(shared_bytes),
            }),
        )),
    });
    let interval = build_interval_index(IntervalIndexConstructorParamsOverrides::default());
    let unconstrained_zero_interval =
        build_interval_index(IntervalIndexConstructorParamsOverrides {
            form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
            view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                interval: Some(0),
            })),
        });
    let asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::DigestBytes64),
        view: Some(PaymentAssetIdView::DigestBytes64(
            build_digest_bytes64_payment_asset_view(DigestBytes64PaymentAssetViewOverrides {
                asset_id: Some(shared_bytes),
            }),
        )),
    });
    let terms =
        build_content_terms_product(ContentTermsProductConstructorParamsOverrides::default());

    let valid_key = b"deployment-identity-kmac-key";
    let valid_ctx = b"stage-fingerprint-ctx";
    let max_ctx = vec![0xAB_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES];
    let over_ctx = vec![0xAB_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let over_key = vec![0xCD_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];

    // Act
    let over_ctx_err = dep.keyed_digest(build_product_keyed_digest_params(
        &secret,
        valid_key,
        &over_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let empty_key_err = suite.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"",
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let over_key_err = param_digest.keyed_digest(build_product_keyed_digest_params(
        &secret,
        &over_key,
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let max_ctx_ok = dep
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            valid_key,
            &max_ctx,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("exact max context succeeds");

    let params = build_product_keyed_digest_params(
        &secret,
        valid_key,
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    );
    let digests = [
        dep.keyed_digest(params).expect("dep digest"),
        suite.keyed_digest(params).expect("suite digest"),
        param_digest.keyed_digest(params).expect("param digest"),
        principal.keyed_digest(params).expect("principal digest"),
        entitlement
            .keyed_digest(params)
            .expect("entitlement digest"),
        interval.keyed_digest(params).expect("interval digest"),
        asset.keyed_digest(params).expect("asset digest"),
        terms.keyed_digest(params).expect("terms digest"),
    ];
    let unconstrained_interval_digest = unconstrained_zero_interval
        .keyed_digest(params)
        .expect("unconstrained interval digest");
    let dep_repeat = dep.keyed_digest(params).expect("deterministic repeat");

    // Assert
    assert_eq!(
        over_ctx_err,
        Err(DeploymentIdentityError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_err,
        Err(DeploymentIdentityError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        over_key_err,
        Err(DeploymentIdentityError::SecretWrapper(
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(max_ctx_ok.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(digests[0], dep_repeat);
    assert_ne!(digests[5], unconstrained_interval_digest);
    let distinct: HashSet<_> = digests.into_iter().collect();
    assert_eq!(distinct.len(), 8);
} // product_keyed_digest_enforces_context_and_key_bounds_and_separates_all_eight_product_tags

/// Covers: IC-05, IC-09, LC-10, LI-01, XA-01, BRANCH-PROPTEST-VALID-FORM-BUILDERS
/// Contract: every multi-sample seeded arb_* form builder across all eight product wrappers emits instances whose form_descriptor is valid and whose private encoding passes decode_receipt.
/// Arrange: seeded proptest TestRunner (32 cases per product) over arb_deployment_id, arb_compatibility_suite_id, arb_parameter_set_digest, arb_principal_id, arb_entitlement_id, arb_interval_index, arb_payment_asset_id, and arb_content_terms_product.
/// Act: draw 32 samples from each of the eight valid form strategies and invoke decode_receipt under each sample's own form_descriptor.
/// Assert: all eight TestRunner executions complete Ok(()).
#[test]
fn arb_valid_form_builders_emit_samples_passing_decode_receipt_across_all_eight_products() {
    // Arrange
    let make_runner = || {
        TestRunner::new_with_rng(
            Config {
                cases: 32,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
        )
    };

    // Act
    let r1 = make_runner().run(&arb_deployment_id(), |p| {
        p.decode_receipt(build_deployment_id_receipt_params(
            DeploymentIdReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r2 = make_runner().run(&arb_compatibility_suite_id(), |p| {
        p.decode_receipt(build_compatibility_suite_id_receipt_params(
            CompatibilitySuiteIdReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r3 = make_runner().run(&arb_parameter_set_digest(), |p| {
        p.decode_receipt(build_parameter_set_digest_receipt_params(
            ParameterSetDigestReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r4 = make_runner().run(&arb_principal_id(), |p| {
        p.decode_receipt(build_principal_id_receipt_params(
            PrincipalIdReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r5 = make_runner().run(&arb_entitlement_id(), |p| {
        p.decode_receipt(build_entitlement_id_receipt_params(
            EntitlementIdReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r6 = make_runner().run(&arb_interval_index(), |p| {
        p.decode_receipt(build_interval_index_receipt_params(
            IntervalIndexReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r7 = make_runner().run(&arb_payment_asset_id(), |p| {
        p.decode_receipt(build_payment_asset_id_receipt_params(
            PaymentAssetIdReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r8 = make_runner().run(&arb_content_terms_product(), |p| {
        p.decode_receipt(build_content_terms_product_receipt_params(
            ContentTermsProductReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    // Assert
    assert_eq!(r1, Ok(()));
    assert_eq!(r2, Ok(()));
    assert_eq!(r3, Ok(()));
    assert_eq!(r4, Ok(()));
    assert_eq!(r5, Ok(()));
    assert_eq!(r6, Ok(()));
    assert_eq!(r7, Ok(()));
    assert_eq!(r8, Ok(()));
} // arb_valid_form_builders_emit_samples_passing_decode_receipt_across_all_eight_products

/// Covers: IC-05, IC-09, LC-10, LI-01, XA-01, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS
/// Contract: every shrinking arb_malformed_* generator across all fifteen closed *FormDescriptor variants emits malformed product instances carrying the target valid form_descriptor that always fail decode_receipt.
/// Arrange: seeded proptest TestRunner (32 cases per form descriptor) over all fifteen closed *FormDescriptor variants across all eight products.
/// Act: draw 32 malformed instances per form variant and pass each to decode_receipt under that exact accepted_form.
/// Assert: every generated malformed instance carries the requested form_descriptor and is refused with Err(DeploymentIdentityError).
#[test]
fn arb_malformed_encoding_generators_always_fail_decode_receipt_across_all_fifteen_forms() {
    // Arrange
    let make_runner = || {
        TestRunner::new_with_rng(
            Config {
                cases: 32,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
        )
    };

    // Act
    let dep_run = make_runner().run(
        &arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
        |p| {
            if p.form_descriptor() != DeploymentIdFormDescriptor::CanonicalBytes64
                || p.decode_receipt(build_deployment_id_receipt_params(
                    DeploymentIdReceiptParamsOverrides::default(),
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail("malformed DeploymentId decoded Ok"));
            }
            Ok(())
        },
    );
    let suite_run = make_runner().run(
        &arb_malformed_compatibility_suite_id(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        |p| {
            if p.form_descriptor() != CompatibilitySuiteIdFormDescriptor::CanonicalBytes64
                || p.decode_receipt(build_compatibility_suite_id_receipt_params(
                    CompatibilitySuiteIdReceiptParamsOverrides::default(),
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed CompatibilitySuiteId decoded Ok",
                ));
            }
            Ok(())
        },
    );
    let param_run = make_runner().run(
        &arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        |p| {
            if p.form_descriptor() != ParameterSetDigestFormDescriptor::CanonicalBytes64
                || p.decode_receipt(build_parameter_set_digest_receipt_params(
                    ParameterSetDigestReceiptParamsOverrides::default(),
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed ParameterSetDigest decoded Ok",
                ));
            }
            Ok(())
        },
    );
    let principal_runs = PrincipalIdFormDescriptor::ALL.map(|form| {
        make_runner().run(&arb_malformed_principal_id(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_principal_id_receipt_params(
                    PrincipalIdReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail("malformed PrincipalId decoded Ok"));
            }
            Ok(())
        })
    });
    let entitlement_runs = EntitlementIdFormDescriptor::ALL.map(|form| {
        make_runner().run(&arb_malformed_entitlement_id(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_entitlement_id_receipt_params(
                    EntitlementIdReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail("malformed EntitlementId decoded Ok"));
            }
            Ok(())
        })
    });
    let interval_runs = IntervalIndexFormDescriptor::ALL.map(|form| {
        make_runner().run(&arb_malformed_interval_index(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_interval_index_receipt_params(
                    IntervalIndexReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail("malformed IntervalIndex decoded Ok"));
            }
            Ok(())
        })
    });
    let payment_runs = PaymentAssetIdFormDescriptor::ALL.map(|form| {
        make_runner().run(&arb_malformed_payment_asset_id(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_payment_asset_id_receipt_params(
                    PaymentAssetIdReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail("malformed PaymentAssetId decoded Ok"));
            }
            Ok(())
        })
    });
    let terms_runs = ContentTermsFormDescriptor::ALL.map(|form| {
        make_runner().run(&arb_malformed_content_terms_product(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_content_terms_product_receipt_params(
                    ContentTermsProductReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed ContentTermsProduct decoded Ok",
                ));
            }
            Ok(())
        })
    });

    // Assert
    assert_eq!(dep_run, Ok(()));
    assert_eq!(suite_run, Ok(()));
    assert_eq!(param_run, Ok(()));
    assert_eq!(principal_runs, [Ok(()), Ok(())]);
    assert_eq!(entitlement_runs, [Ok(()), Ok(())]);
    assert_eq!(interval_runs, [Ok(()), Ok(()), Ok(())]);
    assert_eq!(payment_runs, [Ok(()), Ok(()), Ok(())]);
    assert_eq!(terms_runs, [Ok(()), Ok(())]);
} // arb_malformed_encoding_generators_always_fail_decode_receipt_across_all_fifteen_forms

/// Covers: IC-05, IC-09, LC-10, LI-01, XA-01, BRANCH-FORM-CONFORMANCE-VIOLATION, BRANCH-FORM-CONFORMANCE-SUCCESS
/// Contract: run_deployment_identity_form_conformance replays persisted regressions, verifies all fifteen closed form descriptors across boundary and seeded proptest cases on valid inputs, and halts with Err(DeploymentIdentityConformanceError) naming the violated DeploymentIdentityConformanceCheck when a valid sample fails decode or a malformed sample is accepted.
/// Arrange: default conformance deps/params/payload (30 persisted regressions, proptest_cases 16) plus two defective regression payloads (zero-byte DeploymentId under DeploymentIdValidRoundTrip and valid DeploymentId under DeploymentIdMalformedRefusal).
/// Act: invoke run_deployment_identity_form_conformance on the default payload and both defective payloads, and inspect DeploymentIdentityConformanceCheck::ALL spellings.
/// Assert: check spellings are 16 distinct names, default run returns Ok(cases_verified: 525), and defective payloads return exact ValidSampleDecodeFailed and MalformedSampleAccepted errors.
#[test]
fn run_deployment_identity_form_conformance_verifies_all_forms_and_detects_contract_violations() {
    // Arrange
    let deps =
        build_deployment_identity_conformance_deps(DeploymentIdentityConformanceDepsOverrides);
    let params = build_deployment_identity_conformance_params(
        DeploymentIdentityConformanceParamsOverrides {
            proptest_cases: Some(16),
            seed: Some(CONFORMANCE_TEST_SEED),
        },
    );
    let default_payload = build_deployment_identity_conformance_payload(
        DeploymentIdentityConformancePayloadOverrides::default(),
    );

    let zero_dep = DeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        encoding: vec![0_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let bad_valid_case =
        build_deployment_identity_regression_case(DeploymentIdentityRegressionCaseOverrides {
            check: Some(DeploymentIdentityConformanceCheck::DeploymentIdValidRoundTrip),
            sample: Some(DeploymentIdentityProductSample::DeploymentId(zero_dep)),
        });
    let bad_malformed_case =
        build_deployment_identity_regression_case(DeploymentIdentityRegressionCaseOverrides {
            check: Some(DeploymentIdentityConformanceCheck::DeploymentIdMalformedRefusal),
            sample: Some(DeploymentIdentityProductSample::DeploymentId(
                build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            )),
        });

    // Act
    let check_names: HashSet<&'static str> = DeploymentIdentityConformanceCheck::ALL
        .into_iter()
        .map(DeploymentIdentityConformanceCheck::name)
        .collect();
    let success_outcome = run_deployment_identity_form_conformance(&deps, params, default_payload);
    let valid_fail_outcome = run_deployment_identity_form_conformance(
        &deps,
        params,
        build_deployment_identity_conformance_payload(
            DeploymentIdentityConformancePayloadOverrides {
                regression_cases: Some(vec![bad_valid_case.clone()]),
            },
        ),
    );
    let malformed_accept_outcome = run_deployment_identity_form_conformance(
        &deps,
        params,
        build_deployment_identity_conformance_payload(
            DeploymentIdentityConformancePayloadOverrides {
                regression_cases: Some(vec![bad_malformed_case.clone()]),
            },
        ),
    );

    // Assert
    assert_eq!(check_names.len(), 16);
    assert_eq!(
        success_outcome,
        Ok(build_deployment_identity_conformance_success_return(
            DeploymentIdentityConformanceSuccessReturnOverrides {
                cases_verified: Some(525),
            }
        ))
    );
    assert_eq!(
        success_outcome,
        Ok(DeploymentIdentityConformanceSuccessReturn {
            cases_verified: 525,
        })
    );
    assert_eq!(
        valid_fail_outcome,
        Err(
            DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
                check: DeploymentIdentityConformanceCheck::DeploymentIdValidRoundTrip,
                minimized_regression: bad_valid_case,
                error: DeploymentIdentityError::ZeroDeploymentId,
            }
        )
    );
    assert_eq!(
        malformed_accept_outcome,
        Err(
            DeploymentIdentityConformanceError::MalformedSampleAccepted {
                check: DeploymentIdentityConformanceCheck::DeploymentIdMalformedRefusal,
                minimized_regression: bad_malformed_case,
            }
        )
    );
} // run_deployment_identity_form_conformance_verifies_all_forms_and_detects_contract_violations
