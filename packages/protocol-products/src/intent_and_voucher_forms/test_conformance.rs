//! Unit and form-conformance tests for `arb_*` valid-form builders, `arb_malformed_*` shrinking generators, and `run_intent_and_voucher_form_conformance`.

#![allow(clippy::expect_used)]

use std::collections::HashSet;

use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    ClaimVoucherReceiptParamsOverrides, EvmSignedIntentViewOverrides, IntentAndVoucherFormsError,
    IntentVoucherConformanceCheck, IntentVoucherConformanceDepsOverrides,
    IntentVoucherConformanceError, IntentVoucherConformanceFn,
    IntentVoucherConformanceParamsOverrides, IntentVoucherConformancePayloadOverrides,
    IntentVoucherConformanceSuccessReturnOverrides, IntentVoucherProductSample,
    IntentVoucherRegressionCaseOverrides, MalformedClaimVoucherSampleOverrides,
    MalformedSignedIntentSampleOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentReceiptParamsOverrides, SignedIntentView,
    arb_claim_voucher_product, arb_malformed_claim_voucher_product,
    arb_malformed_signed_intent_product, arb_signed_intent_product,
    build_claim_voucher_constructor_params, build_claim_voucher_receipt_params,
    build_evm_signed_intent_view, build_intent_voucher_conformance_deps,
    build_intent_voucher_conformance_params, build_intent_voucher_conformance_payload,
    build_intent_voucher_conformance_success_return, build_intent_voucher_regression_case,
    build_malformed_claim_voucher_sample, build_malformed_signed_intent_sample,
    build_signed_intent_constructor_params, build_signed_intent_receipt_params,
    mock_run_intent_and_voucher_form_conformance, run_intent_and_voucher_form_conformance,
};

const CONFORMANCE_TEST_SEED: [u8; 32] = [0x93_u8; 32];

/// Covers: LC-13, PC-03, X33, XA-01, BRANCH-PROPTEST-VALID-FORM-BUILDERS
/// Contract: arb_signed_intent_product and arb_claim_voucher_product emit valid single-use product instances across all closed form variants that pass decode_receipt and emit non-empty unsigned transcript frames.
/// Arrange: two seeded proptest TestRunner instances (20 cases each) over arb_signed_intent_product and arb_claim_voucher_product.
/// Act: draw 20 samples from each valid form strategy, invoke decode_receipt, and encode the unsigned transcript frame or voucher preimage.
/// Assert: both TestRunner executions complete Ok(()), proving every generated sample passes decode_receipt and emits a non-empty unsigned frame or voucher preimage.
#[test]
fn arb_valid_form_builders_emit_samples_passing_decode_receipt_and_unsigned_framing() {
    // Arrange
    let config = Config {
        cases: 20,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner_intent = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );
    let mut runner_voucher = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );

    // Act
    let r_intent = runner_intent.run(&arb_signed_intent_product(), |product| {
        let view = product
            .decode_receipt(build_signed_intent_receipt_params(
                SignedIntentReceiptParamsOverrides {
                    accepted_form: Some(product.form_descriptor()),
                },
            ))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let unsigned = view
            .encode_unsigned_frame()
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        if unsigned.is_empty() {
            return Err(TestCaseError::fail("empty unsigned intent frame"));
        }
        Ok(())
    });
    let r_voucher = runner_voucher.run(&arb_claim_voucher_product(), |product| {
        let view = product
            .decode_receipt(build_claim_voucher_receipt_params(
                ClaimVoucherReceiptParamsOverrides {
                    accepted_form: Some(product.form_descriptor()),
                },
            ))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let preimage = view
            .encode_unsigned_voucher_preimage()
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        if preimage.is_empty() {
            return Err(TestCaseError::fail("empty unsigned voucher preimage"));
        }
        Ok(())
    });

    // Assert
    assert_eq!(r_intent, Ok(()));
    assert_eq!(r_voucher, Ok(()));
} // arb_valid_form_builders_emit_samples_passing_decode_receipt_and_unsigned_framing

/// Covers: LC-13, PC-03, X33, XA-01, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS
/// Contract: arb_malformed_signed_intent_product and arb_malformed_claim_voucher_product across all four closed *FormDescriptor variants emit instances carrying the target valid form_descriptor that always fail decode_receipt.
/// Arrange: seeded proptest Config (24 cases per form descriptor) across both SignedIntentFormDescriptor variants and both ClaimVoucherFormDescriptor variants.
/// Act: draw 24 malformed instances per form variant, check form_descriptor equality, and pass each to decode_receipt under that exact accepted_form.
/// Assert: intent_runs and voucher_runs both equal [Ok(()), Ok(())], proving every generated malformed instance carries the requested form_descriptor and fails decode_receipt.
#[test]
fn arb_malformed_encoding_generators_always_fail_decode_receipt_across_all_four_forms() {
    // Arrange
    let config = Config {
        cases: 24,
        failure_persistence: None,
        ..Config::default()
    };

    // Act
    let intent_runs = SignedIntentFormDescriptor::ALL.map(|form| {
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
        );
        runner.run(&arb_malformed_signed_intent_product(form), |product| {
            if product.form_descriptor() != form
                || product
                    .decode_receipt(build_signed_intent_receipt_params(
                        SignedIntentReceiptParamsOverrides {
                            accepted_form: Some(form),
                        },
                    ))
                    .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed SignedIntentProduct decoded Ok",
                ));
            }
            Ok(())
        })
    });
    let voucher_runs = ClaimVoucherFormDescriptor::ALL.map(|form| {
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
        );
        runner.run(&arb_malformed_claim_voucher_product(form), |product| {
            if product.form_descriptor() != form
                || product
                    .decode_receipt(build_claim_voucher_receipt_params(
                        ClaimVoucherReceiptParamsOverrides {
                            accepted_form: Some(form),
                        },
                    ))
                    .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed ClaimVoucherProduct decoded Ok",
                ));
            }
            Ok(())
        })
    });

    // Assert
    assert_eq!(intent_runs, [Ok(()), Ok(())]);
    assert_eq!(voucher_runs, [Ok(()), Ok(())]);
} // arb_malformed_encoding_generators_always_fail_decode_receipt_across_all_four_forms

/// Covers: LC-13, PC-03, X33, XA-01, BRANCH-FORM-CONFORMANCE-VIOLATION, BRANCH-FORM-CONFORMANCE-SUCCESS
/// Contract: run_intent_and_voucher_form_conformance satisfies IntentVoucherConformanceFn, replays persisted regressions, verifies all four closed form descriptors across boundary, round-trip, X33 unsigned-transcript invariance, and malformed-refusal checks, and halts with Err(IntentVoucherConformanceError) naming the violated IntentVoucherConformanceCheck when a valid sample fails or a malformed check accepts a valid sample.
/// Arrange: default conformance deps, seeded params (proptest_cases 8), and payload, defective regression cases (zero chain_id SignedIntentView under SignedIntentValidRoundTrip and valid ClaimVoucherView under ClaimVoucherMalformedRefusal), default built malformed signed-intent/claim-voucher samples and valid SignedIntentView sample, and mock_run_intent_and_voucher_form_conformance.
/// Act: collect IntentVoucherConformanceCheck::ALL spellings and invoke run_intent_and_voucher_form_conformance (on default and defective regression payloads) and mock_run_intent_and_voucher_form_conformance.
/// Assert: check spellings are 6 distinct names, built malformed and valid samples default to EvmEip712 and BaseDualSigned, default run and mock_fn return Ok(cases_verified: 120), and defective payloads return exact ValidSampleDecodeFailed and MalformedSampleAccepted errors.
#[test]
fn run_intent_and_voucher_form_conformance_verifies_all_forms_and_detects_violations() {
    // Arrange
    let runner_fn: IntentVoucherConformanceFn = run_intent_and_voucher_form_conformance;
    let mock_fn: IntentVoucherConformanceFn = mock_run_intent_and_voucher_form_conformance;
    let deps = build_intent_voucher_conformance_deps(IntentVoucherConformanceDepsOverrides);
    let params = build_intent_voucher_conformance_params(IntentVoucherConformanceParamsOverrides {
        proptest_cases: Some(8),
        seed: Some(CONFORMANCE_TEST_SEED),
    });
    let default_payload = build_intent_voucher_conformance_payload(
        IntentVoucherConformancePayloadOverrides::default(),
    );

    let bad_valid_view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            chain_id: Some(0),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let bad_valid_case =
        build_intent_voucher_regression_case(IntentVoucherRegressionCaseOverrides {
            check: Some(IntentVoucherConformanceCheck::SignedIntentValidRoundTrip),
            sample: Some(IntentVoucherProductSample::ValidSignedIntent(Box::new(
                bad_valid_view,
            ))),
        });
    let accepted_voucher_view =
        build_claim_voucher_constructor_params(ClaimVoucherConstructorParamsOverrides::default())
            .view;
    let bad_malformed_case =
        build_intent_voucher_regression_case(IntentVoucherRegressionCaseOverrides {
            check: Some(IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal),
            sample: Some(IntentVoucherProductSample::ValidClaimVoucher(Box::new(
                accepted_voucher_view,
            ))),
        });
    let extra_malformed_intent =
        build_malformed_signed_intent_sample(MalformedSignedIntentSampleOverrides::default());
    let extra_malformed_voucher =
        build_malformed_claim_voucher_sample(MalformedClaimVoucherSampleOverrides::default());
    let valid_intent_sample =
        build_signed_intent_constructor_params(SignedIntentConstructorParamsOverrides::default())
            .view;

    // Act
    let check_names: HashSet<&'static str> = IntentVoucherConformanceCheck::ALL
        .into_iter()
        .map(IntentVoucherConformanceCheck::name)
        .collect();
    let success_outcome = runner_fn(&deps, params, default_payload.clone());
    let mock_outcome = mock_fn(&deps, params, default_payload);
    let valid_fail_outcome = runner_fn(
        &deps,
        params,
        build_intent_voucher_conformance_payload(IntentVoucherConformancePayloadOverrides {
            regression_cases: Some(vec![bad_valid_case.clone()]),
        }),
    );
    let malformed_accept_outcome = runner_fn(
        &deps,
        params,
        build_intent_voucher_conformance_payload(IntentVoucherConformancePayloadOverrides {
            regression_cases: Some(vec![bad_malformed_case.clone()]),
        }),
    );

    // Assert
    assert_eq!(check_names.len(), 6);
    assert_eq!(
        extra_malformed_intent.form_descriptor,
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        extra_malformed_voucher.form_descriptor,
        ClaimVoucherFormDescriptor::BaseDualSigned
    );
    assert_eq!(
        valid_intent_sample.form_descriptor(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        success_outcome,
        Ok(build_intent_voucher_conformance_success_return(
            IntentVoucherConformanceSuccessReturnOverrides {
                cases_verified: Some(120),
            }
        ))
    );
    assert_eq!(
        mock_outcome,
        Ok(build_intent_voucher_conformance_success_return(
            IntentVoucherConformanceSuccessReturnOverrides {
                cases_verified: Some(120),
            }
        ))
    );
    assert_eq!(
        valid_fail_outcome,
        Err(IntentVoucherConformanceError::ValidSampleDecodeFailed {
            check: IntentVoucherConformanceCheck::SignedIntentValidRoundTrip,
            minimized_regression: bad_valid_case,
            error: IntentAndVoucherFormsError::ZeroChainId,
        })
    );
    assert_eq!(
        malformed_accept_outcome,
        Err(IntentVoucherConformanceError::MalformedSampleAccepted {
            check: IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal,
            minimized_regression: bad_malformed_case,
        })
    );
} // run_intent_and_voucher_form_conformance_verifies_all_forms_and_detects_violations
