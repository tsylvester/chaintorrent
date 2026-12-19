//! Unit and form-conformance tests for `arb_*` valid-form builders, `arb_malformed_*` shrinking generators, and `run_intent_and_voucher_form_conformance`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::mock_malformed::{wrap_malformed_claim_voucher, wrap_malformed_signed_intent};
use super::{
    Caip2ChainId, Caip2ChainIdNarrowing, Caip2ChainNamespace,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    ClaimVoucherReceiptParamsOverrides, EvmSignedIntentViewOverrides, IntentAndVoucherFormsError,
    IntentAndVoucherFormsRegressionCaseOverrides, IntentVoucherConformanceCheck,
    IntentVoucherConformanceDepsOverrides, IntentVoucherConformanceError,
    IntentVoucherConformanceFn, IntentVoucherConformanceParamsOverrides,
    IntentVoucherConformancePayloadOverrides, IntentVoucherConformanceSuccessReturnOverrides,
    IntentVoucherProductSample, IntentVoucherRegressionCaseOverrides,
    MalformedClaimVoucherSampleOverrides, MalformedSignedIntentSampleOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentReceiptParamsOverrides, SignedIntentView, arb_caip2_chain_id,
    arb_chain_pq_caip2_chain_id, arb_claim_voucher_product, arb_eip155_caip2_chain_id,
    arb_malformed_claim_voucher_product, arb_malformed_signed_intent_product,
    arb_signed_intent_product, build_claim_voucher_constructor_params,
    build_claim_voucher_receipt_params, build_evm_signed_intent_view,
    build_intent_and_voucher_forms_regression_case, build_intent_voucher_conformance_deps,
    build_intent_voucher_conformance_params, build_intent_voucher_conformance_payload,
    build_intent_voucher_conformance_success_return, build_intent_voucher_regression_case,
    build_malformed_claim_voucher_sample, build_malformed_signed_intent_sample,
    build_signed_intent_constructor_params, build_signed_intent_receipt_params,
    mock_run_intent_and_voucher_form_conformance, run_intent_and_voucher_form_conformance,
};

const CONFORMANCE_TEST_SEED: [u8; 32] = [0x93_u8; 32];

/// Covers: BS32@v3, LC-13@v2, PC-03@v2, X33@v2, XA-01@v3, BRANCH-PROPTEST-VALID-FORM-BUILDERS@v2
/// Contract: arb_signed_intent_product and arb_claim_voucher_product emit valid V1-versioned PublicUnscoped single-use product instances across all closed form variants that pass decode_receipt, project canonical CAIP-2 identifiers, and emit non-empty unsigned transcript frames.
/// Arrange: two seeded proptest TestRunner instances (20 cases each) over arb_signed_intent_product and arb_claim_voucher_product.
/// Act: draw 20 samples from each valid form strategy, invoke decode_receipt, project caip2_chain_id on signed intents, and encode the unsigned transcript frame or voucher preimage.
/// Assert: both TestRunner executions complete Ok(()), proving every generated sample passes decode_receipt, projects valid CAIP-2 text, and emits a non-empty unsigned frame or voucher preimage.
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
        let form = product.form_descriptor();
        let view = product
            .decode_receipt(build_signed_intent_receipt_params(
                SignedIntentReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let caip2 = view
            .caip2_chain_id()
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let readmitted = form
            .admit_caip2_chain_id(caip2.as_caip2_text())
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        if readmitted != caip2 {
            return Err(TestCaseError::fail("CAIP-2 round-trip mismatch"));
        }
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

/// Covers: BS32@v3, LC-13@v2, PC-03@v2, X33@v2, XA-01@v3, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2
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

/// Covers: BS32@v3, LC-13@v2, PC-03@v2, X33@v2, XA-01@v3, BRANCH-FORM-CONFORMANCE-VIOLATION@v2, BRANCH-FORM-CONFORMANCE-SUCCESS@v2
/// Contract: run_intent_and_voucher_form_conformance satisfies IntentVoucherConformanceFn, replays persisted conformance and fuzz regressions, verifies all four closed form descriptors across boundary, round-trip, CAIP-2 projection, X33@v2 unsigned-transcript invariance, and malformed-refusal checks, and halts with Err(IntentVoucherConformanceError) naming the violated IntentVoucherConformanceCheck when a valid sample fails or a malformed check accepts a valid sample.
/// Arrange: default conformance deps, seeded params (proptest_cases 8), and payload, persisted fuzz IntentAndVoucherFormsRegressionCase fixtures, defective regression cases (zero chain_id SignedIntentView under SignedIntentValidRoundTrip and valid ClaimVoucherView under ClaimVoucherMalformedRefusal), default built malformed signed-intent/claim-voucher samples and valid SignedIntentView sample, and mock_run_intent_and_voucher_form_conformance.
/// Act: replay persisted fuzz IntentAndVoucherFormsRegressionCase fixtures across untrusted boundary intakes, collect IntentVoucherConformanceCheck::ALL spellings, and invoke run_intent_and_voucher_form_conformance (on default and defective regression payloads) and mock_run_intent_and_voucher_form_conformance.
/// Assert: fuzz regression fixtures fail closed without accepting malformed data, check spellings are 6 distinct names, built malformed and valid samples default to EvmEip712 and BaseDualSigned, default run and mock_fn return Ok(cases_verified: 120), and defective payloads return exact ValidSampleDecodeFailed and MalformedSampleAccepted errors.
#[test]
fn run_intent_and_voucher_form_conformance_verifies_all_forms_and_detects_violations() {
    // Arrange
    let fuzz_regressions = [
        build_intent_and_voucher_forms_regression_case(
            IntentAndVoucherFormsRegressionCaseOverrides::default(),
        ),
        build_intent_and_voucher_forms_regression_case(
            IntentAndVoucherFormsRegressionCaseOverrides {
                raw_input: Some(vec![1_u8]),
            },
        ),
        build_intent_and_voucher_forms_regression_case(
            IntentAndVoucherFormsRegressionCaseOverrides {
                raw_input: Some(b"chainpq:0".to_vec()),
            },
        ),
    ];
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
    let check_names: BTreeSet<&'static str> = IntentVoucherConformanceCheck::ALL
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
    for fuzz_case in &fuzz_regressions {
        if let Ok(text) = std::str::from_utf8(&fuzz_case.raw_input) {
            assert!(Caip2ChainId::try_from_caip2_text(text).is_err());
            for form in SignedIntentFormDescriptor::ALL {
                assert!(form.admit_caip2_chain_id(text).is_err());
            }
        }
        for form in SignedIntentFormDescriptor::ALL {
            let wrapped = wrap_malformed_signed_intent(form, fuzz_case.raw_input.clone());
            assert!(
                wrapped
                    .decode_receipt(build_signed_intent_receipt_params(
                        SignedIntentReceiptParamsOverrides {
                            accepted_form: Some(form),
                        },
                    ))
                    .is_err()
            );
        }
        for form in ClaimVoucherFormDescriptor::ALL {
            let wrapped = wrap_malformed_claim_voucher(form, fuzz_case.raw_input.clone());
            assert!(
                wrapped
                    .decode_receipt(build_claim_voucher_receipt_params(
                        ClaimVoucherReceiptParamsOverrides {
                            accepted_form: Some(form),
                        },
                    ))
                    .is_err()
            );
        }
    }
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

/// Covers: BS32@v3, XA-01@v3, BRANCH-PROPTEST-CAIP2-CHAIN-ID-STRATEGIES
/// Contract: arb_caip2_chain_id, arb_eip155_caip2_chain_id, and arb_chain_pq_caip2_chain_id emit valid non-zero CAIP-2 identifiers constructed via from_validated that round-trip through Caip2ChainId::try_from_caip2_text and losslessly narrow/widen across Caip2ChainId::into_narrowing and into_caip2_chain_id.
/// Arrange: three seeded proptest TestRunner instances (32 cases each) over arb_caip2_chain_id, arb_eip155_caip2_chain_id, and arb_chain_pq_caip2_chain_id.
/// Act: draw 32 samples from each strategy, re-parse as_caip2_text via Caip2ChainId::try_from_caip2_text, and round-trip through into_narrowing and into_caip2_chain_id.
/// Assert: all three TestRunner executions complete Ok(()), proving every generated sample has non-zero chain_id, parses back to itself, and round-trips losslessly across wide and namespace-narrowed types.
#[test]
fn arb_caip2_chain_id_strategies_emit_valid_round_tripping_and_losslessly_narrowed_identifiers() {
    // Arrange
    let config = Config {
        cases: 32,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner_wide = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );
    let mut runner_eip155 = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );
    let mut runner_pq = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );

    // Act
    let r_wide = runner_wide.run(&arb_caip2_chain_id(), |sample| {
        let reparsed = Caip2ChainId::try_from_caip2_text(sample.as_caip2_text())
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let narrowed = sample.clone().into_narrowing();
        if sample.nonzero_chain_id().get() != sample.chain_id()
            || reparsed != sample
            || narrowed.namespace() != sample.namespace()
            || narrowed.as_caip2_chain_id() != &sample
            || narrowed.into_caip2_chain_id() != sample
        {
            return Err(TestCaseError::fail(
                "Caip2ChainId strategy round-trip mismatch",
            ));
        }
        Ok(())
    });
    let r_eip155 = runner_eip155.run(&arb_eip155_caip2_chain_id(), |sample| {
        let reparsed = Caip2ChainId::try_from_caip2_text(sample.as_caip2_text())
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let widened = sample.clone().into_caip2_chain_id();
        if sample.namespace() != Caip2ChainNamespace::Eip155
            || reparsed != widened
            || widened.into_narrowing() != Caip2ChainIdNarrowing::Eip155(sample)
        {
            return Err(TestCaseError::fail(
                "Eip155Caip2ChainId strategy round-trip mismatch",
            ));
        }
        Ok(())
    });
    let r_pq = runner_pq.run(&arb_chain_pq_caip2_chain_id(), |sample| {
        let reparsed = Caip2ChainId::try_from_caip2_text(sample.as_caip2_text())
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let widened = sample.clone().into_caip2_chain_id();
        if sample.namespace() != Caip2ChainNamespace::ChainPq
            || reparsed != widened
            || widened.into_narrowing() != Caip2ChainIdNarrowing::ChainPq(sample)
        {
            return Err(TestCaseError::fail(
                "ChainPqCaip2ChainId strategy round-trip mismatch",
            ));
        }
        Ok(())
    });

    // Assert
    assert_eq!(r_wide, Ok(()));
    assert_eq!(r_eip155, Ok(()));
    assert_eq!(r_pq, Ok(()));
} // arb_caip2_chain_id_strategies_emit_valid_round_tripping_and_losslessly_narrowed_identifiers
