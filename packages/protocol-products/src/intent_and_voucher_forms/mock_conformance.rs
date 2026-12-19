//! Reusable four-slot product-form conformance runner [`run_intent_and_voucher_form_conformance`] with persisted regression replay.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    ClaimVoucherFormDescriptor, IntentAndVoucherDomain, InternalAdmissionReturn,
    SignedIntentFormDescriptor,
};
use super::interface_error::{
    IntentAndVoucherFormsError, IntentVoucherConformanceCheck, IntentVoucherConformanceDeps,
    IntentVoucherConformanceError, IntentVoucherConformanceParams, IntentVoucherConformancePayload,
    IntentVoucherConformanceReturn, IntentVoucherConformanceSuccessReturn,
    IntentVoucherProductSample, IntentVoucherRegressionCase, InternalConformanceMapReturn,
    MalformedClaimVoucherSample, MalformedSignedIntentSample,
};
use super::interface_products::{
    ClaimVoucherConstructorParams, ClaimVoucherProduct, ClaimVoucherReceiptParams,
    SignedIntentConstructorParams, SignedIntentProduct, SignedIntentReceiptParams,
};
use super::mock_conformance_fixtures::{
    in_folder_boundary_cases, mutate_claim_voucher_signatures, mutate_signed_intent_signature,
};
use super::mock_malformed::{
    arb_malformed_claim_voucher_product, arb_malformed_signed_intent_product,
    wrap_malformed_claim_voucher, wrap_malformed_signed_intent,
};
use super::mock_proptest::{
    arb_claim_voucher_product_for_form, arb_signed_intent_product_for_form,
};

impl IntentVoucherConformanceCheck {
    /// Complete ordered array of all six closed [`IntentVoucherConformanceCheck`] variants.
    pub const ALL: [Self; 6] = [
        Self::SignedIntentValidRoundTrip,
        Self::SignedIntentUnsignedFrameInvariance,
        Self::SignedIntentMalformedRefusal,
        Self::ClaimVoucherValidRoundTrip,
        Self::ClaimVoucherUnsignedPreimageInvariance,
        Self::ClaimVoucherMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SignedIntentValidRoundTrip => "signed_intent_valid_round_trip",
            Self::SignedIntentUnsignedFrameInvariance => "signed_intent_unsigned_frame_invariance",
            Self::SignedIntentMalformedRefusal => "signed_intent_malformed_refusal",
            Self::ClaimVoucherValidRoundTrip => "claim_voucher_valid_round_trip",
            Self::ClaimVoucherUnsignedPreimageInvariance => {
                "claim_voucher_unsigned_preimage_invariance"
            }
            Self::ClaimVoucherMalformedRefusal => "claim_voucher_malformed_refusal",
        }
    }
}

impl Display for IntentVoucherConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => write!(
                f,
                "conformance check {} failed decode or framing: {error}",
                check.name()
            ),
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::UnsignedTranscriptMutatedBySignature { check, .. } => write!(
                f,
                "conformance check {} unsigned transcript changed under signature mutation",
                check.name()
            ),
            Self::MalformedSampleAccepted { check, .. } => write!(
                f,
                "conformance check {} accepted malformed or mismatched sample",
                check.name()
            ),
        }
    }
}

impl Error for IntentVoucherConformanceError {}

fn map_valid_err<T>(
    regression: &IntentVoucherRegressionCase,
    outcome: InternalAdmissionReturn<T>,
) -> InternalConformanceMapReturn<T> {
    outcome.map_err(
        |error| IntentVoucherConformanceError::ValidSampleDecodeFailed {
            check: regression.check,
            minimized_regression: regression.clone(),
            error,
        },
    )
}

fn verify_signed_intent_product(
    product: &SignedIntentProduct,
    accepted_form: SignedIntentFormDescriptor,
    regression: &IntentVoucherRegressionCase,
) -> IntentVoucherConformanceReturn {
    let check = regression.check;
    let first_bytes = map_valid_err(regression, product.expose_for_custody())?;
    let decoded = map_valid_err(
        regression,
        product.decode_receipt(SignedIntentReceiptParams { accepted_form }),
    )?;
    let caip2_id = map_valid_err(regression, decoded.caip2_chain_id())?;
    let readmitted_caip2 = map_valid_err(
        regression,
        accepted_form.admit_caip2_chain_id(caip2_id.as_caip2_text()),
    )?;
    let narrowed_caip2 = caip2_id.clone().into_narrowing();
    if readmitted_caip2 != caip2_id
        || narrowed_caip2.namespace() != accepted_form.caip2_namespace()
        || narrowed_caip2.into_caip2_chain_id() != caip2_id
    {
        return Err(IntentVoucherConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: regression.clone(),
            error: IntentAndVoucherFormsError::UnknownIdentifierName {
                domain: IntentAndVoucherDomain::Caip2ChainNamespace,
                unrecognized_name: caip2_id.as_caip2_text().to_owned(),
            },
        });
    }
    let reencoded = map_valid_err(
        regression,
        SignedIntentProduct::try_new(SignedIntentConstructorParams {
            form_descriptor: accepted_form,
            view: decoded.clone(),
        }),
    )?;
    let second_bytes = map_valid_err(regression, reencoded.expose_for_custody())?;
    if first_bytes != second_bytes {
        return Err(IntentVoucherConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: regression.clone(),
            first_byte_length: first_bytes.len(),
            second_byte_length: second_bytes.len(),
        });
    }
    if check == IntentVoucherConformanceCheck::SignedIntentUnsignedFrameInvariance {
        let original_unsigned = map_valid_err(regression, decoded.encode_unsigned_frame())?;
        let mutated_view = mutate_signed_intent_signature(&decoded);
        let mutated_product = map_valid_err(
            regression,
            SignedIntentProduct::try_new(SignedIntentConstructorParams {
                form_descriptor: accepted_form,
                view: mutated_view,
            }),
        )?;
        let mutated_decoded = map_valid_err(
            regression,
            mutated_product.decode_receipt(SignedIntentReceiptParams { accepted_form }),
        )?;
        let mutated_unsigned = map_valid_err(regression, mutated_decoded.encode_unsigned_frame())?;
        if original_unsigned != mutated_unsigned {
            return Err(
                IntentVoucherConformanceError::UnsignedTranscriptMutatedBySignature {
                    check,
                    minimized_regression: regression.clone(),
                },
            );
        }
    }
    Ok(IntentVoucherConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_claim_voucher_product(
    product: &ClaimVoucherProduct,
    accepted_form: ClaimVoucherFormDescriptor,
    regression: &IntentVoucherRegressionCase,
) -> IntentVoucherConformanceReturn {
    let check = regression.check;
    let first_bytes = map_valid_err(regression, product.expose_for_custody())?;
    let decoded = map_valid_err(
        regression,
        product.decode_receipt(ClaimVoucherReceiptParams { accepted_form }),
    )?;
    let reencoded = map_valid_err(
        regression,
        ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
            form_descriptor: accepted_form,
            view: decoded.clone(),
        }),
    )?;
    let second_bytes = map_valid_err(regression, reencoded.expose_for_custody())?;
    if first_bytes != second_bytes {
        return Err(IntentVoucherConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: regression.clone(),
            first_byte_length: first_bytes.len(),
            second_byte_length: second_bytes.len(),
        });
    }
    if check == IntentVoucherConformanceCheck::ClaimVoucherUnsignedPreimageInvariance {
        let original_preimage =
            map_valid_err(regression, decoded.encode_unsigned_voucher_preimage())?;
        let mutated_view = mutate_claim_voucher_signatures(&decoded);
        let mutated_product = map_valid_err(
            regression,
            ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                form_descriptor: accepted_form,
                view: mutated_view,
            }),
        )?;
        let mutated_decoded = map_valid_err(
            regression,
            mutated_product.decode_receipt(ClaimVoucherReceiptParams { accepted_form }),
        )?;
        let mutated_preimage = map_valid_err(
            regression,
            mutated_decoded.encode_unsigned_voucher_preimage(),
        )?;
        if original_preimage != mutated_preimage {
            return Err(
                IntentVoucherConformanceError::UnsignedTranscriptMutatedBySignature {
                    check,
                    minimized_regression: regression.clone(),
                },
            );
        }
    }
    Ok(IntentVoucherConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_regression_case(
    regression: &IntentVoucherRegressionCase,
) -> IntentVoucherConformanceReturn {
    let check = regression.check;
    match check {
        IntentVoucherConformanceCheck::SignedIntentValidRoundTrip
        | IntentVoucherConformanceCheck::SignedIntentUnsignedFrameInvariance => {
            match &regression.sample {
                IntentVoucherProductSample::ValidSignedIntent(view) => {
                    let form = view.form_descriptor();
                    let product = map_valid_err(
                        regression,
                        SignedIntentProduct::try_new(SignedIntentConstructorParams {
                            form_descriptor: form,
                            view: (**view).clone(),
                        }),
                    )?;
                    verify_signed_intent_product(&product, form, regression)
                }
                IntentVoucherProductSample::MalformedSignedIntent(raw) => {
                    let product =
                        wrap_malformed_signed_intent(raw.form_descriptor, raw.raw_encoding.clone());
                    verify_signed_intent_product(&product, raw.form_descriptor, regression)
                }
                IntentVoucherProductSample::ValidClaimVoucher(_)
                | IntentVoucherProductSample::MalformedClaimVoucher(_) => {
                    Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                        check,
                        minimized_regression: regression.clone(),
                    })
                }
            }
        }
        IntentVoucherConformanceCheck::SignedIntentMalformedRefusal => match &regression.sample {
            IntentVoucherProductSample::MalformedSignedIntent(raw) => {
                let product =
                    wrap_malformed_signed_intent(raw.form_descriptor, raw.raw_encoding.clone());
                match product.decode_receipt(SignedIntentReceiptParams {
                    accepted_form: raw.form_descriptor,
                }) {
                    Err(_) => Ok(IntentVoucherConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                        check,
                        minimized_regression: regression.clone(),
                    }),
                }
            }
            IntentVoucherProductSample::ValidSignedIntent(view) => {
                let form = view.form_descriptor();
                let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
                    form_descriptor: form,
                    view: (**view).clone(),
                });
                match product.and_then(|p| {
                    p.decode_receipt(SignedIntentReceiptParams {
                        accepted_form: form,
                    })
                }) {
                    Err(_) => Ok(IntentVoucherConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                        check,
                        minimized_regression: regression.clone(),
                    }),
                }
            }
            IntentVoucherProductSample::ValidClaimVoucher(_)
            | IntentVoucherProductSample::MalformedClaimVoucher(_) => {
                Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: regression.clone(),
                })
            }
        },
        IntentVoucherConformanceCheck::ClaimVoucherValidRoundTrip
        | IntentVoucherConformanceCheck::ClaimVoucherUnsignedPreimageInvariance => {
            match &regression.sample {
                IntentVoucherProductSample::ValidClaimVoucher(view) => {
                    let form = view.form_descriptor();
                    let product = map_valid_err(
                        regression,
                        ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                            form_descriptor: form,
                            view: (**view).clone(),
                        }),
                    )?;
                    verify_claim_voucher_product(&product, form, regression)
                }
                IntentVoucherProductSample::MalformedClaimVoucher(raw) => {
                    let product =
                        wrap_malformed_claim_voucher(raw.form_descriptor, raw.raw_encoding.clone());
                    verify_claim_voucher_product(&product, raw.form_descriptor, regression)
                }
                IntentVoucherProductSample::ValidSignedIntent(_)
                | IntentVoucherProductSample::MalformedSignedIntent(_) => {
                    Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                        check,
                        minimized_regression: regression.clone(),
                    })
                }
            }
        }
        IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal => match &regression.sample {
            IntentVoucherProductSample::MalformedClaimVoucher(raw) => {
                let product =
                    wrap_malformed_claim_voucher(raw.form_descriptor, raw.raw_encoding.clone());
                match product.decode_receipt(ClaimVoucherReceiptParams {
                    accepted_form: raw.form_descriptor,
                }) {
                    Err(_) => Ok(IntentVoucherConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                        check,
                        minimized_regression: regression.clone(),
                    }),
                }
            }
            IntentVoucherProductSample::ValidClaimVoucher(view) => {
                let form = view.form_descriptor();
                let product = ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                    form_descriptor: form,
                    view: (**view).clone(),
                });
                match product.and_then(|p| {
                    p.decode_receipt(ClaimVoucherReceiptParams {
                        accepted_form: form,
                    })
                }) {
                    Err(_) => Ok(IntentVoucherConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                        check,
                        minimized_regression: regression.clone(),
                    }),
                }
            }
            IntentVoucherProductSample::ValidSignedIntent(_)
            | IntentVoucherProductSample::MalformedSignedIntent(_) => {
                Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: regression.clone(),
                })
            }
        },
    }
}

fn signed_intent_to_regression_sample(product: &SignedIntentProduct) -> IntentVoucherProductSample {
    let form_descriptor = product.form_descriptor();
    match product.decode_receipt(SignedIntentReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => IntentVoucherProductSample::ValidSignedIntent(Box::new(view)),
        Err(_) => IntentVoucherProductSample::MalformedSignedIntent(MalformedSignedIntentSample {
            form_descriptor,
            raw_encoding: product
                .expose_for_custody()
                .map_or_else(|_| vec![0_u8; 32], <[u8]>::to_vec),
        }),
    }
}

fn claim_voucher_to_regression_sample(product: &ClaimVoucherProduct) -> IntentVoucherProductSample {
    let form_descriptor = product.form_descriptor();
    match product.decode_receipt(ClaimVoucherReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => IntentVoucherProductSample::ValidClaimVoucher(Box::new(view)),
        Err(_) => IntentVoucherProductSample::MalformedClaimVoucher(MalformedClaimVoucherSample {
            form_descriptor,
            raw_encoding: product
                .expose_for_custody()
                .map_or_else(|_| vec![0_u8; 32], <[u8]>::to_vec),
        }),
    }
}

fn run_seeded_product_strategy<T: std::fmt::Debug + 'static>(
    params: IntentVoucherConformanceParams,
    check: IntentVoucherConformanceCheck,
    strategy: BoxedStrategy<T>,
    to_sample: fn(&T) -> IntentVoucherProductSample,
    verify_item: impl Fn(&T, &IntentVoucherRegressionCase) -> IntentVoucherConformanceReturn,
) -> IntentVoucherConformanceReturn {
    let cases_count =
        usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(MapFailurePersistence::default())),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let run_result = runner.run(&strategy, |item| {
        let candidate = IntentVoucherRegressionCase {
            check,
            sample: to_sample(&item),
        };
        verify_item(&item, &candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(IntentVoucherConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = IntentVoucherRegressionCase {
                check,
                sample: to_sample(&shrunk_item),
            };
            verify_item(&shrunk_item, &shrunk_regression)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = IntentVoucherRegressionCase {
                check,
                sample: IntentVoucherProductSample::MalformedSignedIntent(
                    MalformedSignedIntentSample {
                        form_descriptor: SignedIntentFormDescriptor::EvmEip712,
                        raw_encoding: vec![0_u8; 32],
                    },
                ),
            };
            Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: fallback,
            })
        }
    }
}

/// Reusable four-slot product-form conformance runner replaying persisted regressions and deterministic boundary fixtures ahead of seeded `proptest` valid round-trip, `X33` signature-byte-independent unsigned-transcript invariance, and shrinking malformed-encoding refusal checks across [`SignedIntentProduct`] and [`ClaimVoucherProduct`].
pub fn run_intent_and_voucher_form_conformance(
    _deps: &IntentVoucherConformanceDeps,
    params: IntentVoucherConformanceParams,
    payload: IntentVoucherConformancePayload,
) -> IntentVoucherConformanceReturn {
    let mut cases_verified: usize = 0;
    for regression in &payload.regression_cases {
        cases_verified =
            cases_verified.saturating_add(verify_regression_case(regression)?.cases_verified);
    }
    for boundary_case in &in_folder_boundary_cases() {
        cases_verified =
            cases_verified.saturating_add(verify_regression_case(boundary_case)?.cases_verified);
    }
    for form in SignedIntentFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_product_strategy(
                params,
                IntentVoucherConformanceCheck::SignedIntentValidRoundTrip,
                arb_signed_intent_product_for_form(form),
                signed_intent_to_regression_sample,
                |product, reg| verify_signed_intent_product(product, form, reg),
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_product_strategy(
                params,
                IntentVoucherConformanceCheck::SignedIntentUnsignedFrameInvariance,
                arb_signed_intent_product_for_form(form),
                signed_intent_to_regression_sample,
                |product, reg| verify_signed_intent_product(product, form, reg),
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_product_strategy(
                params,
                IntentVoucherConformanceCheck::SignedIntentMalformedRefusal,
                arb_malformed_signed_intent_product(form),
                signed_intent_to_regression_sample,
                |product, reg| match product.decode_receipt(SignedIntentReceiptParams {
                    accepted_form: form,
                }) {
                    Err(_) => Ok(IntentVoucherConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                        check: reg.check,
                        minimized_regression: reg.clone(),
                    }),
                },
            )?
            .cases_verified,
        );
    }
    for form in ClaimVoucherFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_product_strategy(
                params,
                IntentVoucherConformanceCheck::ClaimVoucherValidRoundTrip,
                arb_claim_voucher_product_for_form(form),
                claim_voucher_to_regression_sample,
                |product, reg| verify_claim_voucher_product(product, form, reg),
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_product_strategy(
                params,
                IntentVoucherConformanceCheck::ClaimVoucherUnsignedPreimageInvariance,
                arb_claim_voucher_product_for_form(form),
                claim_voucher_to_regression_sample,
                |product, reg| verify_claim_voucher_product(product, form, reg),
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_product_strategy(
                params,
                IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal,
                arb_malformed_claim_voucher_product(form),
                claim_voucher_to_regression_sample,
                |product, reg| match product.decode_receipt(ClaimVoucherReceiptParams {
                    accepted_form: form,
                }) {
                    Err(_) => Ok(IntentVoucherConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => Err(IntentVoucherConformanceError::MalformedSampleAccepted {
                        check: reg.check,
                        minimized_regression: reg.clone(),
                    }),
                },
            )?
            .cases_verified,
        );
    }
    Ok(IntentVoucherConformanceSuccessReturn { cases_verified })
}
