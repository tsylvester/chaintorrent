//! Reusable four-slot product-form conformance runner [`run_envelope_forms_conformance`] with persisted regression replay across all five boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use super::interface_envelope_and_error::{
    EnvelopeProductReceiptParams, WrapCoinsProductReceiptParams,
};
use super::interface_error::{
    EnvelopeFormsConformanceCheck, EnvelopeFormsConformanceDeps, EnvelopeFormsConformanceError,
    EnvelopeFormsConformanceParams, EnvelopeFormsConformancePayload,
    EnvelopeFormsConformanceReturn, EnvelopeFormsConformanceSuccessReturn,
    EnvelopeFormsProductSample, EnvelopeFormsRegressionCase,
};
use super::interface_keys_and_pop::{
    EnvelopePublicKeyProductReceiptParams, EnvelopeSecretKeyProductReceiptParams,
    PopStatementProductReceiptParams,
};
use super::mock::{
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_public_key_product,
};
use super::mock_conformance_fixtures::{
    in_folder_boundary_cases, verify_envelope_valid, verify_pop_statement_valid,
    verify_public_key_valid, verify_secret_key_valid, verify_wrap_coins_valid,
};
use super::mock_malformed::{
    arb_malformed_envelope_public_key_product, arb_malformed_envelope_secret_key_product,
};
use super::mock_malformed_pop_and_envelope::{
    arb_malformed_envelope_product, arb_malformed_pop_statement_product,
};
use super::mock_malformed_wrap_coins::arb_malformed_wrap_coins_product;
use super::mock_proptest::{
    arb_envelope_public_key_product_for_form, arb_envelope_secret_key_product_for_form,
};
use super::mock_proptest_envelope_and_coins::arb_envelope_product_for_form;
use super::mock_proptest_pop_and_envelope::arb_pop_statement_product_for_form;
use super::mock_proptest_wrap_coins::arb_wrap_coins_product_for_form;

impl EnvelopeFormsConformanceCheck {
    /// Complete ordered array of all ten closed [`EnvelopeFormsConformanceCheck`] variants.
    pub const ALL: [Self; 10] = [
        Self::EnvelopePublicKeyValidRoundTrip,
        Self::EnvelopePublicKeyMalformedRefusal,
        Self::EnvelopeSecretKeyValidRoundTrip,
        Self::EnvelopeSecretKeyMalformedRefusal,
        Self::PopStatementValidRoundTrip,
        Self::PopStatementMalformedRefusal,
        Self::EnvelopeValidRoundTrip,
        Self::EnvelopeMalformedRefusal,
        Self::WrapCoinsValidRoundTrip,
        Self::WrapCoinsMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EnvelopePublicKeyValidRoundTrip => "envelope_public_key_valid_round_trip",
            Self::EnvelopePublicKeyMalformedRefusal => "envelope_public_key_malformed_refusal",
            Self::EnvelopeSecretKeyValidRoundTrip => "envelope_secret_key_valid_round_trip",
            Self::EnvelopeSecretKeyMalformedRefusal => "envelope_secret_key_malformed_refusal",
            Self::PopStatementValidRoundTrip => "pop_statement_valid_round_trip",
            Self::PopStatementMalformedRefusal => "pop_statement_malformed_refusal",
            Self::EnvelopeValidRoundTrip => "envelope_valid_round_trip",
            Self::EnvelopeMalformedRefusal => "envelope_malformed_refusal",
            Self::WrapCoinsValidRoundTrip => "wrap_coins_valid_round_trip",
            Self::WrapCoinsMalformedRefusal => "wrap_coins_malformed_refusal",
        }
    }
}

impl Display for EnvelopeFormsConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => {
                write!(
                    f,
                    "conformance check {} failed decode: {error}",
                    check.name()
                )
            }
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
            Self::CustodyClassViolation { check, .. } => {
                write!(
                    f,
                    "conformance check {} violated custody-class persistence gating",
                    check.name()
                )
            }
            Self::GrantScopeViolation { check, .. } => {
                write!(
                    f,
                    "conformance check {} violated holder-assisted grant scope gating",
                    check.name()
                )
            }
            Self::MalformedSampleAccepted { check, .. } => {
                write!(
                    f,
                    "conformance check {} accepted malformed or mismatched sample",
                    check.name()
                )
            }
        }
    }
}

impl Error for EnvelopeFormsConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleDecodeFailed { error, .. } => Some(error),
            Self::NonDeterministicReencode { .. }
            | Self::CustodyClassViolation { .. }
            | Self::GrantScopeViolation { .. }
            | Self::MalformedSampleAccepted { .. } => None,
        }
    }
}

fn verify_regression_case(
    regression: EnvelopeFormsRegressionCase,
) -> EnvelopeFormsConformanceReturn {
    let check = regression.check;
    match (check, regression.sample) {
        (
            EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip,
            EnvelopeFormsProductSample::EnvelopePublicKey(product),
        ) => verify_public_key_valid(check, product),
        (
            EnvelopeFormsConformanceCheck::EnvelopePublicKeyMalformedRefusal,
            EnvelopeFormsProductSample::EnvelopePublicKey(product),
        ) => match product.decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(EnvelopeFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::EnvelopePublicKey(product),
                }),
            }),
        },
        (
            EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip,
            EnvelopeFormsProductSample::EnvelopeSecretKey(product),
        ) => verify_secret_key_valid(check, product),
        (
            EnvelopeFormsConformanceCheck::EnvelopeSecretKeyMalformedRefusal,
            EnvelopeFormsProductSample::EnvelopeSecretKey(product),
        ) => match product.decode_receipt(EnvelopeSecretKeyProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(EnvelopeFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::EnvelopeSecretKey(product),
                }),
            }),
        },
        (
            EnvelopeFormsConformanceCheck::PopStatementValidRoundTrip,
            EnvelopeFormsProductSample::PopStatement(product),
        ) => verify_pop_statement_valid(check, product),
        (
            EnvelopeFormsConformanceCheck::PopStatementMalformedRefusal,
            EnvelopeFormsProductSample::PopStatement(product),
        ) => match product.decode_receipt(PopStatementProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(EnvelopeFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::PopStatement(product),
                }),
            }),
        },
        (
            EnvelopeFormsConformanceCheck::EnvelopeValidRoundTrip,
            EnvelopeFormsProductSample::Envelope(product),
        ) => verify_envelope_valid(check, product),
        (
            EnvelopeFormsConformanceCheck::EnvelopeMalformedRefusal,
            EnvelopeFormsProductSample::Envelope(product),
        ) => match product.decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(EnvelopeFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::Envelope(product),
                }),
            }),
        },
        (
            EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip,
            EnvelopeFormsProductSample::WrapCoins(product),
        ) => verify_wrap_coins_valid(check, product),
        (
            EnvelopeFormsConformanceCheck::WrapCoinsMalformedRefusal,
            EnvelopeFormsProductSample::WrapCoins(product),
        ) => match product.decode_receipt(WrapCoinsProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(EnvelopeFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::WrapCoins(product),
                }),
            }),
        },
        (
            EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip
            | EnvelopeFormsConformanceCheck::EnvelopePublicKeyMalformedRefusal,
            mismatched_sample @ (EnvelopeFormsProductSample::EnvelopeSecretKey(_)
            | EnvelopeFormsProductSample::PopStatement(_)
            | EnvelopeFormsProductSample::Envelope(_)
            | EnvelopeFormsProductSample::WrapCoins(_)),
        )
        | (
            EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip
            | EnvelopeFormsConformanceCheck::EnvelopeSecretKeyMalformedRefusal,
            mismatched_sample @ (EnvelopeFormsProductSample::EnvelopePublicKey(_)
            | EnvelopeFormsProductSample::PopStatement(_)
            | EnvelopeFormsProductSample::Envelope(_)
            | EnvelopeFormsProductSample::WrapCoins(_)),
        )
        | (
            EnvelopeFormsConformanceCheck::PopStatementValidRoundTrip
            | EnvelopeFormsConformanceCheck::PopStatementMalformedRefusal,
            mismatched_sample @ (EnvelopeFormsProductSample::EnvelopePublicKey(_)
            | EnvelopeFormsProductSample::EnvelopeSecretKey(_)
            | EnvelopeFormsProductSample::Envelope(_)
            | EnvelopeFormsProductSample::WrapCoins(_)),
        )
        | (
            EnvelopeFormsConformanceCheck::EnvelopeValidRoundTrip
            | EnvelopeFormsConformanceCheck::EnvelopeMalformedRefusal,
            mismatched_sample @ (EnvelopeFormsProductSample::EnvelopePublicKey(_)
            | EnvelopeFormsProductSample::EnvelopeSecretKey(_)
            | EnvelopeFormsProductSample::PopStatement(_)
            | EnvelopeFormsProductSample::WrapCoins(_)),
        )
        | (
            EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip
            | EnvelopeFormsConformanceCheck::WrapCoinsMalformedRefusal,
            mismatched_sample @ (EnvelopeFormsProductSample::EnvelopePublicKey(_)
            | EnvelopeFormsProductSample::EnvelopeSecretKey(_)
            | EnvelopeFormsProductSample::PopStatement(_)
            | EnvelopeFormsProductSample::Envelope(_)),
        ) => Err(EnvelopeFormsConformanceError::MalformedSampleAccepted {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: mismatched_sample,
            }),
        }),
    }
}

fn run_seeded_strategy<T: std::fmt::Debug + 'static>(
    params: EnvelopeFormsConformanceParams,
    check: EnvelopeFormsConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> EnvelopeFormsProductSample,
) -> EnvelopeFormsConformanceReturn {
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
        let candidate = EnvelopeFormsRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(EnvelopeFormsConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, minimal_item)) => {
            verify_regression_case(EnvelopeFormsRegressionCase {
                check,
                sample: wrap_sample(minimal_item),
            })
        }
        Err(TestError::Abort(_reason)) => {
            Err(EnvelopeFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::EnvelopePublicKey(
                        build_envelope_public_key_product(
                            EnvelopePublicKeyProductConstructorParamsOverrides::default(),
                        ),
                    ),
                }),
            })
        }
    }
}

/// Executes persisted regression replay, boundary extremes, and seeded `proptest` round-trip/refusal verification across all 39 closed form-descriptor variants of [`super`]'s five boundary products.
pub fn run_envelope_forms_conformance(
    _deps: &EnvelopeFormsConformanceDeps,
    params: EnvelopeFormsConformanceParams,
    payload: EnvelopeFormsConformancePayload,
) -> EnvelopeFormsConformanceReturn {
    let mut total_verified = 0_usize;

    for regression in payload.regression_cases {
        let outcome = verify_regression_case(regression)?;
        total_verified = total_verified.saturating_add(outcome.cases_verified);
    }

    for boundary_case in in_folder_boundary_cases() {
        let outcome = verify_regression_case(boundary_case)?;
        total_verified = total_verified.saturating_add(outcome.cases_verified);
    }

    for form in EnvelopePublicKeyFormDescriptor::ALL {
        let valid = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip,
            arb_envelope_public_key_product_for_form(form),
            EnvelopeFormsProductSample::EnvelopePublicKey,
        )?;
        total_verified = total_verified.saturating_add(valid.cases_verified);
        let malformed = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::EnvelopePublicKeyMalformedRefusal,
            arb_malformed_envelope_public_key_product(form),
            EnvelopeFormsProductSample::EnvelopePublicKey,
        )?;
        total_verified = total_verified.saturating_add(malformed.cases_verified);
    }

    for form in EnvelopeSecretKeyFormDescriptor::ALL {
        let valid = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip,
            arb_envelope_secret_key_product_for_form(form),
            EnvelopeFormsProductSample::EnvelopeSecretKey,
        )?;
        total_verified = total_verified.saturating_add(valid.cases_verified);
        let malformed = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::EnvelopeSecretKeyMalformedRefusal,
            arb_malformed_envelope_secret_key_product(form),
            EnvelopeFormsProductSample::EnvelopeSecretKey,
        )?;
        total_verified = total_verified.saturating_add(malformed.cases_verified);
    }

    for form in PopStatementFormDescriptor::ALL {
        let valid = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::PopStatementValidRoundTrip,
            arb_pop_statement_product_for_form(form),
            EnvelopeFormsProductSample::PopStatement,
        )?;
        total_verified = total_verified.saturating_add(valid.cases_verified);
        let malformed = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::PopStatementMalformedRefusal,
            arb_malformed_pop_statement_product(form),
            EnvelopeFormsProductSample::PopStatement,
        )?;
        total_verified = total_verified.saturating_add(malformed.cases_verified);
    }

    for form in EnvelopeProductFormDescriptor::ALL {
        let valid = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::EnvelopeValidRoundTrip,
            arb_envelope_product_for_form(form),
            EnvelopeFormsProductSample::Envelope,
        )?;
        total_verified = total_verified.saturating_add(valid.cases_verified);
        let malformed = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::EnvelopeMalformedRefusal,
            arb_malformed_envelope_product(form),
            EnvelopeFormsProductSample::Envelope,
        )?;
        total_verified = total_verified.saturating_add(malformed.cases_verified);
    }

    for form in WrapCoinsFormDescriptor::ALL {
        let valid = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip,
            arb_wrap_coins_product_for_form(form),
            EnvelopeFormsProductSample::WrapCoins,
        )?;
        total_verified = total_verified.saturating_add(valid.cases_verified);
        let malformed = run_seeded_strategy(
            params,
            EnvelopeFormsConformanceCheck::WrapCoinsMalformedRefusal,
            arb_malformed_wrap_coins_product(form),
            EnvelopeFormsProductSample::WrapCoins,
        )?;
        total_verified = total_verified.saturating_add(malformed.cases_verified);
    }

    Ok(EnvelopeFormsConformanceSuccessReturn {
        cases_verified: total_verified,
    })
}
