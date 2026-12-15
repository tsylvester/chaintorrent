//! Reusable four-slot product-form conformance runner `run_credential_forms_conformance` with persisted regression replay across all five boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use super::interface_products::{
    CredentialProductReceiptParams, IssuanceSecretProductReceiptParams,
    ParameterSetProductReceiptParams, SingleUseCredentialProductReceiptParams,
};
use super::interface_witness_and_error::{
    CredentialFormsConformanceCheck, CredentialFormsConformanceDeps,
    CredentialFormsConformanceError, CredentialFormsConformanceParams,
    CredentialFormsConformancePayload, CredentialFormsConformanceReturn,
    CredentialFormsConformanceSuccessReturn, CredentialFormsProductSample,
    CredentialFormsRegressionCase, ReissueWitnessProductReceiptParams,
};
use super::mock::{ParameterSetProductConstructorParamsOverrides, build_parameter_set_product};
use super::mock_conformance_fixtures::{
    in_folder_boundary_cases, verify_credential_valid, verify_issuance_secret_valid,
    verify_parameter_set_valid, verify_reissue_witness_valid, verify_single_use_credential_valid,
};
use super::mock_malformed::{
    arb_malformed_issuance_secret_product, arb_malformed_parameter_set_product,
};
use super::mock_malformed_credentials_and_witness::{
    arb_malformed_credential_product, arb_malformed_reissue_witness_product,
    arb_malformed_single_use_credential_product,
};
use super::mock_proptest::{
    arb_issuance_secret_product_for_form, arb_parameter_set_product_for_form,
};
use super::mock_proptest_credentials_and_witness::{
    arb_credential_product_for_form, arb_reissue_witness_product_for_form,
    arb_single_use_credential_product_for_form,
};

impl CredentialFormsConformanceCheck {
    /// Complete ordered array of all ten closed [`CredentialFormsConformanceCheck`] variants.
    pub const ALL: [Self; 10] = [
        Self::ParameterSetValidRoundTrip,
        Self::ParameterSetMalformedRefusal,
        Self::IssuanceSecretValidRoundTrip,
        Self::IssuanceSecretMalformedRefusal,
        Self::CredentialValidRoundTrip,
        Self::CredentialMalformedRefusal,
        Self::SingleUseCredentialValidRoundTrip,
        Self::SingleUseCredentialMalformedRefusal,
        Self::ReissueWitnessValidRoundTrip,
        Self::ReissueWitnessMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParameterSetValidRoundTrip => "parameter_set_valid_round_trip",
            Self::ParameterSetMalformedRefusal => "parameter_set_malformed_refusal",
            Self::IssuanceSecretValidRoundTrip => "issuance_secret_valid_round_trip",
            Self::IssuanceSecretMalformedRefusal => "issuance_secret_malformed_refusal",
            Self::CredentialValidRoundTrip => "credential_valid_round_trip",
            Self::CredentialMalformedRefusal => "credential_malformed_refusal",
            Self::SingleUseCredentialValidRoundTrip => "single_use_credential_valid_round_trip",
            Self::SingleUseCredentialMalformedRefusal => "single_use_credential_malformed_refusal",
            Self::ReissueWitnessValidRoundTrip => "reissue_witness_valid_round_trip",
            Self::ReissueWitnessMalformedRefusal => "reissue_witness_malformed_refusal",
        }
    }
}

impl Display for CredentialFormsConformanceError {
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
                    "conformance check {} violated CR-07 custody-class persistence gating",
                    check.name()
                )
            }
            Self::GrantScopeViolation { check, .. } => {
                write!(
                    f,
                    "conformance check {} violated CD-08 holder-assisted grant scope gating",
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

impl Error for CredentialFormsConformanceError {}

fn verify_regression_case(
    regression: CredentialFormsRegressionCase,
) -> CredentialFormsConformanceReturn {
    let check = regression.check;
    match (check, regression.sample) {
        (
            CredentialFormsConformanceCheck::ParameterSetValidRoundTrip,
            CredentialFormsProductSample::ParameterSet(product),
        ) => verify_parameter_set_valid(check, product),
        (
            CredentialFormsConformanceCheck::ParameterSetMalformedRefusal,
            CredentialFormsProductSample::ParameterSet(product),
        ) => match product.decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(CredentialFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::ParameterSet(product),
                }),
            }),
        },
        (
            CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip,
            CredentialFormsProductSample::IssuanceSecret(product),
        ) => verify_issuance_secret_valid(check, product),
        (
            CredentialFormsConformanceCheck::IssuanceSecretMalformedRefusal,
            CredentialFormsProductSample::IssuanceSecret(product),
        ) => match product.decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(CredentialFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::IssuanceSecret(product),
                }),
            }),
        },
        (
            CredentialFormsConformanceCheck::CredentialValidRoundTrip,
            CredentialFormsProductSample::Credential(product),
        ) => verify_credential_valid(check, product),
        (
            CredentialFormsConformanceCheck::CredentialMalformedRefusal,
            CredentialFormsProductSample::Credential(product),
        ) => match product.decode_receipt(CredentialProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(CredentialFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::Credential(product),
                }),
            }),
        },
        (
            CredentialFormsConformanceCheck::SingleUseCredentialValidRoundTrip,
            CredentialFormsProductSample::SingleUseCredential(product),
        ) => verify_single_use_credential_valid(check, product),
        (
            CredentialFormsConformanceCheck::SingleUseCredentialMalformedRefusal,
            CredentialFormsProductSample::SingleUseCredential(product),
        ) => match product.decode_receipt(SingleUseCredentialProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(CredentialFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::SingleUseCredential(product),
                }),
            }),
        },
        (
            CredentialFormsConformanceCheck::ReissueWitnessValidRoundTrip,
            CredentialFormsProductSample::ReissueWitness(product),
        ) => verify_reissue_witness_valid(check, product),
        (
            CredentialFormsConformanceCheck::ReissueWitnessMalformedRefusal,
            CredentialFormsProductSample::ReissueWitness(product),
        ) => match product.decode_receipt(ReissueWitnessProductReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(CredentialFormsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(CredentialFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(CredentialFormsRegressionCase {
                    check,
                    sample: CredentialFormsProductSample::ReissueWitness(product),
                }),
            }),
        },
        (
            CredentialFormsConformanceCheck::ParameterSetValidRoundTrip
            | CredentialFormsConformanceCheck::ParameterSetMalformedRefusal,
            mismatched_sample @ (CredentialFormsProductSample::IssuanceSecret(_)
            | CredentialFormsProductSample::Credential(_)
            | CredentialFormsProductSample::SingleUseCredential(_)
            | CredentialFormsProductSample::ReissueWitness(_)),
        )
        | (
            CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip
            | CredentialFormsConformanceCheck::IssuanceSecretMalformedRefusal,
            mismatched_sample @ (CredentialFormsProductSample::ParameterSet(_)
            | CredentialFormsProductSample::Credential(_)
            | CredentialFormsProductSample::SingleUseCredential(_)
            | CredentialFormsProductSample::ReissueWitness(_)),
        )
        | (
            CredentialFormsConformanceCheck::CredentialValidRoundTrip
            | CredentialFormsConformanceCheck::CredentialMalformedRefusal,
            mismatched_sample @ (CredentialFormsProductSample::ParameterSet(_)
            | CredentialFormsProductSample::IssuanceSecret(_)
            | CredentialFormsProductSample::SingleUseCredential(_)
            | CredentialFormsProductSample::ReissueWitness(_)),
        )
        | (
            CredentialFormsConformanceCheck::SingleUseCredentialValidRoundTrip
            | CredentialFormsConformanceCheck::SingleUseCredentialMalformedRefusal,
            mismatched_sample @ (CredentialFormsProductSample::ParameterSet(_)
            | CredentialFormsProductSample::IssuanceSecret(_)
            | CredentialFormsProductSample::Credential(_)
            | CredentialFormsProductSample::ReissueWitness(_)),
        )
        | (
            CredentialFormsConformanceCheck::ReissueWitnessValidRoundTrip
            | CredentialFormsConformanceCheck::ReissueWitnessMalformedRefusal,
            mismatched_sample @ (CredentialFormsProductSample::ParameterSet(_)
            | CredentialFormsProductSample::IssuanceSecret(_)
            | CredentialFormsProductSample::Credential(_)
            | CredentialFormsProductSample::SingleUseCredential(_)),
        ) => Err(CredentialFormsConformanceError::MalformedSampleAccepted {
            check,
            minimized_regression: Box::new(CredentialFormsRegressionCase {
                check,
                sample: mismatched_sample,
            }),
        }),
    }
}

fn run_seeded_strategy<T: std::fmt::Debug + 'static>(
    params: CredentialFormsConformanceParams,
    check: CredentialFormsConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> CredentialFormsProductSample,
) -> CredentialFormsConformanceReturn {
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
        let candidate = CredentialFormsRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(CredentialFormsConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = CredentialFormsRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(shrunk_regression)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = Box::new(CredentialFormsRegressionCase {
                check,
                sample: CredentialFormsProductSample::ParameterSet(build_parameter_set_product(
                    ParameterSetProductConstructorParamsOverrides::default(),
                )),
            });
            Err(CredentialFormsConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: fallback,
            })
        }
    }
}

struct FormStrategyPair<T> {
    valid_check: CredentialFormsConformanceCheck,
    malformed_check: CredentialFormsConformanceCheck,
    valid_strategy: BoxedStrategy<T>,
    malformed_strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> CredentialFormsProductSample,
}

fn run_form_pair<T: std::fmt::Debug + 'static>(
    params: CredentialFormsConformanceParams,
    pair: FormStrategyPair<T>,
) -> CredentialFormsConformanceReturn {
    let valid_count = run_seeded_strategy(
        params,
        pair.valid_check,
        pair.valid_strategy,
        pair.wrap_sample,
    )?
    .cases_verified;
    let malformed_count = run_seeded_strategy(
        params,
        pair.malformed_check,
        pair.malformed_strategy,
        pair.wrap_sample,
    )?
    .cases_verified;
    Ok(CredentialFormsConformanceSuccessReturn {
        cases_verified: valid_count + malformed_count,
    })
}

/// Reusable four-slot product-form conformance runner replaying persisted regressions and deterministic boundary fixtures ahead of seeded `proptest` valid round-trip, custody-class, `CD-08` grant-scope, and shrinking malformed-encoding refusal checks across all five boundary products.
pub fn run_credential_forms_conformance(
    _deps: &CredentialFormsConformanceDeps,
    params: CredentialFormsConformanceParams,
    payload: CredentialFormsConformancePayload,
) -> CredentialFormsConformanceReturn {
    let mut cases_verified: usize = 0;
    for regression in payload.regression_cases {
        cases_verified += verify_regression_case(regression)?.cases_verified;
    }
    for boundary_case in in_folder_boundary_cases() {
        cases_verified += verify_regression_case(boundary_case)?.cases_verified;
    }
    for form in ParameterSetFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: CredentialFormsConformanceCheck::ParameterSetValidRoundTrip,
                malformed_check: CredentialFormsConformanceCheck::ParameterSetMalformedRefusal,
                valid_strategy: arb_parameter_set_product_for_form(form),
                malformed_strategy: arb_malformed_parameter_set_product(form),
                wrap_sample: CredentialFormsProductSample::ParameterSet,
            },
        )?
        .cases_verified;
    }
    for form in IssuanceSecretFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: CredentialFormsConformanceCheck::IssuanceSecretValidRoundTrip,
                malformed_check: CredentialFormsConformanceCheck::IssuanceSecretMalformedRefusal,
                valid_strategy: arb_issuance_secret_product_for_form(form),
                malformed_strategy: arb_malformed_issuance_secret_product(form),
                wrap_sample: CredentialFormsProductSample::IssuanceSecret,
            },
        )?
        .cases_verified;
    }
    for form in CredentialProductFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: CredentialFormsConformanceCheck::CredentialValidRoundTrip,
                malformed_check: CredentialFormsConformanceCheck::CredentialMalformedRefusal,
                valid_strategy: arb_credential_product_for_form(form),
                malformed_strategy: arb_malformed_credential_product(form),
                wrap_sample: CredentialFormsProductSample::Credential,
            },
        )?
        .cases_verified;
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: CredentialFormsConformanceCheck::SingleUseCredentialValidRoundTrip,
                malformed_check:
                    CredentialFormsConformanceCheck::SingleUseCredentialMalformedRefusal,
                valid_strategy: arb_single_use_credential_product_for_form(form),
                malformed_strategy: arb_malformed_single_use_credential_product(form),
                wrap_sample: CredentialFormsProductSample::SingleUseCredential,
            },
        )?
        .cases_verified;
    }
    for form in ReissueWitnessFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: CredentialFormsConformanceCheck::ReissueWitnessValidRoundTrip,
                malformed_check: CredentialFormsConformanceCheck::ReissueWitnessMalformedRefusal,
                valid_strategy: arb_reissue_witness_product_for_form(form),
                malformed_strategy: arb_malformed_reissue_witness_product(form),
                wrap_sample: CredentialFormsProductSample::ReissueWitness,
            },
        )?
        .cases_verified;
    }
    Ok(CredentialFormsConformanceSuccessReturn { cases_verified })
}
