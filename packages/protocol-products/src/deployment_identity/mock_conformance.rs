//! Reusable four-slot product-form conformance runner `run_deployment_identity_form_conformance` with persisted regression replay.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    CompatibilitySuiteId, CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor,
    ContentTermsProduct, DeploymentId, DeploymentIdFormDescriptor, DeploymentIdentityError,
    EntitlementId, EntitlementIdFormDescriptor, InternalAdmissionReturn, IntervalIndex,
    IntervalIndexFormDescriptor, ParameterSetDigest, ParameterSetDigestFormDescriptor,
    PaymentAssetId, PaymentAssetIdFormDescriptor, PrincipalId, PrincipalIdFormDescriptor,
};
use super::mock::{DeploymentIdConstructorParamsOverrides, build_deployment_id};
use super::mock_conformance_fixtures::{
    in_folder_boundary_cases, round_trip_content_terms, round_trip_deployment_id,
    round_trip_entitlement_id, round_trip_interval_index, round_trip_param_digest,
    round_trip_payment_asset, round_trip_principal_id, round_trip_suite_id,
};
use super::mock_malformed::{
    arb_malformed_compatibility_suite_id, arb_malformed_content_terms_product,
    arb_malformed_deployment_id, arb_malformed_entitlement_id, arb_malformed_interval_index,
    arb_malformed_parameter_set_digest, arb_malformed_payment_asset_id, arb_malformed_principal_id,
};
use super::mock_proptest::{
    arb_compatibility_suite_id, arb_content_terms_product_for_form, arb_deployment_id,
    arb_entitlement_id_for_form, arb_interval_index_for_form, arb_parameter_set_digest,
    arb_payment_asset_id_for_form, arb_principal_id_for_form,
};

/// Closed identifier naming every valid round-trip and malformed-refusal conformance check across [`super`]'s eight boundary products.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentIdentityConformanceCheck {
    /// Valid [`DeploymentId`] decode round-trip and deterministic re-encoding check.
    DeploymentIdValidRoundTrip,
    /// Malformed [`DeploymentId`] receipt-decoder refusal check.
    DeploymentIdMalformedRefusal,
    /// Valid [`CompatibilitySuiteId`] decode round-trip and deterministic re-encoding check.
    CompatibilitySuiteIdValidRoundTrip,
    /// Malformed [`CompatibilitySuiteId`] receipt-decoder refusal check.
    CompatibilitySuiteIdMalformedRefusal,
    /// Valid [`ParameterSetDigest`] decode round-trip and deterministic re-encoding check.
    ParameterSetDigestValidRoundTrip,
    /// Malformed [`ParameterSetDigest`] receipt-decoder refusal check.
    ParameterSetDigestMalformedRefusal,
    /// Valid [`PrincipalId`] decode round-trip and deterministic re-encoding check.
    PrincipalIdValidRoundTrip,
    /// Malformed [`PrincipalId`] receipt-decoder refusal check.
    PrincipalIdMalformedRefusal,
    /// Valid [`EntitlementId`] decode round-trip and deterministic re-encoding check.
    EntitlementIdValidRoundTrip,
    /// Malformed [`EntitlementId`] receipt-decoder refusal check.
    EntitlementIdMalformedRefusal,
    /// Valid [`IntervalIndex`] decode round-trip and deterministic re-encoding check.
    IntervalIndexValidRoundTrip,
    /// Malformed [`IntervalIndex`] receipt-decoder refusal check.
    IntervalIndexMalformedRefusal,
    /// Valid [`PaymentAssetId`] decode round-trip and deterministic re-encoding check.
    PaymentAssetIdValidRoundTrip,
    /// Malformed [`PaymentAssetId`] receipt-decoder refusal check.
    PaymentAssetIdMalformedRefusal,
    /// Valid [`ContentTermsProduct`] decode round-trip and deterministic re-encoding check.
    ContentTermsProductValidRoundTrip,
    /// Malformed [`ContentTermsProduct`] receipt-decoder refusal check.
    ContentTermsProductMalformedRefusal,
}

impl DeploymentIdentityConformanceCheck {
    /// Complete ordered array of all sixteen closed [`DeploymentIdentityConformanceCheck`] variants.
    pub const ALL: [Self; 16] = [
        Self::DeploymentIdValidRoundTrip,
        Self::DeploymentIdMalformedRefusal,
        Self::CompatibilitySuiteIdValidRoundTrip,
        Self::CompatibilitySuiteIdMalformedRefusal,
        Self::ParameterSetDigestValidRoundTrip,
        Self::ParameterSetDigestMalformedRefusal,
        Self::PrincipalIdValidRoundTrip,
        Self::PrincipalIdMalformedRefusal,
        Self::EntitlementIdValidRoundTrip,
        Self::EntitlementIdMalformedRefusal,
        Self::IntervalIndexValidRoundTrip,
        Self::IntervalIndexMalformedRefusal,
        Self::PaymentAssetIdValidRoundTrip,
        Self::PaymentAssetIdMalformedRefusal,
        Self::ContentTermsProductValidRoundTrip,
        Self::ContentTermsProductMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentIdValidRoundTrip => "deployment_id_valid_round_trip",
            Self::DeploymentIdMalformedRefusal => "deployment_id_malformed_refusal",
            Self::CompatibilitySuiteIdValidRoundTrip => "compatibility_suite_id_valid_round_trip",
            Self::CompatibilitySuiteIdMalformedRefusal => {
                "compatibility_suite_id_malformed_refusal"
            }
            Self::ParameterSetDigestValidRoundTrip => "parameter_set_digest_valid_round_trip",
            Self::ParameterSetDigestMalformedRefusal => "parameter_set_digest_malformed_refusal",
            Self::PrincipalIdValidRoundTrip => "principal_id_valid_round_trip",
            Self::PrincipalIdMalformedRefusal => "principal_id_malformed_refusal",
            Self::EntitlementIdValidRoundTrip => "entitlement_id_valid_round_trip",
            Self::EntitlementIdMalformedRefusal => "entitlement_id_malformed_refusal",
            Self::IntervalIndexValidRoundTrip => "interval_index_valid_round_trip",
            Self::IntervalIndexMalformedRefusal => "interval_index_malformed_refusal",
            Self::PaymentAssetIdValidRoundTrip => "payment_asset_id_valid_round_trip",
            Self::PaymentAssetIdMalformedRefusal => "payment_asset_id_malformed_refusal",
            Self::ContentTermsProductValidRoundTrip => "content_terms_product_valid_round_trip",
            Self::ContentTermsProductMalformedRefusal => "content_terms_product_malformed_refusal",
        }
    }
}

/// Closed boundary-product sample carried inside a [`DeploymentIdentityRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentIdentityProductSample {
    /// Owned [`DeploymentId`] fixture.
    DeploymentId(DeploymentId),
    /// Owned [`CompatibilitySuiteId`] fixture.
    CompatibilitySuiteId(CompatibilitySuiteId),
    /// Owned [`ParameterSetDigest`] fixture.
    ParameterSetDigest(ParameterSetDigest),
    /// Owned [`PrincipalId`] fixture.
    PrincipalId(PrincipalId),
    /// Owned [`EntitlementId`] fixture.
    EntitlementId(EntitlementId),
    /// Owned [`IntervalIndex`] fixture.
    IntervalIndex(IntervalIndex),
    /// Owned [`PaymentAssetId`] fixture.
    PaymentAssetId(PaymentAssetId),
    /// Owned [`ContentTermsProduct`] fixture.
    ContentTermsProduct(ContentTermsProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`run_deployment_identity_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentIdentityRegressionCase {
    /// Target [`DeploymentIdentityConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: DeploymentIdentityConformanceCheck,
    /// Product wrapper instance replayed against `check`.
    pub sample: DeploymentIdentityProductSample,
}

/// Stateless collaborator dependencies slot for [`run_deployment_identity_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceDeps;

/// Seed and sample-count control parameters for [`run_deployment_identity_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`run_deployment_identity_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentIdentityConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<DeploymentIdentityRegressionCase>,
}

/// Success return value of [`run_deployment_identity_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`run_deployment_identity_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeploymentIdentityConformanceError {
    /// A valid-form sample failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`DeploymentIdentityConformanceCheck`].
        check: DeploymentIdentityConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: DeploymentIdentityRegressionCase,
        /// Underlying [`DeploymentIdentityError`] returned by `decode_receipt` or `try_new`.
        error: DeploymentIdentityError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`DeploymentIdentityConformanceCheck`].
        check: DeploymentIdentityConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: DeploymentIdentityRegressionCase,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedSampleAccepted {
        /// Violated [`DeploymentIdentityConformanceCheck`].
        check: DeploymentIdentityConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: DeploymentIdentityRegressionCase,
    },
}

impl Display for DeploymentIdentityConformanceError {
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

impl Error for DeploymentIdentityConformanceError {}

/// Two-arm return type for [`run_deployment_identity_form_conformance`].
pub type DeploymentIdentityConformanceReturn =
    Result<DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityConformanceError>;

fn verify_round_trip_bytes(
    regression: &DeploymentIdentityRegressionCase,
    first_bytes: &[u8],
    reencoded: InternalAdmissionReturn<Vec<u8>>,
) -> DeploymentIdentityConformanceReturn {
    let check = regression.check;
    let second_bytes =
        reencoded.map_err(
            |error| DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error,
            },
        )?;
    if first_bytes != second_bytes.as_slice() {
        return Err(
            DeploymentIdentityConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: regression.clone(),
                first_byte_length: first_bytes.len(),
                second_byte_length: second_bytes.len(),
            },
        );
    }
    Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_refusal_outcome<V>(
    regression: &DeploymentIdentityRegressionCase,
    decoded: InternalAdmissionReturn<V>,
) -> DeploymentIdentityConformanceReturn {
    match decoded {
        Err(_) => Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified: 1 }),
        Ok(_) => Err(
            DeploymentIdentityConformanceError::MalformedSampleAccepted {
                check: regression.check,
                minimized_regression: regression.clone(),
            },
        ),
    }
}

fn verify_regression_case(
    regression: &DeploymentIdentityRegressionCase,
) -> DeploymentIdentityConformanceReturn {
    match (regression.check, &regression.sample) {
        (
            DeploymentIdentityConformanceCheck::DeploymentIdValidRoundTrip,
            DeploymentIdentityProductSample::DeploymentId(p),
        ) => verify_round_trip_bytes(regression, &p.encoding, round_trip_deployment_id(p)),
        (
            DeploymentIdentityConformanceCheck::DeploymentIdMalformedRefusal,
            DeploymentIdentityProductSample::DeploymentId(p),
        ) => verify_refusal_outcome(regression, round_trip_deployment_id(p)),
        (
            DeploymentIdentityConformanceCheck::CompatibilitySuiteIdValidRoundTrip,
            DeploymentIdentityProductSample::CompatibilitySuiteId(p),
        ) => verify_round_trip_bytes(regression, &p.encoding, round_trip_suite_id(p)),
        (
            DeploymentIdentityConformanceCheck::CompatibilitySuiteIdMalformedRefusal,
            DeploymentIdentityProductSample::CompatibilitySuiteId(p),
        ) => verify_refusal_outcome(regression, round_trip_suite_id(p)),
        (
            DeploymentIdentityConformanceCheck::ParameterSetDigestValidRoundTrip,
            DeploymentIdentityProductSample::ParameterSetDigest(p),
        ) => verify_round_trip_bytes(regression, &p.encoding, round_trip_param_digest(p)),
        (
            DeploymentIdentityConformanceCheck::ParameterSetDigestMalformedRefusal,
            DeploymentIdentityProductSample::ParameterSetDigest(p),
        ) => verify_refusal_outcome(regression, round_trip_param_digest(p)),
        (
            DeploymentIdentityConformanceCheck::PrincipalIdValidRoundTrip,
            DeploymentIdentityProductSample::PrincipalId(p),
        ) => verify_round_trip_bytes(regression, &p.encoding, round_trip_principal_id(p)),
        (
            DeploymentIdentityConformanceCheck::PrincipalIdMalformedRefusal,
            DeploymentIdentityProductSample::PrincipalId(p),
        ) => verify_refusal_outcome(regression, round_trip_principal_id(p)),
        (
            DeploymentIdentityConformanceCheck::EntitlementIdValidRoundTrip,
            DeploymentIdentityProductSample::EntitlementId(p),
        ) => verify_round_trip_bytes(regression, &p.encoding, round_trip_entitlement_id(p)),
        (
            DeploymentIdentityConformanceCheck::EntitlementIdMalformedRefusal,
            DeploymentIdentityProductSample::EntitlementId(p),
        ) => verify_refusal_outcome(regression, round_trip_entitlement_id(p)),
        (
            DeploymentIdentityConformanceCheck::IntervalIndexValidRoundTrip,
            DeploymentIdentityProductSample::IntervalIndex(p),
        ) => verify_round_trip_bytes(regression, &p.encoding, round_trip_interval_index(p)),
        (
            DeploymentIdentityConformanceCheck::IntervalIndexMalformedRefusal,
            DeploymentIdentityProductSample::IntervalIndex(p),
        ) => verify_refusal_outcome(regression, round_trip_interval_index(p)),
        (
            DeploymentIdentityConformanceCheck::PaymentAssetIdValidRoundTrip,
            DeploymentIdentityProductSample::PaymentAssetId(p),
        ) => verify_round_trip_bytes(regression, &p.encoding, round_trip_payment_asset(p)),
        (
            DeploymentIdentityConformanceCheck::PaymentAssetIdMalformedRefusal,
            DeploymentIdentityProductSample::PaymentAssetId(p),
        ) => verify_refusal_outcome(regression, round_trip_payment_asset(p)),
        (
            DeploymentIdentityConformanceCheck::ContentTermsProductValidRoundTrip,
            DeploymentIdentityProductSample::ContentTermsProduct(p),
        ) => verify_round_trip_bytes(regression, &p.encoding, round_trip_content_terms(p)),
        (
            DeploymentIdentityConformanceCheck::ContentTermsProductMalformedRefusal,
            DeploymentIdentityProductSample::ContentTermsProduct(p),
        ) => verify_refusal_outcome(regression, round_trip_content_terms(p)),
        _ => Err(
            DeploymentIdentityConformanceError::MalformedSampleAccepted {
                check: regression.check,
                minimized_regression: regression.clone(),
            },
        ),
    }
}

fn run_seeded_strategy<T: Clone + std::fmt::Debug + 'static>(
    params: DeploymentIdentityConformanceParams,
    check: DeploymentIdentityConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> DeploymentIdentityProductSample,
) -> DeploymentIdentityConformanceReturn {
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
        let candidate = DeploymentIdentityRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(DeploymentIdentityConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = DeploymentIdentityRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk_regression)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = DeploymentIdentityRegressionCase {
                check,
                sample: DeploymentIdentityProductSample::DeploymentId(build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                )),
            };
            Err(
                DeploymentIdentityConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: fallback,
                },
            )
        }
    }
}

struct FormStrategyPair<T> {
    valid_check: DeploymentIdentityConformanceCheck,
    malformed_check: DeploymentIdentityConformanceCheck,
    valid_strategy: BoxedStrategy<T>,
    malformed_strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> DeploymentIdentityProductSample,
}

fn run_form_pair<T: Clone + std::fmt::Debug + 'static>(
    params: DeploymentIdentityConformanceParams,
    pair: FormStrategyPair<T>,
) -> DeploymentIdentityConformanceReturn {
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
    Ok(DeploymentIdentityConformanceSuccessReturn {
        cases_verified: valid_count + malformed_count,
    })
}

/// Reusable four-slot product-form conformance runner replaying persisted regressions and deterministic boundary fixtures ahead of seeded `proptest` valid round-trip and shrinking malformed-encoding refusal checks across all eight boundary products.
pub fn run_deployment_identity_form_conformance(
    _deps: &DeploymentIdentityConformanceDeps,
    params: DeploymentIdentityConformanceParams,
    payload: DeploymentIdentityConformancePayload,
) -> DeploymentIdentityConformanceReturn {
    let mut cases_verified: usize = 0;
    for regression in &payload.regression_cases {
        cases_verified += verify_regression_case(regression)?.cases_verified;
    }
    for boundary_case in &in_folder_boundary_cases() {
        cases_verified += verify_regression_case(boundary_case)?.cases_verified;
    }
    cases_verified += run_form_pair(
        params,
        FormStrategyPair {
            valid_check: DeploymentIdentityConformanceCheck::DeploymentIdValidRoundTrip,
            malformed_check: DeploymentIdentityConformanceCheck::DeploymentIdMalformedRefusal,
            valid_strategy: arb_deployment_id(),
            malformed_strategy: arb_malformed_deployment_id(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ),
            wrap_sample: DeploymentIdentityProductSample::DeploymentId,
        },
    )?
    .cases_verified;
    cases_verified += run_form_pair(
        params,
        FormStrategyPair {
            valid_check: DeploymentIdentityConformanceCheck::CompatibilitySuiteIdValidRoundTrip,
            malformed_check:
                DeploymentIdentityConformanceCheck::CompatibilitySuiteIdMalformedRefusal,
            valid_strategy: arb_compatibility_suite_id(),
            malformed_strategy: arb_malformed_compatibility_suite_id(
                CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            ),
            wrap_sample: DeploymentIdentityProductSample::CompatibilitySuiteId,
        },
    )?
    .cases_verified;
    cases_verified += run_form_pair(
        params,
        FormStrategyPair {
            valid_check: DeploymentIdentityConformanceCheck::ParameterSetDigestValidRoundTrip,
            malformed_check: DeploymentIdentityConformanceCheck::ParameterSetDigestMalformedRefusal,
            valid_strategy: arb_parameter_set_digest(),
            malformed_strategy: arb_malformed_parameter_set_digest(
                ParameterSetDigestFormDescriptor::CanonicalBytes64,
            ),
            wrap_sample: DeploymentIdentityProductSample::ParameterSetDigest,
        },
    )?
    .cases_verified;
    for form in PrincipalIdFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: DeploymentIdentityConformanceCheck::PrincipalIdValidRoundTrip,
                malformed_check: DeploymentIdentityConformanceCheck::PrincipalIdMalformedRefusal,
                valid_strategy: arb_principal_id_for_form(form),
                malformed_strategy: arb_malformed_principal_id(form),
                wrap_sample: DeploymentIdentityProductSample::PrincipalId,
            },
        )?
        .cases_verified;
    }
    for form in EntitlementIdFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: DeploymentIdentityConformanceCheck::EntitlementIdValidRoundTrip,
                malformed_check: DeploymentIdentityConformanceCheck::EntitlementIdMalformedRefusal,
                valid_strategy: arb_entitlement_id_for_form(form),
                malformed_strategy: arb_malformed_entitlement_id(form),
                wrap_sample: DeploymentIdentityProductSample::EntitlementId,
            },
        )?
        .cases_verified;
    }
    for form in IntervalIndexFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: DeploymentIdentityConformanceCheck::IntervalIndexValidRoundTrip,
                malformed_check: DeploymentIdentityConformanceCheck::IntervalIndexMalformedRefusal,
                valid_strategy: arb_interval_index_for_form(form),
                malformed_strategy: arb_malformed_interval_index(form),
                wrap_sample: DeploymentIdentityProductSample::IntervalIndex,
            },
        )?
        .cases_verified;
    }
    for form in PaymentAssetIdFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: DeploymentIdentityConformanceCheck::PaymentAssetIdValidRoundTrip,
                malformed_check: DeploymentIdentityConformanceCheck::PaymentAssetIdMalformedRefusal,
                valid_strategy: arb_payment_asset_id_for_form(form),
                malformed_strategy: arb_malformed_payment_asset_id(form),
                wrap_sample: DeploymentIdentityProductSample::PaymentAssetId,
            },
        )?
        .cases_verified;
    }
    for form in ContentTermsFormDescriptor::ALL {
        cases_verified += run_form_pair(
            params,
            FormStrategyPair {
                valid_check: DeploymentIdentityConformanceCheck::ContentTermsProductValidRoundTrip,
                malformed_check:
                    DeploymentIdentityConformanceCheck::ContentTermsProductMalformedRefusal,
                valid_strategy: arb_content_terms_product_for_form(form),
                malformed_strategy: arb_malformed_content_terms_product(form),
                wrap_sample: DeploymentIdentityProductSample::ContentTermsProduct,
            },
        )?
        .cases_verified;
    }
    Ok(DeploymentIdentityConformanceSuccessReturn { cases_verified })
}
