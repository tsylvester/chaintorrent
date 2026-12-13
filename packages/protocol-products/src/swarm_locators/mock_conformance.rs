//! Four-slot product-form conformance runner [`run_swarm_locators_form_conformance`] with persisted regression replay
//! and `FileFailurePersistence::SourceParallel("proptest-regressions")`.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use crate::merkle_commitment::CommitmentSchemeId;

use super::interface::{SwarmCodecKind, SwarmLocatorsError};
use super::interface_products::{
    CandidatePeerForm, CandidatePeerProduct, CandidatePeerProductConstructorParams,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams,
};
use super::mock::{
    CandidatePeerProductConstructorParamsOverrides, DEFAULT_CANDIDATE_PEER_FORM,
    DEFAULT_SWARM_LOCATOR_FORM, SwarmFormSampleParams,
    SwarmLocatorProductConstructorParamsOverrides, build_candidate_peer_product,
    build_swarm_locator_product,
};
use super::mock_malformed::arb_malformed_swarm_locator_product_for_form;
use super::mock_malformed_peers::arb_malformed_candidate_peer_product_for_form;
use super::mock_proptest::{arb_swarm_locator_product_for_form, build_swarm_locator_form_samples};
use super::mock_proptest_peers::{
    arb_candidate_peer_product_for_form, build_candidate_peer_form_samples,
};

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x6E_u8; 32];

type InternalConformanceStepReturn = Result<(), SwarmLocatorsConformanceError>;
type InternalConformanceCountReturn = Result<usize, SwarmLocatorsConformanceError>;

/// Closed check identifier naming each product-form conformance obligation in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SwarmLocatorsConformanceCheck {
    /// Valid [`SwarmLocatorProduct`] `decode_receipt` round-trip and canonical re-encoding equality check.
    SwarmLocatorValidRoundTrip,
    /// Malformed [`SwarmLocatorProduct`] `decode_receipt` refusal check.
    SwarmLocatorMalformedRefusal,
    /// Valid [`CandidatePeerProduct`] `decode_receipt` round-trip and canonical re-encoding equality check.
    CandidatePeerValidRoundTrip,
    /// Malformed [`CandidatePeerProduct`] `decode_receipt` refusal check.
    CandidatePeerMalformedRefusal,
}

impl SwarmLocatorsConformanceCheck {
    /// Complete ordered array of all four closed [`SwarmLocatorsConformanceCheck`] variants.
    pub const ALL: [Self; 4] = [
        Self::SwarmLocatorValidRoundTrip,
        Self::SwarmLocatorMalformedRefusal,
        Self::CandidatePeerValidRoundTrip,
        Self::CandidatePeerMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SwarmLocatorValidRoundTrip => "swarm_locator_valid_round_trip",
            Self::SwarmLocatorMalformedRefusal => "swarm_locator_malformed_refusal",
            Self::CandidatePeerValidRoundTrip => "candidate_peer_valid_round_trip",
            Self::CandidatePeerMalformedRefusal => "candidate_peer_malformed_refusal",
        }
    }
}

/// Closed boundary-product subject carried inside a [`SwarmLocatorsRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwarmLocatorsConformanceCaseSubject {
    /// [`SwarmLocatorProduct`] replayed against `accepted_form`.
    SwarmLocator {
        /// Expected closed form descriptor passed to `decode_receipt`.
        accepted_form: SwarmLocatorForm,
        /// Candidate swarm-locator product wrapper.
        product: SwarmLocatorProduct,
    },
    /// [`CandidatePeerProduct`] replayed against `accepted_form`.
    CandidatePeer {
        /// Expected closed form descriptor passed to `decode_receipt`.
        accepted_form: CandidatePeerForm,
        /// Candidate peer product wrapper.
        product: CandidatePeerProduct,
    },
}

/// Persisted regression fixture replayed ahead of seeded `proptest` samples in [`run_swarm_locators_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwarmLocatorsRegressionCase {
    /// Diagnostic label identifying this regression fixture.
    pub case_label: String,
    /// `true` when `subject` must pass `decode_receipt` round-trip; `false` when `subject` must be refused.
    pub expect_valid: bool,
    /// Product wrapper subject under test.
    pub subject: SwarmLocatorsConformanceCaseSubject,
}

/// Optional field overrides for [`build_swarm_locators_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwarmLocatorsRegressionCaseOverrides {
    /// Optional replacement `case_label`.
    pub case_label: Option<String>,
    /// Optional replacement `expect_valid`.
    pub expect_valid: Option<bool>,
    /// Optional replacement `subject`.
    pub subject: Option<SwarmLocatorsConformanceCaseSubject>,
}

/// Builds a valid [`SwarmLocatorsRegressionCase`] with documented defaults.
pub fn build_swarm_locators_regression_case(
    overrides: SwarmLocatorsRegressionCaseOverrides,
) -> SwarmLocatorsRegressionCase {
    SwarmLocatorsRegressionCase {
        case_label: overrides
            .case_label
            .unwrap_or_else(|| String::from("default_swarm_locator_valid_regression")),
        expect_valid: overrides.expect_valid.unwrap_or(true),
        subject: overrides.subject.unwrap_or_else(|| {
            SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: DEFAULT_SWARM_LOCATOR_FORM,
                product: build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides::default(),
                ),
            }
        }),
    }
}

/// Collaborator dependencies slot for [`run_swarm_locators_form_conformance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SwarmLocatorsConformanceDeps;

/// Optional field overrides for [`build_swarm_locators_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SwarmLocatorsConformanceDepsOverrides;

/// Builds [`SwarmLocatorsConformanceDeps`].
pub fn build_swarm_locators_conformance_deps(
    _overrides: SwarmLocatorsConformanceDepsOverrides,
) -> SwarmLocatorsConformanceDeps {
    SwarmLocatorsConformanceDeps
}

/// Control parameters slot for [`run_swarm_locators_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SwarmLocatorsConformanceParams {
    /// Number of seeded `proptest` samples executed per closed form variant check.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_swarm_locators_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SwarmLocatorsConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`SwarmLocatorsConformanceParams`] with documented defaults (`2` seeded cases per form check).
pub fn build_swarm_locators_conformance_params(
    overrides: SwarmLocatorsConformanceParamsOverrides,
) -> SwarmLocatorsConformanceParams {
    SwarmLocatorsConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(2),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Runtime payload slot for [`run_swarm_locators_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwarmLocatorsConformancePayload {
    /// Persisted regression fixtures replayed ahead of new seeded `proptest` samples.
    pub regression_cases: Vec<SwarmLocatorsRegressionCase>,
}

/// Optional field overrides for [`build_swarm_locators_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwarmLocatorsConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<SwarmLocatorsRegressionCase>>,
}

/// Builds [`SwarmLocatorsConformancePayload`] populated with persisted valid and malformed regression fixtures.
pub fn build_swarm_locators_conformance_payload(
    overrides: SwarmLocatorsConformancePayloadOverrides,
) -> SwarmLocatorsConformancePayload {
    SwarmLocatorsConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_persisted_regression_cases),
    }
}

/// Success return value of [`run_swarm_locators_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SwarmLocatorsConformanceSuccessReturn {
    /// Total count of regression fixtures, boundary samples, and seeded `proptest` cases verified.
    pub cases_verified: usize,
}

/// Optional field overrides for [`build_swarm_locators_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SwarmLocatorsConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`SwarmLocatorsConformanceSuccessReturn`] with documented defaults.
pub fn build_swarm_locators_conformance_success_return(
    overrides: SwarmLocatorsConformanceSuccessReturnOverrides,
) -> SwarmLocatorsConformanceSuccessReturn {
    SwarmLocatorsConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Secret-free typed conformance failure returned by [`run_swarm_locators_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwarmLocatorsConformanceError {
    /// Closed conformance check that failed.
    pub check: SwarmLocatorsConformanceCheck,
    /// Secret-free diagnostic summary naming the case or form descriptor that violated conformance.
    pub detail: String,
    /// Underlying [`SwarmLocatorsError`] when an expected-valid sample failed `decode_receipt` or re-encoding.
    pub decode_error: Option<SwarmLocatorsError>,
}

impl Display for SwarmLocatorsConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.decode_error {
            Some(err) => write!(
                f,
                "swarm locators conformance check {} failed ({}): {err}",
                self.check.name(),
                self.detail
            ),
            None => write!(
                f,
                "swarm locators conformance check {} failed ({})",
                self.check.name(),
                self.detail
            ),
        }
    }
}

impl Error for SwarmLocatorsConformanceError {}

/// Optional field overrides for [`build_swarm_locators_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwarmLocatorsConformanceErrorOverrides {
    /// Optional replacement `check`.
    pub check: Option<SwarmLocatorsConformanceCheck>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
    /// Optional replacement `decode_error`.
    pub decode_error: Option<Option<SwarmLocatorsError>>,
}

/// Builds [`SwarmLocatorsConformanceError`] with documented defaults.
pub fn build_swarm_locators_conformance_error(
    overrides: SwarmLocatorsConformanceErrorOverrides,
) -> SwarmLocatorsConformanceError {
    SwarmLocatorsConformanceError {
        check: overrides
            .check
            .unwrap_or(SwarmLocatorsConformanceCheck::SwarmLocatorValidRoundTrip),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("conformance_violation")),
        decode_error: overrides
            .decode_error
            .unwrap_or(Some(SwarmLocatorsError::LocatorViewDoesNotMatchForm)),
    }
}

/// Two-arm outcome returned by [`run_swarm_locators_form_conformance`].
pub type SwarmLocatorsConformanceReturn =
    Result<SwarmLocatorsConformanceSuccessReturn, SwarmLocatorsConformanceError>;

/// Four-slot standalone function type for [`run_swarm_locators_form_conformance`].
pub type SwarmLocatorsConformanceFn = fn(
    &SwarmLocatorsConformanceDeps,
    SwarmLocatorsConformanceParams,
    SwarmLocatorsConformancePayload,
) -> SwarmLocatorsConformanceReturn;

/// Production-typed four-slot function mock for [`SwarmLocatorsConformanceFn`].
pub fn mock_run_swarm_locators_form_conformance(
    _deps: &SwarmLocatorsConformanceDeps,
    _params: SwarmLocatorsConformanceParams,
    _payload: SwarmLocatorsConformancePayload,
) -> SwarmLocatorsConformanceReturn {
    Ok(build_swarm_locators_conformance_success_return(
        SwarmLocatorsConformanceSuccessReturnOverrides::default(),
    ))
}

fn default_persisted_regression_cases() -> Vec<SwarmLocatorsRegressionCase> {
    let other_locator_form = SwarmLocatorForm::MerkleStreamDeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let other_peer_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    vec![
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_swarm_locator_valid"),
            expect_valid: true,
            subject: SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: DEFAULT_SWARM_LOCATOR_FORM,
                product: build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides {
                        form: Some(DEFAULT_SWARM_LOCATOR_FORM),
                        view: None,
                    },
                ),
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_swarm_locator_form_mismatch_refusal"),
            expect_valid: false,
            subject: SwarmLocatorsConformanceCaseSubject::SwarmLocator {
                accepted_form: other_locator_form,
                product: build_swarm_locator_product(
                    SwarmLocatorProductConstructorParamsOverrides {
                        form: Some(DEFAULT_SWARM_LOCATOR_FORM),
                        view: None,
                    },
                ),
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_candidate_peer_valid"),
            expect_valid: true,
            subject: SwarmLocatorsConformanceCaseSubject::CandidatePeer {
                accepted_form: DEFAULT_CANDIDATE_PEER_FORM,
                product: build_candidate_peer_product(
                    CandidatePeerProductConstructorParamsOverrides {
                        form: Some(DEFAULT_CANDIDATE_PEER_FORM),
                        view: None,
                    },
                ),
            },
        },
        SwarmLocatorsRegressionCase {
            case_label: String::from("persisted_candidate_peer_form_mismatch_refusal"),
            expect_valid: false,
            subject: SwarmLocatorsConformanceCaseSubject::CandidatePeer {
                accepted_form: other_peer_form,
                product: build_candidate_peer_product(
                    CandidatePeerProductConstructorParamsOverrides {
                        form: Some(DEFAULT_CANDIDATE_PEER_FORM),
                        view: None,
                    },
                ),
            },
        },
    ]
}

fn verify_locator_case(
    accepted_form: SwarmLocatorForm,
    product: &SwarmLocatorProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product.decode_receipt(DecodeSwarmLocatorParams { accepted_form });
    match (expect_valid, decoded) {
        (true, Ok(success)) => {
            let reencoded = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                form: accepted_form,
                view: success.view,
            })
            .map_err(|err| SwarmLocatorsConformanceError {
                check: SwarmLocatorsConformanceCheck::SwarmLocatorValidRoundTrip,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(SwarmLocatorsConformanceError {
                    check: SwarmLocatorsConformanceCheck::SwarmLocatorValidRoundTrip,
                    detail: format!("{label}: re-encoded SwarmLocatorProduct mismatch"),
                    decode_error: None,
                })
            }
        }
        (true, Err(err)) => Err(SwarmLocatorsConformanceError {
            check: SwarmLocatorsConformanceCheck::SwarmLocatorValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
        (false, Err(_)) => Ok(()),
        (false, Ok(_)) => Err(SwarmLocatorsConformanceError {
            check: SwarmLocatorsConformanceCheck::SwarmLocatorMalformedRefusal,
            detail: label.to_owned(),
            decode_error: None,
        }),
    }
}

fn verify_candidate_peer_case(
    accepted_form: CandidatePeerForm,
    product: &CandidatePeerProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product.decode_receipt(DecodeCandidatePeerParams { accepted_form });
    match (expect_valid, decoded) {
        (true, Ok(success)) => {
            let reencoded = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
                form: accepted_form,
                view: success.view,
            })
            .map_err(|err| SwarmLocatorsConformanceError {
                check: SwarmLocatorsConformanceCheck::CandidatePeerValidRoundTrip,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(SwarmLocatorsConformanceError {
                    check: SwarmLocatorsConformanceCheck::CandidatePeerValidRoundTrip,
                    detail: format!("{label}: re-encoded CandidatePeerProduct mismatch"),
                    decode_error: None,
                })
            }
        }
        (true, Err(err)) => Err(SwarmLocatorsConformanceError {
            check: SwarmLocatorsConformanceCheck::CandidatePeerValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
        (false, Err(_)) => Ok(()),
        (false, Ok(_)) => Err(SwarmLocatorsConformanceError {
            check: SwarmLocatorsConformanceCheck::CandidatePeerMalformedRefusal,
            detail: label.to_owned(),
            decode_error: None,
        }),
    }
}

fn verify_subject(
    subject: &SwarmLocatorsConformanceCaseSubject,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    match subject {
        SwarmLocatorsConformanceCaseSubject::SwarmLocator {
            accepted_form,
            product,
        } => verify_locator_case(*accepted_form, product, expect_valid, label),
        SwarmLocatorsConformanceCaseSubject::CandidatePeer {
            accepted_form,
            product,
        } => verify_candidate_peer_case(*accepted_form, product, expect_valid, label),
    }
}

fn run_seeded_strategy<T, F>(
    check: SwarmLocatorsConformanceCheck,
    params: SwarmLocatorsConformanceParams,
    strategy: BoxedStrategy<T>,
    check_fn: F,
) -> InternalConformanceCountReturn
where
    T: Clone + std::fmt::Debug + 'static,
    F: Fn(&T) -> InternalConformanceStepReturn,
{
    let cases = usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    match runner.run(&strategy, |sample| {
        check_fn(&sample).map_err(|err| TestCaseError::fail(err.to_string()))
    }) {
        Ok(()) => Ok(cases),
        Err(TestError::Fail(reason, shrunk)) => {
            check_fn(&shrunk)?;
            Err(SwarmLocatorsConformanceError {
                check,
                detail: reason.to_string(),
                decode_error: None,
            })
        }
        Err(TestError::Abort(reason)) => Err(SwarmLocatorsConformanceError {
            check,
            detail: reason.to_string(),
            decode_error: None,
        }),
    }
}

/// Replays persisted regression fixtures and executes valid round-trip and shrinking malformed-encoding refusal checks
/// across all `24` [`SwarmLocatorForm::ALL`] variants and all `12` [`CandidatePeerForm::ALL`] variants.
pub fn run_swarm_locators_form_conformance(
    _deps: &SwarmLocatorsConformanceDeps,
    params: SwarmLocatorsConformanceParams,
    payload: SwarmLocatorsConformancePayload,
) -> SwarmLocatorsConformanceReturn {
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        verify_subject(
            &regression.subject,
            regression.expect_valid,
            &regression.case_label,
        )?;
        cases_verified += 1;
    }

    let sample_params = SwarmFormSampleParams {
        seeded_cases: 1,
        seed: params.seed,
    };

    for form in SwarmLocatorForm::ALL {
        for sample in build_swarm_locator_form_samples(form, sample_params) {
            verify_locator_case(form, &sample, true, "swarm_locator_boundary_sample")?;
            cases_verified += 1;
        }
        cases_verified += run_seeded_strategy(
            SwarmLocatorsConformanceCheck::SwarmLocatorValidRoundTrip,
            params,
            arb_swarm_locator_product_for_form(form),
            |sample| verify_locator_case(form, sample, true, "swarm_locator_valid_proptest"),
        )?;
        cases_verified += run_seeded_strategy(
            SwarmLocatorsConformanceCheck::SwarmLocatorMalformedRefusal,
            params,
            arb_malformed_swarm_locator_product_for_form(form),
            |sample| verify_locator_case(form, sample, false, "swarm_locator_malformed_proptest"),
        )?;
    }

    for form in CandidatePeerForm::ALL {
        for sample in build_candidate_peer_form_samples(form, sample_params) {
            verify_candidate_peer_case(form, &sample, true, "candidate_peer_boundary_sample")?;
            cases_verified += 1;
        }
        cases_verified += run_seeded_strategy(
            SwarmLocatorsConformanceCheck::CandidatePeerValidRoundTrip,
            params,
            arb_candidate_peer_product_for_form(form),
            |sample| {
                verify_candidate_peer_case(form, sample, true, "candidate_peer_valid_proptest")
            },
        )?;
        cases_verified += run_seeded_strategy(
            SwarmLocatorsConformanceCheck::CandidatePeerMalformedRefusal,
            params,
            arb_malformed_candidate_peer_product_for_form(form),
            |sample| {
                verify_candidate_peer_case(form, sample, false, "candidate_peer_malformed_proptest")
            },
        )?;
    }

    Ok(SwarmLocatorsConformanceSuccessReturn { cases_verified })
}
