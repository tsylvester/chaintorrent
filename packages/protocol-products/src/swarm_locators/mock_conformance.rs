//! Four-slot product-form conformance types, `Overrides`, `build_*` builders, and function mock for
//! [`super::run_swarm_locators_form_conformance`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::SwarmLocatorsError;
use super::interface_products::{
    CandidatePeerForm, CandidatePeerProduct, SwarmLocatorForm, SwarmLocatorProduct,
};
use super::mock::{
    DEFAULT_SWARM_LOCATOR_FORM, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};
use super::mock_conformance_runner::default_persisted_regression_cases;

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x6E_u8; 32];

pub(super) type InternalConformanceStepReturn = Result<(), SwarmLocatorsConformanceError>;
pub(super) type InternalConformanceCountReturn = Result<usize, SwarmLocatorsConformanceError>;

/// Closed check identifier naming each product-form conformance obligation in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmLocatorsConformanceCheck {
    /// Valid product `decode_receipt` round-trip check.
    ValidRoundTrip,
    /// Canonical re-encoding byte-equality check after `decode_receipt`.
    DeterministicReencode,
    /// Empty `0`-byte canonical encoding value-refusal check (`EmptyCanonicalEncoding`).
    EmptyEncodingRefused,
    /// Unrecognized or zero `SwarmLocatorEncodingVersion` wire-byte value-refusal check (`UnsupportedEncodingVersion`).
    UnsupportedVersionRefused,
    /// Shrinking malformed wire or domain encoding refusal check.
    MalformedRejected,
}

impl SwarmLocatorsConformanceCheck {
    /// Complete ordered array of all five closed [`SwarmLocatorsConformanceCheck`] variants.
    pub const ALL: [Self; 5] = [
        Self::ValidRoundTrip,
        Self::DeterministicReencode,
        Self::EmptyEncodingRefused,
        Self::UnsupportedVersionRefused,
        Self::MalformedRejected,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidRoundTrip => "valid_round_trip",
            Self::DeterministicReencode => "deterministic_reencode",
            Self::EmptyEncodingRefused => "empty_encoding_refused",
            Self::UnsupportedVersionRefused => "unsupported_version_refused",
            Self::MalformedRejected => "malformed_rejected",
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

/// Persisted regression fixture replayed ahead of seeded `proptest` samples in [`super::run_swarm_locators_form_conformance`].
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

/// Collaborator dependencies slot for [`super::run_swarm_locators_form_conformance`].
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

/// Control parameters slot for [`super::run_swarm_locators_form_conformance`].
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

/// Runtime payload slot for [`super::run_swarm_locators_form_conformance`].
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

/// Success return value of [`super::run_swarm_locators_form_conformance`].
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

/// Secret-free typed conformance failure returned by [`super::run_swarm_locators_form_conformance`].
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
            .unwrap_or(SwarmLocatorsConformanceCheck::ValidRoundTrip),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("conformance_violation")),
        decode_error: overrides
            .decode_error
            .unwrap_or(Some(SwarmLocatorsError::LocatorViewDoesNotMatchForm)),
    }
}

/// Two-arm outcome returned by [`super::run_swarm_locators_form_conformance`].
pub type SwarmLocatorsConformanceReturn =
    Result<SwarmLocatorsConformanceSuccessReturn, SwarmLocatorsConformanceError>;

/// Four-slot standalone function type for [`super::run_swarm_locators_form_conformance`].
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
