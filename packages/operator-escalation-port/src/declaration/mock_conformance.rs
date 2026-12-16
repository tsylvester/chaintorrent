//! Persisted-regression conformance runner [`run_operator_escalation_declaration_conformance_suite`] and supporting four-slot types for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES;
use super::interface_error::{InternalBytesReturn, OperatorEscalationDeclarationError};
use super::interface_forms_and_products::{
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
    OperatorEscalationAlertProductConstructorParams, OperatorEscalationAlertProductReceiptParams,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParams,
    OperatorEscalationReceiptProductReceiptParams,
};
use super::mock_malformed::{
    arb_malformed_operator_escalation_alert_product_for_form,
    arb_malformed_operator_escalation_receipt_product_for_form,
};
use super::mock_proptest::{
    arb_operator_escalation_alert_product_for_form,
    arb_operator_escalation_receipt_product_for_form,
};
use super::mock_views_and_products::{
    OperatorEscalationAlertProductConstructorParamsOverrides,
    OperatorEscalationReceiptProductConstructorParamsOverrides,
    build_operator_escalation_alert_product, build_operator_escalation_receipt_product,
    build_raw_operator_escalation_alert_product, build_raw_operator_escalation_receipt_product,
};

/// Closed identifier naming each conformance check executed by [`run_operator_escalation_declaration_conformance_suite`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationConformanceCheck {
    /// Valid product `decode_receipt` round-trip check (`"valid_round_trip"`, wire code `1_u8`).
    ValidRoundTrip,
    /// Deterministic canonical re-encoding byte-equality check (`"deterministic_reencode"`, wire code `2_u8`).
    DeterministicReencode,
    /// Malformed product `decode_receipt` value-refusal check (`"malformed_rejected"`, wire code `3_u8`).
    MalformedRejected,
}

impl OperatorEscalationConformanceCheck {
    /// All closed [`OperatorEscalationConformanceCheck`] variants in canonical ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::ValidRoundTrip,
        Self::DeterministicReencode,
        Self::MalformedRejected,
    ];

    /// Returns the total lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidRoundTrip => "valid_round_trip",
            Self::DeterministicReencode => "deterministic_reencode",
            Self::MalformedRejected => "malformed_rejected",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`) for this conformance check.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValidRoundTrip => 1_u8,
            Self::DeterministicReencode => 2_u8,
            Self::MalformedRejected => 3_u8,
        }
    }
}

/// Closed boundary-product sample carried inside an [`OperatorEscalationRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OperatorEscalationProductSample {
    /// Incident-alert product fixture.
    Alert(OperatorEscalationAlertProduct),
    /// Acknowledgement-receipt product fixture.
    Receipt(OperatorEscalationReceiptProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationRegressionCase {
    /// Target [`OperatorEscalationConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: OperatorEscalationConformanceCheck,
    /// Boundary-product sample replayed against `check`.
    pub sample: OperatorEscalationProductSample,
}

/// Optional field overrides for [`build_operator_escalation_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationRegressionCaseOverrides {
    /// Optional replacement [`OperatorEscalationConformanceCheck`].
    pub check: Option<OperatorEscalationConformanceCheck>,
    /// Optional replacement [`OperatorEscalationProductSample`].
    pub sample: Option<OperatorEscalationProductSample>,
}

/// Builds a valid [`OperatorEscalationRegressionCase`].
#[must_use]
pub fn build_operator_escalation_regression_case(
    overrides: OperatorEscalationRegressionCaseOverrides,
) -> OperatorEscalationRegressionCase {
    OperatorEscalationRegressionCase {
        check: overrides
            .check
            .unwrap_or(OperatorEscalationConformanceCheck::ValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            OperatorEscalationProductSample::Alert(build_operator_escalation_alert_product(
                OperatorEscalationAlertProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Stateless collaborator dependencies slot for [`run_operator_escalation_declaration_conformance_suite`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationConformanceDeps;

/// Unit overrides struct for [`build_operator_escalation_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationConformanceDepsOverrides;

/// Builds [`OperatorEscalationConformanceDeps`].
#[must_use]
pub fn build_operator_escalation_conformance_deps(
    _overrides: OperatorEscalationConformanceDepsOverrides,
) -> OperatorEscalationConformanceDeps {
    OperatorEscalationConformanceDeps
}

/// Seed and sample-count control parameters for [`run_operator_escalation_declaration_conformance_suite`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_operator_escalation_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationConformanceParamsOverrides {
    /// Optional replacement `proptest_cases` (`16` by default).
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`OperatorEscalationConformanceParams`].
#[must_use]
pub fn build_operator_escalation_conformance_params(
    overrides: OperatorEscalationConformanceParamsOverrides,
) -> OperatorEscalationConformanceParams {
    OperatorEscalationConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(16),
        seed: overrides.seed.unwrap_or([0x5E_u8; 32]),
    }
}

/// Persisted regression-replay payload for [`run_operator_escalation_declaration_conformance_suite`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationConformancePayload {
    /// Caller-supplied persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<OperatorEscalationRegressionCase>,
}

/// Optional field overrides for [`build_operator_escalation_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationConformancePayloadOverrides {
    /// Optional replacement `regression_cases` vector.
    pub regression_cases: Option<Vec<OperatorEscalationRegressionCase>>,
}

/// Builds an [`OperatorEscalationConformancePayload`].
#[must_use]
pub fn build_operator_escalation_conformance_payload(
    overrides: OperatorEscalationConformancePayloadOverrides,
) -> OperatorEscalationConformancePayload {
    OperatorEscalationConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Success return value of [`run_operator_escalation_declaration_conformance_suite`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationConformanceSuccessReturn {
    /// Total number of persisted regressions, committed boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Optional field overrides for [`build_operator_escalation_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OperatorEscalationConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` count (`1` by default).
    pub cases_verified: Option<usize>,
}

/// Builds an [`OperatorEscalationConformanceSuccessReturn`].
#[must_use]
pub fn build_operator_escalation_conformance_success_return(
    overrides: OperatorEscalationConformanceSuccessReturnOverrides,
) -> OperatorEscalationConformanceSuccessReturn {
    OperatorEscalationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Typed conformance violation returned by [`run_operator_escalation_declaration_conformance_suite`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorEscalationConformanceError {
    /// A valid-form sample failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`OperatorEscalationConformanceCheck`].
        check: OperatorEscalationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: OperatorEscalationRegressionCase,
        /// Underlying [`OperatorEscalationDeclarationError`] returned by `decode_receipt` or `try_new`.
        error: OperatorEscalationDeclarationError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`OperatorEscalationConformanceCheck`].
        check: OperatorEscalationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: OperatorEscalationRegressionCase,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt`.
    MalformedSampleAccepted {
        /// Violated [`OperatorEscalationConformanceCheck`].
        check: OperatorEscalationConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: OperatorEscalationRegressionCase,
    },
}

impl Display for OperatorEscalationConformanceError {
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
                    "conformance check {} accepted malformed sample",
                    check.name()
                )
            }
        }
    }
}

impl Error for OperatorEscalationConformanceError {}

/// Two-arm return type for [`run_operator_escalation_declaration_conformance_suite`].
pub type OperatorEscalationConformanceReturn =
    Result<OperatorEscalationConformanceSuccessReturn, OperatorEscalationConformanceError>;

fn round_trip_alert_bytes(product: &OperatorEscalationAlertProduct) -> InternalBytesReturn {
    let view = product.decode_receipt(OperatorEscalationAlertProductReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    let reencoded =
        OperatorEscalationAlertProduct::try_new(OperatorEscalationAlertProductConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?;
    Ok(reencoded.encoding)
}

fn round_trip_receipt_bytes(product: &OperatorEscalationReceiptProduct) -> InternalBytesReturn {
    let view = product.decode_receipt(OperatorEscalationReceiptProductReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    let reencoded = OperatorEscalationReceiptProduct::try_new(
        OperatorEscalationReceiptProductConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        },
    )?;
    Ok(reencoded.encoding)
}

fn verify_regression_case(
    regression: &OperatorEscalationRegressionCase,
) -> OperatorEscalationConformanceReturn {
    let (first_bytes, outcome): (&[u8], InternalBytesReturn) = match &regression.sample {
        OperatorEscalationProductSample::Alert(p) => (&p.encoding, round_trip_alert_bytes(p)),
        OperatorEscalationProductSample::Receipt(p) => (&p.encoding, round_trip_receipt_bytes(p)),
    };
    match regression.check {
        OperatorEscalationConformanceCheck::ValidRoundTrip
        | OperatorEscalationConformanceCheck::DeterministicReencode => {
            let second_bytes = outcome.map_err(|error| {
                OperatorEscalationConformanceError::ValidSampleDecodeFailed {
                    check: regression.check,
                    minimized_regression: regression.clone(),
                    error,
                }
            })?;
            if first_bytes != second_bytes.as_slice() {
                return Err(
                    OperatorEscalationConformanceError::NonDeterministicReencode {
                        check: OperatorEscalationConformanceCheck::DeterministicReencode,
                        minimized_regression: regression.clone(),
                        first_byte_length: first_bytes.len(),
                        second_byte_length: second_bytes.len(),
                    },
                );
            }
            Ok(OperatorEscalationConformanceSuccessReturn { cases_verified: 1 })
        }
        OperatorEscalationConformanceCheck::MalformedRejected => match outcome {
            Err(_) => Ok(OperatorEscalationConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                OperatorEscalationConformanceError::MalformedSampleAccepted {
                    check: regression.check,
                    minimized_regression: regression.clone(),
                },
            ),
        },
    }
}

fn committed_declaration_regression_fixtures() -> Vec<OperatorEscalationRegressionCase> {
    let mut fixtures = Vec::new();
    for form in OperatorEscalationAlertFormDescriptor::ALL {
        let valid = build_operator_escalation_alert_product(
            OperatorEscalationAlertProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        fixtures.push(OperatorEscalationRegressionCase {
            check: OperatorEscalationConformanceCheck::ValidRoundTrip,
            sample: OperatorEscalationProductSample::Alert(valid.clone()),
        });
        fixtures.push(OperatorEscalationRegressionCase {
            check: OperatorEscalationConformanceCheck::DeterministicReencode,
            sample: OperatorEscalationProductSample::Alert(valid),
        });
        fixtures.push(OperatorEscalationRegressionCase {
            check: OperatorEscalationConformanceCheck::MalformedRejected,
            sample: OperatorEscalationProductSample::Alert(
                build_raw_operator_escalation_alert_product(form, Vec::new()),
            ),
        });
        fixtures.push(OperatorEscalationRegressionCase {
            check: OperatorEscalationConformanceCheck::MalformedRejected,
            sample: OperatorEscalationProductSample::Alert(
                build_raw_operator_escalation_alert_product(form, vec![0_u8, form.wire_code()]),
            ),
        });
    }
    for form in OperatorEscalationReceiptFormDescriptor::ALL {
        let valid = build_operator_escalation_receipt_product(
            OperatorEscalationReceiptProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        fixtures.push(OperatorEscalationRegressionCase {
            check: OperatorEscalationConformanceCheck::ValidRoundTrip,
            sample: OperatorEscalationProductSample::Receipt(valid.clone()),
        });
        fixtures.push(OperatorEscalationRegressionCase {
            check: OperatorEscalationConformanceCheck::DeterministicReencode,
            sample: OperatorEscalationProductSample::Receipt(valid),
        });
        fixtures.push(OperatorEscalationRegressionCase {
            check: OperatorEscalationConformanceCheck::MalformedRejected,
            sample: OperatorEscalationProductSample::Receipt(
                build_raw_operator_escalation_receipt_product(form, Vec::new()),
            ),
        });
        fixtures.push(OperatorEscalationRegressionCase {
            check: OperatorEscalationConformanceCheck::MalformedRejected,
            sample: OperatorEscalationProductSample::Receipt(
                build_raw_operator_escalation_receipt_product(
                    form,
                    vec![1_u8; MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES + 1],
                ),
            ),
        });
    }
    fixtures
}

fn run_seeded_strategy<T: std::fmt::Debug + 'static>(
    params: OperatorEscalationConformanceParams,
    check: OperatorEscalationConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> OperatorEscalationProductSample,
) -> OperatorEscalationConformanceReturn {
    let cases_count =
        usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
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
    let run_result = runner.run(&strategy, |item| {
        let candidate = OperatorEscalationRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(OperatorEscalationConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk = OperatorEscalationRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = OperatorEscalationRegressionCase {
                check,
                sample: OperatorEscalationProductSample::Alert(
                    build_operator_escalation_alert_product(
                        OperatorEscalationAlertProductConstructorParamsOverrides::default(),
                    ),
                ),
            };
            Err(
                OperatorEscalationConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: fallback,
                },
            )
        }
    }
}

/// Replays caller-supplied and committed regression fixtures ahead of seeded `proptest` valid-form round-trip, deterministic re-encoding, and shrinking malformed-encoding refusal checks across all six alert forms and all six receipt forms.
pub fn run_operator_escalation_declaration_conformance_suite(
    _deps: &OperatorEscalationConformanceDeps,
    params: OperatorEscalationConformanceParams,
    payload: OperatorEscalationConformancePayload,
) -> OperatorEscalationConformanceReturn {
    let mut cases_verified: usize = 0;
    for regression in &payload.regression_cases {
        cases_verified += verify_regression_case(regression)?.cases_verified;
    }
    for committed in &committed_declaration_regression_fixtures() {
        cases_verified += verify_regression_case(committed)?.cases_verified;
    }
    for form in OperatorEscalationAlertFormDescriptor::ALL {
        cases_verified += run_seeded_strategy(
            params,
            OperatorEscalationConformanceCheck::ValidRoundTrip,
            arb_operator_escalation_alert_product_for_form(form),
            OperatorEscalationProductSample::Alert,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            OperatorEscalationConformanceCheck::MalformedRejected,
            arb_malformed_operator_escalation_alert_product_for_form(form),
            OperatorEscalationProductSample::Alert,
        )?
        .cases_verified;
    }
    for form in OperatorEscalationReceiptFormDescriptor::ALL {
        cases_verified += run_seeded_strategy(
            params,
            OperatorEscalationConformanceCheck::ValidRoundTrip,
            arb_operator_escalation_receipt_product_for_form(form),
            OperatorEscalationProductSample::Receipt,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            OperatorEscalationConformanceCheck::MalformedRejected,
            arb_malformed_operator_escalation_receipt_product_for_form(form),
            OperatorEscalationProductSample::Receipt,
        )?
        .cases_verified;
    }
    Ok(OperatorEscalationConformanceSuccessReturn { cases_verified })
}
