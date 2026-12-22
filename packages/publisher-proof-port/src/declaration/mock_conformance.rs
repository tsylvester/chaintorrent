//! Reusable four-slot product-form conformance runner [`run_publisher_proof_declaration_form_conformance`] replaying persisted regressions ahead of seeded `proptest` generation in [`super`].

#![allow(clippy::expect_used)]

use std::cell::Cell;
use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface_error::{
    PublisherProofConformanceCheck, PublisherProofConformanceDeps, PublisherProofConformanceError,
    PublisherProofConformanceParams, PublisherProofConformancePayload,
    PublisherProofConformanceRegressionCase, PublisherProofConformanceReturn,
    PublisherProofConformanceSample, PublisherProofConformanceSuccessReturn,
};
use super::interface_products::{
    PublisherProofEvidenceConstructorParams, PublisherProofEvidenceProduct,
    PublisherProofEvidenceReceiptParams, PublisherProofVerdictConstructorParams,
    PublisherProofVerdictProduct, PublisherProofVerdictReceiptParams,
};
use super::mock::{ALL_EVIDENCE_FORM_DESCRIPTORS, ALL_VERDICT_FORM_DESCRIPTORS};
use super::mock_products::build_publisher_proof_evidence_product_from_secret;
use super::mock_proptest::{
    arb_publisher_proof_evidence_product_for_form, arb_publisher_proof_verdict_product_for_form,
};
use super::mock_proptest_malformed::{
    arb_malformed_publisher_proof_evidence_product, arb_malformed_publisher_proof_verdict_product,
};
use super::mock_verdict::build_publisher_proof_verdict_product_from_bytes;

impl PublisherProofConformanceCheck {
    /// Complete ordered array of all four closed conformance checks.
    pub const ALL: [Self; 4] = [
        Self::EvidenceValidRoundTrip,
        Self::EvidenceMalformedRefusal,
        Self::VerdictValidRoundTrip,
        Self::VerdictMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvidenceValidRoundTrip => "evidence_valid_round_trip",
            Self::EvidenceMalformedRefusal => "evidence_malformed_refusal",
            Self::VerdictValidRoundTrip => "verdict_valid_round_trip",
            Self::VerdictMalformedRefusal => "verdict_malformed_refusal",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvidenceValidRoundTrip => 1_u8,
            Self::EvidenceMalformedRefusal => 2_u8,
            Self::VerdictValidRoundTrip => 3_u8,
            Self::VerdictMalformedRefusal => 4_u8,
        }
    }
}

impl Display for PublisherProofConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error } => {
                write!(
                    f,
                    "conformance check {} failed decode: {error}",
                    check.name()
                )
            }
            Self::NonDeterministicReencode { check } => {
                write!(
                    f,
                    "conformance check {} failed deterministic re-encoding",
                    check.name()
                )
            }
            Self::MalformedSampleAccepted { check } => {
                write!(
                    f,
                    "conformance check {} accepted malformed sample",
                    check.name()
                )
            }
        }
    }
}

impl Error for PublisherProofConformanceError {}

fn check_valid_evidence_product(
    product: &PublisherProofEvidenceProduct,
) -> Result<(), PublisherProofConformanceError> {
    let check = PublisherProofConformanceCheck::EvidenceValidRoundTrip;
    let form = product.form_descriptor();
    let decoded = product
        .decode_receipt(PublisherProofEvidenceReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| PublisherProofConformanceError::ValidSampleDecodeFailed { check, error },
        )?;
    let reencoded =
        PublisherProofEvidenceProduct::try_new(PublisherProofEvidenceConstructorParams {
            form_descriptor: form,
            view: decoded,
        })
        .map_err(|_| PublisherProofConformanceError::NonDeterministicReencode { check })?;
    if &reencoded != product {
        return Err(PublisherProofConformanceError::NonDeterministicReencode { check });
    }
    Ok(())
}

fn check_malformed_evidence_product(
    product: &PublisherProofEvidenceProduct,
) -> Result<(), PublisherProofConformanceError> {
    let check = PublisherProofConformanceCheck::EvidenceMalformedRefusal;
    if product
        .decode_receipt(PublisherProofEvidenceReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .is_ok()
    {
        return Err(PublisherProofConformanceError::MalformedSampleAccepted { check });
    }
    Ok(())
}

fn check_valid_verdict_product(
    product: &PublisherProofVerdictProduct,
) -> Result<(), PublisherProofConformanceError> {
    let check = PublisherProofConformanceCheck::VerdictValidRoundTrip;
    let form = product.form_descriptor();
    let decoded = product
        .decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| PublisherProofConformanceError::ValidSampleDecodeFailed { check, error },
        )?;
    let reencoded = PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
        form_descriptor: form,
        view: decoded,
    })
    .map_err(|_| PublisherProofConformanceError::NonDeterministicReencode { check })?;
    if &reencoded != product {
        return Err(PublisherProofConformanceError::NonDeterministicReencode { check });
    }
    Ok(())
}

fn check_malformed_verdict_product(
    product: &PublisherProofVerdictProduct,
) -> Result<(), PublisherProofConformanceError> {
    let check = PublisherProofConformanceCheck::VerdictMalformedRefusal;
    if product
        .decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: product.form_descriptor(),
        })
        .is_ok()
    {
        return Err(PublisherProofConformanceError::MalformedSampleAccepted { check });
    }
    Ok(())
}

fn replay_regression_case(
    case: &PublisherProofConformanceRegressionCase,
) -> Result<(), PublisherProofConformanceError> {
    match (case.check, &case.sample) {
        (
            PublisherProofConformanceCheck::EvidenceValidRoundTrip,
            PublisherProofConformanceSample::ValidEvidence(view),
        ) => {
            let form = view.form_descriptor();
            let product =
                PublisherProofEvidenceProduct::try_new(PublisherProofEvidenceConstructorParams {
                    form_descriptor: form,
                    view: (**view).clone(),
                })
                .map_err(|error| {
                    PublisherProofConformanceError::ValidSampleDecodeFailed {
                        check: case.check,
                        error,
                    }
                })?;
            check_valid_evidence_product(&product)
        }
        (
            PublisherProofConformanceCheck::EvidenceMalformedRefusal,
            PublisherProofConformanceSample::MalformedEvidence(sample),
        ) => {
            let non_empty = if sample.raw_encoding.is_empty() {
                vec![0_u8]
            } else {
                sample.raw_encoding.clone()
            };
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: non_empty.len(),
                },
                secret_bytes: non_empty,
            })
            .expect("non-empty malformed evidence sample wraps into VerificationSecret");
            let product =
                build_publisher_proof_evidence_product_from_secret(sample.form_descriptor, secret);
            check_malformed_evidence_product(&product)
        }
        (
            PublisherProofConformanceCheck::VerdictValidRoundTrip,
            PublisherProofConformanceSample::ValidVerdict(view),
        ) => {
            let form = view.form_descriptor();
            let product =
                PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                    form_descriptor: form,
                    view: (**view).clone(),
                })
                .map_err(|error| {
                    PublisherProofConformanceError::ValidSampleDecodeFailed {
                        check: case.check,
                        error,
                    }
                })?;
            check_valid_verdict_product(&product)
        }
        (
            PublisherProofConformanceCheck::VerdictMalformedRefusal,
            PublisherProofConformanceSample::MalformedVerdict(sample),
        ) => {
            let product = build_publisher_proof_verdict_product_from_bytes(
                sample.form_descriptor,
                sample.raw_encoding.clone(),
            );
            check_malformed_verdict_product(&product)
        }
        (
            PublisherProofConformanceCheck::EvidenceValidRoundTrip,
            PublisherProofConformanceSample::MalformedEvidence(_)
            | PublisherProofConformanceSample::ValidVerdict(_)
            | PublisherProofConformanceSample::MalformedVerdict(_),
        )
        | (
            PublisherProofConformanceCheck::VerdictValidRoundTrip,
            PublisherProofConformanceSample::ValidEvidence(_)
            | PublisherProofConformanceSample::MalformedEvidence(_)
            | PublisherProofConformanceSample::MalformedVerdict(_),
        ) => Err(PublisherProofConformanceError::NonDeterministicReencode { check: case.check }),
        (
            PublisherProofConformanceCheck::EvidenceMalformedRefusal,
            PublisherProofConformanceSample::ValidEvidence(_)
            | PublisherProofConformanceSample::ValidVerdict(_)
            | PublisherProofConformanceSample::MalformedVerdict(_),
        )
        | (
            PublisherProofConformanceCheck::VerdictMalformedRefusal,
            PublisherProofConformanceSample::ValidEvidence(_)
            | PublisherProofConformanceSample::MalformedEvidence(_)
            | PublisherProofConformanceSample::ValidVerdict(_),
        ) => Err(PublisherProofConformanceError::MalformedSampleAccepted { check: case.check }),
    }
}

/// Reusable four-slot form conformance runner replaying persisted regressions ahead of seeded valid and malformed `proptest` samples across all closed evidence and verdict forms.
pub fn run_publisher_proof_declaration_form_conformance(
    _deps: &PublisherProofConformanceDeps,
    params: PublisherProofConformanceParams,
    payload: PublisherProofConformancePayload,
) -> PublisherProofConformanceReturn {
    let cases_verified = Cell::new(0_usize);
    for regression in &payload.regression_cases {
        replay_regression_case(regression)?;
        cases_verified.set(cases_verified.get().saturating_add(1));
    }

    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };

    for form in ALL_EVIDENCE_FORM_DESCRIPTORS {
        let mut valid_runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
        );
        match valid_runner.run(
            &arb_publisher_proof_evidence_product_for_form(form),
            |prod| {
                check_valid_evidence_product(&prod)
                    .map_err(|err| TestCaseError::fail(err.to_string()))?;
                cases_verified.set(cases_verified.get().saturating_add(1));
                Ok(())
            },
        ) {
            Ok(()) => {}
            Err(TestError::Fail(_, shrunk)) => {
                check_valid_evidence_product(&shrunk)?;
                return Err(PublisherProofConformanceError::NonDeterministicReencode {
                    check: PublisherProofConformanceCheck::EvidenceValidRoundTrip,
                });
            }
            Err(TestError::Abort(_)) => {
                return Err(PublisherProofConformanceError::NonDeterministicReencode {
                    check: PublisherProofConformanceCheck::EvidenceValidRoundTrip,
                });
            }
        }

        let mut malformed_runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
        );
        match malformed_runner.run(
            &arb_malformed_publisher_proof_evidence_product(form),
            |prod| {
                check_malformed_evidence_product(&prod)
                    .map_err(|err| TestCaseError::fail(err.to_string()))?;
                cases_verified.set(cases_verified.get().saturating_add(1));
                Ok(())
            },
        ) {
            Ok(()) => {}
            Err(TestError::Fail(_, shrunk)) => {
                check_malformed_evidence_product(&shrunk)?;
                return Err(PublisherProofConformanceError::MalformedSampleAccepted {
                    check: PublisherProofConformanceCheck::EvidenceMalformedRefusal,
                });
            }
            Err(TestError::Abort(_)) => {
                return Err(PublisherProofConformanceError::MalformedSampleAccepted {
                    check: PublisherProofConformanceCheck::EvidenceMalformedRefusal,
                });
            }
        }
    }

    for form in ALL_VERDICT_FORM_DESCRIPTORS {
        let mut valid_runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
        );
        match valid_runner.run(
            &arb_publisher_proof_verdict_product_for_form(form),
            |prod| {
                check_valid_verdict_product(&prod)
                    .map_err(|err| TestCaseError::fail(err.to_string()))?;
                cases_verified.set(cases_verified.get().saturating_add(1));
                Ok(())
            },
        ) {
            Ok(()) => {}
            Err(TestError::Fail(_, shrunk)) => {
                check_valid_verdict_product(&shrunk)?;
                return Err(PublisherProofConformanceError::NonDeterministicReencode {
                    check: PublisherProofConformanceCheck::VerdictValidRoundTrip,
                });
            }
            Err(TestError::Abort(_)) => {
                return Err(PublisherProofConformanceError::NonDeterministicReencode {
                    check: PublisherProofConformanceCheck::VerdictValidRoundTrip,
                });
            }
        }

        let mut malformed_runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
        );
        match malformed_runner.run(
            &arb_malformed_publisher_proof_verdict_product(form),
            |prod| {
                check_malformed_verdict_product(&prod)
                    .map_err(|err| TestCaseError::fail(err.to_string()))?;
                cases_verified.set(cases_verified.get().saturating_add(1));
                Ok(())
            },
        ) {
            Ok(()) => {}
            Err(TestError::Fail(_, shrunk)) => {
                check_malformed_verdict_product(&shrunk)?;
                return Err(PublisherProofConformanceError::MalformedSampleAccepted {
                    check: PublisherProofConformanceCheck::VerdictMalformedRefusal,
                });
            }
            Err(TestError::Abort(_)) => {
                return Err(PublisherProofConformanceError::MalformedSampleAccepted {
                    check: PublisherProofConformanceCheck::VerdictMalformedRefusal,
                });
            }
        }
    }

    Ok(PublisherProofConformanceSuccessReturn {
        cases_verified: cases_verified.get(),
    })
}
