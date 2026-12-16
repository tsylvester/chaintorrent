//! Reusable four-slot product-form conformance runner [`run_chain_forms_declaration_conformance`] replaying persisted regression fixtures before seeded `proptest` samples across all `10` [`ChainStatementTranscriptFormDescriptor`] and `2` [`ChainIntentTranscriptFormDescriptor`] variants.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    ChainFormsEncodingVersion, ChainIntentTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor,
};
use super::interface_error::{
    ChainFormsDeclarationConformanceCheck, ChainFormsDeclarationConformanceDeps,
    ChainFormsDeclarationConformanceError, ChainFormsDeclarationConformanceParams,
    ChainFormsDeclarationConformancePayload, ChainFormsDeclarationConformanceReturn,
    ChainFormsDeclarationConformanceSuccessReturn, ChainFormsDeclarationError,
    ChainFormsDeclarationProductSample, ChainFormsDeclarationRegressionCase,
};
use super::interface_products::{
    ChainIntentTranscriptConstructorParams, ChainIntentTranscriptProduct,
    ChainIntentTranscriptReceiptParams, ChainStatementTranscriptConstructorParams,
    ChainStatementTranscriptProduct, ChainStatementTranscriptReceiptParams,
};
use super::mock::{
    ChainStatementTranscriptConstructorParamsOverrides, build_chain_statement_transcript_product,
};
use super::mock_intent::{
    ChainIntentTranscriptConstructorParamsOverrides, build_chain_intent_transcript_product,
};
use super::mock_malformed::{
    arb_malformed_chain_intent_transcript_product,
    arb_malformed_chain_statement_transcript_product, wrap_raw_intent_transcript_encoding,
    wrap_raw_statement_transcript_encoding,
};
use super::mock_proptest::arb_chain_statement_transcript_product_for_form;
use super::mock_proptest_intent::arb_chain_intent_transcript_product_for_form;

impl ChainFormsDeclarationConformanceCheck {
    /// Complete ordered array of all four closed [`ChainFormsDeclarationConformanceCheck`] variants.
    pub const ALL: [Self; 4] = [
        Self::StatementTranscriptValidRoundTrip,
        Self::StatementTranscriptMalformedRefusal,
        Self::IntentTranscriptValidRoundTrip,
        Self::IntentTranscriptMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StatementTranscriptValidRoundTrip => "statement_transcript_valid_round_trip",
            Self::StatementTranscriptMalformedRefusal => "statement_transcript_malformed_refusal",
            Self::IntentTranscriptValidRoundTrip => "intent_transcript_valid_round_trip",
            Self::IntentTranscriptMalformedRefusal => "intent_transcript_malformed_refusal",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`) in ascending `Ord` order.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StatementTranscriptValidRoundTrip => 1,
            Self::StatementTranscriptMalformedRefusal => 2,
            Self::IntentTranscriptValidRoundTrip => 3,
            Self::IntentTranscriptMalformedRefusal => 4,
        }
    }
}

impl Display for ChainFormsDeclarationConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleRejected { check, source, .. } => {
                write!(
                    f,
                    "chain-forms declaration conformance check {} rejected valid sample: {source}",
                    check.name()
                )
            }
            Self::MalformedSampleAccepted { check, .. } => {
                write!(
                    f,
                    "chain-forms declaration conformance check {} accepted malformed sample",
                    check.name()
                )
            }
            Self::CaseCountOverflow {
                accumulated_cases,
                added_cases,
            } => {
                write!(
                    f,
                    "chain-forms declaration conformance case count overflowed adding {added_cases} to {accumulated_cases}"
                )
            }
        }
    }
}

impl Error for ChainFormsDeclarationConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleRejected { source, .. } => Some(source),
            Self::MalformedSampleAccepted { .. } | Self::CaseCountOverflow { .. } => None,
        }
    }
}

fn verify_statement_valid(
    regression: &ChainFormsDeclarationRegressionCase,
    product: &ChainStatementTranscriptProduct,
) -> ChainFormsDeclarationConformanceReturn {
    let check = regression.check;
    let form = product.form_descriptor();
    let decoded = product
        .decode_receipt(ChainStatementTranscriptReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |source| ChainFormsDeclarationConformanceError::ValidSampleRejected {
                check,
                minimized_regression: Box::new(regression.clone()),
                source,
            },
        )?;
    let reencoded =
        ChainStatementTranscriptProduct::try_new(ChainStatementTranscriptConstructorParams {
            form_descriptor: form,
            view: decoded,
        })
        .map_err(
            |source| ChainFormsDeclarationConformanceError::ValidSampleRejected {
                check,
                minimized_regression: Box::new(regression.clone()),
                source,
            },
        )?;
    if reencoded != *product {
        let err = ChainFormsDeclarationConformanceError::ValidSampleRejected {
            check,
            minimized_regression: Box::new(regression.clone()),
            source: ChainFormsDeclarationError::NonCanonicalReencoding,
        };
        return Err(err);
    }
    Ok(ChainFormsDeclarationConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_intent_valid(
    regression: &ChainFormsDeclarationRegressionCase,
    product: &ChainIntentTranscriptProduct,
) -> ChainFormsDeclarationConformanceReturn {
    let check = regression.check;
    let form = product.form_descriptor();
    let decoded = product
        .decode_receipt(ChainIntentTranscriptReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |source| ChainFormsDeclarationConformanceError::ValidSampleRejected {
                check,
                minimized_regression: Box::new(regression.clone()),
                source,
            },
        )?;
    let reencoded = ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
        form_descriptor: form,
        view: decoded,
    })
    .map_err(
        |source| ChainFormsDeclarationConformanceError::ValidSampleRejected {
            check,
            minimized_regression: Box::new(regression.clone()),
            source,
        },
    )?;
    if reencoded != *product {
        let err = ChainFormsDeclarationConformanceError::ValidSampleRejected {
            check,
            minimized_regression: Box::new(regression.clone()),
            source: ChainFormsDeclarationError::NonCanonicalReencoding,
        };
        return Err(err);
    }
    Ok(ChainFormsDeclarationConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_regression_case(
    regression: &ChainFormsDeclarationRegressionCase,
) -> ChainFormsDeclarationConformanceReturn {
    let check = regression.check;
    match (&regression.check, &regression.sample) {
        (
            ChainFormsDeclarationConformanceCheck::StatementTranscriptValidRoundTrip,
            ChainFormsDeclarationProductSample::StatementTranscript(product),
        ) => verify_statement_valid(regression, product),
        (
            ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal,
            ChainFormsDeclarationProductSample::StatementTranscript(product),
        ) => match product.decode_receipt(ChainStatementTranscriptReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(ChainFormsDeclarationConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                ChainFormsDeclarationConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            ),
        },
        (
            ChainFormsDeclarationConformanceCheck::IntentTranscriptValidRoundTrip,
            ChainFormsDeclarationProductSample::IntentTranscript(product),
        ) => verify_intent_valid(regression, product),
        (
            ChainFormsDeclarationConformanceCheck::IntentTranscriptMalformedRefusal,
            ChainFormsDeclarationProductSample::IntentTranscript(product),
        ) => match product.decode_receipt(ChainIntentTranscriptReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(ChainFormsDeclarationConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                ChainFormsDeclarationConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            ),
        },
        (
            ChainFormsDeclarationConformanceCheck::StatementTranscriptValidRoundTrip
            | ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal,
            ChainFormsDeclarationProductSample::IntentTranscript(_),
        )
        | (
            ChainFormsDeclarationConformanceCheck::IntentTranscriptValidRoundTrip
            | ChainFormsDeclarationConformanceCheck::IntentTranscriptMalformedRefusal,
            ChainFormsDeclarationProductSample::StatementTranscript(_),
        ) => Err(
            ChainFormsDeclarationConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(regression.clone()),
            },
        ),
    }
}

fn in_folder_boundary_cases() -> Vec<ChainFormsDeclarationRegressionCase> {
    let mut cases = Vec::new();
    for form in ChainStatementTranscriptFormDescriptor::ALL {
        let valid = build_chain_statement_transcript_product(
            ChainStatementTranscriptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        cases.push(ChainFormsDeclarationRegressionCase {
            check: ChainFormsDeclarationConformanceCheck::StatementTranscriptValidRoundTrip,
            sample: ChainFormsDeclarationProductSample::StatementTranscript(valid),
        });
        cases.push(ChainFormsDeclarationRegressionCase {
            check: ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal,
            sample: ChainFormsDeclarationProductSample::StatementTranscript(
                wrap_raw_statement_transcript_encoding(form, Vec::new()),
            ),
        });
        cases.push(ChainFormsDeclarationRegressionCase {
            check: ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal,
            sample: ChainFormsDeclarationProductSample::StatementTranscript(
                wrap_raw_statement_transcript_encoding(form, vec![0_u8]),
            ),
        });
        cases.push(ChainFormsDeclarationRegressionCase {
            check: ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal,
            sample: ChainFormsDeclarationProductSample::StatementTranscript(
                wrap_raw_statement_transcript_encoding(
                    form,
                    vec![ChainFormsEncodingVersion::V1.wire_code()],
                ),
            ),
        });
    }
    for form in ChainIntentTranscriptFormDescriptor::ALL {
        let valid = build_chain_intent_transcript_product(
            ChainIntentTranscriptConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        cases.push(ChainFormsDeclarationRegressionCase {
            check: ChainFormsDeclarationConformanceCheck::IntentTranscriptValidRoundTrip,
            sample: ChainFormsDeclarationProductSample::IntentTranscript(valid),
        });
        cases.push(ChainFormsDeclarationRegressionCase {
            check: ChainFormsDeclarationConformanceCheck::IntentTranscriptMalformedRefusal,
            sample: ChainFormsDeclarationProductSample::IntentTranscript(
                wrap_raw_intent_transcript_encoding(form, Vec::new()),
            ),
        });
        cases.push(ChainFormsDeclarationRegressionCase {
            check: ChainFormsDeclarationConformanceCheck::IntentTranscriptMalformedRefusal,
            sample: ChainFormsDeclarationProductSample::IntentTranscript(
                wrap_raw_intent_transcript_encoding(form, vec![2_u8]),
            ),
        });
        cases.push(ChainFormsDeclarationRegressionCase {
            check: ChainFormsDeclarationConformanceCheck::IntentTranscriptMalformedRefusal,
            sample: ChainFormsDeclarationProductSample::IntentTranscript(
                wrap_raw_intent_transcript_encoding(
                    form,
                    vec![ChainFormsEncodingVersion::V1.wire_code()],
                ),
            ),
        });
    }
    cases
}

fn checked_accumulate_cases(
    accumulated: usize,
    added: usize,
) -> ChainFormsDeclarationConformanceReturn {
    let Some(cases_verified) = accumulated.checked_add(added) else {
        return Err(ChainFormsDeclarationConformanceError::CaseCountOverflow {
            accumulated_cases: accumulated,
            added_cases: added,
        });
    };
    Ok(ChainFormsDeclarationConformanceSuccessReturn { cases_verified })
}

fn run_seeded_strategy<T: Clone + std::fmt::Debug + 'static>(
    params: ChainFormsDeclarationConformanceParams,
    check: ChainFormsDeclarationConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> ChainFormsDeclarationProductSample,
) -> ChainFormsDeclarationConformanceReturn {
    if params.proptest_cases == 0 {
        return Ok(ChainFormsDeclarationConformanceSuccessReturn { cases_verified: 0 });
    }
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
        let candidate = ChainFormsDeclarationRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(ChainFormsDeclarationConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_case = ChainFormsDeclarationRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk_case)
        }
        Err(TestError::Abort(_reason)) => Err(
            ChainFormsDeclarationConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: Box::new(ChainFormsDeclarationRegressionCase {
                    check,
                    sample: ChainFormsDeclarationProductSample::StatementTranscript(
                        build_chain_statement_transcript_product(
                            ChainStatementTranscriptConstructorParamsOverrides::default(),
                        ),
                    ),
                }),
            },
        ),
    }
}

/// Replays persisted regression fixtures and boundary cases ahead of seeded `proptest` valid-form and malformed-encoding verification across all `10` [`ChainStatementTranscriptFormDescriptor`] and `2` [`ChainIntentTranscriptFormDescriptor`] variants.
pub fn run_chain_forms_declaration_conformance(
    _deps: &ChainFormsDeclarationConformanceDeps,
    params: ChainFormsDeclarationConformanceParams,
    payload: ChainFormsDeclarationConformancePayload,
) -> ChainFormsDeclarationConformanceReturn {
    let mut cases_verified = 0_usize;

    for regression in &payload.regression_cases {
        let outcome = verify_regression_case(regression)?;
        let next = checked_accumulate_cases(cases_verified, outcome.cases_verified)?;
        cases_verified = next.cases_verified;
    }

    for boundary_case in &in_folder_boundary_cases() {
        let outcome = verify_regression_case(boundary_case)?;
        let next = checked_accumulate_cases(cases_verified, outcome.cases_verified)?;
        cases_verified = next.cases_verified;
    }

    for form in ChainStatementTranscriptFormDescriptor::ALL {
        let valid_outcome = run_seeded_strategy(
            params,
            ChainFormsDeclarationConformanceCheck::StatementTranscriptValidRoundTrip,
            arb_chain_statement_transcript_product_for_form(form),
            ChainFormsDeclarationProductSample::StatementTranscript,
        )?;
        let next = checked_accumulate_cases(cases_verified, valid_outcome.cases_verified)?;
        cases_verified = next.cases_verified;

        let malformed_outcome = run_seeded_strategy(
            params,
            ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal,
            arb_malformed_chain_statement_transcript_product(form),
            ChainFormsDeclarationProductSample::StatementTranscript,
        )?;
        let next = checked_accumulate_cases(cases_verified, malformed_outcome.cases_verified)?;
        cases_verified = next.cases_verified;
    }

    for form in ChainIntentTranscriptFormDescriptor::ALL {
        let valid_outcome = run_seeded_strategy(
            params,
            ChainFormsDeclarationConformanceCheck::IntentTranscriptValidRoundTrip,
            arb_chain_intent_transcript_product_for_form(form),
            ChainFormsDeclarationProductSample::IntentTranscript,
        )?;
        let next = checked_accumulate_cases(cases_verified, valid_outcome.cases_verified)?;
        cases_verified = next.cases_verified;

        let malformed_outcome = run_seeded_strategy(
            params,
            ChainFormsDeclarationConformanceCheck::IntentTranscriptMalformedRefusal,
            arb_malformed_chain_intent_transcript_product(form),
            ChainFormsDeclarationProductSample::IntentTranscript,
        )?;
        let next = checked_accumulate_cases(cases_verified, malformed_outcome.cases_verified)?;
        cases_verified = next.cases_verified;
    }

    Ok(ChainFormsDeclarationConformanceSuccessReturn { cases_verified })
}
