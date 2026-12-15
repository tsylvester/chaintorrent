//! Reusable four-slot product-form conformance runner [`run_delivery_statements_conformance`] replaying persisted regression cases and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of seeded `proptest` samples across all `16` statement forms, `12` proof forms, and relational `(statement, proof)` pairs.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use canonical_codec::field_frame::FieldValue;
use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use crate::credential_forms::IdentityScope;

use super::interface::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
};
use super::interface_error::{
    DeliveryStatementsConformanceCheck, DeliveryStatementsConformanceDeps,
    DeliveryStatementsConformanceError, DeliveryStatementsConformanceParams,
    DeliveryStatementsConformancePayload, DeliveryStatementsConformanceReturn,
    DeliveryStatementsConformanceSuccessReturn, DeliveryStatementsProductSample,
    DeliveryStatementsRegressionCase,
};
use super::interface_products::{
    DeliveryProofConstructorParams, DeliveryProofProduct, DeliveryProofReceiptParams,
    DeliveryStatementConstructorParams, DeliveryStatementProduct, DeliveryStatementReceiptParams,
};
use super::mock::{DeliveryStatementConstructorParamsOverrides, build_delivery_statement_product};
use super::mock_conformance_fixtures::is_holder_assisted_grant_refusal;
use super::mock_malformed::{
    arb_malformed_delivery_statement_product, decode_raw_v1_evm_fields, encode_raw_v1_evm_fields,
};
use super::mock_malformed_proofs::{
    arb_malformed_delivery_proof_product, arb_mismatched_delivery_statement_proof_pair,
};
use super::mock_proofs::{
    DeliveryProofConstructorParamsOverrides, RelatedDeliveryStatementProofPairOverrides,
    build_delivery_proof_product, build_related_delivery_statement_proof_pair,
};
use super::mock_proptest_proofs::{
    arb_delivery_proof_product_for_form, arb_related_delivery_statement_proof_pair_for_form,
};
use super::mock_proptest_statements::arb_delivery_statement_product_for_form;

impl DeliveryStatementsConformanceCheck {
    /// Complete ordered array of all seven closed [`DeliveryStatementsConformanceCheck`] variants.
    pub const ALL: [Self; 7] = [
        Self::DeliveryStatementValidRoundTrip,
        Self::DeliveryStatementMalformedRefusal,
        Self::DeliveryProofValidRoundTrip,
        Self::DeliveryProofMalformedRefusal,
        Self::RelatedStatementProofPairValid,
        Self::MismatchedStatementProofPairRefusal,
        Self::EntitlementScopeGrantRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeliveryStatementValidRoundTrip => "delivery_statement_valid_round_trip",
            Self::DeliveryStatementMalformedRefusal => "delivery_statement_malformed_refusal",
            Self::DeliveryProofValidRoundTrip => "delivery_proof_valid_round_trip",
            Self::DeliveryProofMalformedRefusal => "delivery_proof_malformed_refusal",
            Self::RelatedStatementProofPairValid => "related_statement_proof_pair_valid",
            Self::MismatchedStatementProofPairRefusal => "mismatched_statement_proof_pair_refusal",
            Self::EntitlementScopeGrantRefusal => "entitlement_scope_grant_refusal",
        }
    }
}

impl Display for DeliveryStatementsConformanceError {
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
            Self::EntitlementScopeGrantViolation { check, .. } => write!(
                f,
                "conformance check {} violated CD-08 EntitlementScope holder-assisted Grant refusal",
                check.name()
            ),
            Self::MalformedOrMismatchedSampleAccepted { check, .. } => write!(
                f,
                "conformance check {} accepted malformed or relationally mismatched sample",
                check.name()
            ),
        }
    }
}

impl Error for DeliveryStatementsConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleDecodeFailed { error, .. } => Some(error),
            Self::NonDeterministicReencode { .. }
            | Self::EntitlementScopeGrantViolation { .. }
            | Self::MalformedOrMismatchedSampleAccepted { .. } => None,
        }
    }
}

fn verify_statement_valid(
    regression: &DeliveryStatementsRegressionCase,
    product: &DeliveryStatementProduct,
) -> DeliveryStatementsConformanceReturn {
    let check = regression.check;
    let form = product.form_descriptor();
    let decoded_view = product
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| DeliveryStatementsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(regression.clone()),
                error,
            },
        )?;
    if form.identity_scope() == IdentityScope::Entitlement
        && (form.admits_purpose(DeliveryPurpose::Grant)
            || decoded_view.purpose() == DeliveryPurpose::Grant
            || !is_holder_assisted_grant_refusal(DeliveryStatementFormDescriptor::resolve(
                form.verifier_form(),
                form.credential_form(),
                DeliveryPurpose::Grant,
            )))
    {
        return Err(
            DeliveryStatementsConformanceError::EntitlementScopeGrantViolation {
                check,
                minimized_regression: Box::new(regression.clone()),
            },
        );
    }
    let reencoded = DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
        form_descriptor: form,
        view: decoded_view,
    })
    .map_err(
        |error| DeliveryStatementsConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: Box::new(regression.clone()),
            error,
        },
    )?;
    if reencoded.encoding != product.encoding {
        return Err(
            DeliveryStatementsConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(regression.clone()),
                first_byte_length: product.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_proof_valid(
    regression: &DeliveryStatementsRegressionCase,
    product: &DeliveryProofProduct,
) -> DeliveryStatementsConformanceReturn {
    let check = regression.check;
    let form = product.form_descriptor();
    let decoded_view = product
        .decode_receipt(DeliveryProofReceiptParams {
            accepted_form: form,
            expected_statement: None,
        })
        .map_err(
            |error| DeliveryStatementsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(regression.clone()),
                error,
            },
        )?;
    if form.verifier_form().is_conjunctive_hybrid()
        && (form.admits_purpose(DeliveryPurpose::Grant)
            || decoded_view.purpose() == DeliveryPurpose::Grant
            || !is_holder_assisted_grant_refusal(DeliveryProofFormDescriptor::resolve(
                form.verifier_form(),
                DeliveryPurpose::Grant,
            )))
    {
        return Err(
            DeliveryStatementsConformanceError::EntitlementScopeGrantViolation {
                check,
                minimized_regression: Box::new(regression.clone()),
            },
        );
    }
    let reencoded = DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
        form_descriptor: form,
        view: decoded_view,
    })
    .map_err(
        |error| DeliveryStatementsConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: Box::new(regression.clone()),
            error,
        },
    )?;
    if reencoded.encoding != product.encoding {
        return Err(
            DeliveryStatementsConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(regression.clone()),
                first_byte_length: product.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_regression_case(
    regression: &DeliveryStatementsRegressionCase,
) -> DeliveryStatementsConformanceReturn {
    let check = regression.check;
    match (&regression.check, &regression.sample) {
        (
            DeliveryStatementsConformanceCheck::DeliveryStatementValidRoundTrip,
            DeliveryStatementsProductSample::DeliveryStatement(product),
        ) => verify_statement_valid(regression, product),
        (
            DeliveryStatementsConformanceCheck::DeliveryStatementMalformedRefusal,
            DeliveryStatementsProductSample::DeliveryStatement(product),
        ) => match product.decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: product.form_descriptor(),
        }) {
            Err(_) => Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                DeliveryStatementsConformanceError::MalformedOrMismatchedSampleAccepted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            ),
        },
        (
            DeliveryStatementsConformanceCheck::DeliveryProofValidRoundTrip,
            DeliveryStatementsProductSample::DeliveryProof(product),
        ) => verify_proof_valid(regression, product),
        (
            DeliveryStatementsConformanceCheck::DeliveryProofMalformedRefusal,
            DeliveryStatementsProductSample::DeliveryProof(product),
        ) => match product.decode_receipt(DeliveryProofReceiptParams {
            accepted_form: product.form_descriptor(),
            expected_statement: None,
        }) {
            Err(_) => Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                DeliveryStatementsConformanceError::MalformedOrMismatchedSampleAccepted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            ),
        },
        (
            DeliveryStatementsConformanceCheck::RelatedStatementProofPairValid,
            DeliveryStatementsProductSample::StatementProofPair(pair),
        ) => match pair.proof.decode_receipt(DeliveryProofReceiptParams {
            accepted_form: pair.proof.form_descriptor(),
            expected_statement: Some(&pair.statement),
        }) {
            Ok(_) => Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified: 1 }),
            Err(error) => Err(
                DeliveryStatementsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                    error,
                },
            ),
        },
        (
            DeliveryStatementsConformanceCheck::MismatchedStatementProofPairRefusal,
            DeliveryStatementsProductSample::StatementProofPair(pair),
        ) => match pair.proof.decode_receipt(DeliveryProofReceiptParams {
            accepted_form: pair.proof.form_descriptor(),
            expected_statement: Some(&pair.statement),
        }) {
            Err(_) => Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified: 1 }),
            Ok(_) => Err(
                DeliveryStatementsConformanceError::MalformedOrMismatchedSampleAccepted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            ),
        },
        (
            DeliveryStatementsConformanceCheck::EntitlementScopeGrantRefusal,
            DeliveryStatementsProductSample::DeliveryStatement(product),
        ) => {
            if product.form_descriptor().identity_scope() != IdentityScope::Entitlement {
                return Err(
                    DeliveryStatementsConformanceError::EntitlementScopeGrantViolation {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                    },
                );
            }
            if is_holder_assisted_grant_refusal(product.decode_receipt(
                DeliveryStatementReceiptParams {
                    accepted_form: product.form_descriptor(),
                },
            )) {
                Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified: 1 })
            } else {
                Err(
                    DeliveryStatementsConformanceError::EntitlementScopeGrantViolation {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                    },
                )
            }
        }
        (
            DeliveryStatementsConformanceCheck::EntitlementScopeGrantRefusal,
            DeliveryStatementsProductSample::DeliveryProof(product),
        ) => {
            if !product
                .form_descriptor()
                .verifier_form()
                .is_conjunctive_hybrid()
            {
                return Err(
                    DeliveryStatementsConformanceError::EntitlementScopeGrantViolation {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                    },
                );
            }
            if is_holder_assisted_grant_refusal(product.decode_receipt(
                DeliveryProofReceiptParams {
                    accepted_form: product.form_descriptor(),
                    expected_statement: None,
                },
            )) {
                Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified: 1 })
            } else {
                Err(
                    DeliveryStatementsConformanceError::EntitlementScopeGrantViolation {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                    },
                )
            }
        }
        (
            DeliveryStatementsConformanceCheck::DeliveryStatementValidRoundTrip
            | DeliveryStatementsConformanceCheck::DeliveryStatementMalformedRefusal,
            DeliveryStatementsProductSample::DeliveryProof(_)
            | DeliveryStatementsProductSample::StatementProofPair(_),
        )
        | (
            DeliveryStatementsConformanceCheck::DeliveryProofValidRoundTrip
            | DeliveryStatementsConformanceCheck::DeliveryProofMalformedRefusal,
            DeliveryStatementsProductSample::DeliveryStatement(_)
            | DeliveryStatementsProductSample::StatementProofPair(_),
        )
        | (
            DeliveryStatementsConformanceCheck::RelatedStatementProofPairValid
            | DeliveryStatementsConformanceCheck::MismatchedStatementProofPairRefusal,
            DeliveryStatementsProductSample::DeliveryStatement(_)
            | DeliveryStatementsProductSample::DeliveryProof(_),
        )
        | (
            DeliveryStatementsConformanceCheck::EntitlementScopeGrantRefusal,
            DeliveryStatementsProductSample::StatementProofPair(_),
        ) => Err(
            DeliveryStatementsConformanceError::MalformedOrMismatchedSampleAccepted {
                check,
                minimized_regression: Box::new(regression.clone()),
            },
        ),
    }
}

fn in_folder_boundary_cases() -> Vec<DeliveryStatementsRegressionCase> {
    let mut cases = Vec::new();
    for form in DeliveryStatementFormDescriptor::ALL {
        let stmt = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
        cases.push(DeliveryStatementsRegressionCase {
            check: DeliveryStatementsConformanceCheck::DeliveryStatementValidRoundTrip,
            sample: DeliveryStatementsProductSample::DeliveryStatement(stmt.clone()),
        });
        cases.push(DeliveryStatementsRegressionCase {
            check: DeliveryStatementsConformanceCheck::RelatedStatementProofPairValid,
            sample: DeliveryStatementsProductSample::StatementProofPair(
                build_related_delivery_statement_proof_pair(
                    RelatedDeliveryStatementProofPairOverrides {
                        statement: Some(stmt.clone()),
                        proof: None,
                    },
                ),
            ),
        });
        if form.identity_scope() == IdentityScope::Entitlement {
            let schema = form.schema().expect("statement schema succeeds");
            let mut fields = decode_raw_v1_evm_fields(&schema, &stmt.encoding);
            fields[4] = FieldValue::Uint16(DeliveryPurpose::Grant.wire_code());
            cases.push(DeliveryStatementsRegressionCase {
                check: DeliveryStatementsConformanceCheck::EntitlementScopeGrantRefusal,
                sample: DeliveryStatementsProductSample::DeliveryStatement(
                    DeliveryStatementProduct {
                        form_descriptor: form,
                        encoding: encode_raw_v1_evm_fields(&schema, fields),
                    },
                ),
            });
        }
    }
    for form in DeliveryProofFormDescriptor::ALL {
        let proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
        cases.push(DeliveryStatementsRegressionCase {
            check: DeliveryStatementsConformanceCheck::DeliveryProofValidRoundTrip,
            sample: DeliveryStatementsProductSample::DeliveryProof(proof.clone()),
        });
        if form.verifier_form().is_conjunctive_hybrid() {
            let schema = form.schema().expect("proof schema succeeds");
            let mut fields = decode_raw_v1_evm_fields(&schema, &proof.encoding);
            fields[2] = FieldValue::Uint16(DeliveryPurpose::Grant.wire_code());
            cases.push(DeliveryStatementsRegressionCase {
                check: DeliveryStatementsConformanceCheck::EntitlementScopeGrantRefusal,
                sample: DeliveryStatementsProductSample::DeliveryProof(DeliveryProofProduct {
                    form_descriptor: form,
                    encoding: encode_raw_v1_evm_fields(&schema, fields),
                }),
            });
        }
    }
    cases
}

fn run_seeded_strategy<T: Clone + std::fmt::Debug + 'static>(
    params: DeliveryStatementsConformanceParams,
    check: DeliveryStatementsConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> DeliveryStatementsProductSample,
) -> DeliveryStatementsConformanceReturn {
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
        let candidate = DeliveryStatementsRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(DeliveryStatementsConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_case = DeliveryStatementsRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk_case)
        }
        Err(TestError::Abort(_reason)) => Err(
            DeliveryStatementsConformanceError::MalformedOrMismatchedSampleAccepted {
                check,
                minimized_regression: Box::new(DeliveryStatementsRegressionCase {
                    check,
                    sample: DeliveryStatementsProductSample::DeliveryStatement(
                        build_delivery_statement_product(
                            DeliveryStatementConstructorParamsOverrides::default(),
                        ),
                    ),
                }),
            },
        ),
    }
}

/// Executes persisted regression replay, boundary fixtures, `CD-08@v2` `IdentityScope::Entitlement` grant-refusal checks, and seeded `proptest` round-trip/refusal verification across all `16` [`DeliveryStatementFormDescriptor`] variants, `12` [`DeliveryProofFormDescriptor`] variants, and relational `(DeliveryStatementProduct, DeliveryProofProduct)` pairs.
pub fn run_delivery_statements_conformance(
    _deps: &DeliveryStatementsConformanceDeps,
    params: DeliveryStatementsConformanceParams,
    payload: DeliveryStatementsConformancePayload,
) -> DeliveryStatementsConformanceReturn {
    let mut cases_verified = 0_usize;

    for regression in &payload.regression_cases {
        let outcome = verify_regression_case(regression)?;
        cases_verified = cases_verified.saturating_add(outcome.cases_verified);
    }

    for boundary_case in &in_folder_boundary_cases() {
        let outcome = verify_regression_case(boundary_case)?;
        cases_verified = cases_verified.saturating_add(outcome.cases_verified);
    }

    for form in DeliveryStatementFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                DeliveryStatementsConformanceCheck::DeliveryStatementValidRoundTrip,
                arb_delivery_statement_product_for_form(form),
                DeliveryStatementsProductSample::DeliveryStatement,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                DeliveryStatementsConformanceCheck::DeliveryStatementMalformedRefusal,
                arb_malformed_delivery_statement_product(form),
                DeliveryStatementsProductSample::DeliveryStatement,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                DeliveryStatementsConformanceCheck::RelatedStatementProofPairValid,
                arb_related_delivery_statement_proof_pair_for_form(form),
                DeliveryStatementsProductSample::StatementProofPair,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                DeliveryStatementsConformanceCheck::MismatchedStatementProofPairRefusal,
                arb_mismatched_delivery_statement_proof_pair(form),
                DeliveryStatementsProductSample::StatementProofPair,
            )?
            .cases_verified,
        );
    }

    for form in DeliveryProofFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                DeliveryStatementsConformanceCheck::DeliveryProofValidRoundTrip,
                arb_delivery_proof_product_for_form(form),
                DeliveryStatementsProductSample::DeliveryProof,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                DeliveryStatementsConformanceCheck::DeliveryProofMalformedRefusal,
                arb_malformed_delivery_proof_product(form),
                DeliveryStatementsProductSample::DeliveryProof,
            )?
            .cases_verified,
        );
    }

    Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified })
}
