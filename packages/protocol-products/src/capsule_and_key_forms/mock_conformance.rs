//! Reusable four-slot product-form conformance runner `run_capsule_and_key_forms_conformance` with persisted regression replay across all seven boundary products.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
};
use super::interface_error::{
    CapsuleAndKeyFormsConformanceCheck, CapsuleAndKeyFormsConformanceDeps,
    CapsuleAndKeyFormsConformanceError, CapsuleAndKeyFormsConformanceParams,
    CapsuleAndKeyFormsConformancePayload, CapsuleAndKeyFormsConformanceReturn,
    CapsuleAndKeyFormsConformanceSuccessReturn, CapsuleAndKeyFormsProductSample,
    CapsuleAndKeyFormsRegressionCase,
};
use super::interface_keys_and_error::{
    PieceGroupKeyProductReceiptParams, SidecarEntryProductReceiptParams,
    SingleUsePieceGroupKeyProductReceiptParams, WrappedPieceGroupKeyProductReceiptParams,
};
use super::interface_products::{
    CapsuleProductReceiptParams, EncapsulatedKeyProductReceiptParams,
    SingleUseEncapsulatedKeyProductReceiptParams,
};
use super::mock::{CapsuleProductConstructorParamsOverrides, build_capsule_product};
use super::mock_conformance_fixtures::{
    in_folder_boundary_cases, verify_capsule_valid, verify_encapsulated_key_valid,
    verify_single_use_encapsulated_key_valid,
};
use super::mock_conformance_verifiers::{
    verify_piece_group_key_valid, verify_sidecar_entry_valid,
    verify_single_use_piece_group_key_valid, verify_wrapped_piece_group_key_valid,
};
use super::mock_malformed::{
    arb_malformed_capsule_product, arb_malformed_encapsulated_key_product,
    arb_malformed_single_use_encapsulated_key_product,
};
use super::mock_malformed_keys_and_sidecar::{
    arb_malformed_piece_group_key_product, arb_malformed_sidecar_entry_product,
    arb_malformed_single_use_piece_group_key_product,
    arb_malformed_wrapped_piece_group_key_product,
};
use super::mock_proptest::{
    arb_capsule_product_for_form, arb_encapsulated_key_product_for_form,
    arb_single_use_encapsulated_key_product_for_form,
};
use super::mock_proptest_keys_and_sidecar::{
    arb_piece_group_key_product_for_form, arb_sidecar_entry_product_for_form,
    arb_single_use_piece_group_key_product_for_form, arb_wrapped_piece_group_key_product_for_form,
};

impl CapsuleAndKeyFormsConformanceCheck {
    /// Complete ordered array of all fourteen closed [`CapsuleAndKeyFormsConformanceCheck`] variants.
    pub const ALL: [Self; 14] = [
        Self::CapsuleValidRoundTrip,
        Self::CapsuleMalformedRefusal,
        Self::EncapsulatedKeyValidRoundTrip,
        Self::EncapsulatedKeyMalformedRefusal,
        Self::SingleUseEncapsulatedKeyValidRoundTrip,
        Self::SingleUseEncapsulatedKeyMalformedRefusal,
        Self::PieceGroupKeyValidRoundTrip,
        Self::PieceGroupKeyMalformedRefusal,
        Self::SingleUsePieceGroupKeyValidRoundTrip,
        Self::SingleUsePieceGroupKeyMalformedRefusal,
        Self::WrappedPieceGroupKeyValidRoundTrip,
        Self::WrappedPieceGroupKeyMalformedRefusal,
        Self::SidecarEntryValidRoundTrip,
        Self::SidecarEntryMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CapsuleValidRoundTrip => "capsule_valid_round_trip",
            Self::CapsuleMalformedRefusal => "capsule_malformed_refusal",
            Self::EncapsulatedKeyValidRoundTrip => "encapsulated_key_valid_round_trip",
            Self::EncapsulatedKeyMalformedRefusal => "encapsulated_key_malformed_refusal",
            Self::SingleUseEncapsulatedKeyValidRoundTrip => {
                "single_use_encapsulated_key_valid_round_trip"
            }
            Self::SingleUseEncapsulatedKeyMalformedRefusal => {
                "single_use_encapsulated_key_malformed_refusal"
            }
            Self::PieceGroupKeyValidRoundTrip => "piece_group_key_valid_round_trip",
            Self::PieceGroupKeyMalformedRefusal => "piece_group_key_malformed_refusal",
            Self::SingleUsePieceGroupKeyValidRoundTrip => {
                "single_use_piece_group_key_valid_round_trip"
            }
            Self::SingleUsePieceGroupKeyMalformedRefusal => {
                "single_use_piece_group_key_malformed_refusal"
            }
            Self::WrappedPieceGroupKeyValidRoundTrip => "wrapped_piece_group_key_valid_round_trip",
            Self::WrappedPieceGroupKeyMalformedRefusal => {
                "wrapped_piece_group_key_malformed_refusal"
            }
            Self::SidecarEntryValidRoundTrip => "sidecar_entry_valid_round_trip",
            Self::SidecarEntryMalformedRefusal => "sidecar_entry_malformed_refusal",
        }
    }
}

impl Display for CapsuleAndKeyFormsConformanceError {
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
                    "conformance check {} violated CR-07 memory-only custody-class persistence gating",
                    check.name()
                )
            }
            Self::SingleUseRecoveryViolation { check, .. } => {
                write!(
                    f,
                    "conformance check {} violated single-use pre-effect recovery gating",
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

impl Error for CapsuleAndKeyFormsConformanceError {}

fn mismatch_violation(
    check: CapsuleAndKeyFormsConformanceCheck,
    sample: CapsuleAndKeyFormsProductSample,
) -> CapsuleAndKeyFormsConformanceReturn {
    Err(
        CapsuleAndKeyFormsConformanceError::MalformedSampleAccepted {
            check,
            minimized_regression: Box::new(CapsuleAndKeyFormsRegressionCase { check, sample }),
        },
    )
}

fn verify_regression_case(
    regression: CapsuleAndKeyFormsRegressionCase,
) -> CapsuleAndKeyFormsConformanceReturn {
    let check = regression.check;
    match check {
        CapsuleAndKeyFormsConformanceCheck::CapsuleValidRoundTrip => match regression.sample {
            CapsuleAndKeyFormsProductSample::Capsule(product) => {
                verify_capsule_valid(check, product)
            }
            other => mismatch_violation(check, other),
        },
        CapsuleAndKeyFormsConformanceCheck::CapsuleMalformedRefusal => match regression.sample {
            CapsuleAndKeyFormsProductSample::Capsule(product) => {
                match product.decode_receipt(CapsuleProductReceiptParams {
                    accepted_form: product.form_descriptor(),
                }) {
                    Err(_) => Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => {
                        mismatch_violation(check, CapsuleAndKeyFormsProductSample::Capsule(product))
                    }
                }
            }
            other => mismatch_violation(check, other),
        },
        CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyValidRoundTrip => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::EncapsulatedKey(product) => {
                    verify_encapsulated_key_valid(check, product)
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyMalformedRefusal => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::EncapsulatedKey(product) => {
                    match product.decode_receipt(EncapsulatedKeyProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    }) {
                        Err(_) => {
                            Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
                        }
                        Ok(_) => mismatch_violation(
                            check,
                            CapsuleAndKeyFormsProductSample::EncapsulatedKey(product),
                        ),
                    }
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::SingleUseEncapsulatedKeyValidRoundTrip => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(product) => {
                    verify_single_use_encapsulated_key_valid(check, product)
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::SingleUseEncapsulatedKeyMalformedRefusal => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(product) => match product
                    .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    }) {
                    Err(_) => Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => mismatch_violation(
                        check,
                        CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey(product),
                    ),
                },
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::PieceGroupKeyValidRoundTrip => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::PieceGroupKey(product) => {
                    verify_piece_group_key_valid(check, product)
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::PieceGroupKeyMalformedRefusal => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::PieceGroupKey(product) => {
                    match product.decode_receipt(PieceGroupKeyProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    }) {
                        Err(_) => {
                            Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
                        }
                        Ok(_) => mismatch_violation(
                            check,
                            CapsuleAndKeyFormsProductSample::PieceGroupKey(product),
                        ),
                    }
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::SingleUsePieceGroupKeyValidRoundTrip => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(product) => {
                    verify_single_use_piece_group_key_valid(check, product)
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::SingleUsePieceGroupKeyMalformedRefusal => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(product) => {
                    match product.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    }) {
                        Err(_) => {
                            Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
                        }
                        Ok(_) => mismatch_violation(
                            check,
                            CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey(product),
                        ),
                    }
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::WrappedPieceGroupKeyValidRoundTrip => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey(product) => {
                    verify_wrapped_piece_group_key_valid(check, product)
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::WrappedPieceGroupKeyMalformedRefusal => {
            match regression.sample {
                CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey(product) => {
                    match product.decode_receipt(WrappedPieceGroupKeyProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    }) {
                        Err(_) => {
                            Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 })
                        }
                        Ok(_) => mismatch_violation(
                            check,
                            CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey(product),
                        ),
                    }
                }
                other => mismatch_violation(check, other),
            }
        }
        CapsuleAndKeyFormsConformanceCheck::SidecarEntryValidRoundTrip => match regression.sample {
            CapsuleAndKeyFormsProductSample::SidecarEntry(product) => {
                verify_sidecar_entry_valid(check, product)
            }
            other => mismatch_violation(check, other),
        },
        CapsuleAndKeyFormsConformanceCheck::SidecarEntryMalformedRefusal => match regression.sample
        {
            CapsuleAndKeyFormsProductSample::SidecarEntry(product) => {
                match product.decode_receipt(SidecarEntryProductReceiptParams {
                    accepted_form: product.form_descriptor(),
                }) {
                    Err(_) => Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified: 1 }),
                    Ok(_) => mismatch_violation(
                        check,
                        CapsuleAndKeyFormsProductSample::SidecarEntry(product),
                    ),
                }
            }
            other => mismatch_violation(check, other),
        },
    }
}

fn run_seeded_strategy<T: std::fmt::Debug + 'static>(
    params: CapsuleAndKeyFormsConformanceParams,
    check: CapsuleAndKeyFormsConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> CapsuleAndKeyFormsProductSample,
) -> CapsuleAndKeyFormsConformanceReturn {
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
        let candidate = CapsuleAndKeyFormsRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(CapsuleAndKeyFormsConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = CapsuleAndKeyFormsRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(shrunk_regression)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = Box::new(CapsuleAndKeyFormsRegressionCase {
                check,
                sample: CapsuleAndKeyFormsProductSample::Capsule(build_capsule_product(
                    CapsuleProductConstructorParamsOverrides::default(),
                )),
            });
            Err(
                CapsuleAndKeyFormsConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: fallback,
                },
            )
        }
    }
}

/// Executes persisted regression replay, boundary-extreme checks, and seeded `proptest` round-trip and malformed-refusal conformance across all seven boundary products.
pub fn run_capsule_and_key_forms_conformance(
    _deps: &CapsuleAndKeyFormsConformanceDeps,
    params: CapsuleAndKeyFormsConformanceParams,
    payload: CapsuleAndKeyFormsConformancePayload,
) -> CapsuleAndKeyFormsConformanceReturn {
    let mut cases_verified: usize = 0;

    for regression in payload.regression_cases {
        let outcome = verify_regression_case(regression)?;
        cases_verified = cases_verified.saturating_add(outcome.cases_verified);
    }

    for boundary_case in in_folder_boundary_cases() {
        let outcome = verify_regression_case(boundary_case)?;
        cases_verified = cases_verified.saturating_add(outcome.cases_verified);
    }

    for form in CapsuleFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::CapsuleValidRoundTrip,
                arb_capsule_product_for_form(form),
                CapsuleAndKeyFormsProductSample::Capsule,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::CapsuleMalformedRefusal,
                arb_malformed_capsule_product(form),
                CapsuleAndKeyFormsProductSample::Capsule,
            )?
            .cases_verified,
        );
    }

    for form in EncapsulatedKeyFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyValidRoundTrip,
                arb_encapsulated_key_product_for_form(form),
                CapsuleAndKeyFormsProductSample::EncapsulatedKey,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::EncapsulatedKeyMalformedRefusal,
                arb_malformed_encapsulated_key_product(form),
                CapsuleAndKeyFormsProductSample::EncapsulatedKey,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::SingleUseEncapsulatedKeyValidRoundTrip,
                arb_single_use_encapsulated_key_product_for_form(form),
                CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::SingleUseEncapsulatedKeyMalformedRefusal,
                arb_malformed_single_use_encapsulated_key_product(form),
                CapsuleAndKeyFormsProductSample::SingleUseEncapsulatedKey,
            )?
            .cases_verified,
        );
    }

    for form in PieceGroupKeyFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::PieceGroupKeyValidRoundTrip,
                arb_piece_group_key_product_for_form(form),
                CapsuleAndKeyFormsProductSample::PieceGroupKey,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::PieceGroupKeyMalformedRefusal,
                arb_malformed_piece_group_key_product(form),
                CapsuleAndKeyFormsProductSample::PieceGroupKey,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::SingleUsePieceGroupKeyValidRoundTrip,
                arb_single_use_piece_group_key_product_for_form(form),
                CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::SingleUsePieceGroupKeyMalformedRefusal,
                arb_malformed_single_use_piece_group_key_product(form),
                CapsuleAndKeyFormsProductSample::SingleUsePieceGroupKey,
            )?
            .cases_verified,
        );
    }

    for form in WrappedPieceGroupKeyFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::WrappedPieceGroupKeyValidRoundTrip,
                arb_wrapped_piece_group_key_product_for_form(form),
                CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::WrappedPieceGroupKeyMalformedRefusal,
                arb_malformed_wrapped_piece_group_key_product(form),
                CapsuleAndKeyFormsProductSample::WrappedPieceGroupKey,
            )?
            .cases_verified,
        );
    }

    for form in SidecarEntryFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::SidecarEntryValidRoundTrip,
                arb_sidecar_entry_product_for_form(form),
                CapsuleAndKeyFormsProductSample::SidecarEntry,
            )?
            .cases_verified,
        );
        cases_verified = cases_verified.saturating_add(
            run_seeded_strategy(
                params,
                CapsuleAndKeyFormsConformanceCheck::SidecarEntryMalformedRefusal,
                arb_malformed_sidecar_entry_product(form),
                CapsuleAndKeyFormsProductSample::SidecarEntry,
            )?
            .cases_verified,
        );
    }

    Ok(CapsuleAndKeyFormsConformanceSuccessReturn { cases_verified })
}
