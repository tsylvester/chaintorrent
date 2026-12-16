//! Reusable four-slot product-form conformance runner `run_cipher_declaration_form_conformance` with persisted regression replay (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    CipherDeclarationConformanceCheck, CipherDeclarationConformanceDeps,
    CipherDeclarationConformanceError, CipherDeclarationConformanceParams,
    CipherDeclarationConformancePayload, CipherDeclarationConformanceReturn,
    CipherDeclarationConformanceSuccessReturn, CipherDeclarationProductSample,
    CipherDeclarationRegressionCase, CipherIvFormDescriptor, CipherIvReceiptParams,
    CipherSliceFormDescriptor, CipherSliceReceiptParams,
};
use super::mock_conformance_verifiers::{
    in_folder_boundary_cases, mismatch_violation, verify_iv_valid, verify_malformed_outcome,
    verify_related_window_and_slice_valid, verify_single_use_iv_valid, verify_slice_valid,
};
use super::mock_malformed::{
    arb_malformed_cipher_iv_product, arb_malformed_cipher_slice_product,
    arb_malformed_single_use_cipher_iv_product,
};
use super::mock_products::{CipherIvProductConstructorParamsOverrides, build_cipher_iv_product};
use super::mock_proptest::{
    arb_cipher_iv_product_for_form, arb_cipher_slice_product_for_form,
    arb_related_cipher_window_and_slice_sample, arb_single_use_cipher_iv_product_for_form,
};

impl CipherDeclarationConformanceCheck {
    /// Complete ordered array of all seven closed [`CipherDeclarationConformanceCheck`] variants.
    pub const ALL: [Self; 7] = [
        Self::IvValidRoundTrip,
        Self::IvMalformedRefusal,
        Self::SingleUseIvValidRoundTrip,
        Self::SingleUseIvMalformedRefusal,
        Self::SliceValidRoundTrip,
        Self::SliceMalformedRefusal,
        Self::RelatedWindowAndSliceValid,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IvValidRoundTrip => "iv_valid_round_trip",
            Self::IvMalformedRefusal => "iv_malformed_refusal",
            Self::SingleUseIvValidRoundTrip => "single_use_iv_valid_round_trip",
            Self::SingleUseIvMalformedRefusal => "single_use_iv_malformed_refusal",
            Self::SliceValidRoundTrip => "slice_valid_round_trip",
            Self::SliceMalformedRefusal => "slice_malformed_refusal",
            Self::RelatedWindowAndSliceValid => "related_window_and_slice_valid",
        }
    }
}

impl Display for CipherDeclarationConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => {
                write!(
                    f,
                    "cipher declaration conformance check {} failed decode or re-encode: {error}",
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
                "cipher declaration conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::SingleUseRecoveryViolation { check, .. } => write!(
                f,
                "cipher declaration conformance check {} violated single-use pre-effect recovery or commit invariants",
                check.name()
            ),
            Self::WindowConsistencyViolation { check, error, .. } => write!(
                f,
                "cipher declaration conformance check {} failed counter-window agreement: {error}",
                check.name()
            ),
            Self::MalformedSampleAccepted { check, .. } => write!(
                f,
                "cipher declaration conformance check {} accepted malformed or mismatched sample",
                check.name()
            ),
        }
    }
}

impl Error for CipherDeclarationConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleDecodeFailed { error, .. }
            | Self::WindowConsistencyViolation { error, .. } => Some(error),
            Self::NonDeterministicReencode { .. }
            | Self::SingleUseRecoveryViolation { .. }
            | Self::MalformedSampleAccepted { .. } => None,
        }
    }
}

fn verify_regression_case(
    regression: CipherDeclarationRegressionCase,
) -> CipherDeclarationConformanceReturn {
    use CipherDeclarationConformanceCheck::{
        IvMalformedRefusal, IvValidRoundTrip, RelatedWindowAndSliceValid,
        SingleUseIvMalformedRefusal, SingleUseIvValidRoundTrip, SliceMalformedRefusal,
        SliceValidRoundTrip,
    };
    use CipherDeclarationProductSample::{
        CipherIv, CipherSlice, RelatedWindowAndSlice, SingleUseCipherIv,
    };
    let check = regression.check;
    match regression.sample {
        CipherIv(product) => match check {
            IvValidRoundTrip => verify_iv_valid(check, product),
            IvMalformedRefusal => {
                let accepted_form = product.form_descriptor();
                let failed = product
                    .decode_receipt(CipherIvReceiptParams { accepted_form })
                    .is_err();
                verify_malformed_outcome(check, failed, CipherIv(product))
            }
            SingleUseIvValidRoundTrip
            | SingleUseIvMalformedRefusal
            | SliceValidRoundTrip
            | SliceMalformedRefusal
            | RelatedWindowAndSliceValid => mismatch_violation(check, CipherIv(product)),
        },
        SingleUseCipherIv(product) => match check {
            SingleUseIvValidRoundTrip => verify_single_use_iv_valid(check, product),
            SingleUseIvMalformedRefusal => {
                let accepted_form = product.form_descriptor();
                let failed = product
                    .decode_receipt(CipherIvReceiptParams { accepted_form })
                    .is_err();
                verify_malformed_outcome(check, failed, SingleUseCipherIv(product))
            }
            IvValidRoundTrip
            | IvMalformedRefusal
            | SliceValidRoundTrip
            | SliceMalformedRefusal
            | RelatedWindowAndSliceValid => mismatch_violation(check, SingleUseCipherIv(product)),
        },
        CipherSlice(product) => match check {
            SliceValidRoundTrip => verify_slice_valid(check, product),
            SliceMalformedRefusal => {
                let accepted_form = product.form_descriptor();
                let failed = product
                    .decode_receipt(CipherSliceReceiptParams { accepted_form })
                    .is_err();
                verify_malformed_outcome(check, failed, CipherSlice(product))
            }
            IvValidRoundTrip
            | IvMalformedRefusal
            | SingleUseIvValidRoundTrip
            | SingleUseIvMalformedRefusal
            | RelatedWindowAndSliceValid => mismatch_violation(check, CipherSlice(product)),
        },
        RelatedWindowAndSlice(sample) => match check {
            RelatedWindowAndSliceValid => verify_related_window_and_slice_valid(check, sample),
            IvValidRoundTrip
            | IvMalformedRefusal
            | SingleUseIvValidRoundTrip
            | SingleUseIvMalformedRefusal
            | SliceValidRoundTrip
            | SliceMalformedRefusal => mismatch_violation(check, RelatedWindowAndSlice(sample)),
        },
    }
}

fn run_seeded_strategy<T: std::fmt::Debug + 'static>(
    params: CipherDeclarationConformanceParams,
    check: CipherDeclarationConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> CipherDeclarationProductSample,
) -> CipherDeclarationConformanceReturn {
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
        let candidate = CipherDeclarationRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(CipherDeclarationConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = CipherDeclarationRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(shrunk_regression)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = Box::new(CipherDeclarationRegressionCase {
                check,
                sample: CipherDeclarationProductSample::CipherIv(build_cipher_iv_product(
                    CipherIvProductConstructorParamsOverrides::default(),
                )),
            });
            Err(CipherDeclarationConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: fallback,
            })
        }
    }
}

/// Executes persisted regression replay, boundary-extreme checks, and seeded `proptest` round-trip, window-agreement, and shrinking malformed-refusal conformance across all closed `cipher-port/declaration` product forms.
pub fn run_cipher_declaration_form_conformance(
    _deps: &CipherDeclarationConformanceDeps,
    params: CipherDeclarationConformanceParams,
    payload: CipherDeclarationConformancePayload,
) -> CipherDeclarationConformanceReturn {
    let mut cases_verified: usize = 0;

    for regression in payload.regression_cases {
        cases_verified += verify_regression_case(regression)?.cases_verified;
    }

    for boundary_case in in_folder_boundary_cases() {
        cases_verified += verify_regression_case(boundary_case)?.cases_verified;
    }

    for iv_form in CipherIvFormDescriptor::ALL {
        cases_verified += run_seeded_strategy(
            params,
            CipherDeclarationConformanceCheck::IvValidRoundTrip,
            arb_cipher_iv_product_for_form(iv_form),
            CipherDeclarationProductSample::CipherIv,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CipherDeclarationConformanceCheck::IvMalformedRefusal,
            arb_malformed_cipher_iv_product(iv_form),
            CipherDeclarationProductSample::CipherIv,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CipherDeclarationConformanceCheck::SingleUseIvValidRoundTrip,
            arb_single_use_cipher_iv_product_for_form(iv_form),
            CipherDeclarationProductSample::SingleUseCipherIv,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CipherDeclarationConformanceCheck::SingleUseIvMalformedRefusal,
            arb_malformed_single_use_cipher_iv_product(iv_form),
            CipherDeclarationProductSample::SingleUseCipherIv,
        )?
        .cases_verified;
    }

    for slice_form in CipherSliceFormDescriptor::ALL {
        cases_verified += run_seeded_strategy(
            params,
            CipherDeclarationConformanceCheck::SliceValidRoundTrip,
            arb_cipher_slice_product_for_form(slice_form),
            CipherDeclarationProductSample::CipherSlice,
        )?
        .cases_verified;
        cases_verified += run_seeded_strategy(
            params,
            CipherDeclarationConformanceCheck::SliceMalformedRefusal,
            arb_malformed_cipher_slice_product(slice_form),
            CipherDeclarationProductSample::CipherSlice,
        )?
        .cases_verified;
    }

    cases_verified += run_seeded_strategy(
        params,
        CipherDeclarationConformanceCheck::RelatedWindowAndSliceValid,
        arb_related_cipher_window_and_slice_sample(),
        |sample| CipherDeclarationProductSample::RelatedWindowAndSlice(Box::new(sample)),
    )?
    .cases_verified;

    Ok(CipherDeclarationConformanceSuccessReturn { cases_verified })
}
