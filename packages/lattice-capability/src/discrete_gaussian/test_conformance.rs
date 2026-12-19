//! Unit tests proving [`super::run_discrete_gaussian_conformance`] across [`super::DiscreteGaussianEngine`] and
//! defective capability doubles covering all `7` [`super::DiscreteGaussianConformanceCheck`] laws.

#![allow(clippy::expect_used)]

use crate::ntt_ring::{
    CyclotomicDegree, SignedPolynomialConstructorParamsOverrides, build_signed_polynomial,
};

use super::interface::{DiscreteDistributionKind, MIN_SAMPLER_SEED_BYTE_LENGTH};
use super::interface_ops::{
    DiscreteGaussianEngine, IDiscreteGaussianCapability, SampleCbd2PolynomialParams,
    SampleCbd2PolynomialPayload, SampleCbd2PolynomialReturn, SampleCbd2PolynomialSuccessReturn,
    SampleCbd2VectorParams, SampleCbd2VectorPayload, SampleCbd2VectorReturn,
    SampleCosetPolynomialParams, SampleCosetPolynomialPayload, SampleCosetPolynomialReturn,
    SampleCosetPolynomialSuccessReturn, SampleCosetScalarParams, SampleCosetScalarPayload,
    SampleCosetScalarReturn, SampleCosetScalarsParams, SampleCosetScalarsPayload,
    SampleCosetScalarsReturn, SampleFixedWeightTernaryPolynomialParams,
    SampleFixedWeightTernaryPolynomialPayload, SampleFixedWeightTernaryPolynomialReturn,
    SampleFixedWeightTernaryVectorParams, SampleFixedWeightTernaryVectorPayload,
    SampleFixedWeightTernaryVectorReturn, SampleFixedWeightTernaryVectorSuccessReturn,
    SampleGaussianPolynomialParams, SampleGaussianPolynomialPayload,
    SampleGaussianPolynomialReturn, SampleGaussianPolynomialSuccessReturn,
    SampleGaussianVectorParams, SampleGaussianVectorPayload, SampleGaussianVectorReturn,
    SampleUniformTernaryPolynomialParams, SampleUniformTernaryPolynomialPayload,
    SampleUniformTernaryPolynomialReturn, SampleUniformTernaryVectorParams,
    SampleUniformTernaryVectorPayload, SampleUniformTernaryVectorReturn,
};
use super::mock::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidthConstructorParamsOverrides,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use super::mock_conformance::{
    DiscreteGaussianConformanceCheck, DiscreteGaussianConformanceDepsOverrides,
    DiscreteGaussianConformanceError, DiscreteGaussianConformanceParamsOverrides,
    DiscreteGaussianConformancePayloadOverrides,
    DiscreteGaussianConformanceRegressionCaseOverrides, build_discrete_gaussian_conformance_deps,
    build_discrete_gaussian_conformance_params, build_discrete_gaussian_conformance_payload,
    build_discrete_gaussian_conformance_regression_case, run_discrete_gaussian_conformance,
};

struct FaultyDiscreteGaussianCapability {
    inner: DiscreteGaussianEngine,
    violated_check: DiscreteGaussianConformanceCheck,
}

impl IDiscreteGaussianCapability for FaultyDiscreteGaussianCapability {
    fn sample_gaussian_polynomial(
        &self,
        params: SampleGaussianPolynomialParams,
        payload: SampleGaussianPolynomialPayload<'_>,
    ) -> SampleGaussianPolynomialReturn {
        match self.violated_check {
            DiscreteGaussianConformanceCheck::DeterministicReplayAndDomainSeparation => {
                self.inner.sample_gaussian_polynomial(
                    SampleGaussianPolynomialParams {
                        stream_counter: 0,
                        ..params
                    },
                    SampleGaussianPolynomialPayload {
                        domain_tag: b"constant-broken-domain",
                        ..payload
                    },
                )
            }
            DiscreteGaussianConformanceCheck::DirectCdfGaussianMomentsAndTailBounds
                if params.width.uses_direct_cdf() =>
            {
                let base = self.inner.sample_gaussian_polynomial(params, payload)?.polynomial;
                let mut coeffs = base.coefficients().to_vec();
                let out_of_tail = i64::try_from(params.width.tailcut_abs_bound())
                    .expect("direct tailcut fits i64")
                    .saturating_add(5);
                coeffs[0] = out_of_tail;
                let polynomial =
                    build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                        degree: Some(params.degree),
                        coefficients: Some(coeffs),
                    });
                Ok(SampleGaussianPolynomialSuccessReturn { polynomial })
            }
            DiscreteGaussianConformanceCheck::WideRejectionGaussianMomentsAndTailBounds
                if !params.width.uses_direct_cdf() =>
            {
                let polynomial =
                    build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                        degree: Some(params.degree),
                        coefficients: Some(vec![0_i64; params.degree.degree()]),
                    });
                Ok(SampleGaussianPolynomialSuccessReturn { polynomial })
            }
            DiscreteGaussianConformanceCheck::InputBoundsAndZeroizingSecretSafety
                if payload.seed.form_descriptor().declared_byte_length()
                    < MIN_SAMPLER_SEED_BYTE_LENGTH =>
            {
                let polynomial =
                    build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                        degree: Some(params.degree),
                        coefficients: Some(vec![0_i64; params.degree.degree()]),
                    });
                Ok(SampleGaussianPolynomialSuccessReturn { polynomial })
            }
            DiscreteGaussianConformanceCheck::DirectCdfGaussianMomentsAndTailBounds
            | DiscreteGaussianConformanceCheck::WideRejectionGaussianMomentsAndTailBounds
            | DiscreteGaussianConformanceCheck::IntegerCosetTranslationInvarianceAndMemorylessReissue
            | DiscreteGaussianConformanceCheck::CenteredBinomialEta2DistributionAndBounds
            | DiscreteGaussianConformanceCheck::UniformAndFixedWeightTernaryLaws
            | DiscreteGaussianConformanceCheck::InputBoundsAndZeroizingSecretSafety => {
                self.inner.sample_gaussian_polynomial(params, payload)
            }
        }
    }

    fn sample_gaussian_vector(
        &self,
        params: SampleGaussianVectorParams,
        payload: SampleGaussianVectorPayload<'_>,
    ) -> SampleGaussianVectorReturn {
        self.inner.sample_gaussian_vector(params, payload)
    }

    fn sample_coset_scalar(
        &self,
        params: SampleCosetScalarParams,
        payload: SampleCosetScalarPayload<'_>,
    ) -> SampleCosetScalarReturn {
        self.inner.sample_coset_scalar(params, payload)
    }

    fn sample_coset_scalars(
        &self,
        params: SampleCosetScalarsParams,
        payload: SampleCosetScalarsPayload<'_>,
    ) -> SampleCosetScalarsReturn {
        self.inner.sample_coset_scalars(params, payload)
    }

    fn sample_coset_polynomial(
        &self,
        params: SampleCosetPolynomialParams,
        payload: SampleCosetPolynomialPayload<'_>,
    ) -> SampleCosetPolynomialReturn {
        if self.violated_check
            == DiscreteGaussianConformanceCheck::IntegerCosetTranslationInvarianceAndMemorylessReissue
        {
            let polynomial = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(params.degree),
                coefficients: Some(vec![0_i64; params.degree.degree()]),
            });
            return Ok(SampleCosetPolynomialSuccessReturn { polynomial });
        }
        self.inner.sample_coset_polynomial(params, payload)
    }

    fn sample_cbd2_polynomial(
        &self,
        params: SampleCbd2PolynomialParams,
        payload: SampleCbd2PolynomialPayload<'_>,
    ) -> SampleCbd2PolynomialReturn {
        if self.violated_check
            == DiscreteGaussianConformanceCheck::CenteredBinomialEta2DistributionAndBounds
        {
            let polynomial = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(params.degree),
                coefficients: Some(vec![9_i64; params.degree.degree()]),
            });
            return Ok(SampleCbd2PolynomialSuccessReturn { polynomial });
        }
        self.inner.sample_cbd2_polynomial(params, payload)
    }

    fn sample_cbd2_vector(
        &self,
        params: SampleCbd2VectorParams,
        payload: SampleCbd2VectorPayload<'_>,
    ) -> SampleCbd2VectorReturn {
        self.inner.sample_cbd2_vector(params, payload)
    }

    fn sample_uniform_ternary_polynomial(
        &self,
        params: SampleUniformTernaryPolynomialParams,
        payload: SampleUniformTernaryPolynomialPayload<'_>,
    ) -> SampleUniformTernaryPolynomialReturn {
        self.inner
            .sample_uniform_ternary_polynomial(params, payload)
    }

    fn sample_uniform_ternary_vector(
        &self,
        params: SampleUniformTernaryVectorParams,
        payload: SampleUniformTernaryVectorPayload<'_>,
    ) -> SampleUniformTernaryVectorReturn {
        self.inner.sample_uniform_ternary_vector(params, payload)
    }

    fn sample_fixed_weight_ternary_polynomial(
        &self,
        params: SampleFixedWeightTernaryPolynomialParams,
        payload: SampleFixedWeightTernaryPolynomialPayload<'_>,
    ) -> SampleFixedWeightTernaryPolynomialReturn {
        self.inner
            .sample_fixed_weight_ternary_polynomial(params, payload)
    }

    fn sample_fixed_weight_ternary_vector(
        &self,
        params: SampleFixedWeightTernaryVectorParams,
        payload: SampleFixedWeightTernaryVectorPayload<'_>,
    ) -> SampleFixedWeightTernaryVectorReturn {
        if self.violated_check == DiscreteGaussianConformanceCheck::UniformAndFixedWeightTernaryLaws
        {
            let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
                degree: Some(params.degree),
                coefficients: Some(vec![0_i64; params.degree.degree()]),
            });
            return Ok(SampleFixedWeightTernaryVectorSuccessReturn {
                polynomials: vec![zero_poly; params.polynomial_count],
            });
        }
        self.inner
            .sample_fixed_weight_ternary_vector(params, payload)
    }
}

/// Covers: CR-07@v2, CR-08, E93, E94, BRANCH-CONFORMANCE-SUCCESS, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_discrete_gaussian_conformance succeeds on DiscreteGaussianEngine and halts with the exact violated check on each defective double.
/// Arrange: DiscreteGaussianEngine and 7 FaultyDiscreteGaussianCapability doubles (one per DiscreteGaussianConformanceCheck::ALL variant).
/// Act: execute run_discrete_gaussian_conformance on DiscreteGaussianEngine and on all 7 defective capability doubles.
/// Assert: DiscreteGaussianEngine returns Ok with cases_verified == 23, and every defective double returns its exact whole DiscreteGaussianConformanceError with non-empty Display output.
#[test]
fn run_discrete_gaussian_conformance_verifies_engine_and_detects_all_seven_law_violations() {
    // Arrange
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let direct_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides::default());
    let wide_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(9),
        denominator: Some(1),
    });
    let params = build_discrete_gaussian_conformance_params(
        DiscreteGaussianConformanceParamsOverrides::default(),
    );
    let payload = build_discrete_gaussian_conformance_payload(
        DiscreteGaussianConformancePayloadOverrides::default(),
    );
    let faulty_payload =
        build_discrete_gaussian_conformance_payload(DiscreteGaussianConformancePayloadOverrides {
            widths: Some(vec![direct_width, wide_width]),
            regression_cases: Some(vec![build_discrete_gaussian_conformance_regression_case(
                DiscreteGaussianConformanceRegressionCaseOverrides {
                    degree: Some(CyclotomicDegree::Subring128),
                    ..Default::default()
                },
            )]),
        });
    let coset_check =
        DiscreteGaussianConformanceCheck::IntegerCosetTranslationInvarianceAndMemorylessReissue;
    let expected_errors = [
        DiscreteGaussianConformanceError::LawViolated {
            check: DiscreteGaussianConformanceCheck::DeterministicReplayAndDomainSeparation,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree: CyclotomicDegree::Subring128,
            width: Some(direct_width),
            sample_index: 0,
        },
        DiscreteGaussianConformanceError::LawViolated {
            check: DiscreteGaussianConformanceCheck::DirectCdfGaussianMomentsAndTailBounds,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree: CyclotomicDegree::Primary256,
            width: Some(direct_width),
            sample_index: 0,
        },
        DiscreteGaussianConformanceError::LawViolated {
            check: DiscreteGaussianConformanceCheck::WideRejectionGaussianMomentsAndTailBounds,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree: CyclotomicDegree::Primary256,
            width: Some(wide_width),
            sample_index: 0,
        },
        DiscreteGaussianConformanceError::LawViolated {
            check: coset_check,
            distribution_kind: DiscreteDistributionKind::IntegerCosetGaussian,
            degree: CyclotomicDegree::Subring128,
            width: Some(direct_width),
            sample_index: 0,
        },
        DiscreteGaussianConformanceError::LawViolated {
            check: DiscreteGaussianConformanceCheck::CenteredBinomialEta2DistributionAndBounds,
            distribution_kind: DiscreteDistributionKind::CenteredBinomialEta2,
            degree: CyclotomicDegree::Primary256,
            width: None,
            sample_index: 0,
        },
        DiscreteGaussianConformanceError::LawViolated {
            check: DiscreteGaussianConformanceCheck::UniformAndFixedWeightTernaryLaws,
            distribution_kind: DiscreteDistributionKind::FixedWeightTernary,
            degree: CyclotomicDegree::Primary256,
            width: None,
            sample_index: 0,
        },
        DiscreteGaussianConformanceError::RefusalContractBroken {
            check: DiscreteGaussianConformanceCheck::InputBoundsAndZeroizingSecretSafety,
            distribution_kind: DiscreteDistributionKind::ZeroCenteredGaussian,
            degree: CyclotomicDegree::Subring128,
            width: Some(direct_width),
            sample_index: 0,
            actual_error: None,
        },
    ];

    // Act
    let ok_res = run_discrete_gaussian_conformance(
        &build_discrete_gaussian_conformance_deps(
            &engine,
            DiscreteGaussianConformanceDepsOverrides,
        ),
        params,
        payload,
    )
    .expect("DiscreteGaussianEngine satisfies all 7 conformance laws");

    let failures: Vec<_> = DiscreteGaussianConformanceCheck::ALL
        .into_iter()
        .map(|target_check| {
            let faulty = FaultyDiscreteGaussianCapability {
                inner: engine,
                violated_check: target_check,
            };
            run_discrete_gaussian_conformance(
                &build_discrete_gaussian_conformance_deps(
                    &faulty,
                    DiscreteGaussianConformanceDepsOverrides,
                ),
                params,
                faulty_payload.clone(),
            )
        })
        .collect();

    // Assert
    assert_eq!(ok_res.cases_verified, 23);
    assert_eq!(failures.len(), expected_errors.len());
    for (result, expected_err) in failures.into_iter().zip(expected_errors) {
        let err = result.expect_err("defective capability double must fail conformance");
        assert!(!err.to_string().is_empty());
        assert_eq!(err, expected_err);
    }
} // run_discrete_gaussian_conformance_verifies_engine_and_detects_all_seven_law_violations
