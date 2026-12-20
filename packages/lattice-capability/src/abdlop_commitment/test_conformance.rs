//! Unit tests proving [`super::run_abdlop_commitment_conformance`] across [`super::AbdlopCommitmentEngine`] and
//! defective capability doubles covering all `7` [`super::AbdlopCommitmentConformanceCheck`] laws.

#![allow(clippy::expect_used)]

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptorConstructorParamsOverrides, CyclotomicDegree, E77_SET1_Q, E77_SET2_P,
    LatticeRingEngineConstructorParamsOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    build_composite_crt_ring_descriptor, build_lattice_ring_engine, build_prime_ring_descriptor,
};

use super::interface::{
    AbdlopBindingRegime, AbdlopCommitmentEngine, AbdlopModulusRingSource,
    SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use super::interface_gadget_fs::{
    ConjugateInnerProductParams, ConjugateInnerProductPayload, ConjugateInnerProductReturn,
    DecomposeExactL2NormSlackParams, DecomposeExactL2NormSlackPayload,
    DecomposeExactL2NormSlackReturn, DeriveAggregationStageChallengeParams,
    DeriveAggregationStageChallengePayload, DeriveAggregationStageChallengeReturn,
    DeriveBatchingStageChallengeParams, DeriveBatchingStageChallengePayload,
    DeriveBatchingStageChallengeReturn, DeriveChallengeStageSymmetricParams,
    DeriveChallengeStageSymmetricPayload, DeriveChallengeStageSymmetricReturn,
    DeriveProjectionStageChallengeParams, DeriveProjectionStageChallengePayload,
    DeriveProjectionStageChallengeReturn, EvaluateExactNormResidualsParams,
    EvaluateExactNormResidualsPayload, EvaluateExactNormResidualsReturn,
    EvaluateExactNormResidualsSuccessReturn, IAbdlopCommitmentCapability,
    PackTraceGarbageEvaluationsParams, PackTraceGarbageEvaluationsPayload,
    PackTraceGarbageEvaluationsReturn, ProjectApproximateRangeParams,
    ProjectApproximateRangePayload, ProjectApproximateRangeReturn,
    ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
    ValidateSymmetricChallengeReturn, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyApproximateRangeBoundReturn,
    VerifyTraceGarbageVanishingParams, VerifyTraceGarbageVanishingPayload,
    VerifyTraceGarbageVanishingReturn, VerifyTraceGarbageVanishingSuccessReturn,
};
use super::interface_ops::{
    CommitMessagesParams, CommitMessagesPayload, CommitMessagesReturn, ComputeMaskedRoundParams,
    ComputeMaskedRoundPayload, ComputeMaskedRoundReturn, ComputeOpeningResponseParams,
    ComputeOpeningResponsePayload, ComputeOpeningResponseReturn, DecodeCommitmentFrameParams,
    DecodeCommitmentFramePayload, DecodeCommitmentFrameReturn, DecodeCommitmentFrameSuccessReturn,
    EncodeCommitmentFrameParams, EncodeCommitmentFramePayload, EncodeCommitmentFrameReturn,
    EvaluateRejectionSampleParams, EvaluateRejectionSamplePayload, EvaluateRejectionSampleReturn,
    ExpandPublicMatrixParams, ExpandPublicMatrixPayload, ExpandPublicMatrixReturn,
    SampleAbdlopMasksParams, SampleAbdlopMasksPayload, SampleAbdlopMasksReturn,
    VerifyOpeningRelationParams, VerifyOpeningRelationPayload, VerifyOpeningRelationReturn,
    VerifyOpeningRelationSuccessReturn,
};
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopCommitmentOverrides,
    AbdlopModulusRingConstructorParamsOverrides, AbdlopParameterSetConstructorParamsOverrides,
    AbdlopRingElementConstructorParamsOverrides, build_abdlop_commitment,
    build_abdlop_commitment_engine, build_abdlop_modulus_ring, build_abdlop_parameter_set,
    build_abdlop_ring_element,
};
use super::mock_conformance::{
    AbdlopCommitmentConformanceCheck, AbdlopCommitmentConformanceDepsOverrides,
    AbdlopCommitmentConformanceError, AbdlopCommitmentConformanceParamsOverrides,
    AbdlopCommitmentConformancePayloadOverrides,
    AbdlopCommitmentConformanceRegressionCaseOverrides, build_abdlop_commitment_conformance_deps,
    build_abdlop_commitment_conformance_params, build_abdlop_commitment_conformance_payload,
    build_abdlop_commitment_conformance_regression_case, run_abdlop_commitment_conformance,
};

struct FaultyAbdlopCommitmentCapability {
    inner: AbdlopCommitmentEngine,
    violated_check: AbdlopCommitmentConformanceCheck,
}

impl IAbdlopCommitmentCapability for FaultyAbdlopCommitmentCapability {
    fn expand_public_matrix(
        &self,
        params: ExpandPublicMatrixParams,
        payload: ExpandPublicMatrixPayload<'_>,
    ) -> ExpandPublicMatrixReturn {
        if self.violated_check
            == AbdlopCommitmentConformanceCheck::PublicMatrixDeterminismAndDomainSeparation
        {
            return self.inner.expand_public_matrix(
                params,
                ExpandPublicMatrixPayload {
                    domain_tag: b"constant-broken-domain",
                },
            );
        }
        self.inner.expand_public_matrix(params, payload)
    }

    fn sample_abdlop_randomness_and_masks(
        &self,
        params: SampleAbdlopMasksParams,
        payload: SampleAbdlopMasksPayload<'_>,
    ) -> SampleAbdlopMasksReturn {
        self.inner
            .sample_abdlop_randomness_and_masks(params, payload)
    }

    fn commit_messages(
        &self,
        params: CommitMessagesParams,
        payload: CommitMessagesPayload<'_>,
    ) -> CommitMessagesReturn {
        self.inner.commit_messages(params, payload)
    }

    fn compute_masked_commitment_round(
        &self,
        params: ComputeMaskedRoundParams,
        payload: ComputeMaskedRoundPayload<'_>,
    ) -> ComputeMaskedRoundReturn {
        self.inner.compute_masked_commitment_round(params, payload)
    }

    fn evaluate_rejection_sample(
        &self,
        params: EvaluateRejectionSampleParams,
        payload: EvaluateRejectionSamplePayload<'_>,
    ) -> EvaluateRejectionSampleReturn {
        self.inner.evaluate_rejection_sample(params, payload)
    }

    fn compute_opening_response(
        &self,
        params: ComputeOpeningResponseParams,
        payload: ComputeOpeningResponsePayload<'_>,
    ) -> ComputeOpeningResponseReturn {
        self.inner.compute_opening_response(params, payload)
    }

    fn verify_opening_relation(
        &self,
        params: VerifyOpeningRelationParams,
        payload: VerifyOpeningRelationPayload<'_>,
    ) -> VerifyOpeningRelationReturn {
        if (self.violated_check
            == AbdlopCommitmentConformanceCheck::RegimeBCompressedCommitHintAndOpeningRoundTrip
            && params.abdlop.regime() == AbdlopBindingRegime::CompressingRegimeB)
            || (self.violated_check
                == AbdlopCommitmentConformanceCheck::RegimeAStatisticallyBindingCommitAndOpeningRoundTrip
                && params.abdlop.regime() == AbdlopBindingRegime::StatisticallyBindingRegimeA)
        {
            return Ok(VerifyOpeningRelationSuccessReturn {
                verified_ajtai_rows: 0,
            });
        }
        self.inner.verify_opening_relation(params, payload)
    }

    fn encode_commitment_frame(
        &self,
        params: EncodeCommitmentFrameParams,
        payload: EncodeCommitmentFramePayload<'_>,
    ) -> EncodeCommitmentFrameReturn {
        self.inner.encode_commitment_frame(params, payload)
    }

    fn decode_commitment_frame(
        &self,
        params: DecodeCommitmentFrameParams,
        payload: DecodeCommitmentFramePayload<'_>,
    ) -> DecodeCommitmentFrameReturn {
        let abdlop_clone = params.abdlop.clone();
        match self.inner.decode_commitment_frame(params, payload) {
            Ok(ok) => Ok(ok),
            Err(err) => {
                if self.violated_check
                    == AbdlopCommitmentConformanceCheck::CommitmentFieldFrameRoundTripAndSecretSafety
                {
                    let bogus = build_abdlop_commitment(AbdlopCommitmentOverrides {
                        abdlop: Some(abdlop_clone),
                        ..Default::default()
                    });
                    Ok(DecodeCommitmentFrameSuccessReturn { commitment: bogus })
                } else {
                    Err(err)
                }
            }
        }
    }

    fn conjugate_inner_product(
        &self,
        params: ConjugateInnerProductParams,
        payload: ConjugateInnerProductPayload<'_>,
    ) -> ConjugateInnerProductReturn {
        self.inner.conjugate_inner_product(params, payload)
    }

    fn decompose_exact_l2_norm_slack(
        &self,
        params: DecomposeExactL2NormSlackParams,
        payload: DecomposeExactL2NormSlackPayload<'_>,
    ) -> DecomposeExactL2NormSlackReturn {
        self.inner.decompose_exact_l2_norm_slack(params, payload)
    }

    fn evaluate_exact_norm_residuals(
        &self,
        params: EvaluateExactNormResidualsParams,
        payload: EvaluateExactNormResidualsPayload<'_>,
    ) -> EvaluateExactNormResidualsReturn {
        if self.violated_check
            == AbdlopCommitmentConformanceCheck::ExactBinaryNormGadgetZeroSlackAndWrapFreeLifting
        {
            let nonzero_el =
                build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
                    modulus_ring: Some(params.modulus_ring),
                    polynomial: None,
                });
            return Ok(EvaluateExactNormResidualsSuccessReturn {
                binary_residual: nonzero_el.clone(),
                norm_residuals: vec![nonzero_el; payload.claims.len()],
            });
        }
        self.inner.evaluate_exact_norm_residuals(params, payload)
    }

    fn project_approximate_range(
        &self,
        params: ProjectApproximateRangeParams,
        payload: ProjectApproximateRangePayload<'_>,
    ) -> ProjectApproximateRangeReturn {
        self.inner.project_approximate_range(params, payload)
    }

    fn verify_approximate_range_bound(
        &self,
        params: VerifyApproximateRangeBoundParams,
        payload: VerifyApproximateRangeBoundPayload<'_>,
    ) -> VerifyApproximateRangeBoundReturn {
        self.inner.verify_approximate_range_bound(params, payload)
    }

    fn pack_trace_garbage_evaluations(
        &self,
        params: PackTraceGarbageEvaluationsParams,
        payload: PackTraceGarbageEvaluationsPayload<'_>,
    ) -> PackTraceGarbageEvaluationsReturn {
        self.inner.pack_trace_garbage_evaluations(params, payload)
    }

    fn verify_trace_garbage_vanishing(
        &self,
        params: VerifyTraceGarbageVanishingParams,
        payload: VerifyTraceGarbageVanishingPayload<'_>,
    ) -> VerifyTraceGarbageVanishingReturn {
        if self.violated_check
            == AbdlopCommitmentConformanceCheck::ApproximateRangeProjectionAndTraceGarbageLaws
        {
            return Ok(VerifyTraceGarbageVanishingSuccessReturn {
                verified_pair_count: 0,
            });
        }
        self.inner.verify_trace_garbage_vanishing(params, payload)
    }

    fn derive_projection_stage_challenge(
        &self,
        params: DeriveProjectionStageChallengeParams,
        payload: DeriveProjectionStageChallengePayload<'_>,
    ) -> DeriveProjectionStageChallengeReturn {
        if self.violated_check
            == AbdlopCommitmentConformanceCheck::E84RoundChainedQromFiatShamirAndZeroParallelRepetition
            && params.execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT
        {
            return self.inner.derive_projection_stage_challenge(
                DeriveProjectionStageChallengeParams {
                    execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
                    ..params
                },
                payload,
            );
        }
        self.inner
            .derive_projection_stage_challenge(params, payload)
    }

    fn derive_aggregation_stage_challenge(
        &self,
        params: DeriveAggregationStageChallengeParams,
        payload: DeriveAggregationStageChallengePayload<'_>,
    ) -> DeriveAggregationStageChallengeReturn {
        self.inner
            .derive_aggregation_stage_challenge(params, payload)
    }

    fn derive_batching_stage_challenge(
        &self,
        params: DeriveBatchingStageChallengeParams,
        payload: DeriveBatchingStageChallengePayload<'_>,
    ) -> DeriveBatchingStageChallengeReturn {
        self.inner.derive_batching_stage_challenge(params, payload)
    }

    fn derive_challenge_stage_symmetric(
        &self,
        params: DeriveChallengeStageSymmetricParams,
        payload: DeriveChallengeStageSymmetricPayload<'_>,
    ) -> DeriveChallengeStageSymmetricReturn {
        self.inner.derive_challenge_stage_symmetric(params, payload)
    }

    fn validate_symmetric_challenge(
        &self,
        params: ValidateSymmetricChallengeParams,
        payload: ValidateSymmetricChallengePayload<'_>,
    ) -> ValidateSymmetricChallengeReturn {
        self.inner.validate_symmetric_challenge(params, payload)
    }
}

/// Covers: CR-09@v2, CR-11, X29, X31, BRANCH-CONFORMANCE-SUCCESS, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_abdlop_commitment_conformance succeeds across Primary256/Subring128 SinglePrime/CompositeCrt RegimeB/RegimeA sets and detects all 7 law violations.
/// Arrange: AbdlopCommitmentEngine and 7 FaultyAbdlopCommitmentCapability doubles (one per AbdlopCommitmentConformanceCheck::ALL variant).
/// Act: execute run_abdlop_commitment_conformance on AbdlopCommitmentEngine and on all 7 defective doubles.
/// Assert: AbdlopCommitmentEngine returns Ok(cases_verified == 6), and every defective double returns its exact whole AbdlopCommitmentConformanceError with non-empty Display output.
#[test]
fn run_abdlop_commitment_conformance_verifies_engine_and_detects_all_seven_law_violations() {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let params = build_abdlop_commitment_conformance_params(
        AbdlopCommitmentConformanceParamsOverrides::default(),
    );
    let payload = build_abdlop_commitment_conformance_payload(
        AbdlopCommitmentConformancePayloadOverrides::default(),
    );

    let d128_single = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET1_Q),
            }),
        )),
    });
    let d128_crt = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides {
                    primary_ring: Some(build_prime_ring_descriptor(
                        PrimeRingDescriptorConstructorParamsOverrides {
                            degree: Some(CyclotomicDegree::Subring128),
                            modulus: Some(E77_SET2_P),
                        },
                    )),
                    auxiliary_ring: None,
                },
            ),
        )),
    });
    let reg_b = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::CompressingRegimeB),
        modulus_ring: Some(d128_single.clone()),
        ..Default::default()
    });
    let reg_a = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
        modulus_ring: Some(d128_crt.clone()),
        ..Default::default()
    });
    let faulty_payload =
        build_abdlop_commitment_conformance_payload(AbdlopCommitmentConformancePayloadOverrides {
            parameter_sets: Some(vec![reg_b.clone(), reg_a.clone()]),
            regression_cases: Some(vec![
                build_abdlop_commitment_conformance_regression_case(
                    AbdlopCommitmentConformanceRegressionCaseOverrides {
                        abdlop: Some(reg_b),
                        ..Default::default()
                    },
                ),
                build_abdlop_commitment_conformance_regression_case(
                    AbdlopCommitmentConformanceRegressionCaseOverrides {
                        abdlop: Some(reg_a),
                        ..Default::default()
                    },
                ),
            ]),
        });

    let expected_errors = [
        AbdlopCommitmentConformanceError::LawViolated {
            check: AbdlopCommitmentConformanceCheck::PublicMatrixDeterminismAndDomainSeparation,
            regime: AbdlopBindingRegime::CompressingRegimeB,
            modulus_ring: d128_single.clone(),
            sample_index: 0,
        },
        AbdlopCommitmentConformanceError::LawViolated {
            check: AbdlopCommitmentConformanceCheck::RegimeBCompressedCommitHintAndOpeningRoundTrip,
            regime: AbdlopBindingRegime::CompressingRegimeB,
            modulus_ring: d128_single.clone(),
            sample_index: 0,
        },
        AbdlopCommitmentConformanceError::LawViolated {
            check: AbdlopCommitmentConformanceCheck::RegimeAStatisticallyBindingCommitAndOpeningRoundTrip,
            regime: AbdlopBindingRegime::StatisticallyBindingRegimeA,
            modulus_ring: d128_crt,
            sample_index: 1,
        },
        AbdlopCommitmentConformanceError::LawViolated {
            check: AbdlopCommitmentConformanceCheck::ExactBinaryNormGadgetZeroSlackAndWrapFreeLifting,
            regime: AbdlopBindingRegime::CompressingRegimeB,
            modulus_ring: d128_single.clone(),
            sample_index: 0,
        },
        AbdlopCommitmentConformanceError::LawViolated {
            check: AbdlopCommitmentConformanceCheck::ApproximateRangeProjectionAndTraceGarbageLaws,
            regime: AbdlopBindingRegime::CompressingRegimeB,
            modulus_ring: d128_single.clone(),
            sample_index: 0,
        },
        AbdlopCommitmentConformanceError::RefusalContractBroken {
            check: AbdlopCommitmentConformanceCheck::E84RoundChainedQromFiatShamirAndZeroParallelRepetition,
            regime: AbdlopBindingRegime::CompressingRegimeB,
            modulus_ring: d128_single.clone(),
            sample_index: 0,
            actual_error: None,
        },
        AbdlopCommitmentConformanceError::RefusalContractBroken {
            check: AbdlopCommitmentConformanceCheck::CommitmentFieldFrameRoundTripAndSecretSafety,
            regime: AbdlopBindingRegime::CompressingRegimeB,
            modulus_ring: d128_single,
            sample_index: 0,
            actual_error: None,
        },
    ];

    // Act
    let ok_res = run_abdlop_commitment_conformance(
        &build_abdlop_commitment_conformance_deps(
            &engine,
            AbdlopCommitmentConformanceDepsOverrides,
        ),
        params,
        payload,
    )
    .expect("AbdlopCommitmentEngine satisfies all 7 conformance laws");

    let failures: Vec<_> = AbdlopCommitmentConformanceCheck::ALL
        .into_iter()
        .map(|target_check| {
            let faulty = FaultyAbdlopCommitmentCapability {
                inner: engine,
                violated_check: target_check,
            };
            run_abdlop_commitment_conformance(
                &build_abdlop_commitment_conformance_deps(
                    &faulty,
                    AbdlopCommitmentConformanceDepsOverrides,
                ),
                params,
                faulty_payload.clone(),
            )
        })
        .collect();

    // Assert
    assert_eq!(ok_res.cases_verified, 6);
    assert_eq!(failures.len(), expected_errors.len());
    for (res, expected) in failures.into_iter().zip(expected_errors) {
        let err = res.expect_err("defective capability double must fail conformance");
        assert!(!err.to_string().is_empty());
        assert_eq!(err, expected);
    }
} // run_abdlop_commitment_conformance_verifies_engine_and_detects_all_seven_law_violations
