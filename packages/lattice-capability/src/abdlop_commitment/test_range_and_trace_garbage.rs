//! Unit tests proving `Bin_1` approximate-range projections (`BimodalRej0` and `L2` ceiling verification) and
//! `2`-for-`1` `σ_{-1}`-trace-packed garbage evaluations (`X29`, `X31`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidthConstructorParamsOverrides,
    MIN_SAMPLER_SEED_BYTE_LENGTH, build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    CyclotomicDegree, E77_SET1_Q, LatticeRingEngineConstructorParamsOverrides,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_lattice_ring_engine,
    build_prime_ring_descriptor, build_ring_polynomial, build_signed_polynomial,
};

use super::interface::{
    AbdlopCommitmentError, AbdlopModulusRingSource, AbdlopPolynomialRepresentation,
    MAX_GARBAGE_BOOST_LAMBDA, MAX_PROJECTION_ROWS, MIN_GARBAGE_BOOST_LAMBDA,
};
use super::interface_gadget_fs::{
    IAbdlopCommitmentCapability, VerifyApproximateRangeBoundSuccessReturn,
};
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopModulusRingConstructorParamsOverrides,
    AbdlopProjectionMatrixConstructorParamsOverrides, AbdlopRingElementConstructorParamsOverrides,
    DEFAULT_ABDLOP_DOMAIN_TAG, DEFAULT_ABDLOP_TEST_SEED, build_abdlop_commitment_engine,
    build_abdlop_modulus_ring, build_abdlop_projection_matrix, build_abdlop_ring_element,
};
use super::mock_gadget_fs::{
    PackTraceGarbageEvaluationsParamsOverrides, PackTraceGarbageEvaluationsPayloadOverrides,
    ProjectApproximateRangeParamsOverrides, ProjectApproximateRangePayloadOverrides,
    VerifyApproximateRangeBoundParamsOverrides, VerifyApproximateRangeBoundPayloadOverrides,
    VerifyTraceGarbageVanishingParamsOverrides, VerifyTraceGarbageVanishingPayloadOverrides,
    build_pack_trace_garbage_evaluations_params, build_pack_trace_garbage_evaluations_payload,
    build_project_approximate_range_params, build_project_approximate_range_payload,
    build_verify_approximate_range_bound_params, build_verify_approximate_range_bound_payload,
    build_verify_trace_garbage_vanishing_params, build_verify_trace_garbage_vanishing_payload,
};

/// Covers: X29, BRANCH-PROJECT-RANGE-INPUT-INVALID, BRANCH-PROJECT-RANGE-REJECTION-OR-NORM-FAILURE, BRANCH-PROJECT-RANGE-SUCCESS, BRANCH-VERIFY-RANGE-SHAPE-OR-OVERFLOW, BRANCH-VERIFY-RANGE-NORM-EXCEEDED, BRANCH-VERIFY-RANGE-SUCCESS
/// Contract: project_approximate_range and verify_approximate_range_bound enforce bimodal sign {-1, 1}, matrix/mask dimensions, BimodalRej0 acceptance, and exact L2 norm ceilings.
/// Arrange: Subring128 128x128 Bin_1 projection matrix, witness [2, 0, 0, 0, -1, 0, ...] and mask [3; 128] yielding z^(e) = [2; 128] (L2^2 == 512), invalid bimodal_sign 0, boundary ceilings 511 and 512, and unaligned verify rows 130.
/// Act: invoke project_approximate_range and verify_approximate_range_bound across invalid sign, ceiling 511, exact ceiling 512, invalid verify rows 130, verify ceiling 511, and exact verify ceiling 512.
/// Assert: sign 0 returns InvalidBimodalSign, ceiling 511 returns exact ProjectionNormExceeded(511, 512), ceiling 512 emits z^(e) verifying with exact l2_norm_squared == 512, and invalid rows 130 returns ProjectionRowsInvalid.
#[test]
fn approximate_range_projection_and_verification_enforce_bimodal_sign_dimensions_and_l2_bounds() {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_ABDLOP_TEST_SEED.to_vec()),
    });
    let proj_matrix =
        build_abdlop_projection_matrix(AbdlopProjectionMatrixConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(128),
            projected_columns: Some(128),
            entries: None,
        });
    let mut w_c = vec![0_i64; 128];
    w_c[0] = 2;
    w_c[4] = -1;
    let witness = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(w_c),
    });
    let mask_ye = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![3_i64; 128]),
    });
    let width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(256),
        denominator: Some(1),
    });

    // Act
    let sign_err = engine.project_approximate_range(
        build_project_approximate_range_params(ProjectApproximateRangeParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(128),
            bimodal_sign: Some(0),
            width: Some(width),
            ..Default::default()
        }),
        build_project_approximate_range_payload(
            &seed,
            DEFAULT_ABDLOP_DOMAIN_TAG,
            &proj_matrix,
            std::slice::from_ref(&witness),
            std::slice::from_ref(&mask_ye),
            ProjectApproximateRangePayloadOverrides,
        ),
    );

    let mut tight_err = None;
    let mut accepted_proj = None;
    for counter in 0..32_u64 {
        let tight_res = engine.project_approximate_range(
            build_project_approximate_range_params(ProjectApproximateRangeParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                projection_rows: Some(128),
                bimodal_sign: Some(-1),
                width: Some(width),
                max_projection_l2_squared: Some(511),
                stream_counter: Some(counter),
            }),
            build_project_approximate_range_payload(
                &seed,
                DEFAULT_ABDLOP_DOMAIN_TAG,
                &proj_matrix,
                std::slice::from_ref(&witness),
                std::slice::from_ref(&mask_ye),
                ProjectApproximateRangePayloadOverrides,
            ),
        );
        if tight_res
            != Err(AbdlopCommitmentError::RejectionSampleAborted {
                mode: super::interface::RejectionSamplingMode::BimodalRej0,
            })
        {
            tight_err = tight_res.err();
            let ok = engine
                .project_approximate_range(
                    build_project_approximate_range_params(
                        ProjectApproximateRangeParamsOverrides {
                            degree: Some(CyclotomicDegree::Subring128),
                            projection_rows: Some(128),
                            bimodal_sign: Some(-1),
                            width: Some(width),
                            max_projection_l2_squared: Some(512),
                            stream_counter: Some(counter),
                        },
                    ),
                    build_project_approximate_range_payload(
                        &seed,
                        DEFAULT_ABDLOP_DOMAIN_TAG,
                        &proj_matrix,
                        std::slice::from_ref(&witness),
                        std::slice::from_ref(&mask_ye),
                        ProjectApproximateRangePayloadOverrides,
                    ),
                )
                .expect("exact bound 512 succeeds on accepted BimodalRej0 trial")
                .projected_response;
            accepted_proj = Some(ok);
            break;
        }
    }
    let projected_response = accepted_proj.expect("accepted projection produced");

    let verify_shape_err = engine.verify_approximate_range_bound(
        build_verify_approximate_range_bound_params(VerifyApproximateRangeBoundParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(130),
            max_projection_l2_squared: Some(512),
        }),
        build_verify_approximate_range_bound_payload(
            &projected_response,
            VerifyApproximateRangeBoundPayloadOverrides,
        ),
    );
    let verify_norm_err = engine.verify_approximate_range_bound(
        build_verify_approximate_range_bound_params(VerifyApproximateRangeBoundParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(128),
            max_projection_l2_squared: Some(511),
        }),
        build_verify_approximate_range_bound_payload(
            &projected_response,
            VerifyApproximateRangeBoundPayloadOverrides,
        ),
    );
    let verify_ok = engine.verify_approximate_range_bound(
        build_verify_approximate_range_bound_params(VerifyApproximateRangeBoundParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            projection_rows: Some(128),
            max_projection_l2_squared: Some(512),
        }),
        build_verify_approximate_range_bound_payload(
            &projected_response,
            VerifyApproximateRangeBoundPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        sign_err,
        Err(AbdlopCommitmentError::InvalidBimodalSign { actual_sign: 0 })
    );
    assert_eq!(
        tight_err,
        Some(AbdlopCommitmentError::ProjectionNormExceeded {
            max_l2_squared: 511,
            actual_l2_squared: 512,
        })
    );
    assert_eq!(
        verify_shape_err,
        Err(AbdlopCommitmentError::ProjectionRowsInvalid {
            degree: CyclotomicDegree::Subring128,
            max_rows: MAX_PROJECTION_ROWS,
            actual_rows: 130,
        })
    );
    assert_eq!(
        verify_norm_err,
        Err(AbdlopCommitmentError::ProjectionNormExceeded {
            max_l2_squared: 511,
            actual_l2_squared: 512,
        })
    );
    assert_eq!(
        verify_ok,
        Ok(VerifyApproximateRangeBoundSuccessReturn {
            l2_norm_squared: 512,
        })
    );
} // approximate_range_projection_and_verification_enforce_bimodal_sign_dimensions_and_l2_bounds

/// Covers: X29, X31, BRANCH-TRACE-GARBAGE-PACK-INVALID, BRANCH-TRACE-GARBAGE-PACK-SUCCESS, BRANCH-TRACE-GARBAGE-VERIFY-SHAPE-MISMATCH, BRANCH-TRACE-GARBAGE-VERIFY-NONZERO, BRANCH-TRACE-GARBAGE-VERIFY-SUCCESS
/// Contract: pack_trace_garbage_evaluations and verify_trace_garbage_vanishing enforce even lambda, g_j[0] == g_j[d/2] == 0 anchor vanishing, and 2-for-1 Tr(a) + X^(d/2)*Tr(b) packing.
/// Arrange: Subring128 ring over E77_SET1_Q, odd lambda 3, garbage mask with nonzero d/2 = 64 anchor, valid mask g (g[0]=g[64]=0), zero-constant pairs (a_0=0, b_0=0), and tampered b_0=9 pair.
/// Act: invoke pack_trace_garbage_evaluations and verify_trace_garbage_vanishing across odd lambda, nonzero g[64], valid zero-constant pairs, wrong verify count, and tampered b_0=9 pair.
/// Assert: odd lambda returns GarbageBoostLambdaInvalid, nonzero g[64] returns GarbageMaskNonZeroAnchor(0, 64), valid pairs verify with verified_pair_count == 1, and tampered b_0=9 fails at (0, 64).
#[test]
fn trace_garbage_packing_and_vanishing_enforce_anchor_zeros_and_detect_nonzero_middle_evaluation() {
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let d128_desc = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET1_Q),
    });
    let d128_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(d128_desc.clone())),
    });

    let mut bad_g_c = vec![5_u64; 128];
    bad_g_c[0] = 0;
    bad_g_c[64] = 7;
    let bad_g = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(d128_ring.clone()),
        polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
                ring: Some(d128_desc.clone()),
                coefficients: Some(bad_g_c),
            }),
        )),
    });

    let mut valid_g_c = vec![5_u64; 128];
    valid_g_c[0] = 0;
    valid_g_c[64] = 0;
    let valid_g = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(d128_ring.clone()),
        polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
                ring: Some(d128_desc.clone()),
                coefficients: Some(valid_g_c),
            }),
        )),
    });

    let mut a_zero_c = vec![11_u64; 128];
    a_zero_c[0] = 0;
    let a_zero = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(d128_ring.clone()),
        polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
                ring: Some(d128_desc.clone()),
                coefficients: Some(a_zero_c),
            }),
        )),
    });
    let mut b_nonzero_c = vec![11_u64; 128];
    b_nonzero_c[0] = 9;
    let b_nonzero = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(d128_ring.clone()),
        polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
                ring: Some(d128_desc),
                coefficients: Some(b_nonzero_c),
            }),
        )),
    });

    // Act
    let odd_err = engine.pack_trace_garbage_evaluations(
        build_pack_trace_garbage_evaluations_params(PackTraceGarbageEvaluationsParamsOverrides {
            modulus_ring: Some(d128_ring.clone()),
            garbage_boost_lambda: Some(3),
        }),
        build_pack_trace_garbage_evaluations_payload(
            std::slice::from_ref(&valid_g),
            &[a_zero.clone(), a_zero.clone()],
            PackTraceGarbageEvaluationsPayloadOverrides,
        ),
    );
    let anchor_err = engine.pack_trace_garbage_evaluations(
        build_pack_trace_garbage_evaluations_params(PackTraceGarbageEvaluationsParamsOverrides {
            modulus_ring: Some(d128_ring.clone()),
            garbage_boost_lambda: Some(2),
        }),
        build_pack_trace_garbage_evaluations_payload(
            std::slice::from_ref(&bad_g),
            &[a_zero.clone(), a_zero.clone()],
            PackTraceGarbageEvaluationsPayloadOverrides,
        ),
    );
    let packed_ok = engine
        .pack_trace_garbage_evaluations(
            build_pack_trace_garbage_evaluations_params(
                PackTraceGarbageEvaluationsParamsOverrides {
                    modulus_ring: Some(d128_ring.clone()),
                    garbage_boost_lambda: Some(2),
                },
            ),
            build_pack_trace_garbage_evaluations_payload(
                std::slice::from_ref(&valid_g),
                &[a_zero.clone(), a_zero.clone()],
                PackTraceGarbageEvaluationsPayloadOverrides,
            ),
        )
        .expect("valid garbage and zero-constant pairs pack")
        .packed_evaluations;
    let packed_bad_b = engine
        .pack_trace_garbage_evaluations(
            build_pack_trace_garbage_evaluations_params(
                PackTraceGarbageEvaluationsParamsOverrides {
                    modulus_ring: Some(d128_ring.clone()),
                    garbage_boost_lambda: Some(2),
                },
            ),
            build_pack_trace_garbage_evaluations_payload(
                std::slice::from_ref(&valid_g),
                &[a_zero, b_nonzero],
                PackTraceGarbageEvaluationsPayloadOverrides,
            ),
        )
        .expect("packs nonzero b_0 into index d/2 = 64")
        .packed_evaluations;

    let verify_shape_err = engine.verify_trace_garbage_vanishing(
        build_verify_trace_garbage_vanishing_params(VerifyTraceGarbageVanishingParamsOverrides {
            modulus_ring: Some(d128_ring.clone()),
            garbage_boost_lambda: Some(4),
        }),
        build_verify_trace_garbage_vanishing_payload(
            &packed_ok,
            VerifyTraceGarbageVanishingPayloadOverrides,
        ),
    );
    let verify_nonzero_err = engine.verify_trace_garbage_vanishing(
        build_verify_trace_garbage_vanishing_params(VerifyTraceGarbageVanishingParamsOverrides {
            modulus_ring: Some(d128_ring.clone()),
            garbage_boost_lambda: Some(2),
        }),
        build_verify_trace_garbage_vanishing_payload(
            &packed_bad_b,
            VerifyTraceGarbageVanishingPayloadOverrides,
        ),
    );
    let verify_ok = engine
        .verify_trace_garbage_vanishing(
            build_verify_trace_garbage_vanishing_params(
                VerifyTraceGarbageVanishingParamsOverrides {
                    modulus_ring: Some(d128_ring),
                    garbage_boost_lambda: Some(2),
                },
            ),
            build_verify_trace_garbage_vanishing_payload(
                &packed_ok,
                VerifyTraceGarbageVanishingPayloadOverrides,
            ),
        )
        .expect("vanishing trace-packed evaluation verifies");

    // Assert
    assert_eq!(
        odd_err,
        Err(AbdlopCommitmentError::GarbageBoostLambdaInvalid {
            min_lambda: MIN_GARBAGE_BOOST_LAMBDA,
            max_lambda: MAX_GARBAGE_BOOST_LAMBDA,
            actual_lambda: 3,
        })
    );
    assert_eq!(
        anchor_err,
        Err(AbdlopCommitmentError::GarbageMaskNonZeroAnchor {
            polynomial_index: 0,
            coefficient_index: 64,
        })
    );
    assert_eq!(
        verify_shape_err,
        Err(AbdlopCommitmentError::VectorLengthMismatch {
            expected_length: 2,
            actual_length: 1,
        })
    );
    assert_eq!(
        verify_nonzero_err,
        Err(AbdlopCommitmentError::TraceGarbageEvaluationNonZero {
            polynomial_index: 0,
            coefficient_index: 64,
        })
    );
    assert_eq!(verify_ok.verified_pair_count, 1);
} // trace_garbage_packing_and_vanishing_enforce_anchor_zeros_and_detect_nonzero_middle_evaluation
