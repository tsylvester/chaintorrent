//! Unit tests proving `σ_{-1}`-conjugate inner products and exact (`c_bar = 1, α_slack = 1`) binary-decomposition
//! `L2` norm slack and residual lifting (`X29`).

#![allow(clippy::expect_used)]

use std::error::Error;

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptorConstructorParamsOverrides, CyclotomicDegree, E77_SET1_Q, E77_SET2_P,
    LatticeRingEngineConstructorParamsOverrides, LatticeRingError, MAX_MODULE_DIMENSION,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_composite_crt_ring_descriptor,
    build_lattice_ring_engine, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};

use super::interface::{
    AbdlopCommitmentError, AbdlopModulusRingSource, AbdlopPolynomialRepresentation,
};
use super::interface_gadget_fs::IAbdlopCommitmentCapability;
use super::mock::{
    AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopModulusRingConstructorParamsOverrides,
    AbdlopRingElementConstructorParamsOverrides, ExactNormClaimOverrides,
    build_abdlop_commitment_engine, build_abdlop_modulus_ring, build_abdlop_ring_element,
    build_exact_norm_claim,
};
use super::mock_gadget_fs::{
    ConjugateInnerProductParamsOverrides, ConjugateInnerProductPayloadOverrides,
    DecomposeExactL2NormSlackParamsOverrides, DecomposeExactL2NormSlackPayloadOverrides,
    EvaluateExactNormResidualsParamsOverrides, EvaluateExactNormResidualsPayloadOverrides,
    build_conjugate_inner_product_params, build_conjugate_inner_product_payload,
    build_decompose_exact_l2_norm_slack_params, build_decompose_exact_l2_norm_slack_payload,
    build_evaluate_exact_norm_residuals_params, build_evaluate_exact_norm_residuals_payload,
};

/// Covers: X29, BRANCH-CONJUGATE-INNER-PRODUCT-MISMATCH, BRANCH-CONJUGATE-INNER-PRODUCT-SUCCESS
/// Contract: conjugate_inner_product refuses empty, mismatched-length, or mismatched-ring slices and places Euclidean <lhs, rhs> mod q at coefficient 0.
/// Arrange: Subring128 ring over E77_SET1_Q, u = [3 + 4 X + 5 X^127], v = [2 + 6 X + 7 X^127] (<u, v> = 6 + 24 + 35 = 65), empty slice, and Primary256 element.
/// Act: invoke conjugate_inner_product on empty slice, mismatched-ring element, and valid (u, v).
/// Assert: empty returns VectorLengthMismatch, Primary256 element returns ModulusRingMismatch, and valid T(u, v) has constant coefficient 65.
#[test]
fn conjugate_inner_product_enforces_lengths_and_rings_and_places_inner_product_at_constant_term() {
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
    let d256_el = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides::default());

    let mut u_c = vec![0_u64; 128];
    u_c[0] = 3;
    u_c[1] = 4;
    u_c[127] = 5;
    let mut v_c = vec![0_u64; 128];
    v_c[0] = 2;
    v_c[1] = 6;
    v_c[127] = 7;
    let u_el = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(d128_ring.clone()),
        polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
                ring: Some(d128_desc.clone()),
                coefficients: Some(u_c),
            }),
        )),
    });
    let v_el = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(d128_ring.clone()),
        polynomial: Some(AbdlopPolynomialRepresentation::SinglePrime(
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
                ring: Some(d128_desc),
                coefficients: Some(v_c),
            }),
        )),
    });

    // Act
    let empty_err = engine.conjugate_inner_product(
        build_conjugate_inner_product_params(ConjugateInnerProductParamsOverrides {
            modulus_ring: Some(d128_ring.clone()),
        }),
        build_conjugate_inner_product_payload(&[], &[], ConjugateInnerProductPayloadOverrides),
    );
    let ring_err = engine.conjugate_inner_product(
        build_conjugate_inner_product_params(ConjugateInnerProductParamsOverrides {
            modulus_ring: Some(d128_ring.clone()),
        }),
        build_conjugate_inner_product_payload(
            std::slice::from_ref(&d256_el),
            std::slice::from_ref(&v_el),
            ConjugateInnerProductPayloadOverrides,
        ),
    );
    let ok_prod = engine
        .conjugate_inner_product(
            build_conjugate_inner_product_params(ConjugateInnerProductParamsOverrides {
                modulus_ring: Some(d128_ring),
            }),
            build_conjugate_inner_product_payload(
                std::slice::from_ref(&u_el),
                std::slice::from_ref(&v_el),
                ConjugateInnerProductPayloadOverrides,
            ),
        )
        .expect("matching vectors compute T(u, v)")
        .product;

    // Assert
    assert_eq!(
        empty_err,
        Err(AbdlopCommitmentError::VectorLengthMismatch {
            expected_length: 1,
            actual_length: 0,
        })
    );
    assert_eq!(
        ring_err,
        Err(AbdlopCommitmentError::ModulusRingMismatch {
            expected_degree: CyclotomicDegree::Subring128,
            expected_modulus: u128::from(E77_SET1_Q),
            actual_degree: CyclotomicDegree::Primary256,
            actual_modulus: u128::from(E77_SET1_Q),
        })
    );
    assert_eq!(ok_prod.primary_coefficients()[0], 65);
} // conjugate_inner_product_enforces_lengths_and_rings_and_places_inner_product_at_constant_term

/// Covers: X29, BRANCH-EXACT-SLACK-WRAP-FREE-MODULUS-TOO-SMALL, BRANCH-EXACT-SLACK-WITNESS-SHAPE-OR-OVERFLOW, BRANCH-EXACT-SLACK-BOUND-EXCEEDED, BRANCH-EXACT-SLACK-SUCCESS, BRANCH-EXACT-RESIDUALS-INPUT-INVALID, BRANCH-EXACT-RESIDUALS-SUCCESS
/// Contract: decompose_exact_l2_norm_slack and evaluate_exact_norm_residuals enforce 3 * beta^2 + B_e^2 < q wrap-free bounds, zero-slack witness rejection, and [G(x')]_0 == [I_i]_0 == 0 lifting.
/// Arrange: Subring128 CompositeCrt ring, witness w with L2^2 == 25, wrap-overflowing bound_squared == q, empty witness, bound_squared == 24 (< 25), valid bound_squared == 54 (slack 29), and tampered non-binary element.
/// Act: invoke decompose_exact_l2_norm_slack and evaluate_exact_norm_residuals across all refusal and valid exact-lifting cases.
/// Assert: wrap-overflow returns WrapFreeModulusTooSmall, empty witness returns LatticeRing(ModuleDimensionOutOfBounds) via Error::source, bound 24 returns ExactNormBoundExceeded(24), valid claim yields 0 constant terms while tampered non-binary yields nonzero constant term.
#[test]
fn exact_binary_norm_slack_and_residuals_enforce_wrap_free_zero_slack_and_constant_term_vanishing()
{
    // Arrange
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let crt_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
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
    let mut w_c = vec![0_i64; 128];
    w_c[0] = 3;
    w_c[1] = -4;
    let witness = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(w_c),
    });

    // Act
    let wrap_err = engine.decompose_exact_l2_norm_slack(
        build_decompose_exact_l2_norm_slack_params(DecomposeExactL2NormSlackParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            bound_squared: Some(crt_ring.modulus()),
            projection_l2_bound_squared: Some(100),
        }),
        build_decompose_exact_l2_norm_slack_payload(
            std::slice::from_ref(&witness),
            DecomposeExactL2NormSlackPayloadOverrides,
        ),
    );
    let shape_err = engine
        .decompose_exact_l2_norm_slack(
            build_decompose_exact_l2_norm_slack_params(DecomposeExactL2NormSlackParamsOverrides {
                modulus_ring: Some(crt_ring.clone()),
                bound_squared: Some(54),
                projection_l2_bound_squared: Some(100),
            }),
            build_decompose_exact_l2_norm_slack_payload(
                &[],
                DecomposeExactL2NormSlackPayloadOverrides,
            ),
        )
        .expect_err("empty witness fails vector_norms");
    let over_err = engine.decompose_exact_l2_norm_slack(
        build_decompose_exact_l2_norm_slack_params(DecomposeExactL2NormSlackParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            bound_squared: Some(24),
            projection_l2_bound_squared: Some(100),
        }),
        build_decompose_exact_l2_norm_slack_payload(
            std::slice::from_ref(&witness),
            DecomposeExactL2NormSlackPayloadOverrides,
        ),
    );
    let gadget = engine
        .decompose_exact_l2_norm_slack(
            build_decompose_exact_l2_norm_slack_params(DecomposeExactL2NormSlackParamsOverrides {
                modulus_ring: Some(crt_ring.clone()),
                bound_squared: Some(54),
                projection_l2_bound_squared: Some(100),
            }),
            build_decompose_exact_l2_norm_slack_payload(
                std::slice::from_ref(&witness),
                DecomposeExactL2NormSlackPayloadOverrides,
            ),
        )
        .expect("exact slack 29 decomposes cleanly")
        .gadget;

    let valid_claim = build_exact_norm_claim(ExactNormClaimOverrides {
        modulus_ring: Some(crt_ring.clone()),
        bound_squared: Some(54),
        ..Default::default()
    });
    let empty_claims_err = engine.evaluate_exact_norm_residuals(
        build_evaluate_exact_norm_residuals_params(EvaluateExactNormResidualsParamsOverrides {
            modulus_ring: Some(crt_ring.clone()),
            projection_l2_bound_squared: Some(100),
        }),
        build_evaluate_exact_norm_residuals_payload(
            &[],
            std::slice::from_ref(&valid_claim.slack_bits_element),
            EvaluateExactNormResidualsPayloadOverrides,
        ),
    );
    let valid_residuals = engine
        .evaluate_exact_norm_residuals(
            build_evaluate_exact_norm_residuals_params(EvaluateExactNormResidualsParamsOverrides {
                modulus_ring: Some(crt_ring.clone()),
                projection_l2_bound_squared: Some(100),
            }),
            build_evaluate_exact_norm_residuals_payload(
                std::slice::from_ref(&valid_claim),
                std::slice::from_ref(&valid_claim.slack_bits_element),
                EvaluateExactNormResidualsPayloadOverrides,
            ),
        )
        .expect("valid exact claim evaluates");
    let non_binary_el = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(crt_ring.clone()),
        polynomial: None,
    });
    let tampered_residuals = engine
        .evaluate_exact_norm_residuals(
            build_evaluate_exact_norm_residuals_params(EvaluateExactNormResidualsParamsOverrides {
                modulus_ring: Some(crt_ring),
                projection_l2_bound_squared: Some(100),
            }),
            build_evaluate_exact_norm_residuals_payload(
                std::slice::from_ref(&valid_claim),
                std::slice::from_ref(&non_binary_el),
                EvaluateExactNormResidualsPayloadOverrides,
            ),
        )
        .expect("tampered binary element evaluates nonzero residual");

    // Assert
    assert_eq!(
        wrap_err,
        Err(AbdlopCommitmentError::WrapFreeModulusTooSmall {
            bound_squared: 3_253_u128 * 660_061_u128,
            projection_l2_bound_squared: 100,
            modulus: 3_253_u128 * 660_061_u128,
        })
    );
    let expected_ring_err = LatticeRingError::ModuleDimensionOutOfBounds {
        min_dimension: 1,
        max_dimension: MAX_MODULE_DIMENSION,
        actual_dimension: 0,
    };
    assert_eq!(
        shape_err,
        AbdlopCommitmentError::LatticeRing(expected_ring_err.clone())
    );
    assert_eq!(
        shape_err
            .source()
            .and_then(|s| s.downcast_ref::<LatticeRingError>()),
        Some(&expected_ring_err)
    );
    assert_eq!(
        over_err,
        Err(AbdlopCommitmentError::ExactNormBoundExceeded { max_l2_squared: 24 })
    );
    assert_eq!(gadget.bit_width(), 6);
    assert_eq!(
        empty_claims_err,
        Err(AbdlopCommitmentError::ExactClaimCountOutOfBounds {
            min_claims: 1,
            max_claims: 32,
            actual_claims: 0,
        })
    );
    assert_eq!(valid_residuals.binary_residual.primary_coefficients()[0], 0);
    assert_eq!(
        valid_residuals
            .binary_residual
            .auxiliary_coefficients()
            .expect("CRT aux")[0],
        0
    );
    assert_eq!(
        valid_residuals.norm_residuals[0].primary_coefficients()[0],
        0
    );
    assert_ne!(
        tampered_residuals.binary_residual.primary_coefficients()[0],
        0
    );
} // exact_binary_norm_slack_and_residuals_enforce_wrap_free_zero_slack_and_constant_term_vanishing
