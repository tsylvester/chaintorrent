//! Composite CRT (`q = p * q_2`) Garner reconstruction, isometric `Primary256 ↔ Subring128` split/join, and
//! bijective balanced radix-`2^{18}` (`[-131_072, 131_071]`) limb decomposition and recombination.

use subtle::{Choice, ConditionallySelectable};

use super::descriptors::ct_sub_mod;
use super::interface::{
    CompositeCrtRingDescriptor, CrtRingPolynomial, CrtRingPolynomialConstructorParams,
    CyclotomicDegree, LatticeRingError, MAX_RADIX_2_18_LIMBS, RADIX_2_18_BASE,
    RADIX_2_18_MAX_DIGIT, RADIX_2_18_MIN_DIGIT, RING_DEGREE_PRIMARY, RING_DEGREE_ZKP,
    Radix2Pow18Split, SignedPolynomial, SignedPolynomialConstructorParams, SignedRingOperation,
};
use super::interface_ops::{
    CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtEmbedSignedReturn, CrtEmbedSignedSuccessReturn,
    CrtMultiplyParams, CrtMultiplyPayload, CrtMultiplyReturn, CrtMultiplySuccessReturn,
    CrtReconstructCenteredParams, CrtReconstructCenteredPayload, CrtReconstructCenteredReturn,
    CrtReconstructCenteredSuccessReturn, DecomposeRadix2Pow18Params, DecomposeRadix2Pow18Payload,
    DecomposeRadix2Pow18Return, DecomposeRadix2Pow18SuccessReturn, EmbedSignedParams,
    EmbedSignedPayload, JoinD128ToD256Params, JoinD128ToD256Payload, JoinD128ToD256Return,
    JoinD128ToD256SuccessReturn, LatticeRingEngine, RecombineRadix2Pow18Params,
    RecombineRadix2Pow18Payload, RecombineRadix2Pow18Return, RecombineRadix2Pow18SuccessReturn,
    RingMultiplyParams, RingMultiplyPayload, SplitD256ToD128Params, SplitD256ToD128Payload,
    SplitD256ToD128Return, SplitD256ToD128SuccessReturn,
};
use super::ring_ops::check_degree_match;

fn check_crt_descriptor_match(
    expected: &CompositeCrtRingDescriptor,
    actual: &CompositeCrtRingDescriptor,
) -> Result<(), LatticeRingError> {
    if actual != expected {
        return Err(LatticeRingError::CrtDescriptorMismatch {
            expected_primary: expected.primary_ring().modulus(),
            expected_auxiliary: expected.auxiliary_ring().modulus(),
            actual_primary: actual.primary_ring().modulus(),
            actual_auxiliary: actual.auxiliary_ring().modulus(),
        });
    }
    Ok(())
}

impl LatticeRingEngine {
    pub(super) fn crt_embed_signed_impl(
        params: CrtEmbedSignedParams,
        payload: CrtEmbedSignedPayload<'_>,
    ) -> CrtEmbedSignedReturn {
        check_degree_match(params.crt_ring.degree(), payload.polynomial.degree())?;
        let primary = Self::embed_signed_impl(
            EmbedSignedParams {
                ring: params.crt_ring.primary_ring().clone(),
            },
            EmbedSignedPayload {
                polynomial: payload.polynomial,
            },
        )?
        .polynomial;
        let auxiliary = Self::embed_signed_impl(
            EmbedSignedParams {
                ring: params.crt_ring.auxiliary_ring().clone(),
            },
            EmbedSignedPayload {
                polynomial: payload.polynomial,
            },
        )?
        .polynomial;
        let crt_polynomial = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
            crt_ring: params.crt_ring,
            primary,
            auxiliary,
        })?;
        Ok(CrtEmbedSignedSuccessReturn { crt_polynomial })
    }

    pub(super) fn crt_multiply_impl(
        params: CrtMultiplyParams,
        payload: CrtMultiplyPayload<'_>,
    ) -> CrtMultiplyReturn {
        check_crt_descriptor_match(&params.crt_ring, payload.lhs.crt_ring())?;
        check_crt_descriptor_match(&params.crt_ring, payload.rhs.crt_ring())?;
        let primary = Self::multiply_polynomials_impl(
            RingMultiplyParams {
                ring: params.crt_ring.primary_ring().clone(),
            },
            RingMultiplyPayload {
                lhs: payload.lhs.primary(),
                rhs: payload.rhs.primary(),
            },
        )?
        .product;
        let auxiliary = Self::multiply_polynomials_impl(
            RingMultiplyParams {
                ring: params.crt_ring.auxiliary_ring().clone(),
            },
            RingMultiplyPayload {
                lhs: payload.lhs.auxiliary(),
                rhs: payload.rhs.auxiliary(),
            },
        )?
        .product;
        let product = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
            crt_ring: params.crt_ring,
            primary,
            auxiliary,
        })?;
        Ok(CrtMultiplySuccessReturn { product })
    }

    pub(super) fn crt_reconstruct_centered_impl(
        params: CrtReconstructCenteredParams,
        payload: CrtReconstructCenteredPayload<'_>,
    ) -> CrtReconstructCenteredReturn {
        check_crt_descriptor_match(&params.crt_ring, payload.crt_polynomial.crt_ring())?;
        let p = params.crt_ring.primary_ring().modulus();
        let aux_ring = params.crt_ring.auxiliary_ring();
        let q2 = aux_ring.modulus();
        let p_inv = params.crt_ring.primary_inv_mod_auxiliary();
        let q = params.crt_ring.composite_modulus();
        let half_q = q.wrapping_shr(1);
        let q_i128 = i128::try_from(q).unwrap_or(i128::MAX);

        let mut centered_coefficients = Vec::with_capacity(params.crt_ring.degree().degree());
        for (&r1, &r2) in payload
            .crt_polynomial
            .primary()
            .coefficients()
            .iter()
            .zip(payload.crt_polynomial.auxiliary().coefficients().iter())
        {
            let r1_mod_q2 = aux_ring.reduce_u64_ct(r1);
            let diff = ct_sub_mod(r2, r1_mod_q2, q2);
            let k = aux_ring.mul_mod_ct(diff, p_inv);
            let x = u128::from(r1).wrapping_add(u128::from(k).wrapping_mul(u128::from(p)));
            let (_, borrow) = half_q.overflowing_sub(x);
            let gt_half = Choice::from(u8::from(borrow));
            let x_i128 = i128::try_from(x).unwrap_or(0);
            let shifted = x_i128.wrapping_sub(q_i128);
            centered_coefficients.push(i128::conditional_select(&x_i128, &shifted, gt_half));
        }
        Ok(CrtReconstructCenteredSuccessReturn {
            centered_coefficients,
        })
    }

    pub(super) fn split_d256_to_d128_subring_impl(
        _params: SplitD256ToD128Params,
        payload: SplitD256ToD128Payload<'_>,
    ) -> SplitD256ToD128Return {
        let actual_degree = payload.polynomial.degree();
        if actual_degree != CyclotomicDegree::Primary256 {
            return Err(LatticeRingError::SubringDegreeInvalid {
                expected_degree: CyclotomicDegree::Primary256,
                actual_degree,
            });
        }
        let src = payload.polynomial.coefficients();
        let mut even_coeffs = Vec::with_capacity(RING_DEGREE_ZKP);
        let mut odd_coeffs = Vec::with_capacity(RING_DEGREE_ZKP);
        let mut idx: usize = 0;
        while idx < RING_DEGREE_ZKP {
            let two_idx = idx.saturating_mul(2);
            even_coeffs.push(src.get(two_idx).copied().unwrap_or(0));
            odd_coeffs.push(src.get(two_idx.saturating_add(1)).copied().unwrap_or(0));
            idx = idx.saturating_add(1);
        }
        let even_half = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: CyclotomicDegree::Subring128,
            coefficients: even_coeffs,
        })?;
        let odd_half = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: CyclotomicDegree::Subring128,
            coefficients: odd_coeffs,
        })?;
        Ok(SplitD256ToD128SuccessReturn {
            even_half,
            odd_half,
        })
    }

    pub(super) fn join_d128_subring_to_d256_impl(
        _params: JoinD128ToD256Params,
        payload: JoinD128ToD256Payload<'_>,
    ) -> JoinD128ToD256Return {
        if payload.even_half.degree() != CyclotomicDegree::Subring128 {
            return Err(LatticeRingError::SubringDegreeInvalid {
                expected_degree: CyclotomicDegree::Subring128,
                actual_degree: payload.even_half.degree(),
            });
        }
        if payload.odd_half.degree() != CyclotomicDegree::Subring128 {
            return Err(LatticeRingError::SubringDegreeInvalid {
                expected_degree: CyclotomicDegree::Subring128,
                actual_degree: payload.odd_half.degree(),
            });
        }
        let mut combined_coeffs = Vec::with_capacity(RING_DEGREE_PRIMARY);
        for (&even_c, &odd_c) in payload
            .even_half
            .coefficients()
            .iter()
            .zip(payload.odd_half.coefficients().iter())
        {
            combined_coeffs.push(even_c);
            combined_coeffs.push(odd_c);
        }
        let combined = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: CyclotomicDegree::Primary256,
            coefficients: combined_coeffs,
        })?;
        Ok(JoinD128ToD256SuccessReturn { combined })
    }

    pub(super) fn decompose_radix_2_18_impl(
        params: DecomposeRadix2Pow18Params,
        payload: DecomposeRadix2Pow18Payload<'_>,
    ) -> DecomposeRadix2Pow18Return {
        if params.limb_count == 0 || params.limb_count > MAX_RADIX_2_18_LIMBS {
            return Err(LatticeRingError::RadixLimbCountOutOfBounds {
                min_limbs: 1,
                max_limbs: MAX_RADIX_2_18_LIMBS,
                actual_limbs: params.limb_count,
            });
        }
        check_degree_match(params.target_ring.degree(), payload.polynomial.degree())?;
        let d = params.target_ring.degree().degree();
        let mut limb_vectors: Vec<Vec<i64>> = (0..params.limb_count)
            .map(|_| Vec::with_capacity(d))
            .collect();
        let base_i128 = i128::from(RADIX_2_18_BASE);
        let bias_i128 = i128::from(RADIX_2_18_MIN_DIGIT.unsigned_abs());

        for (index, &coeff) in payload.polynomial.coefficients().iter().enumerate() {
            let mut carry = i128::from(coeff);
            let mut limb_idx: usize = 0;
            while limb_idx < params.limb_count {
                let biased = carry.wrapping_add(bias_i128);
                let rem = biased.rem_euclid(base_i128);
                let digit = i64::try_from(rem.wrapping_sub(bias_i128)).unwrap_or(0);
                carry = biased.div_euclid(base_i128);
                if let Some(vec_l) = limb_vectors.get_mut(limb_idx) {
                    vec_l.push(digit);
                }
                limb_idx = limb_idx.saturating_add(1);
            }
            if carry != 0 {
                return Err(LatticeRingError::RadixDecompositionOutOfRange {
                    index,
                    limb_count: params.limb_count,
                });
            }
        }

        let degree = params.target_ring.degree();
        let mut signed_limbs = Vec::with_capacity(params.limb_count);
        let mut ring_limbs = Vec::with_capacity(params.limb_count);
        for coefficients in limb_vectors {
            let signed_limb = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree,
                coefficients,
            })?;
            let ring_limb = Self::embed_signed_impl(
                EmbedSignedParams {
                    ring: params.target_ring.clone(),
                },
                EmbedSignedPayload {
                    polynomial: &signed_limb,
                },
            )?
            .polynomial;
            signed_limbs.push(signed_limb);
            ring_limbs.push(ring_limb);
        }

        Ok(DecomposeRadix2Pow18SuccessReturn {
            split: Radix2Pow18Split {
                target_ring: params.target_ring,
                signed_limbs,
                ring_limbs,
            },
        })
    }

    pub(super) fn recombine_radix_2_18_impl(
        params: RecombineRadix2Pow18Params,
        payload: RecombineRadix2Pow18Payload<'_>,
    ) -> RecombineRadix2Pow18Return {
        let actual_limbs = payload.signed_limbs.len();
        if actual_limbs == 0 || actual_limbs > MAX_RADIX_2_18_LIMBS {
            return Err(LatticeRingError::RadixLimbCountOutOfBounds {
                min_limbs: 1,
                max_limbs: MAX_RADIX_2_18_LIMBS,
                actual_limbs,
            });
        }
        for limb in payload.signed_limbs {
            check_degree_match(params.degree, limb.degree())?;
        }
        for (limb_index, limb) in payload.signed_limbs.iter().enumerate() {
            for (coefficient_index, &actual_value) in limb.coefficients().iter().enumerate() {
                if !(RADIX_2_18_MIN_DIGIT..=RADIX_2_18_MAX_DIGIT).contains(&actual_value) {
                    return Err(LatticeRingError::RadixLimbValueOutOfBounds {
                        limb_index,
                        coefficient_index,
                        min_value: RADIX_2_18_MIN_DIGIT,
                        max_value: RADIX_2_18_MAX_DIGIT,
                        actual_value,
                    });
                }
            }
        }

        let d = params.degree.degree();
        let base_i128 = i128::from(RADIX_2_18_BASE);
        let mut coefficients = Vec::with_capacity(d);
        let mut coeff_idx: usize = 0;
        while coeff_idx < d {
            let mut acc: i128 = 0;
            let mut scale: i128 = 1;
            for limb in payload.signed_limbs {
                let digit = i128::from(limb.coefficients().get(coeff_idx).copied().unwrap_or(0));
                let term =
                    digit
                        .checked_mul(scale)
                        .ok_or(LatticeRingError::SignedArithmeticOverflow {
                            operation: SignedRingOperation::Add,
                            index: coeff_idx,
                        })?;
                acc = acc
                    .checked_add(term)
                    .ok_or(LatticeRingError::SignedArithmeticOverflow {
                        operation: SignedRingOperation::Add,
                        index: coeff_idx,
                    })?;
                scale = scale.saturating_mul(base_i128);
            }
            let narrowed =
                i64::try_from(acc).map_err(|_| LatticeRingError::SignedArithmeticOverflow {
                    operation: SignedRingOperation::Add,
                    index: coeff_idx,
                })?;
            coefficients.push(narrowed);
            coeff_idx = coeff_idx.saturating_add(1);
        }
        let recombined = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree: params.degree,
            coefficients,
        })?;
        Ok(RecombineRadix2Pow18SuccessReturn { recombined })
    }
}
