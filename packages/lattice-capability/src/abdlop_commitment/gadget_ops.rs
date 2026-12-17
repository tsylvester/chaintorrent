//! Exact (`c_bar = 1, α_slack = 1`) binary-decomposition `L2` norm slack and residual lifting (`X29`) and
//! `σ_{-1}`-conjugate inner product implementations on [`super::AbdlopCommitmentEngine`].

use zeroize::Zeroize;

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    ILatticeRingCapability, MAX_MODULE_DIMENSION, SignedPolynomial,
    SignedPolynomialConstructorParams, VectorNormsParams, VectorNormsPayload,
};

use super::interface::{
    AbdlopCommitmentEngine, AbdlopCommitmentError, ExactNormSlackGadget, MAX_EXACT_NORM_CLAIMS,
};
use super::interface_gadget_fs::{
    ConjugateInnerProductParams, ConjugateInnerProductPayload, ConjugateInnerProductReturn,
    ConjugateInnerProductSuccessReturn, DecomposeExactL2NormSlackParams,
    DecomposeExactL2NormSlackPayload, DecomposeExactL2NormSlackReturn,
    DecomposeExactL2NormSlackSuccessReturn, EvaluateExactNormResidualsParams,
    EvaluateExactNormResidualsPayload, EvaluateExactNormResidualsReturn,
    EvaluateExactNormResidualsSuccessReturn,
};
use super::ring_helpers::{
    add_ring_elements, conjugate_ring_element, element_from_residues_u128, embed_signed_element,
    ntt_forward_element, ntt_inner_product_to_element, sub_ring_elements,
};

fn check_wrap_free_bound(
    bound_squared: u128,
    projection_l2_bound_squared: u128,
    modulus: u128,
) -> Result<(), AbdlopCommitmentError> {
    let lhs = bound_squared
        .checked_mul(3)
        .and_then(|v| v.checked_add(projection_l2_bound_squared));
    if lhs.is_none_or(|val| val >= modulus) {
        return Err(AbdlopCommitmentError::WrapFreeModulusTooSmall {
            bound_squared,
            projection_l2_bound_squared,
            modulus,
        });
    }
    Ok(())
}

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> AbdlopCommitmentEngine<R, G> {
    /// Computes `T(lhs, rhs) = ∑_{k=0}^{L-1} σ_{-1}(lhs_k) * rhs_k mod q` (`E77` Lemma 2.4).
    pub(super) fn conjugate_inner_product_impl(
        &self,
        params: ConjugateInnerProductParams,
        payload: ConjugateInnerProductPayload<'_>,
    ) -> ConjugateInnerProductReturn {
        if payload.lhs.is_empty() {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: 1,
                actual_length: 0,
            });
        }
        if payload.lhs.len() > MAX_MODULE_DIMENSION {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: MAX_MODULE_DIMENSION,
                actual_length: payload.lhs.len(),
            });
        }
        if payload.lhs.len() != payload.rhs.len() {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: payload.lhs.len(),
                actual_length: payload.rhs.len(),
            });
        }

        let ring = &params.modulus_ring;
        for el in payload.lhs.iter().chain(payload.rhs) {
            if el.modulus_ring() != ring {
                return Err(AbdlopCommitmentError::ModulusRingMismatch {
                    expected_degree: ring.degree(),
                    expected_modulus: ring.modulus(),
                    actual_degree: el.degree(),
                    actual_modulus: el.modulus_ring().modulus(),
                });
            }
        }

        let mut lhs_ntt = Vec::with_capacity(payload.lhs.len());
        let mut rhs_ntt = Vec::with_capacity(payload.rhs.len());
        for (u_k, v_k) in payload.lhs.iter().zip(payload.rhs) {
            let conj_u = conjugate_ring_element(&self.ring_capability, ring, u_k)?;
            lhs_ntt.push(ntt_forward_element(&self.ring_capability, &conj_u)?);
            rhs_ntt.push(ntt_forward_element(&self.ring_capability, v_k)?);
        }

        let product =
            ntt_inner_product_to_element(&self.ring_capability, ring, &lhs_ntt, &rhs_ntt)?;
        Ok(ConjugateInnerProductSuccessReturn { product })
    }

    /// Decomposes exact (`c_bar = 1, α_slack = 1`) slack `β_i^2 - ‖w_i‖_2^2` into binary `x_i ∈ {0, 1}^d` and `p_i ∈ R_q`.
    pub(super) fn decompose_exact_l2_norm_slack_impl(
        &self,
        params: DecomposeExactL2NormSlackParams,
        payload: DecomposeExactL2NormSlackPayload<'_>,
    ) -> DecomposeExactL2NormSlackReturn {
        let ring = &params.modulus_ring;
        let degree = ring.degree();
        check_wrap_free_bound(
            params.bound_squared,
            params.projection_l2_bound_squared,
            ring.modulus(),
        )?;

        let mut actual_l2_squared = self
            .ring_capability
            .vector_norms(
                VectorNormsParams { degree },
                VectorNormsPayload {
                    polynomials: payload.witness_vector,
                },
            )
            .map_err(AbdlopCommitmentError::LatticeRing)?
            .l2_norm_squared;

        if actual_l2_squared > params.bound_squared {
            actual_l2_squared.zeroize();
            return Err(AbdlopCommitmentError::ExactNormBoundExceeded {
                max_l2_squared: params.bound_squared,
            });
        }

        let mut slack = params.bound_squared.saturating_sub(actual_l2_squared);
        actual_l2_squared.zeroize();

        let bit_width = u128::BITS
            .saturating_sub(params.bound_squared.leading_zeros())
            .max(1);
        let required_bits = usize::try_from(bit_width).unwrap_or(1);
        let d = degree.degree();

        let mut slack_bits = vec![0_i64; d];
        for (j, slot) in slack_bits.iter_mut().take(required_bits.min(d)).enumerate() {
            let shift = u32::try_from(j).unwrap_or(0);
            let bit = (slack.wrapping_shr(shift)) & 1;
            *slot = i64::try_from(bit).unwrap_or(0);
        }
        slack.zeroize();

        let slack_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree,
            coefficients: slack_bits.clone(),
        })
        .map_err(AbdlopCommitmentError::LatticeRing)?;

        let power_weights_element = if required_bits <= 63 {
            let mut weights_signed = vec![0_i64; d];
            for (j, slot) in weights_signed
                .iter_mut()
                .take(required_bits.min(d))
                .enumerate()
            {
                let shift = u32::try_from(j).unwrap_or(0);
                *slot = 1_i64.wrapping_shl(shift);
            }
            let weights_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree,
                coefficients: weights_signed,
            })
            .map_err(AbdlopCommitmentError::LatticeRing)?;
            embed_signed_element(&self.ring_capability, ring, &weights_poly)?
        } else {
            let mut weights_u128 = vec![0_u128; d];
            for (j, slot) in weights_u128
                .iter_mut()
                .take(required_bits.min(d))
                .enumerate()
            {
                let shift = u32::try_from(j).unwrap_or(0);
                *slot = 1_u128.wrapping_shl(shift);
            }
            element_from_residues_u128(ring, &weights_u128)?
        };

        Ok(DecomposeExactL2NormSlackSuccessReturn {
            gadget: ExactNormSlackGadget {
                slack_bits_poly: vec![slack_poly],
                slack_bits,
                power_weights_element: vec![power_weights_element],
                bit_width,
            },
        })
    }

    /// Evaluates `G(x') = T(x', x' - 1_d) mod q` and per-claim `I_i(w_i, x_i) = T(w_i, w_i) + T(p_i, x_i) - β_i^2 mod q`.
    pub(super) fn evaluate_exact_norm_residuals_impl(
        &self,
        params: EvaluateExactNormResidualsParams,
        payload: EvaluateExactNormResidualsPayload<'_>,
    ) -> EvaluateExactNormResidualsReturn {
        if payload.claims.is_empty() || payload.claims.len() > MAX_EXACT_NORM_CLAIMS {
            return Err(AbdlopCommitmentError::ExactClaimCountOutOfBounds {
                min_claims: 1,
                max_claims: MAX_EXACT_NORM_CLAIMS,
                actual_claims: payload.claims.len(),
            });
        }
        if payload.binary_elements.is_empty() {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: 1,
                actual_length: 0,
            });
        }
        if payload.binary_elements.len() > MAX_MODULE_DIMENSION {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: MAX_MODULE_DIMENSION,
                actual_length: payload.binary_elements.len(),
            });
        }

        let ring = &params.modulus_ring;
        let d = ring.degree().degree();
        for bin_el in payload.binary_elements {
            if bin_el.modulus_ring() != ring {
                return Err(AbdlopCommitmentError::ModulusRingMismatch {
                    expected_degree: ring.degree(),
                    expected_modulus: ring.modulus(),
                    actual_degree: bin_el.degree(),
                    actual_modulus: bin_el.modulus_ring().modulus(),
                });
            }
        }
        for claim in payload.claims {
            check_wrap_free_bound(
                claim.bound_squared,
                params.projection_l2_bound_squared,
                ring.modulus(),
            )?;
            if claim.witness_elements.is_empty() {
                return Err(AbdlopCommitmentError::VectorLengthMismatch {
                    expected_length: 1,
                    actual_length: 0,
                });
            }
            if claim.witness_elements.len() > MAX_MODULE_DIMENSION {
                return Err(AbdlopCommitmentError::VectorLengthMismatch {
                    expected_length: MAX_MODULE_DIMENSION,
                    actual_length: claim.witness_elements.len(),
                });
            }
            for el in claim
                .witness_elements
                .iter()
                .chain(std::iter::once(&claim.power_weights_element))
                .chain(std::iter::once(&claim.slack_bits_element))
            {
                if el.modulus_ring() != ring {
                    return Err(AbdlopCommitmentError::ModulusRingMismatch {
                        expected_degree: ring.degree(),
                        expected_modulus: ring.modulus(),
                        actual_degree: el.degree(),
                        actual_modulus: el.modulus_ring().modulus(),
                    });
                }
            }
        }

        let ones_d = element_from_residues_u128(ring, &vec![1_u128; d])?;
        let mut x_minus_ones = Vec::with_capacity(payload.binary_elements.len());
        for x_el in payload.binary_elements {
            x_minus_ones.push(sub_ring_elements(
                &self.ring_capability,
                ring,
                x_el,
                &ones_d,
            )?);
        }
        let binary_residual = self
            .conjugate_inner_product_impl(
                ConjugateInnerProductParams {
                    modulus_ring: ring.clone(),
                },
                ConjugateInnerProductPayload {
                    lhs: payload.binary_elements,
                    rhs: &x_minus_ones,
                },
            )?
            .product;

        let mut norm_residuals = Vec::with_capacity(payload.claims.len());
        for claim in payload.claims {
            let t_ww = self
                .conjugate_inner_product_impl(
                    ConjugateInnerProductParams {
                        modulus_ring: ring.clone(),
                    },
                    ConjugateInnerProductPayload {
                        lhs: &claim.witness_elements,
                        rhs: &claim.witness_elements,
                    },
                )?
                .product;
            let t_px = self
                .conjugate_inner_product_impl(
                    ConjugateInnerProductParams {
                        modulus_ring: ring.clone(),
                    },
                    ConjugateInnerProductPayload {
                        lhs: std::slice::from_ref(&claim.power_weights_element),
                        rhs: std::slice::from_ref(&claim.slack_bits_element),
                    },
                )?
                .product;
            let sum_wp = add_ring_elements(&self.ring_capability, ring, &t_ww, &t_px)?;
            let mut beta_vec = vec![0_u128; d];
            beta_vec[0] = claim.bound_squared;
            let beta_el = element_from_residues_u128(ring, &beta_vec)?;
            norm_residuals.push(sub_ring_elements(
                &self.ring_capability,
                ring,
                &sum_wp,
                &beta_el,
            )?);
        }

        Ok(EvaluateExactNormResidualsSuccessReturn {
            binary_residual,
            norm_residuals,
        })
    }
}
