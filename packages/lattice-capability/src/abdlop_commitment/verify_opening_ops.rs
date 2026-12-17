//! `ABDLOP` opening-relation verification (`UseGHint_q`, bijective half-open `(-m/2, m/2]` hint-range checks,
//! exact `L2` norm ceilings, and uncompressed/compressed Ajtai relations) on [`super::AbdlopCommitmentEngine`].

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    ILatticeRingCapability, LatticeRingError, VectorNormsParams, VectorNormsPayload,
};

use super::interface::{AbdlopCommitmentEngine, AbdlopCommitmentError};
use super::interface_ops::{
    VerifyOpeningRelationParams, VerifyOpeningRelationPayload, VerifyOpeningRelationReturn,
    VerifyOpeningRelationSuccessReturn,
};
use super::residue_decompose_ct::use_g_hint_q;
use super::ring_helpers::{
    add_ring_elements, element_canonical_residues_u128, element_centered_residues_i128,
    embed_signed_element, ntt_forward_element, ntt_inner_product_to_element,
    scale_ring_element_u128, sub_ring_elements,
};

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> AbdlopCommitmentEngine<R, G> {
    /// Verifies `ABDLOP` opening structural bounds, half-open `(-m/2, m/2]` hint range, `L2` norms, and linear/`UseGHint_q` relations.
    pub(super) fn verify_opening_relation_impl(
        &self,
        params: VerifyOpeningRelationParams,
        payload: VerifyOpeningRelationPayload<'_>,
    ) -> VerifyOpeningRelationReturn {
        let abdlop = &params.abdlop;
        Self::check_matrix_matches_abdlop(payload.matrix, abdlop)?;

        let ring = abdlop.modulus_ring();
        let degree = ring.degree();
        let n = abdlop.ajtai_rows_n();
        let m1 = abdlop.ajtai_cols_m1();
        let ell = abdlop.bdlop_rows_ell();
        let m2 = abdlop.randomness_cols_m2();
        let gamma = abdlop.gamma_cut();
        let head_len = m2.saturating_sub(n);

        if payload.commitment.t_a_high.len() != n {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: n,
                actual_length: payload.commitment.t_a_high.len(),
            });
        }
        if payload.commitment.t_b.len() != ell {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: ell,
                actual_length: payload.commitment.t_b.len(),
            });
        }
        if payload.w_high_or_full.len() != n {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: n,
                actual_length: payload.w_high_or_full.len(),
            });
        }
        for el in payload
            .commitment
            .t_a_high
            .iter()
            .chain(&payload.commitment.t_b)
            .chain(payload.w_high_or_full)
        {
            if el.modulus_ring() != ring {
                return Err(AbdlopCommitmentError::ModulusRingMismatch {
                    expected_degree: degree,
                    expected_modulus: ring.modulus(),
                    actual_degree: el.degree(),
                    actual_modulus: el.modulus_ring().modulus(),
                });
            }
        }
        if payload.challenge.ring_element().modulus_ring() != ring {
            return Err(AbdlopCommitmentError::ModulusRingMismatch {
                expected_degree: degree,
                expected_modulus: ring.modulus(),
                actual_degree: payload.challenge.ring_element().degree(),
                actual_modulus: payload.challenge.ring_element().modulus_ring().modulus(),
            });
        }
        if payload.challenge.polynomial().degree() != degree {
            return Err(AbdlopCommitmentError::DegreeMismatch {
                expected_degree: degree,
                actual_degree: payload.challenge.polynomial().degree(),
            });
        }

        if payload.response.z1.len() != m1 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m1,
                actual_length: payload.response.z1.len(),
            });
        }
        let expected_z2_len = if gamma > 0 { head_len } else { m2 };
        if payload.response.z2_response.len() != expected_z2_len {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: expected_z2_len,
                actual_length: payload.response.z2_response.len(),
            });
        }
        for poly in payload
            .response
            .z1
            .iter()
            .chain(&payload.response.z2_response)
        {
            if poly.degree() != degree {
                return Err(AbdlopCommitmentError::DegreeMismatch {
                    expected_degree: degree,
                    actual_degree: poly.degree(),
                });
            }
        }

        let q = ring.modulus();
        if gamma == 0 {
            if let Some(hints) = &payload.response.compression_hints {
                return Err(AbdlopCommitmentError::VectorLengthMismatch {
                    expected_length: 0,
                    actual_length: hints.len(),
                });
            }
        } else {
            let Some(hints) = &payload.response.compression_hints else {
                return Err(AbdlopCommitmentError::VectorLengthMismatch {
                    expected_length: n,
                    actual_length: 0,
                });
            };
            if hints.len() != n {
                return Err(AbdlopCommitmentError::VectorLengthMismatch {
                    expected_length: n,
                    actual_length: hints.len(),
                });
            }
            for h_poly in hints {
                if h_poly.degree() != degree {
                    return Err(AbdlopCommitmentError::DegreeMismatch {
                        expected_degree: degree,
                        actual_degree: h_poly.degree(),
                    });
                }
            }
            let m = q
                .saturating_sub(1)
                .checked_div(u128::from(gamma))
                .unwrap_or(1);
            let min_hint = i128::try_from(m.saturating_sub(1).checked_div(2).unwrap_or(0))
                .unwrap_or(0)
                .saturating_neg();
            let max_hint = i128::try_from(m.checked_div(2).unwrap_or(0)).unwrap_or(0);
            for (p_idx, h_poly) in hints.iter().enumerate() {
                for (c_idx, &h_val) in h_poly.coefficients().iter().enumerate() {
                    let h128 = i128::from(h_val);
                    if h128 < min_hint || h128 > max_hint {
                        return Err(AbdlopCommitmentError::HintCoefficientOutOfBounds {
                            polynomial_index: p_idx,
                            coefficient_index: c_idx,
                            min_hint,
                            max_hint,
                            actual_hint: h_val,
                        });
                    }
                }
            }
        }

        let z1_norms = self
            .ring_capability
            .vector_norms(
                VectorNormsParams { degree },
                VectorNormsPayload {
                    polynomials: &payload.response.z1,
                },
            )
            .map_err(AbdlopCommitmentError::LatticeRing)?;
        if z1_norms.l2_norm_squared > abdlop.max_z1_l2_squared() {
            return Err(AbdlopCommitmentError::OpeningNormExceeded {
                max_l2_squared: abdlop.max_z1_l2_squared(),
                actual_l2_squared: z1_norms.l2_norm_squared,
            });
        }

        if gamma == 0 {
            let z2_norms = self
                .ring_capability
                .vector_norms(
                    VectorNormsParams { degree },
                    VectorNormsPayload {
                        polynomials: &payload.response.z2_response,
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?;
            if z2_norms.l2_norm_squared > abdlop.max_z2_l2_squared() {
                return Err(AbdlopCommitmentError::OpeningNormExceeded {
                    max_l2_squared: abdlop.max_z2_l2_squared(),
                    actual_l2_squared: z2_norms.l2_norm_squared,
                });
            }

            let lhs_rows = self.compute_ajtai_linear_combination(
                payload.matrix,
                &payload.response.z1,
                &payload.response.z2_response,
            )?;
            let c_ntt =
                ntt_forward_element(&self.ring_capability, payload.challenge.ring_element())?;
            for (row_idx, lhs_row) in lhs_rows.iter().enumerate() {
                let ta_ntt = ntt_forward_element(
                    &self.ring_capability,
                    &payload.commitment.t_a_high[row_idx],
                )?;
                let c_ta = ntt_inner_product_to_element(
                    &self.ring_capability,
                    ring,
                    std::slice::from_ref(&c_ntt),
                    std::slice::from_ref(&ta_ntt),
                )?;
                let rhs = add_ring_elements(
                    &self.ring_capability,
                    ring,
                    &payload.w_high_or_full[row_idx],
                    &c_ta,
                )?;
                if lhs_row.primary_coefficients() != rhs.primary_coefficients()
                    || lhs_row.auxiliary_coefficients() != rhs.auxiliary_coefficients()
                {
                    return Err(AbdlopCommitmentError::OpeningRelationMismatch);
                }
            }
            return Ok(VerifyOpeningRelationSuccessReturn {
                verified_ajtai_rows: n,
            });
        }

        // Compressed verification (gamma_cut > 0): compute R = A_1 z_1 + A'_2 z_{2,1} - c * 2^D * t_{A,1} mod q.
        let mut z1_ntt = Vec::with_capacity(m1);
        for poly in &payload.response.z1 {
            let el = embed_signed_element(&self.ring_capability, ring, poly)?;
            z1_ntt.push(ntt_forward_element(&self.ring_capability, &el)?);
        }
        let mut z21_ntt = Vec::with_capacity(head_len);
        for poly in &payload.response.z2_response {
            let el = embed_signed_element(&self.ring_capability, ring, poly)?;
            z21_ntt.push(ntt_forward_element(&self.ring_capability, &el)?);
        }
        let c_ntt = ntt_forward_element(&self.ring_capability, payload.challenge.ring_element())?;
        let two_pow_d = 1_u128.wrapping_shl(abdlop.d_cut_bits());

        let z21_norms = self
            .ring_capability
            .vector_norms(
                VectorNormsParams { degree },
                VectorNormsPayload {
                    polynomials: &payload.response.z2_response,
                },
            )
            .map_err(AbdlopCommitmentError::LatticeRing)?;
        let mut total_z2_l2_sq = z21_norms.l2_norm_squared;

        let mut r_rows = Vec::with_capacity(n);
        for row_idx in 0..n {
            let a1_ntt = payload
                .matrix
                .a1_ntt_rows
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);
            let a2_ntt = payload
                .matrix
                .a2_prime_ntt_rows
                .get(row_idx)
                .map_or(&[][..], Vec::as_slice);
            let term1 = ntt_inner_product_to_element(&self.ring_capability, ring, a1_ntt, &z1_ntt)?;
            let term2 =
                ntt_inner_product_to_element(&self.ring_capability, ring, a2_ntt, &z21_ntt)?;
            let sum12 = add_ring_elements(&self.ring_capability, ring, &term1, &term2)?;

            let scaled_ta1 = scale_ring_element_u128(
                &self.ring_capability,
                ring,
                &payload.commitment.t_a_high[row_idx],
                two_pow_d,
            )?;
            let scaled_ta1_ntt = ntt_forward_element(&self.ring_capability, &scaled_ta1)?;
            let c_scaled_ta1 = ntt_inner_product_to_element(
                &self.ring_capability,
                ring,
                std::slice::from_ref(&c_ntt),
                std::slice::from_ref(&scaled_ta1_ntt),
            )?;
            let r_row = sub_ring_elements(&self.ring_capability, ring, &sum12, &c_scaled_ta1)?;

            let gw1 = scale_ring_element_u128(
                &self.ring_capability,
                ring,
                &payload.w_high_or_full[row_idx],
                u128::from(gamma),
            )?;
            let neg_z22_mod = sub_ring_elements(&self.ring_capability, ring, &r_row, &gw1)?;
            let centered =
                element_centered_residues_i128(&self.ring_capability, ring, &neg_z22_mod)?;
            for (c_idx, &val) in centered.iter().enumerate() {
                let mag = val.unsigned_abs();
                let sq = mag
                    .checked_mul(mag)
                    .ok_or(AbdlopCommitmentError::LatticeRing(
                        LatticeRingError::NormSquaredOverflow {
                            polynomial_index: head_len.saturating_add(row_idx),
                            coefficient_index: c_idx,
                        },
                    ))?;
                total_z2_l2_sq =
                    total_z2_l2_sq
                        .checked_add(sq)
                        .ok_or(AbdlopCommitmentError::LatticeRing(
                            LatticeRingError::NormSquaredOverflow {
                                polynomial_index: head_len.saturating_add(row_idx),
                                coefficient_index: c_idx,
                            },
                        ))?;
            }
            r_rows.push(r_row);
        }

        if total_z2_l2_sq > abdlop.max_z2_l2_squared() {
            return Err(AbdlopCommitmentError::OpeningNormExceeded {
                max_l2_squared: abdlop.max_z2_l2_squared(),
                actual_l2_squared: total_z2_l2_sq,
            });
        }

        let Some(hints) = &payload.response.compression_hints else {
            return Err(AbdlopCommitmentError::OpeningRelationMismatch);
        };
        for row_idx in 0..n {
            let r_residues =
                element_canonical_residues_u128(&self.ring_capability, ring, &r_rows[row_idx])?;
            let w1_residues = element_canonical_residues_u128(
                &self.ring_capability,
                ring,
                &payload.w_high_or_full[row_idx],
            )?;
            for ((&h_val, &r_val), &w1_val) in hints[row_idx]
                .coefficients()
                .iter()
                .zip(r_residues.iter())
                .zip(w1_residues.iter())
            {
                let recovered = use_g_hint_q(h_val, r_val, gamma, q);
                if recovered != w1_val {
                    return Err(AbdlopCommitmentError::OpeningRelationMismatch);
                }
            }
        }

        Ok(VerifyOpeningRelationSuccessReturn {
            verified_ajtai_rows: n,
        })
    }
}
