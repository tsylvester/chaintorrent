//! `ABDLOP` opening-response (`MakeGHint_q`) evaluation on [`super::AbdlopCommitmentEngine`].

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    ILatticeRingCapability, SignedAddParams, SignedAddPayload, SignedNegacyclicMulParams,
    SignedNegacyclicMulPayload, SignedPolynomial, SignedPolynomialConstructorParams,
    SignedSubParams, SignedSubPayload, VectorNormsParams, VectorNormsPayload,
};

use super::interface::{
    AbdlopCommitmentEngine, AbdlopCommitmentError, AbdlopOpeningResponse, RejectionSamplingMode,
};
use super::interface_ops::{
    ComputeOpeningResponseParams, ComputeOpeningResponsePayload, ComputeOpeningResponseReturn,
    ComputeOpeningResponseSuccessReturn, EvaluateRejectionSampleParams,
    EvaluateRejectionSamplePayload,
};
use super::residue_decompose_ct::make_g_hint_q;
use super::ring_helpers::{
    element_canonical_residues_u128, embed_signed_element, scale_ring_element_u128,
    sub_ring_elements,
};

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> AbdlopCommitmentEngine<R, G> {
    /// Computes masked opening responses `(z_1, z_2)` and optional half-open `(-m/2, m/2]` `MakeGHint_q` hints.
    pub(super) fn compute_opening_response_impl(
        &self,
        params: ComputeOpeningResponseParams,
        payload: ComputeOpeningResponsePayload<'_>,
    ) -> ComputeOpeningResponseReturn {
        let abdlop = &params.abdlop;
        if params.s2_rejection_mode == RejectionSamplingMode::BimodalRej0 {
            return Err(AbdlopCommitmentError::RejectionSampleAborted {
                mode: RejectionSamplingMode::BimodalRej0,
            });
        }

        let ring = abdlop.modulus_ring();
        let degree = ring.degree();
        let n = abdlop.ajtai_rows_n();
        let m1 = abdlop.ajtai_cols_m1();
        let ell = abdlop.bdlop_rows_ell();
        let m2 = abdlop.randomness_cols_m2();

        if payload.opening.modulus_ring() != ring {
            return Err(AbdlopCommitmentError::ModulusRingMismatch {
                expected_degree: degree,
                expected_modulus: ring.modulus(),
                actual_degree: payload.opening.modulus_ring().degree(),
                actual_modulus: payload.opening.modulus_ring().modulus(),
            });
        }
        if payload.masked_round.modulus_ring() != ring {
            return Err(AbdlopCommitmentError::ModulusRingMismatch {
                expected_degree: degree,
                expected_modulus: ring.modulus(),
                actual_degree: payload.masked_round.modulus_ring().degree(),
                actual_modulus: payload.masked_round.modulus_ring().modulus(),
            });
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

        if payload.opening.ajtai_witness_s1().len() != m1 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m1,
                actual_length: payload.opening.ajtai_witness_s1().len(),
            });
        }
        if payload.opening.bdlop_message_m().len() != ell {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: ell,
                actual_length: payload.opening.bdlop_message_m().len(),
            });
        }
        if payload.opening.randomness_s2().len() != m2 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m2,
                actual_length: payload.opening.randomness_s2().len(),
            });
        }
        if payload.opening.t_a_low().len() != n {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: n,
                actual_length: payload.opening.t_a_low().len(),
            });
        }
        if payload.masked_round.w_high_or_full().len() != n
            || payload.masked_round.w_low().len() != n
        {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: n,
                actual_length: payload.masked_round.w_high_or_full().len(),
            });
        }
        if payload.mask_y1.len() != m1 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m1,
                actual_length: payload.mask_y1.len(),
            });
        }
        if payload.mask_y2.len() != m2 {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: m2,
                actual_length: payload.mask_y2.len(),
            });
        }
        for poly in payload
            .mask_y1
            .iter()
            .chain(payload.mask_y2)
            .chain(payload.opening.ajtai_witness_s1())
            .chain(payload.opening.randomness_s2())
            .chain(payload.opening.t_a_low())
            .chain(payload.masked_round.w_low())
        {
            if poly.degree() != degree {
                return Err(AbdlopCommitmentError::DegreeMismatch {
                    expected_degree: degree,
                    actual_degree: poly.degree(),
                });
            }
        }

        let c_poly = payload.challenge.polynomial();
        let mut v1 = Vec::with_capacity(m1);
        let mut z1 = Vec::with_capacity(m1);
        for (s1_k, y1_k) in payload
            .opening
            .ajtai_witness_s1()
            .iter()
            .zip(payload.mask_y1)
        {
            let cs1 = match self.ring_capability.signed_negacyclic_mul(
                SignedNegacyclicMulParams { degree },
                SignedNegacyclicMulPayload {
                    lhs: c_poly,
                    rhs: s1_k,
                },
            ) {
                Ok(ok) => ok.product,
                Err(err) => {
                    v1.clear();
                    z1.clear();
                    return Err(AbdlopCommitmentError::LatticeRing(err));
                }
            };
            let z1_k = match self.ring_capability.signed_add(
                SignedAddParams { degree },
                SignedAddPayload {
                    lhs: y1_k,
                    rhs: &cs1,
                },
            ) {
                Ok(ok) => ok.sum,
                Err(err) => {
                    v1.clear();
                    z1.clear();
                    return Err(AbdlopCommitmentError::LatticeRing(err));
                }
            };
            v1.push(cs1);
            z1.push(z1_k);
        }

        let mut v2 = Vec::with_capacity(m2);
        let mut z2 = Vec::with_capacity(m2);
        for (s2_k, y2_k) in payload.opening.randomness_s2().iter().zip(payload.mask_y2) {
            let cs2 = match self.ring_capability.signed_negacyclic_mul(
                SignedNegacyclicMulParams { degree },
                SignedNegacyclicMulPayload {
                    lhs: c_poly,
                    rhs: s2_k,
                },
            ) {
                Ok(ok) => ok.product,
                Err(err) => {
                    v1.clear();
                    z1.clear();
                    v2.clear();
                    z2.clear();
                    return Err(AbdlopCommitmentError::LatticeRing(err));
                }
            };
            let z2_k = match self.ring_capability.signed_add(
                SignedAddParams { degree },
                SignedAddPayload {
                    lhs: y2_k,
                    rhs: &cs2,
                },
            ) {
                Ok(ok) => ok.sum,
                Err(err) => {
                    v1.clear();
                    z1.clear();
                    v2.clear();
                    z2.clear();
                    return Err(AbdlopCommitmentError::LatticeRing(err));
                }
            };
            v2.push(cs2);
            z2.push(z2_k);
        }

        let base_counter = params.stream_counter.wrapping_mul(2);
        if let Err(err) = self.evaluate_rejection_sample_impl(
            EvaluateRejectionSampleParams {
                degree,
                mode: RejectionSamplingMode::StandardRej1,
                width: abdlop.stdev_s1(),
                stream_counter: base_counter,
            },
            EvaluateRejectionSamplePayload {
                seed: payload.seed,
                domain_tag: payload.domain_tag,
                response_z: &z1,
                shifted_secret_v: &v1,
            },
        ) {
            v1.clear();
            z1.clear();
            v2.clear();
            z2.clear();
            return Err(err);
        }
        v1.clear();

        if let Err(err) = self.evaluate_rejection_sample_impl(
            EvaluateRejectionSampleParams {
                degree,
                mode: params.s2_rejection_mode,
                width: abdlop.stdev_s2(),
                stream_counter: base_counter.wrapping_add(1),
            },
            EvaluateRejectionSamplePayload {
                seed: payload.seed,
                domain_tag: payload.domain_tag,
                response_z: &z2,
                shifted_secret_v: &v2,
            },
        ) {
            z1.clear();
            v2.clear();
            z2.clear();
            return Err(err);
        }
        v2.clear();

        let gamma = abdlop.gamma_cut();
        let head_len = m2.saturating_sub(n);
        if gamma > 0 {
            for row_idx in 0..n {
                let tail_idx = head_len.saturating_add(row_idx);
                let c_ta2 = match self.ring_capability.signed_negacyclic_mul(
                    SignedNegacyclicMulParams { degree },
                    SignedNegacyclicMulPayload {
                        lhs: c_poly,
                        rhs: &payload.opening.t_a_low()[row_idx],
                    },
                ) {
                    Ok(ok) => ok.product,
                    Err(err) => {
                        z1.clear();
                        z2.clear();
                        return Err(AbdlopCommitmentError::LatticeRing(err));
                    }
                };
                let minus_ta2 = match self.ring_capability.signed_sub(
                    SignedSubParams { degree },
                    SignedSubPayload {
                        lhs: &z2[tail_idx],
                        rhs: &c_ta2,
                    },
                ) {
                    Ok(ok) => ok.difference,
                    Err(err) => {
                        z1.clear();
                        z2.clear();
                        return Err(AbdlopCommitmentError::LatticeRing(err));
                    }
                };
                let adjusted = match self.ring_capability.signed_sub(
                    SignedSubParams { degree },
                    SignedSubPayload {
                        lhs: &minus_ta2,
                        rhs: &payload.masked_round.w_low()[row_idx],
                    },
                ) {
                    Ok(ok) => ok.difference,
                    Err(err) => {
                        z1.clear();
                        z2.clear();
                        return Err(AbdlopCommitmentError::LatticeRing(err));
                    }
                };
                z2[tail_idx] = adjusted;
            }
        }

        let z1_norms = match self.ring_capability.vector_norms(
            VectorNormsParams { degree },
            VectorNormsPayload { polynomials: &z1 },
        ) {
            Ok(ok) => ok,
            Err(err) => {
                z1.clear();
                z2.clear();
                return Err(AbdlopCommitmentError::LatticeRing(err));
            }
        };
        if z1_norms.l2_norm_squared > abdlop.max_z1_l2_squared() {
            z1.clear();
            z2.clear();
            return Err(AbdlopCommitmentError::OpeningNormExceeded {
                max_l2_squared: abdlop.max_z1_l2_squared(),
                actual_l2_squared: z1_norms.l2_norm_squared,
            });
        }

        let z2_norms = match self.ring_capability.vector_norms(
            VectorNormsParams { degree },
            VectorNormsPayload { polynomials: &z2 },
        ) {
            Ok(ok) => ok,
            Err(err) => {
                z1.clear();
                z2.clear();
                return Err(AbdlopCommitmentError::LatticeRing(err));
            }
        };
        if z2_norms.l2_norm_squared > abdlop.max_z2_l2_squared() {
            z1.clear();
            z2.clear();
            return Err(AbdlopCommitmentError::OpeningNormExceeded {
                max_l2_squared: abdlop.max_z2_l2_squared(),
                actual_l2_squared: z2_norms.l2_norm_squared,
            });
        }

        if gamma == 0 {
            return Ok(ComputeOpeningResponseSuccessReturn {
                response: AbdlopOpeningResponse {
                    z1,
                    z2_response: z2,
                    compression_hints: None,
                },
            });
        }

        let q = ring.modulus();
        let d = degree.degree();
        let mut hints = Vec::with_capacity(n);
        for row_idx in 0..n {
            let tail_idx = head_len.saturating_add(row_idx);
            let z22_poly = &z2[tail_idx];
            let z22_el = embed_signed_element(&self.ring_capability, ring, z22_poly)?;
            let gw1_el = scale_ring_element_u128(
                &self.ring_capability,
                ring,
                &payload.masked_round.w_high_or_full()[row_idx],
                u128::from(gamma),
            )?;
            let r_el = sub_ring_elements(&self.ring_capability, ring, &gw1_el, &z22_el)?;
            let r_residues = element_canonical_residues_u128(&self.ring_capability, ring, &r_el)?;
            let mut h_coeffs = Vec::with_capacity(d);
            for (&zc, &rc) in z22_poly.coefficients().iter().zip(r_residues.iter()) {
                h_coeffs.push(make_g_hint_q(zc, rc, gamma, q));
            }
            hints.push(
                SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                    degree,
                    coefficients: h_coeffs,
                })
                .map_err(AbdlopCommitmentError::LatticeRing)?,
            );
        }

        // Scrub the n tail polynomials z_{2,2}, keeping only z_{2,1}.
        z2.truncate(head_len);
        Ok(ComputeOpeningResponseSuccessReturn {
            response: AbdlopOpeningResponse {
                z1,
                z2_response: z2,
                compression_hints: Some(hints),
            },
        })
    }
}
