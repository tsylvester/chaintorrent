//! `Bin_1` `BimodalRej0` approximate-range projection and `2`-for-`1` `σ_{-1}`-trace garbage packing
//! implementations on [`super::AbdlopCommitmentEngine`].

use zeroize::Zeroize;

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::ntt_ring::{
    CrtRingPolynomial, CrtRingPolynomialConstructorParams, ILatticeRingCapability,
    LatticeRingError, MAX_MODULE_DIMENSION, PrimeRingDescriptor, RingPolynomial,
    RingPolynomialConstructorParams, RingScaleModParams, RingScaleModPayload, SignedAddParams,
    SignedAddPayload, SignedPolynomial, SignedPolynomialConstructorParams, SignedRingOperation,
    VectorNormsParams, VectorNormsPayload,
};

use super::interface::{
    AbdlopCommitmentEngine, AbdlopCommitmentError, AbdlopModulusRing, AbdlopModulusRingSource,
    AbdlopPolynomialRepresentation, AbdlopRingElement, AbdlopRingElementConstructorParams,
    MAX_GARBAGE_BOOST_LAMBDA, MAX_PROJECTION_ROWS, MIN_GARBAGE_BOOST_LAMBDA, RejectionSamplingMode,
};
use super::interface_gadget_fs::{
    PackTraceGarbageEvaluationsParams, PackTraceGarbageEvaluationsPayload,
    PackTraceGarbageEvaluationsReturn, PackTraceGarbageEvaluationsSuccessReturn,
    ProjectApproximateRangeParams, ProjectApproximateRangePayload, ProjectApproximateRangeReturn,
    ProjectApproximateRangeSuccessReturn, VerifyApproximateRangeBoundParams,
    VerifyApproximateRangeBoundPayload, VerifyApproximateRangeBoundReturn,
    VerifyApproximateRangeBoundSuccessReturn, VerifyTraceGarbageVanishingParams,
    VerifyTraceGarbageVanishingPayload, VerifyTraceGarbageVanishingReturn,
    VerifyTraceGarbageVanishingSuccessReturn,
};
use super::interface_ops::{EvaluateRejectionSampleParams, EvaluateRejectionSamplePayload};
use super::ring_helpers::add_ring_elements;

impl<R: ILatticeRingCapability, G: IDiscreteGaussianCapability> AbdlopCommitmentEngine<R, G> {
    /// Computes bimodal `Bin_1` approximate-range projection `z^{(e)} = b^{(e)} * R^{(e)} * e^{(e)} + y^{(e)}` under `BimodalRej0`.
    pub(super) fn project_approximate_range_impl(
        &self,
        params: ProjectApproximateRangeParams,
        payload: ProjectApproximateRangePayload<'_>,
    ) -> ProjectApproximateRangeReturn {
        if params.bimodal_sign != -1 && params.bimodal_sign != 1 {
            return Err(AbdlopCommitmentError::InvalidBimodalSign {
                actual_sign: params.bimodal_sign,
            });
        }
        let degree = params.degree;
        let d = degree.degree();
        if params.projection_rows < d
            || params.projection_rows > MAX_PROJECTION_ROWS
            || params.projection_rows.checked_rem(d) != Some(0)
        {
            return Err(AbdlopCommitmentError::ProjectionRowsInvalid {
                degree,
                max_rows: MAX_PROJECTION_ROWS,
                actual_rows: params.projection_rows,
            });
        }
        if payload.witness_vector.is_empty() {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: 1,
                actual_length: 0,
            });
        }
        if payload.witness_vector.len() > MAX_MODULE_DIMENSION {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: MAX_MODULE_DIMENSION,
                actual_length: payload.witness_vector.len(),
            });
        }
        for poly in payload.witness_vector.iter().chain(payload.mask_ye) {
            if poly.degree() != degree {
                return Err(AbdlopCommitmentError::DegreeMismatch {
                    expected_degree: degree,
                    actual_degree: poly.degree(),
                });
            }
        }
        let expected_ye_len = params.projection_rows.checked_div(d).unwrap_or(1);
        if payload.mask_ye.len() != expected_ye_len {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: expected_ye_len,
                actual_length: payload.mask_ye.len(),
            });
        }
        let expected_cols = payload.witness_vector.len().saturating_mul(d);
        if payload.projection_matrix.projection_rows() != params.projection_rows
            || payload.projection_matrix.projected_columns() != expected_cols
        {
            return Err(AbdlopCommitmentError::MatrixDimensionMismatch {
                expected_rows: params.projection_rows,
                expected_columns: expected_cols,
                actual_rows: payload.projection_matrix.projection_rows(),
                actual_columns: payload.projection_matrix.projected_columns(),
            });
        }

        let mut flat_e = Vec::with_capacity(expected_cols);
        for poly in payload.witness_vector {
            flat_e.extend_from_slice(poly.coefficients());
        }

        let sign_128 = i128::from(params.bimodal_sign);
        let entries = payload.projection_matrix.entries();
        let mut flat_v = Vec::with_capacity(params.projection_rows);
        for row in 0..params.projection_rows {
            let row_base = row.saturating_mul(expected_cols);
            let mut acc: i128 = 0;
            for (col, &e_val) in flat_e.iter().enumerate() {
                let r_entry = i128::from(
                    entries
                        .get(row_base.saturating_add(col))
                        .copied()
                        .unwrap_or(0),
                );
                let prod = r_entry.checked_mul(i128::from(e_val));
                let next = prod.and_then(|p| acc.checked_add(p));
                let Some(sum) = next else {
                    flat_e.as_mut_slice().zeroize();
                    flat_v.as_mut_slice().zeroize();
                    return Err(AbdlopCommitmentError::LatticeRing(
                        LatticeRingError::SignedArithmeticOverflow {
                            operation: SignedRingOperation::Add,
                            index: row.checked_rem(d).unwrap_or(0),
                        },
                    ));
                };
                acc = sum;
            }
            let signed_acc = acc.checked_mul(sign_128);
            let narrowed = signed_acc.and_then(|v| {
                if v == i128::from(i64::MIN) {
                    None
                } else {
                    i64::try_from(v).ok()
                }
            });
            let Some(v_i64) = narrowed else {
                flat_e.as_mut_slice().zeroize();
                flat_v.as_mut_slice().zeroize();
                return Err(AbdlopCommitmentError::LatticeRing(
                    LatticeRingError::SignedArithmeticOverflow {
                        operation: SignedRingOperation::Add,
                        index: row.checked_rem(d).unwrap_or(0),
                    },
                ));
            };
            flat_v.push(v_i64);
        }
        flat_e.as_mut_slice().zeroize();

        let mut v_polys = Vec::with_capacity(expected_ye_len);
        for chunk in flat_v.chunks_exact(d) {
            match SignedPolynomial::try_new(SignedPolynomialConstructorParams {
                degree,
                coefficients: chunk.to_vec(),
            }) {
                Ok(poly) => v_polys.push(poly),
                Err(err) => {
                    flat_v.as_mut_slice().zeroize();
                    v_polys.clear();
                    return Err(AbdlopCommitmentError::LatticeRing(err));
                }
            }
        }
        flat_v.as_mut_slice().zeroize();

        let mut z_polys = Vec::with_capacity(expected_ye_len);
        for (v_p, y_p) in v_polys.iter().zip(payload.mask_ye) {
            match self.ring_capability.signed_add(
                SignedAddParams { degree },
                SignedAddPayload { lhs: v_p, rhs: y_p },
            ) {
                Ok(ok) => z_polys.push(ok.sum),
                Err(err) => {
                    v_polys.clear();
                    z_polys.clear();
                    return Err(AbdlopCommitmentError::LatticeRing(err));
                }
            }
        }

        if let Err(err) = self.evaluate_rejection_sample_impl(
            EvaluateRejectionSampleParams {
                degree,
                mode: RejectionSamplingMode::BimodalRej0,
                width: params.width,
                stream_counter: params.stream_counter,
            },
            EvaluateRejectionSamplePayload {
                seed: payload.seed,
                domain_tag: payload.domain_tag,
                response_z: &z_polys,
                shifted_secret_v: &v_polys,
            },
        ) {
            v_polys.clear();
            z_polys.clear();
            return Err(err);
        }
        v_polys.clear();

        let norms = match self.ring_capability.vector_norms(
            VectorNormsParams { degree },
            VectorNormsPayload {
                polynomials: &z_polys,
            },
        ) {
            Ok(ok) => ok,
            Err(err) => {
                z_polys.clear();
                return Err(AbdlopCommitmentError::LatticeRing(err));
            }
        };
        if norms.l2_norm_squared > params.max_projection_l2_squared {
            z_polys.clear();
            return Err(AbdlopCommitmentError::ProjectionNormExceeded {
                max_l2_squared: params.max_projection_l2_squared,
                actual_l2_squared: norms.l2_norm_squared,
            });
        }

        Ok(ProjectApproximateRangeSuccessReturn {
            projected_response: z_polys,
        })
    }

    /// Verifies `‖z^{(e)}‖_2^2 <= params.max_projection_l2_squared`.
    pub(super) fn verify_approximate_range_bound_impl(
        &self,
        params: VerifyApproximateRangeBoundParams,
        payload: VerifyApproximateRangeBoundPayload<'_>,
    ) -> VerifyApproximateRangeBoundReturn {
        let degree = params.degree;
        let d = degree.degree();
        if params.projection_rows < d
            || params.projection_rows > MAX_PROJECTION_ROWS
            || params.projection_rows.checked_rem(d) != Some(0)
        {
            return Err(AbdlopCommitmentError::ProjectionRowsInvalid {
                degree,
                max_rows: MAX_PROJECTION_ROWS,
                actual_rows: params.projection_rows,
            });
        }
        let expected_len = params.projection_rows.checked_div(d).unwrap_or(1);
        if payload.projected_response.len() != expected_len {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: expected_len,
                actual_length: payload.projected_response.len(),
            });
        }
        let norms = self
            .ring_capability
            .vector_norms(
                VectorNormsParams { degree },
                VectorNormsPayload {
                    polynomials: payload.projected_response,
                },
            )
            .map_err(AbdlopCommitmentError::LatticeRing)?;
        if norms.l2_norm_squared > params.max_projection_l2_squared {
            return Err(AbdlopCommitmentError::ProjectionNormExceeded {
                max_l2_squared: params.max_projection_l2_squared,
                actual_l2_squared: norms.l2_norm_squared,
            });
        }
        Ok(VerifyApproximateRangeBoundSuccessReturn {
            l2_norm_squared: norms.l2_norm_squared,
        })
    }

    /// Evaluates `Tr(x) = 2^{-1} * (x + σ_{-1}(x)) mod p` over a single prime ring.
    fn trace_prime_poly(
        &self,
        ring: &PrimeRingDescriptor,
        poly: &RingPolynomial,
    ) -> Result<RingPolynomial, AbdlopCommitmentError> {
        let conj = self
            .ring_capability
            .conjugate_automorphism(
                crate::ntt_ring::RingConjugateAutomorphismParams { ring: ring.clone() },
                crate::ntt_ring::RingConjugateAutomorphismPayload { polynomial: poly },
            )
            .map_err(AbdlopCommitmentError::LatticeRing)?
            .conjugated;
        let sum = self
            .ring_capability
            .add_mod(
                crate::ntt_ring::RingAddModParams { ring: ring.clone() },
                crate::ntt_ring::RingAddModPayload {
                    lhs: poly,
                    rhs: &conj,
                },
            )
            .map_err(AbdlopCommitmentError::LatticeRing)?
            .sum;
        let inv2 = ring.modulus().saturating_add(1).checked_div(2).unwrap_or(1);
        self.ring_capability
            .scale_mod(
                RingScaleModParams {
                    ring: ring.clone(),
                    scalar: inv2,
                },
                RingScaleModPayload { polynomial: &sum },
            )
            .map(|r| r.scaled)
            .map_err(AbdlopCommitmentError::LatticeRing)
    }

    /// Multiplies `poly` by `X^{d/2}` in `Z_p[X]/(X^d + 1)`.
    fn mul_x_half_degree_prime(
        ring: &PrimeRingDescriptor,
        poly: &RingPolynomial,
    ) -> Result<RingPolynomial, AbdlopCommitmentError> {
        let d = ring.degree().degree();
        let half = d.checked_div(2).unwrap_or(64);
        let p = ring.modulus();
        let src = poly.coefficients();
        let mut out = vec![0_u64; d];
        for k in 0..half {
            let val = src.get(k).copied().unwrap_or(0);
            if let Some(slot) = out.get_mut(k.saturating_add(half)) {
                *slot = val;
            }
        }
        for k in half..d {
            let val = src.get(k).copied().unwrap_or(0);
            let neg_val = if val == 0 { 0 } else { p.saturating_sub(val) };
            if let Some(slot) = out.get_mut(k.saturating_sub(half)) {
                *slot = neg_val;
            }
        }
        RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: ring.clone(),
            coefficients: out,
        })
        .map_err(AbdlopCommitmentError::LatticeRing)
    }

    /// Evaluates `Tr(a) + X^{d/2} * Tr(b)` over `AbdlopModulusRing`.
    fn trace_pair_element(
        &self,
        modulus_ring: &AbdlopModulusRing,
        a_el: &AbdlopRingElement,
        b_el: &AbdlopRingElement,
    ) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
        let polynomial = match modulus_ring.source() {
            AbdlopModulusRingSource::SinglePrime(ring) => {
                let (pa, pb) = match (a_el.representation(), b_el.representation()) {
                    (
                        Some(AbdlopPolynomialRepresentation::SinglePrime(pa)),
                        Some(AbdlopPolynomialRepresentation::SinglePrime(pb)),
                    ) => (pa, pb),
                    (
                        Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None,
                        Some(
                            AbdlopPolynomialRepresentation::SinglePrime(_)
                            | AbdlopPolynomialRepresentation::CompositeCrt(_),
                        )
                        | None,
                    )
                    | (
                        Some(AbdlopPolynomialRepresentation::SinglePrime(_)),
                        Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None,
                    ) => {
                        return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                    }
                };
                let tr_a = self.trace_prime_poly(ring, pa)?;
                let tr_b = self.trace_prime_poly(ring, pb)?;
                let shifted_b = Self::mul_x_half_degree_prime(ring, &tr_b)?;
                let combined = self
                    .ring_capability
                    .add_mod(
                        crate::ntt_ring::RingAddModParams { ring: ring.clone() },
                        crate::ntt_ring::RingAddModPayload {
                            lhs: &tr_a,
                            rhs: &shifted_b,
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .sum;
                AbdlopPolynomialRepresentation::SinglePrime(combined)
            }
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                let (ca, cb) = match (a_el.representation(), b_el.representation()) {
                    (
                        Some(AbdlopPolynomialRepresentation::CompositeCrt(ca)),
                        Some(AbdlopPolynomialRepresentation::CompositeCrt(cb)),
                    ) => (ca, cb),
                    (
                        Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None,
                        Some(
                            AbdlopPolynomialRepresentation::SinglePrime(_)
                            | AbdlopPolynomialRepresentation::CompositeCrt(_),
                        )
                        | None,
                    )
                    | (
                        Some(AbdlopPolynomialRepresentation::CompositeCrt(_)),
                        Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None,
                    ) => {
                        return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                    }
                };
                let rp = crt.primary_ring();
                let rq = crt.auxiliary_ring();
                let tr_ap = self.trace_prime_poly(rp, ca.primary())?;
                let tr_bp = self.trace_prime_poly(rp, cb.primary())?;
                let sh_bp = Self::mul_x_half_degree_prime(rp, &tr_bp)?;
                let primary = self
                    .ring_capability
                    .add_mod(
                        crate::ntt_ring::RingAddModParams { ring: rp.clone() },
                        crate::ntt_ring::RingAddModPayload {
                            lhs: &tr_ap,
                            rhs: &sh_bp,
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .sum;

                let tr_aq = self.trace_prime_poly(rq, ca.auxiliary())?;
                let tr_bq = self.trace_prime_poly(rq, cb.auxiliary())?;
                let sh_bq = Self::mul_x_half_degree_prime(rq, &tr_bq)?;
                let auxiliary = self
                    .ring_capability
                    .add_mod(
                        crate::ntt_ring::RingAddModParams { ring: rq.clone() },
                        crate::ntt_ring::RingAddModPayload {
                            lhs: &tr_aq,
                            rhs: &sh_bq,
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .sum;
                let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                    crt_ring: crt.clone(),
                    primary,
                    auxiliary,
                })
                .map_err(AbdlopCommitmentError::LatticeRing)?;
                AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly))
            }
        };
        AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
            modulus_ring: modulus_ring.clone(),
            polynomial,
        })
    }

    /// Packs `h_j = g_j + Tr(a^{(j)}) + X^{d/2} * Tr(b^{(j)}) mod q` across `j ∈ 0..(λ / 2)` (`E77` Lemma 4.7).
    pub(super) fn pack_trace_garbage_evaluations_impl(
        &self,
        params: PackTraceGarbageEvaluationsParams,
        payload: PackTraceGarbageEvaluationsPayload<'_>,
    ) -> PackTraceGarbageEvaluationsReturn {
        let lambda = params.garbage_boost_lambda;
        if !(MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA).contains(&lambda)
            || lambda.checked_rem(2) != Some(0)
        {
            return Err(AbdlopCommitmentError::GarbageBoostLambdaInvalid {
                min_lambda: MIN_GARBAGE_BOOST_LAMBDA,
                max_lambda: MAX_GARBAGE_BOOST_LAMBDA,
                actual_lambda: lambda,
            });
        }
        let half_lambda = lambda.checked_div(2).unwrap_or(1);
        if payload.garbage_masks.len() != half_lambda {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: half_lambda,
                actual_length: payload.garbage_masks.len(),
            });
        }
        if payload.aggregated_pairs.len() != lambda {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: lambda,
                actual_length: payload.aggregated_pairs.len(),
            });
        }

        let ring = &params.modulus_ring;
        for el in payload.garbage_masks.iter().chain(payload.aggregated_pairs) {
            if el.modulus_ring() != ring {
                return Err(AbdlopCommitmentError::ModulusRingMismatch {
                    expected_degree: ring.degree(),
                    expected_modulus: ring.modulus(),
                    actual_degree: el.degree(),
                    actual_modulus: el.modulus_ring().modulus(),
                });
            }
        }

        let half_d = ring.degree().degree().checked_div(2).unwrap_or(64);
        for (p_idx, g_el) in payload.garbage_masks.iter().enumerate() {
            for anchor in [0_usize, half_d] {
                let p_nonzero = g_el
                    .primary_coefficients()
                    .get(anchor)
                    .copied()
                    .unwrap_or(0)
                    != 0;
                let q_nonzero = g_el
                    .auxiliary_coefficients()
                    .is_some_and(|aux| aux.get(anchor).copied().unwrap_or(0) != 0);
                if p_nonzero || q_nonzero {
                    return Err(AbdlopCommitmentError::GarbageMaskNonZeroAnchor {
                        polynomial_index: p_idx,
                        coefficient_index: anchor,
                    });
                }
            }
        }

        let mut packed_evaluations = Vec::with_capacity(half_lambda);
        for j in 0..half_lambda {
            let pair_base = j.saturating_mul(2);
            let a_el = &payload.aggregated_pairs[pair_base];
            let b_el = &payload.aggregated_pairs[pair_base.saturating_add(1)];
            let trace_pair = self.trace_pair_element(ring, a_el, b_el)?;
            packed_evaluations.push(add_ring_elements(
                &self.ring_capability,
                ring,
                &payload.garbage_masks[j],
                &trace_pair,
            )?);
        }

        Ok(PackTraceGarbageEvaluationsSuccessReturn { packed_evaluations })
    }

    /// Verifies that every `h_j` vanishes at both constant (`0`) and middle (`d / 2`) coefficients modulo `q`.
    pub(super) fn verify_trace_garbage_vanishing_impl(
        &self,
        params: VerifyTraceGarbageVanishingParams,
        payload: VerifyTraceGarbageVanishingPayload<'_>,
    ) -> VerifyTraceGarbageVanishingReturn {
        let lambda = params.garbage_boost_lambda;
        if !(MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA).contains(&lambda)
            || lambda.checked_rem(2) != Some(0)
        {
            return Err(AbdlopCommitmentError::GarbageBoostLambdaInvalid {
                min_lambda: MIN_GARBAGE_BOOST_LAMBDA,
                max_lambda: MAX_GARBAGE_BOOST_LAMBDA,
                actual_lambda: lambda,
            });
        }
        let half_lambda = lambda.checked_div(2).unwrap_or(1);
        if payload.packed_evaluations.len() != half_lambda {
            return Err(AbdlopCommitmentError::VectorLengthMismatch {
                expected_length: half_lambda,
                actual_length: payload.packed_evaluations.len(),
            });
        }
        let ring = &params.modulus_ring;
        for el in payload.packed_evaluations {
            if el.modulus_ring() != ring {
                return Err(AbdlopCommitmentError::ModulusRingMismatch {
                    expected_degree: ring.degree(),
                    expected_modulus: ring.modulus(),
                    actual_degree: el.degree(),
                    actual_modulus: el.modulus_ring().modulus(),
                });
            }
        }

        let half_d = ring.degree().degree().checked_div(2).unwrap_or(64);
        for (p_idx, h_el) in payload.packed_evaluations.iter().enumerate() {
            for anchor in [0_usize, half_d] {
                let p_nonzero = h_el
                    .primary_coefficients()
                    .get(anchor)
                    .copied()
                    .unwrap_or(0)
                    != 0;
                let q_nonzero = h_el
                    .auxiliary_coefficients()
                    .is_some_and(|aux| aux.get(anchor).copied().unwrap_or(0) != 0);
                if p_nonzero || q_nonzero {
                    return Err(AbdlopCommitmentError::TraceGarbageEvaluationNonZero {
                        polynomial_index: p_idx,
                        coefficient_index: anchor,
                    });
                }
            }
        }

        Ok(VerifyTraceGarbageVanishingSuccessReturn {
            verified_pair_count: half_lambda,
        })
    }
}
