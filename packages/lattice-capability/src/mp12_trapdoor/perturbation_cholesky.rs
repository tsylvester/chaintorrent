//! Move-only single-use offline `[MP12]` `sample_perturbation` implementation over [`super::cholesky_plan`] `Q30`
//! Schur-complement Cholesky factors for [`super::Mp12TrapdoorEngine`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::discrete_gaussian::{
    GaussianWidth, GaussianWidthConstructorParams, IDiscreteGaussianCapability,
    RationalCosetCenter, RationalCosetCenterConstructorParams, SampleCosetPolynomialParams,
    SampleCosetPolynomialPayload, SampleGaussianVectorParams, SampleGaussianVectorPayload,
};
use crate::ntt_ring::{
    EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability, NttForwardParams,
    NttForwardPayload, NttInnerProductParams, NttInnerProductPayload, NttInverseParams,
    NttInversePayload, NttPolynomial, RingAddModParams, RingAddModPayload, RingScaleModParams,
    RingScaleModPayload, RingSubModParams, RingSubModPayload, SignedPolynomial,
};

use super::cholesky_plan::{
    build_schur_cholesky_plan_q30, derive_subseed_wrapper, validate_single_use_sampling_coin,
};
use super::cyclotomic_q30::{
    eval_negacyclic_q30_to_q30, invert_negacyclic_q30_to_real_q30, round_shift_right_30,
};
use super::gentrap_and_hints::{
    constant_ring_polynomial, descriptor_mismatch_err, validate_domain_tag_and_context,
};
use super::interface::{
    ComplexQ30, InternalCoinFramingPayload, Mp12Perturbation, Mp12PerturbationConstructorParams,
    Mp12PublicParityMatrix, Mp12SingleUseCoinError, Mp12TrapdoorError, Mp12TrapdoorSecret,
    PERTURBATION_FINE_GRID_SHIFT, PERTURBATION_ROUNDING_STD_DENOMINATOR,
    PERTURBATION_ROUNDING_STD_NUMERATOR,
};
use super::interface_ops::{
    Mp12TrapdoorEngine, SamplePerturbationParams, SamplePerturbationPayload,
    SamplePerturbationReturn, SamplePerturbationSuccessReturn,
};

struct ScrubbedQ30Matrix(Vec<Vec<i128>>);

impl Drop for ScrubbedQ30Matrix {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for ScrubbedQ30Matrix {}

impl<R, G> Mp12TrapdoorEngine<R, G>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
{
    pub(super) fn sample_perturbation_from_seed_bytes(
        &self,
        params: SamplePerturbationParams,
        parity_matrix: &Mp12PublicParityMatrix,
        trapdoor: &Mp12TrapdoorSecret,
        framing: InternalCoinFramingPayload<'_>,
    ) -> Result<Mp12Perturbation, Mp12TrapdoorError> {
        let gadget_width = params.gadget_width;
        let target_width = params.target_width;
        let coin_bytes = framing.coin_bytes;
        let domain_tag = framing.domain_tag;
        let transcript_context = framing.transcript_context;
        validate_domain_tag_and_context(domain_tag, transcript_context)?;
        let descriptor = parity_matrix.descriptor();
        if descriptor != trapdoor.descriptor() {
            return Err(descriptor_mismatch_err(descriptor, trapdoor.descriptor()));
        }
        if parity_matrix.seed_a_bar() != trapdoor.seed_a_bar() {
            return Err(Mp12TrapdoorError::SeedABarMismatch);
        }

        let mut plan = build_schur_cholesky_plan_q30(trapdoor, gadget_width, target_width)?;

        let fine_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: 1_u64.wrapping_shl(PERTURBATION_FINE_GRID_SHIFT),
            denominator: 1,
        })
        .map_err(Mp12TrapdoorError::DiscreteGaussian)?;
        let rounding_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: PERTURBATION_ROUNDING_STD_NUMERATOR,
            denominator: PERTURBATION_ROUNDING_STD_DENOMINATOR,
        })
        .map_err(Mp12TrapdoorError::DiscreteGaussian)?;

        let fine_seed = derive_subseed_wrapper(
            coin_bytes,
            b"CT-MP12-PERT-FINE-V1",
            descriptor,
            domain_tag,
            transcript_context,
        )?;
        let round_seed = derive_subseed_wrapper(
            coin_bytes,
            b"CT-MP12-PERT-ROUND-V1",
            descriptor,
            domain_tag,
            transcript_context,
        )?;

        let degree = descriptor.degree();
        let d = degree.degree();
        let slots = degree.quadratic_slots();
        let nu = descriptor.module_rank();
        let two_nu = descriptor.semi_random_columns();
        let tau = descriptor.gadget_digits();
        let w = descriptor.gadget_columns();

        // Draw fine-grid Gaussians eta_2 (w polys) and eta_1 (2nu polys) at width 2^30.
        let mut eta2 = match self.gaussian_capability.sample_gaussian_vector(
            SampleGaussianVectorParams {
                degree,
                width: fine_width,
                polynomial_count: w,
                stream_counter: 0,
            },
            SampleGaussianVectorPayload {
                seed: &fine_seed,
                domain_tag,
                transcript_context,
            },
        ) {
            Ok(res) => res.polynomials,
            Err(err) => {
                plan.zeroize();
                return Err(Mp12TrapdoorError::DiscreteGaussian(err));
            }
        };
        let mut eta1 = match self.gaussian_capability.sample_gaussian_vector(
            SampleGaussianVectorParams {
                degree,
                width: fine_width,
                polynomial_count: two_nu,
                stream_counter: 1,
            },
            SampleGaussianVectorPayload {
                seed: &fine_seed,
                domain_tag,
                transcript_context,
            },
        ) {
            Ok(res) => res.polynomials,
            Err(err) => {
                eta2.clear();
                plan.zeroize();
                return Err(Mp12TrapdoorError::DiscreteGaussian(err));
            }
        };

        // Compute y_2 in Q30: y_{2, j, n} = (scale_y2_q30 * eta_{2, j, n}) >> 30.
        let mut y2_q30 = ScrubbedQ30Matrix(Vec::with_capacity(w));
        let mut y2_evals: Vec<Vec<ComplexQ30>> = Vec::with_capacity(w);
        for poly in &eta2 {
            let mut coeffs_q30 = Vec::with_capacity(d);
            for &c in poly.coefficients() {
                let prod_q60 = plan.scale_y2_q30.saturating_mul(i128::from(c));
                coeffs_q30.push(round_shift_right_30(prod_q60));
            }
            y2_evals.push(eval_negacyclic_q30_to_q30(degree, &coeffs_q30));
            y2_q30.0.push(coeffs_q30);
        }
        eta2.clear();

        let mut eta1_evals: Vec<Vec<ComplexQ30>> = Vec::with_capacity(two_nu);
        for poly in &eta1 {
            let coeffs_q30: Vec<i128> =
                poly.coefficients().iter().map(|&c| i128::from(c)).collect();
            eta1_evals.push(eval_negacyclic_q30_to_q30(degree, &coeffs_q30));
        }
        eta1.clear();

        // Evaluate y_1(zeta_k) = -alpha * R_0(zeta_k) * y_2(zeta_k) + s' * L_tilde(zeta_k) * eta_1(zeta_k).
        let neg_alpha_q30 = plan.alpha_q30.saturating_neg();
        let mut y1_slots_by_row: Vec<Vec<ComplexQ30>> =
            vec![vec![ComplexQ30::default(); slots]; two_nu];

        for slot_idx in 0..slots {
            let l_flat = plan
                .slot_factors
                .get(slot_idx)
                .map_or(&[][..], Vec::as_slice);
            for r in 0..two_nu {
                let mut r0_y2 = ComplexQ30::default();
                for col in 0..w {
                    let r_val = plan
                        .r0_evals
                        .get(r)
                        .and_then(|rv| rv.get(col))
                        .and_then(|sv| sv.get(slot_idx))
                        .copied()
                        .unwrap_or_default();
                    let y2_val = y2_evals
                        .get(col)
                        .and_then(|sv| sv.get(slot_idx))
                        .copied()
                        .unwrap_or_default();
                    r0_y2 = r0_y2.add(r_val.mul_q30(y2_val));
                }
                let mean_term = r0_y2.scale_q30(neg_alpha_q30);

                let mut chol_acc = ComplexQ30::default();
                for c in 0..=r {
                    let l_rc = l_flat
                        .get(r.saturating_mul(two_nu).saturating_add(c))
                        .copied()
                        .unwrap_or_default();
                    let eta_c = eta1_evals
                        .get(c)
                        .and_then(|sv| sv.get(slot_idx))
                        .copied()
                        .unwrap_or_default();
                    chol_acc = chol_acc.add(l_rc.mul_q30(eta_c));
                }
                let chol_term = chol_acc.scale_q30(plan.s_prime_q30);
                if let Some(dst) = y1_slots_by_row.get_mut(r).and_then(|v| v.get_mut(slot_idx)) {
                    *dst = mean_term.add(chol_term);
                }
            }
        }
        y2_evals.zeroize();
        eta1_evals.zeroize();
        plan.zeroize();

        let mut y1_q30 = ScrubbedQ30Matrix(Vec::with_capacity(two_nu));
        for row_slots in &y1_slots_by_row {
            y1_q30
                .0
                .push(invert_negacyclic_q30_to_real_q30(degree, row_slots));
        }
        y1_slots_by_row.zeroize();

        // Round y_1 and y_2 independently at width r = 4 over denominator 2^30.
        let coset_den = 1_u64.wrapping_shl(PERTURBATION_FINE_GRID_SHIFT);
        let mut p1: Vec<SignedPolynomial> = Vec::with_capacity(two_nu);
        for (idx, coeffs_q30) in y1_q30.0.iter().enumerate() {
            let mut centers = Vec::with_capacity(d);
            for &num in coeffs_q30 {
                let c = RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
                    numerator: num,
                    denominator: coset_den,
                })
                .map_err(Mp12TrapdoorError::DiscreteGaussian)?;
                centers.push(c);
            }
            let poly = self
                .gaussian_capability
                .sample_coset_polynomial(
                    SampleCosetPolynomialParams {
                        degree,
                        width: rounding_width,
                        stream_counter: u64::try_from(idx).unwrap_or(0),
                    },
                    SampleCosetPolynomialPayload {
                        seed: &round_seed,
                        domain_tag,
                        transcript_context,
                        coset_centers: &centers,
                    },
                )
                .map_err(Mp12TrapdoorError::DiscreteGaussian)?
                .polynomial;
            p1.push(poly);
        }
        y1_q30.0.zeroize();

        let mut p2: Vec<SignedPolynomial> = Vec::with_capacity(w);
        for (idx, coeffs_q30) in y2_q30.0.iter().enumerate() {
            let mut centers = Vec::with_capacity(d);
            for &num in coeffs_q30 {
                let c = RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
                    numerator: num,
                    denominator: coset_den,
                })
                .map_err(Mp12TrapdoorError::DiscreteGaussian)?;
                centers.push(c);
            }
            let stream_counter = u64::try_from(two_nu.saturating_add(idx)).unwrap_or(0);
            let poly = self
                .gaussian_capability
                .sample_coset_polynomial(
                    SampleCosetPolynomialParams {
                        degree,
                        width: rounding_width,
                        stream_counter,
                    },
                    SampleCosetPolynomialPayload {
                        seed: &round_seed,
                        domain_tag,
                        transcript_context,
                        coset_centers: &centers,
                    },
                )
                .map_err(Mp12TrapdoorError::DiscreteGaussian)?
                .polynomial;
            p2.push(poly);
        }
        y2_q30.0.zeroize();

        // Compute w_bar = A_bar * (p_1 - R_0 * p_2) mod p and w_gadget = G * p_2 mod p.
        let ring = descriptor.ring().clone();
        let mut p2_ring = Vec::with_capacity(w);
        let mut p2_ntt: Vec<NttPolynomial> = Vec::with_capacity(w);
        for poly in &p2 {
            let emb = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: poly },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            let ntt = self
                .ring_capability
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload { polynomial: &emb },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .ntt_polynomial;
            p2_ring.push(emb);
            p2_ntt.push(ntt);
        }

        let mut diff_rows = Vec::with_capacity(two_nu);
        for r in 0..two_nu {
            let r0_row = trapdoor.r0_rows().get(r).map_or(&[][..], Vec::as_slice);
            let mut r0_row_ntt = Vec::with_capacity(w);
            for poly in r0_row {
                let emb = self
                    .ring_capability
                    .embed_signed(
                        EmbedSignedParams { ring: ring.clone() },
                        EmbedSignedPayload { polynomial: poly },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .polynomial;
                let ntt = self
                    .ring_capability
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: &emb },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .ntt_polynomial;
                r0_row_ntt.push(ntt);
            }
            let inner = self
                .ring_capability
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: &r0_row_ntt,
                        rhs: &p2_ntt,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .inner_product;
            let r0_p2_r = self
                .ring_capability
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &inner,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            let p1_r = p1.get(r).ok_or(Mp12TrapdoorError::MatrixRowCountMismatch {
                expected_rows: two_nu,
                actual_rows: p1.len(),
            })?;
            let p1_r_ring = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: p1_r },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            let diff_r = self
                .ring_capability
                .sub_mod(
                    RingSubModParams { ring: ring.clone() },
                    RingSubModPayload {
                        lhs: &p1_r_ring,
                        rhs: &r0_p2_r,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .difference;
            diff_rows.push(diff_r);
        }

        let mut diff_bot_ntt = Vec::with_capacity(nu);
        for bot in diff_rows.iter().skip(nu) {
            let ntt = self
                .ring_capability
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload { polynomial: bot },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .ntt_polynomial;
            diff_bot_ntt.push(ntt);
        }

        let mut w_bar = Vec::with_capacity(nu);
        for i in 0..nu {
            let abar_row = parity_matrix.a_bar_prime_row(i).unwrap_or(&[]);
            let mut abar_row_ntt = Vec::with_capacity(nu);
            for entry in abar_row {
                let ntt = self
                    .ring_capability
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: entry },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .ntt_polynomial;
                abar_row_ntt.push(ntt);
            }
            let inner = self
                .ring_capability
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: &abar_row_ntt,
                        rhs: &diff_bot_ntt,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .inner_product;
            let prod = self
                .ring_capability
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &inner,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .polynomial;
            let diff_top = diff_rows
                .get(i)
                .ok_or(Mp12TrapdoorError::MatrixRowCountMismatch {
                    expected_rows: two_nu,
                    actual_rows: diff_rows.len(),
                })?;
            let sum = self
                .ring_capability
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload {
                        lhs: diff_top,
                        rhs: &prod,
                    },
                )
                .map_err(Mp12TrapdoorError::LatticeRing)?
                .sum;
            w_bar.push(sum);
        }

        let zero_poly = constant_ring_polynomial(&ring, 0)?;
        let mut w_gadget = Vec::with_capacity(nu);
        for i in 0..nu {
            let mut acc = zero_poly.clone();
            for (digit_idx, &power) in descriptor.gadget_powers().iter().enumerate().take(tau) {
                let col = i.saturating_mul(tau).saturating_add(digit_idx);
                let p2_col = p2_ring.get(col).unwrap_or(&zero_poly);
                let scaled = self
                    .ring_capability
                    .scale_mod(
                        RingScaleModParams {
                            ring: ring.clone(),
                            scalar: power,
                        },
                        RingScaleModPayload { polynomial: p2_col },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .scaled;
                acc = self
                    .ring_capability
                    .add_mod(
                        RingAddModParams { ring: ring.clone() },
                        RingAddModPayload {
                            lhs: &acc,
                            rhs: &scaled,
                        },
                    )
                    .map_err(Mp12TrapdoorError::LatticeRing)?
                    .sum;
            }
            w_gadget.push(acc);
        }

        Mp12Perturbation::try_new(Mp12PerturbationConstructorParams {
            descriptor: descriptor.clone(),
            target_width,
            gadget_width,
            p1,
            p2,
            w_bar,
            w_gadget,
        })
    }

    pub(super) fn sample_perturbation_impl(
        &self,
        params: SamplePerturbationParams,
        payload: SamplePerturbationPayload<'_>,
    ) -> SamplePerturbationReturn {
        if let Err(reason) = validate_single_use_sampling_coin(&payload.perturbation_coin) {
            return Err(Mp12SingleUseCoinError {
                reason,
                unconsumed_coin: Box::new(payload.perturbation_coin),
            });
        }
        let perturbation = match self.sample_perturbation_from_seed_bytes(
            params,
            payload.parity_matrix,
            payload.trapdoor,
            InternalCoinFramingPayload {
                coin_bytes: payload.perturbation_coin.expose_secret_bytes(),
                domain_tag: payload.domain_tag,
                transcript_context: payload.transcript_context,
            },
        ) {
            Ok(p) => p,
            Err(reason) => {
                return Err(Mp12SingleUseCoinError {
                    reason,
                    unconsumed_coin: Box::new(payload.perturbation_coin),
                });
            }
        };

        let commit_receipt = match payload.perturbation_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                return Err(Mp12SingleUseCoinError {
                    reason: Mp12TrapdoorError::SingleUseWrapper(commit_err.reason),
                    unconsumed_coin: Box::new(commit_err.into_unconsumed()),
                });
            }
        };

        Ok(SamplePerturbationSuccessReturn {
            perturbation,
            commit_receipt,
        })
    }
}
