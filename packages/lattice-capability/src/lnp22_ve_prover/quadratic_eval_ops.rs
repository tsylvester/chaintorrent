//! `RO2` `2`-for-`1` trace-pair evaluation and `RO3`-batched full-ring `R_q` quadratic form evaluators
//! (`F_2(U, V)` and `F_1(V)`) on [`super::quadratic_ops::Lnp22Ro2AggregatedSystem`].

use crate::abdlop_commitment::{AbdlopModulusRing, AbdlopRingElement};
use crate::ntt_ring::{ILatticeRingCapability, RING_DEGREE_PRIMARY};

use super::crt_algebra::{
    PrecomputedCrtNttVec, crt_add, crt_from_u64_slices, crt_inner_product,
    crt_inner_product_precomputed_rhs, crt_mul, crt_mul_precomputed_rhs, crt_scale_u128, crt_sub,
    crt_zero, extract_crt_ring, map_crt_slices, mul_mod_u64, neg_mod_u64,
    precompute_crt_ntt_element, precompute_crt_ntt_vec, sub_mod_u64,
};
use super::interface::Lnp22VeProverError;
use super::quadratic_ops::{
    DerivedClaimState, EmbeddedHintOperators, Lnp22EvalVector, Lnp22Ro2AggregatedSystem,
    PrecomputedDeg2InnerProducts, SingleRo2Row,
};

/// Evaluates `σ_{-1}(el) mod q`.
pub(super) fn crt_conjugate<R: ILatticeRingCapability>(
    _ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    map_crt_slices(modulus_ring, el, |coeffs, modulus| {
        let mut out = vec![0_u64; RING_DEGREE_PRIMARY];
        if let Some(&c0) = coeffs.first() {
            out[0] = c0;
        }
        for (k, slot) in out.iter_mut().enumerate().skip(1) {
            let src = coeffs
                .get(RING_DEGREE_PRIMARY.saturating_sub(k))
                .copied()
                .unwrap_or(0);
            *slot = neg_mod_u64(src, modulus);
        }
        out
    })
}

/// Evaluates `Tr(el) = 2^{-1} * (el + σ_{-1}(el)) mod q` (`E77` Lemma 4.7).
fn crt_trace<R: ILatticeRingCapability>(
    _ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    map_crt_slices(modulus_ring, el, |coeffs, modulus| {
        let inv2 = modulus.saturating_add(1).wrapping_shr(1);
        let mut out = vec![0_u64; RING_DEGREE_PRIMARY];
        if let Some(&c0) = coeffs.first() {
            out[0] = c0;
        }
        for (k, slot) in out.iter_mut().enumerate().skip(1) {
            let a = coeffs.get(k).copied().unwrap_or(0);
            let b = coeffs
                .get(RING_DEGREE_PRIMARY.saturating_sub(k))
                .copied()
                .unwrap_or(0);
            *slot = mul_mod_u64(sub_mod_u64(a, b, modulus), inv2, modulus);
        }
        out
    })
}

/// Multiplies `el` by `X^{128} mod (X^{256} + 1, q)`.
fn crt_shift_x128(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    map_crt_slices(modulus_ring, el, |coeffs, modulus| {
        let half = RING_DEGREE_PRIMARY.wrapping_shr(1);
        let mut out = vec![0_u64; RING_DEGREE_PRIMARY];
        for idx in 0..half {
            let low = coeffs.get(idx).copied().unwrap_or(0);
            let high = coeffs.get(idx.saturating_add(half)).copied().unwrap_or(0);
            if let Some(slot_hi) = out.get_mut(idx.saturating_add(half)) {
                *slot_hi = low;
            }
            if let Some(slot_lo) = out.get_mut(idx) {
                *slot_lo = neg_mod_u64(high, modulus);
            }
        }
        out
    })
}

/// Row-invariant degree-1 terms `(bin_ones, slack_prods)` for one [`Lnp22EvalVector`].
struct PrecomputedDeg1Terms {
    bin_ones: AbdlopRingElement,
    slack_prods: Vec<AbdlopRingElement>,
}

/// Cached precomputed NTT vectors, derived claim state, and `RO2` projection inner products for one [`Lnp22EvalVector`].
pub(super) struct PrecomputedEvalTerms {
    pub(super) v1_ntt: PrecomputedCrtNttVec,
    pub(super) v1_conj_ntt: PrecomputedCrtNttVec,
    pub(super) derived: DerivedClaimState,
    pub(super) two_l_proj_dots: Vec<AbdlopRingElement>,
}

impl Lnp22Ro2AggregatedSystem {
    /// Precomputes `v1_ntt`, `v1_conj_ntt`, compact derived-claim state, and per-row `two_l_proj_weights · v1` once for `vec_v`.
    pub(super) fn precompute_eval_terms<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        vec_v: &Lnp22EvalVector,
    ) -> Result<PrecomputedEvalTerms, Lnp22VeProverError> {
        let v1_ntt = precompute_crt_ntt_vec(ring_cap, &self.modulus_ring, &vec_v.v1)?;
        let v1_conj_ntt = precompute_crt_ntt_vec(ring_cap, &self.modulus_ring, &vec_v.v1_conj)?;
        let derived = self.precompute_derived_claim_state(ring_cap, vec_v)?;
        let two_l_proj_dots = self.precompute_two_l_proj_dots(ring_cap, &v1_ntt)?;
        Ok(PrecomputedEvalTerms {
            v1_ntt,
            v1_conj_ntt,
            derived,
            two_l_proj_dots,
        })
    }

    fn precompute_derived_claim_state<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        vec_v: &Lnp22EvalVector,
    ) -> Result<DerivedClaimState, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let mu = self.module_rank.saturating_add(self.e_rest_len);
        let full_e = vec_v
            .v1
            .get(..mu)
            .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
        let full_e_conj = vec_v
            .v1_conj
            .get(..mu)
            .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;

        match &self.hint_ops {
            EmbeddedHintOperators::ErasedRz { z_top_nz, m2 } => {
                let mu0 = mu.saturating_sub(2);
                let b1 = full_e
                    .get(mu0)
                    .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
                let b2 = full_e
                    .get(mu0.saturating_add(1))
                    .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
                let b1_ntt = precompute_crt_ntt_element(ring_cap, ring, b1)?;

                let mut phi1_nz = Vec::with_capacity(z_top_nz.len());
                let mut phi1_nz_conj = Vec::with_capacity(z_top_nz.len());
                let mut a_nz = Vec::with_capacity(z_top_nz.len());
                let mut a_nz_conj = Vec::with_capacity(z_top_nz.len());
                for (j, z_j) in z_top_nz {
                    let a_j = full_e
                        .get(*j)
                        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
                    let a_j_conj = full_e_conj
                        .get(*j)
                        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
                    let two_a = crt_add(ring_cap, ring, a_j, a_j)?;
                    let z_b1 = crt_mul_precomputed_rhs(ring_cap, ring, z_j, &b1_ntt)?;
                    let p_el = crt_sub(ring_cap, ring, &two_a, &z_b1)?;
                    phi1_nz_conj.push(crt_conjugate(ring_cap, ring, &p_el)?);
                    phi1_nz.push(p_el);
                    a_nz.push(a_j.clone());
                    a_nz_conj.push(a_j_conj.clone());
                }
                let m2_b1 = crt_mul_precomputed_rhs(ring_cap, ring, m2, &b1_ntt)?;
                let two_b2 = crt_add(ring_cap, ring, b2, b2)?;
                let phi2 = crt_sub(ring_cap, ring, &m2_b1, &two_b2)?;
                let phi2_conj = crt_conjugate(ring_cap, ring, &phi2)?;

                Ok(DerivedClaimState::ErasedRz {
                    phi1_nz,
                    phi1_nz_conj,
                    a_nz,
                    a_nz_conj,
                    phi2,
                    phi2_conj,
                })
            }
            EmbeddedHintOperators::PlantedBezout { d_pub_conj_nz, .. } => {
                let mut nz_d_conj = Vec::with_capacity(d_pub_conj_nz.len());
                let mut nz_e = Vec::with_capacity(d_pub_conj_nz.len());
                for (j, d_cj) in d_pub_conj_nz {
                    let e_j = full_e
                        .get(*j)
                        .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
                    nz_d_conj.push(d_cj.clone());
                    nz_e.push(e_j.clone());
                }
                let ip_de = if nz_d_conj.is_empty() {
                    crt_zero(ring)?
                } else {
                    crt_inner_product(ring_cap, ring, &nz_d_conj, &nz_e)?
                };
                let ip_de_conj = crt_conjugate(ring_cap, ring, &ip_de)?;
                Ok(DerivedClaimState::PlantedBezout { ip_de, ip_de_conj })
            }
        }
    }

    fn precompute_two_l_proj_dots<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        v1_ntt: &PrecomputedCrtNttVec,
    ) -> Result<Vec<AbdlopRingElement>, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let mut out = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            out.push(crt_inner_product_precomputed_rhs(
                ring_cap,
                ring,
                &row.two_l_proj_weights,
                v1_ntt,
            )?);
        }
        Ok(out)
    }

    /// Evaluates all `λ` aggregated constant-coefficient polynomials `A^{(0)}(S)..A^{(λ-1)}(S)`.
    pub(super) fn evaluate_prover_ro2_pairs<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        witness_s: &Lnp22EvalVector,
        s_terms: &PrecomputedEvalTerms,
    ) -> Result<Vec<AbdlopRingElement>, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let deg2_ips = self.precompute_deg2_inner_products(
            ring_cap,
            &s_terms.v1_conj_ntt,
            &s_terms.v1_ntt,
            &s_terms.derived,
            &s_terms.derived,
        )?;
        let deg1_terms = self.precompute_deg1_terms(ring_cap, witness_s)?;
        let mut out = Vec::with_capacity(self.rows.len());
        for (row, two_l_dot) in self.rows.iter().zip(s_terms.two_l_proj_dots.iter()) {
            let d2 = self.eval_row_deg2(ring_cap, row, witness_s, two_l_dot, &deg2_ips)?;
            let d1 = self.eval_row_deg1(ring_cap, row, witness_s, two_l_dot, &deg1_terms)?;
            let sum21 = crt_add(ring_cap, ring, &d2, &d1)?;
            out.push(crt_add(ring_cap, ring, &sum21, &row.const_a)?);
        }
        Ok(out)
    }

    /// Evaluates `F_2(U, V)` from already-computed [`PrecomputedDeg2InnerProducts`] weighted by `RO3` `batching_weights`.
    fn eval_ro3_batched_deg2_from_ips<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        lhs_u: &Lnp22EvalVector,
        rhs_v: &Lnp22EvalVector,
        rhs_terms: &PrecomputedEvalTerms,
        ips: &PrecomputedDeg2InnerProducts,
    ) -> Result<AbdlopRingElement, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let half_lambda = self
            .rows
            .len()
            .checked_div(2)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let mut acc = crt_zero(ring)?;

        for (j, beta_j) in batching_weights.iter().enumerate().take(half_lambda) {
            let pair_base = j.saturating_mul(2);
            let pair_next = pair_base.saturating_add(1);
            let row_a = self
                .rows
                .get(pair_base)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let row_b = self
                .rows
                .get(pair_next)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let dot_a = rhs_terms
                .two_l_proj_dots
                .get(pair_base)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let dot_b = rhs_terms
                .two_l_proj_dots
                .get(pair_next)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let a_d2 = self.eval_row_deg2(ring_cap, row_a, lhs_u, dot_a, ips)?;
            let b_d2 = self.eval_row_deg2(ring_cap, row_b, lhs_u, dot_b, ips)?;
            let tr_a = crt_trace(ring_cap, ring, &a_d2)?;
            let tr_b = crt_trace(ring_cap, ring, &b_d2)?;
            let sh_tr_b = crt_shift_x128(ring, &tr_b)?;
            let q_j_d2 = crt_add(ring_cap, ring, &tr_a, &sh_tr_b)?;
            let weighted = crt_mul(ring_cap, ring, beta_j, &q_j_d2)?;
            acc = crt_add(ring_cap, ring, &acc, &weighted)?;
        }

        let mu_bimodal = batching_weights
            .get(half_lambda)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let b_sq = crt_mul(ring_cap, ring, &lhs_u.v_b, &rhs_v.v_b)?;
        let weighted_b = crt_mul(ring_cap, ring, mu_bimodal, &b_sq)?;
        crt_add(ring_cap, ring, &acc, &weighted_b)
    }

    /// Evaluates `F_2(U, V)` weighted by `RO3` `batching_weights` (`λ / 2 + 1` weights, including `U_b * V_b`).
    pub(super) fn eval_ro3_batched_deg2<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        lhs_u: &Lnp22EvalVector,
        lhs_terms: &PrecomputedEvalTerms,
        rhs_v: &Lnp22EvalVector,
        rhs_terms: &PrecomputedEvalTerms,
    ) -> Result<AbdlopRingElement, Lnp22VeProverError> {
        let deg2_ips = self.precompute_deg2_inner_products(
            ring_cap,
            &lhs_terms.v1_conj_ntt,
            &rhs_terms.v1_ntt,
            &lhs_terms.derived,
            &rhs_terms.derived,
        )?;
        self.eval_ro3_batched_deg2_from_ips(
            ring_cap,
            batching_weights,
            lhs_u,
            rhs_v,
            rhs_terms,
            &deg2_ips,
        )
    }

    /// Evaluates `F_2(S, Y) + F_2(Y, S)` together, deriving `(Y, S)` inner products from `σ_{-1}` of `(S, Y)`
    /// (`⟨y^*, s⟩ = σ_{-1}(⟨s^*, y⟩)`) without redundant NTT inner products.
    pub(super) fn eval_ro3_batched_deg2_cross_sum<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        s_eval: &Lnp22EvalVector,
        s_terms: &PrecomputedEvalTerms,
        y_eval: &Lnp22EvalVector,
        y_terms: &PrecomputedEvalTerms,
    ) -> Result<AbdlopRingElement, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let sy_ips = self.precompute_deg2_inner_products(
            ring_cap,
            &s_terms.v1_conj_ntt,
            &y_terms.v1_ntt,
            &s_terms.derived,
            &y_terms.derived,
        )?;
        let f2_sy = self.eval_ro3_batched_deg2_from_ips(
            ring_cap,
            batching_weights,
            s_eval,
            y_eval,
            y_terms,
            &sy_ips,
        )?;
        let bin_ys = crt_conjugate(ring_cap, ring, &sy_ips.bin_ip)?;
        let mut claims_ys = Vec::with_capacity(sy_ips.claim_ips.len());
        for ip in &sy_ips.claim_ips {
            claims_ys.push(crt_conjugate(ring_cap, ring, ip)?);
        }
        let ys_ips = PrecomputedDeg2InnerProducts {
            bin_ip: bin_ys,
            claim_ips: claims_ys,
        };
        let f2_ys = self.eval_ro3_batched_deg2_from_ips(
            ring_cap,
            batching_weights,
            y_eval,
            s_eval,
            s_terms,
            &ys_ips,
        )?;
        crt_add(ring_cap, ring, &f2_sy, &f2_ys)
    }

    /// Evaluates `F_1(V)` weighted by `RO3` `batching_weights` (including `-μ_{λ/2} * V_b` for `b^{(e)} * (b^{(e)} - 1)`).
    pub(super) fn eval_ro3_batched_deg1<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        vec_v: &Lnp22EvalVector,
        v_terms: &PrecomputedEvalTerms,
    ) -> Result<AbdlopRingElement, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let half_lambda = self
            .rows
            .len()
            .checked_div(2)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let deg1_terms = self.precompute_deg1_terms(ring_cap, vec_v)?;
        let mut acc = crt_zero(ring)?;

        for (j, beta_j) in batching_weights.iter().enumerate().take(half_lambda) {
            let pair_base = j.saturating_mul(2);
            let pair_next = pair_base.saturating_add(1);
            let row_a = self
                .rows
                .get(pair_base)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let row_b = self
                .rows
                .get(pair_next)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let dot_a = v_terms
                .two_l_proj_dots
                .get(pair_base)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let dot_b = v_terms
                .two_l_proj_dots
                .get(pair_next)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let vg_j = vec_v
                .v_g
                .get(j)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            let a_d1 = self.eval_row_deg1(ring_cap, row_a, vec_v, dot_a, &deg1_terms)?;
            let b_d1 = self.eval_row_deg1(ring_cap, row_b, vec_v, dot_b, &deg1_terms)?;
            let tr_a = crt_trace(ring_cap, ring, &a_d1)?;
            let tr_b = crt_trace(ring_cap, ring, &b_d1)?;
            let sh_tr_b = crt_shift_x128(ring, &tr_b)?;
            let trace_pair = crt_add(ring_cap, ring, &tr_a, &sh_tr_b)?;
            let q_j_d1 = crt_add(ring_cap, ring, vg_j, &trace_pair)?;
            let weighted = crt_mul(ring_cap, ring, beta_j, &q_j_d1)?;
            acc = crt_add(ring_cap, ring, &acc, &weighted)?;
        }

        let mu_bimodal = batching_weights
            .get(half_lambda)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let neg_b_term = crt_mul(ring_cap, ring, mu_bimodal, &vec_v.v_b)?;
        crt_sub(ring_cap, ring, &acc, &neg_b_term)
    }

    fn eval_row_deg2<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        row: &SingleRo2Row,
        lhs_u: &Lnp22EvalVector,
        rhs_two_l_dot: &AbdlopRingElement,
        ips: &PrecomputedDeg2InnerProducts,
    ) -> Result<AbdlopRingElement, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let mut acc = crt_mul(ring_cap, ring, &lhs_u.v_b, rhs_two_l_dot)?;
        let term_bin = crt_scale_u128(ring_cap, ring, &ips.bin_ip, row.gamma_bin)?;
        acc = crt_add(ring_cap, ring, &acc, &term_bin)?;
        for (claim_ip, &g_claim) in ips.claim_ips.iter().zip(row.gamma_claims.iter()) {
            let scaled = crt_scale_u128(ring_cap, ring, claim_ip, g_claim)?;
            acc = crt_add(ring_cap, ring, &acc, &scaled)?;
        }
        Ok(acc)
    }

    fn precompute_deg1_terms<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        vec_v: &Lnp22EvalVector,
    ) -> Result<PrecomputedDeg1Terms, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let eph_end = self
            .binary_start_idx
            .saturating_add(self.nu_env.saturating_mul(2));
        let mut sum_bin_conj = crt_zero(ring)?;
        if let Some(eph) = vec_v.v1_conj.get(self.binary_start_idx..eph_end) {
            for b_el in eph {
                sum_bin_conj = crt_add(ring_cap, ring, &sum_bin_conj, b_el)?;
            }
        }
        if let Some(slacks) = vec_v.v1_conj.get(self.slack_start_idx..) {
            for b_el in slacks {
                sum_bin_conj = crt_add(ring_cap, ring, &sum_bin_conj, b_el)?;
            }
        }
        let bin_ones = crt_mul(ring_cap, ring, &sum_bin_conj, &self.ones_d)?;
        let slacks = vec_v
            .v1
            .get(self.slack_start_idx..)
            .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
        let mut slack_prods = Vec::with_capacity(self.conj_power_weights.len());
        for (conj_p_i, x_i) in self.conj_power_weights.iter().zip(slacks.iter()) {
            slack_prods.push(crt_mul(ring_cap, ring, conj_p_i, x_i)?);
        }
        Ok(PrecomputedDeg1Terms {
            bin_ones,
            slack_prods,
        })
    }

    fn neg_half_crt(
        &self,
        two_l_dot: &AbdlopRingElement,
    ) -> Result<AbdlopRingElement, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let crt = extract_crt_ring(ring)?;
        let p = crt.primary_ring().modulus();
        let q2 = crt.auxiliary_ring().modulus();
        let neg_inv2_p = u128::from(p.saturating_sub(1).wrapping_shr(1));
        let neg_inv2_q2 = u128::from(q2.saturating_sub(1).wrapping_shr(1));
        let p128 = u128::from(p);
        let q2_128 = u128::from(q2);
        let aux = two_l_dot
            .auxiliary_coefficients()
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let mut out_p = Vec::with_capacity(RING_DEGREE_PRIMARY);
        for &c in two_l_dot.primary_coefficients() {
            let v = u128::from(c)
                .wrapping_mul(neg_inv2_p)
                .checked_rem(p128)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            out_p.push(
                u64::try_from(v).map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?,
            );
        }
        let mut out_q = Vec::with_capacity(RING_DEGREE_PRIMARY);
        for &c in aux {
            let v = u128::from(c)
                .wrapping_mul(neg_inv2_q2)
                .checked_rem(q2_128)
                .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
            out_q.push(
                u64::try_from(v).map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?,
            );
        }
        crt_from_u64_slices(ring, out_p, out_q)
    }

    fn eval_row_deg1<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        row: &SingleRo2Row,
        vec_v: &Lnp22EvalVector,
        two_l_dot: &AbdlopRingElement,
        deg1_terms: &PrecomputedDeg1Terms,
    ) -> Result<AbdlopRingElement, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let neg_proj_v1 = self.neg_half_crt(two_l_dot)?;
        let term_ye = crt_inner_product(ring_cap, ring, &row.m_ye_weights, &vec_v.v_ye)?;
        let term_b = crt_mul(ring_cap, ring, &row.m_b_weight, &vec_v.v_b)?;
        let mut acc = crt_add(ring_cap, ring, &neg_proj_v1, &term_ye)?;
        acc = crt_add(ring_cap, ring, &acc, &term_b)?;
        let bin_scaled = crt_scale_u128(ring_cap, ring, &deg1_terms.bin_ones, row.gamma_bin)?;
        acc = crt_sub(ring_cap, ring, &acc, &bin_scaled)?;
        for (px, &g_claim) in deg1_terms.slack_prods.iter().zip(row.gamma_claims.iter()) {
            let scaled = crt_scale_u128(ring_cap, ring, px, g_claim)?;
            acc = crt_add(ring_cap, ring, &acc, &scaled)?;
        }
        Ok(acc)
    }
}
