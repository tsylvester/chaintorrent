//! `RO2` constant-coefficient evaluation aggregation and `RO3`-batched full-ring `R_{q_{pop}}` quadratic
//! polynomial evaluators (`F_2(U, V)`, `F_1(V)`, `r_0`) for `0x09` `ctMlwePopVerify` `T1` short-key PoP.

use crate::abdlop_commitment::{AbdlopModulusRing, AbdlopProjectionMatrix, AbdlopRingElement};
use crate::ntt_ring::{ILatticeRingCapability, RING_DEGREE_PRIMARY, SignedPolynomial};

use super::interface::{MlweEnvelopeParameterSet, MlweEnvelopePopError};
use super::pop_algebra::{
    compute_pop_power_weights, crt_add, crt_conjugate, crt_from_u64_slices, crt_inner_product,
    crt_mul, crt_neg, crt_scale_u128, crt_shift_x128, crt_sub, crt_trace, crt_zero,
    extract_pop_crt_ring,
};

/// Evaluation vector `(v_1, v_1^*, v_{y^{(e)}}, v_b, v_g)` over `R_{q_{pop}}` closed under `σ_{-1}` (`v_1^* = σ_{-1}(v_1)`).
pub(super) struct PopEvalVector {
    /// Ajtai witness/mask/response segment (`2 * ν_{env} + 1` elements).
    pub(super) v1: Vec<AbdlopRingElement>,
    /// Conjugated Ajtai segment `σ_{-1}(v_1)` (`2 * ν_{env} + 1` elements).
    pub(super) v1_conj: Vec<AbdlopRingElement>,
    /// Range-projection BDLOP segment (`N_{proj} / 256` elements).
    pub(super) v_ye: Vec<AbdlopRingElement>,
    /// Bimodal-sign BDLOP element (`1` element).
    pub(super) v_b: AbdlopRingElement,
    /// Trace-garbage BDLOP segment (`λ / 2` elements).
    pub(super) v_g: Vec<AbdlopRingElement>,
}

impl PopEvalVector {
    pub(super) fn from_unconjugated<R: ILatticeRingCapability>(
        ring_cap: &R,
        modulus_ring: &AbdlopModulusRing,
        v1: Vec<AbdlopRingElement>,
        v_ye: Vec<AbdlopRingElement>,
        v_b: AbdlopRingElement,
        v_g: Vec<AbdlopRingElement>,
    ) -> Result<Self, MlweEnvelopePopError> {
        let mut v1_conj = Vec::with_capacity(v1.len());
        for el in &v1 {
            v1_conj.push(crt_conjugate(ring_cap, modulus_ring, el)?);
        }
        Ok(Self {
            v1,
            v1_conj,
            v_ye,
            v_b,
            v_g,
        })
    }
}

struct SingleRo2Row {
    l_proj_weights: Vec<AbdlopRingElement>,
    m_ye_weights: Vec<AbdlopRingElement>,
    m_b_weight: AbdlopRingElement,
    gamma_bin: u128,
    gamma_norm: u128,
    const_a: AbdlopRingElement,
}

/// Precomputed `RO2`-aggregated evaluation system across all `λ` rows of `Γ ∈ Z_{q_{pop}}^{λ × (N_{proj} + 257)}`.
pub(super) struct Ro2AggregatedSystem {
    modulus_ring: AbdlopModulusRing,
    nu_env: usize,
    conj_p_pop: AbdlopRingElement,
    ones_d: AbdlopRingElement,
    rows: Vec<SingleRo2Row>,
}

#[inline]
fn add_mod_u64(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    let sum = u128::from(lhs).wrapping_add(u128::from(rhs));
    u64::try_from(sum.checked_rem(u128::from(modulus)).unwrap_or(0)).unwrap_or(0)
}

#[inline]
fn sub_mod_u64(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    let diff = u128::from(lhs)
        .wrapping_add(u128::from(modulus))
        .wrapping_sub(u128::from(rhs));
    u64::try_from(diff.checked_rem(u128::from(modulus)).unwrap_or(0)).unwrap_or(0)
}

#[inline]
fn signed_mod_u64(val: i64, modulus: u64) -> u64 {
    let m_i128 = i128::from(modulus);
    let rem = i128::from(val).rem_euclid(m_i128);
    u64::try_from(rem).unwrap_or(0)
}

impl Ro2AggregatedSystem {
    /// Precomputes `RO2`-aggregated linear/quadratic weights across all `λ` rows of `Γ`.
    pub(super) fn build<R: ILatticeRingCapability>(
        ring_cap: &R,
        parameters: &MlweEnvelopeParameterSet,
        projection_matrix: &AbdlopProjectionMatrix,
        projected_response: &[SignedPolynomial],
        aggregation_scalars: &[Vec<u128>],
    ) -> Result<Self, MlweEnvelopePopError> {
        let pop_abdlop = parameters.pop_abdlop();
        let modulus_ring = pop_abdlop.modulus_ring().clone();
        let crt = extract_pop_crt_ring(&modulus_ring)?;
        let p = crt.primary_ring().modulus();
        let q2 = crt.auxiliary_ring().modulus();
        let p128 = u128::from(p);
        let q2_128 = u128::from(q2);

        let nu_env = parameters.nu_env();
        let m1 = pop_abdlop.ajtai_cols_m1();
        let proj_rows = pop_abdlop.projection_rows();
        let proj_len = proj_rows.checked_div(RING_DEGREE_PRIMARY).unwrap_or(1);
        let projected_cols = m1.saturating_mul(RING_DEGREE_PRIMARY);
        let entries = projection_matrix.entries();

        let mut flat_ze = Vec::with_capacity(proj_rows);
        for poly in projected_response {
            flat_ze.extend_from_slice(poly.coefficients());
        }

        let p_pop = compute_pop_power_weights(&modulus_ring, parameters.pop_bound_squared())?;
        let conj_p_pop = crt_conjugate(ring_cap, &modulus_ring, &p_pop)?;
        let ones_d = crt_from_u64_slices(
            &modulus_ring,
            vec![1_u64; RING_DEGREE_PRIMARY],
            vec![1_u64; RING_DEGREE_PRIMARY],
        )?;
        let b_sq_p = u64::try_from(
            parameters
                .pop_bound_squared()
                .checked_rem(p128)
                .unwrap_or(0),
        )
        .unwrap_or(0);
        let b_sq_q2 = u64::try_from(
            parameters
                .pop_bound_squared()
                .checked_rem(q2_128)
                .unwrap_or(0),
        )
        .unwrap_or(0);

        let mut rows = Vec::with_capacity(aggregation_scalars.len());
        for gamma_row in aggregation_scalars {
            let mut l_proj_p = vec![vec![0_u64; RING_DEGREE_PRIMARY]; m1];
            let mut l_proj_q2 = vec![vec![0_u64; RING_DEGREE_PRIMARY]; m1];
            let mut m_ye_p = vec![vec![0_u64; RING_DEGREE_PRIMARY]; proj_len];
            let mut m_ye_q2 = vec![vec![0_u64; RING_DEGREE_PRIMARY]; proj_len];
            let mut const_p_acc: u64 = 0;
            let mut const_q2_acc: u64 = 0;

            for row_idx in 0..proj_rows {
                let g_val = gamma_row.get(row_idx).copied().unwrap_or(0);
                let gp = u64::try_from(g_val.checked_rem(p128).unwrap_or(0)).unwrap_or(0);
                let gq = u64::try_from(g_val.checked_rem(q2_128).unwrap_or(0)).unwrap_or(0);

                let row_base = row_idx.saturating_mul(projected_cols);
                for u in 0..m1 {
                    let u_base = row_base.saturating_add(u.saturating_mul(RING_DEGREE_PRIMARY));
                    // Index 0 of q_{row, u} = σ_{-1}(r_{row, u}) is +R^{(e)}[row, u*256 + 0]:
                    let e0 = entries.get(u_base).copied().unwrap_or(0);
                    if e0 == 1 {
                        l_proj_p[u][0] = add_mod_u64(l_proj_p[u][0], gp, p);
                        l_proj_q2[u][0] = add_mod_u64(l_proj_q2[u][0], gq, q2);
                    } else if e0 == -1 {
                        l_proj_p[u][0] = sub_mod_u64(l_proj_p[u][0], gp, p);
                        l_proj_q2[u][0] = sub_mod_u64(l_proj_q2[u][0], gq, q2);
                    }
                    // Index k in 1..256 of q_{row, u} is -R^{(e)}[row, u*256 + (256 - k)]:
                    for i in 1..RING_DEGREE_PRIMARY {
                        let ei = entries.get(u_base.saturating_add(i)).copied().unwrap_or(0);
                        let target_k = RING_DEGREE_PRIMARY.saturating_sub(i);
                        if ei == 1 {
                            l_proj_p[u][target_k] = sub_mod_u64(l_proj_p[u][target_k], gp, p);
                            l_proj_q2[u][target_k] = sub_mod_u64(l_proj_q2[u][target_k], gq, q2);
                        } else if ei == -1 {
                            l_proj_p[u][target_k] = add_mod_u64(l_proj_p[u][target_k], gp, p);
                            l_proj_q2[u][target_k] = add_mod_u64(l_proj_q2[u][target_k], gq, q2);
                        }
                    }
                }

                let poly_idx = row_idx.checked_div(RING_DEGREE_PRIMARY).unwrap_or(0);
                let coeff_idx = row_idx.checked_rem(RING_DEGREE_PRIMARY).unwrap_or(0);
                if coeff_idx == 0 {
                    m_ye_p[poly_idx][0] = add_mod_u64(m_ye_p[poly_idx][0], gp, p);
                    m_ye_q2[poly_idx][0] = add_mod_u64(m_ye_q2[poly_idx][0], gq, q2);
                } else {
                    let target_k = RING_DEGREE_PRIMARY.saturating_sub(coeff_idx);
                    m_ye_p[poly_idx][target_k] = sub_mod_u64(m_ye_p[poly_idx][target_k], gp, p);
                    m_ye_q2[poly_idx][target_k] = sub_mod_u64(m_ye_q2[poly_idx][target_k], gq, q2);
                }

                let ze_val = flat_ze.get(row_idx).copied().unwrap_or(0);
                let ze_p = signed_mod_u64(ze_val, p);
                let ze_q = signed_mod_u64(ze_val, q2);
                let prod_p = u64::try_from(
                    u128::from(gp)
                        .wrapping_mul(u128::from(ze_p))
                        .checked_rem(p128)
                        .unwrap_or(0),
                )
                .unwrap_or(0);
                let prod_q = u64::try_from(
                    u128::from(gq)
                        .wrapping_mul(u128::from(ze_q))
                        .checked_rem(q2_128)
                        .unwrap_or(0),
                )
                .unwrap_or(0);
                const_p_acc = sub_mod_u64(const_p_acc, prod_p, p);
                const_q2_acc = sub_mod_u64(const_q2_acc, prod_q, q2);
            }

            let mut mb_p = vec![0_u64; RING_DEGREE_PRIMARY];
            let mut mb_q2 = vec![0_u64; RING_DEGREE_PRIMARY];
            for k in 1..RING_DEGREE_PRIMARY {
                let rel_idx = proj_rows.saturating_add(k.saturating_sub(1));
                let g_val = gamma_row.get(rel_idx).copied().unwrap_or(0);
                let gp = u64::try_from(g_val.checked_rem(p128).unwrap_or(0)).unwrap_or(0);
                let gq = u64::try_from(g_val.checked_rem(q2_128).unwrap_or(0)).unwrap_or(0);
                let target_k = RING_DEGREE_PRIMARY.saturating_sub(k);
                mb_p[target_k] = sub_mod_u64(0, gp, p);
                mb_q2[target_k] = sub_mod_u64(0, gq, q2);
            }

            let gamma_bin = gamma_row
                .get(proj_rows.saturating_add(255))
                .copied()
                .unwrap_or(0);
            let gamma_norm = gamma_row
                .get(proj_rows.saturating_add(256))
                .copied()
                .unwrap_or(0);
            let gn_p = u64::try_from(gamma_norm.checked_rem(p128).unwrap_or(0)).unwrap_or(0);
            let gn_q = u64::try_from(gamma_norm.checked_rem(q2_128).unwrap_or(0)).unwrap_or(0);
            let norm_const_p = u64::try_from(
                u128::from(gn_p)
                    .wrapping_mul(u128::from(b_sq_p))
                    .checked_rem(p128)
                    .unwrap_or(0),
            )
            .unwrap_or(0);
            let norm_const_q = u64::try_from(
                u128::from(gn_q)
                    .wrapping_mul(u128::from(b_sq_q2))
                    .checked_rem(q2_128)
                    .unwrap_or(0),
            )
            .unwrap_or(0);
            const_p_acc = sub_mod_u64(const_p_acc, norm_const_p, p);
            const_q2_acc = sub_mod_u64(const_q2_acc, norm_const_q, q2);

            let mut l_proj_weights = Vec::with_capacity(m1);
            for (lp, lq) in l_proj_p.into_iter().zip(l_proj_q2) {
                l_proj_weights.push(crt_from_u64_slices(&modulus_ring, lp, lq)?);
            }
            let mut m_ye_weights = Vec::with_capacity(proj_len);
            for (mp, mq) in m_ye_p.into_iter().zip(m_ye_q2) {
                m_ye_weights.push(crt_from_u64_slices(&modulus_ring, mp, mq)?);
            }
            let m_b_weight = crt_from_u64_slices(&modulus_ring, mb_p, mb_q2)?;
            let mut cp_vec = vec![0_u64; RING_DEGREE_PRIMARY];
            let mut cq_vec = vec![0_u64; RING_DEGREE_PRIMARY];
            cp_vec[0] = const_p_acc;
            cq_vec[0] = const_q2_acc;
            let const_a = crt_from_u64_slices(&modulus_ring, cp_vec, cq_vec)?;

            rows.push(SingleRo2Row {
                l_proj_weights,
                m_ye_weights,
                m_b_weight,
                gamma_bin,
                gamma_norm,
                const_a,
            });
        }

        Ok(Self {
            modulus_ring,
            nu_env,
            conj_p_pop,
            ones_d,
            rows,
        })
    }

    fn eval_row_deg2<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        row: &SingleRo2Row,
        lhs_u: &PopEvalVector,
        rhs_v: &PopEvalVector,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let slack_idx = self.nu_env.saturating_mul(2);

        let proj_inner = crt_inner_product(ring_cap, ring, &row.l_proj_weights, &rhs_v.v1)?;
        let term_proj = crt_mul(ring_cap, ring, &lhs_u.v_b, &proj_inner)?;

        let bin_prod = crt_mul(
            ring_cap,
            ring,
            &lhs_u.v1_conj[slack_idx],
            &rhs_v.v1[slack_idx],
        )?;
        let term_bin = crt_scale_u128(ring_cap, ring, &bin_prod, row.gamma_bin)?;

        let norm_inner = crt_inner_product(
            ring_cap,
            ring,
            &lhs_u.v1_conj[..slack_idx],
            &rhs_v.v1[..slack_idx],
        )?;
        let term_norm = crt_scale_u128(ring_cap, ring, &norm_inner, row.gamma_norm)?;

        let sum12 = crt_add(ring_cap, ring, &term_proj, &term_bin)?;
        crt_add(ring_cap, ring, &sum12, &term_norm)
    }

    fn eval_row_deg1<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        row: &SingleRo2Row,
        vec_v: &PopEvalVector,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let slack_idx = self.nu_env.saturating_mul(2);

        let term_ye = crt_inner_product(ring_cap, ring, &row.m_ye_weights, &vec_v.v_ye)?;
        let term_b = crt_mul(ring_cap, ring, &row.m_b_weight, &vec_v.v_b)?;
        let bin_times_ones = crt_mul(ring_cap, ring, &vec_v.v1_conj[slack_idx], &self.ones_d)?;
        let bin_scaled = crt_scale_u128(ring_cap, ring, &bin_times_ones, row.gamma_bin)?;
        let term_bin1 = crt_neg(ring_cap, ring, &bin_scaled)?;
        let p_times_x = crt_mul(ring_cap, ring, &self.conj_p_pop, &vec_v.v1[slack_idx])?;
        let term_norm1 = crt_scale_u128(ring_cap, ring, &p_times_x, row.gamma_norm)?;

        let s1 = crt_add(ring_cap, ring, &term_ye, &term_b)?;
        let s2 = crt_add(ring_cap, ring, &s1, &term_bin1)?;
        crt_add(ring_cap, ring, &s2, &term_norm1)
    }

    /// Evaluates the `λ` aggregated constant-coefficient polynomials `A^{(0)}(S) .. A^{(λ - 1)}(S)` for `pack_trace_garbage_evaluations`.
    pub(super) fn evaluate_prover_ro2_pairs<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        witness_s: &PopEvalVector,
    ) -> Result<Vec<AbdlopRingElement>, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let mut out = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            let d2 = self.eval_row_deg2(ring_cap, row, witness_s, witness_s)?;
            let d1 = self.eval_row_deg1(ring_cap, row, witness_s)?;
            let sum21 = crt_add(ring_cap, ring, &d2, &d1)?;
            out.push(crt_add(ring_cap, ring, &sum21, &row.const_a)?);
        }
        Ok(out)
    }

    /// Evaluates `F_2(U, V) = U^T R_2 V` weighted by `RO3` `batching_weights` (`λ / 2 + 1` weights).
    pub(super) fn eval_ro3_batched_deg2<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        lhs_u: &PopEvalVector,
        rhs_v: &PopEvalVector,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let half_lambda = self.rows.len().checked_div(2).unwrap_or(0);
        let mut acc = crt_zero(ring)?;

        for (j, beta_j) in batching_weights.iter().enumerate().take(half_lambda) {
            let pair_base = j.saturating_mul(2);
            let a_d2 = self.eval_row_deg2(ring_cap, &self.rows[pair_base], lhs_u, rhs_v)?;
            let b_d2 = self.eval_row_deg2(
                ring_cap,
                &self.rows[pair_base.saturating_add(1)],
                lhs_u,
                rhs_v,
            )?;
            let tr_a = crt_trace(ring_cap, ring, &a_d2)?;
            let tr_b = crt_trace(ring_cap, ring, &b_d2)?;
            let sh_tr_b = crt_shift_x128(ring, &tr_b)?;
            let q_j_d2 = crt_add(ring_cap, ring, &tr_a, &sh_tr_b)?;
            let weighted = crt_mul(ring_cap, ring, beta_j, &q_j_d2)?;
            acc = crt_add(ring_cap, ring, &acc, &weighted)?;
        }

        let b_sq = crt_mul(ring_cap, ring, &lhs_u.v_b, &rhs_v.v_b)?;
        let weighted_b = crt_mul(ring_cap, ring, &batching_weights[half_lambda], &b_sq)?;
        crt_add(ring_cap, ring, &acc, &weighted_b)
    }

    /// Evaluates `F_1(V) = r_1^T V` weighted by `RO3` `batching_weights`.
    pub(super) fn eval_ro3_batched_deg1<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        vec_v: &PopEvalVector,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let half_lambda = self.rows.len().checked_div(2).unwrap_or(0);
        let mut acc = crt_zero(ring)?;

        for (j, beta_j) in batching_weights.iter().enumerate().take(half_lambda) {
            let pair_base = j.saturating_mul(2);
            let a_d1 = self.eval_row_deg1(ring_cap, &self.rows[pair_base], vec_v)?;
            let b_d1 =
                self.eval_row_deg1(ring_cap, &self.rows[pair_base.saturating_add(1)], vec_v)?;
            let tr_a = crt_trace(ring_cap, ring, &a_d1)?;
            let tr_b = crt_trace(ring_cap, ring, &b_d1)?;
            let sh_tr_b = crt_shift_x128(ring, &tr_b)?;
            let trace_pair = crt_add(ring_cap, ring, &tr_a, &sh_tr_b)?;
            let q_j_d1 = crt_add(ring_cap, ring, &vec_v.v_g[j], &trace_pair)?;
            let weighted = crt_mul(ring_cap, ring, beta_j, &q_j_d1)?;
            acc = crt_add(ring_cap, ring, &acc, &weighted)?;
        }
        Ok(acc)
    }

    /// Evaluates degree-0 constant polynomial `r_0` weighted by `RO3` `batching_weights`.
    pub(super) fn eval_ro3_batched_deg0<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        packed_evaluations: &[AbdlopRingElement],
        batching_weights: &[AbdlopRingElement],
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let half_lambda = self.rows.len().checked_div(2).unwrap_or(0);
        let mut acc = crt_zero(ring)?;

        for j in 0..half_lambda {
            let pair_base = j.saturating_mul(2);
            let tr_a0 = crt_trace(ring_cap, ring, &self.rows[pair_base].const_a)?;
            let tr_b0 = crt_trace(
                ring_cap,
                ring,
                &self.rows[pair_base.saturating_add(1)].const_a,
            )?;
            let sh_tr_b0 = crt_shift_x128(ring, &tr_b0)?;
            let c_pair = crt_add(ring_cap, ring, &tr_a0, &sh_tr_b0)?;
            let q_j_d0 = crt_sub(ring_cap, ring, &c_pair, &packed_evaluations[j])?;
            let weighted = crt_mul(ring_cap, ring, &batching_weights[j], &q_j_d0)?;
            acc = crt_add(ring_cap, ring, &acc, &weighted)?;
        }

        crt_sub(ring_cap, ring, &acc, &batching_weights[half_lambda])
    }
}
