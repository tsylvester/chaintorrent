//! `RO2` constant-coefficient evaluation aggregation and `RO3`-batched full-ring `R_{q_{pop}}` quadratic
//! polynomial evaluators (`F_2(U, V)`, `F_1(V)`, `r_0`) for `0x09` `ctMlwePopVerify` `T1` short-key PoP.

use crate::abdlop_commitment::{AbdlopModulusRing, AbdlopProjectionMatrix, AbdlopRingElement};
use crate::ntt_ring::{ILatticeRingCapability, RING_DEGREE_PRIMARY, SignedPolynomial};

use super::interface::{MlweEnvelopeParameterSet, MlweEnvelopePopError};
use super::pop_algebra::{
    CrtNttPair, CrtNttVec, compute_pop_power_weights, crt_add, crt_conjugate, crt_from_ntt,
    crt_from_u64_slices, crt_neg, crt_ntt_mul, crt_ntt_mul_element, crt_ntt_mul_ntt,
    crt_ntt_slice_inner_product, crt_ntt_slice_inner_product_ntt, crt_scale_u128, crt_shift_x128,
    crt_slice_to_ntt_vec, crt_sub, crt_to_ntt, crt_trace, crt_zero, extract_pop_crt_ring,
};

/// Precomputed NTT-domain evaluation vector `(v_1, v_1^*, v_{y^{(e)}}, v_b, v_g)` over `R_{q_{pop}}`.
pub(super) struct PopEvalVector {
    /// Precomputed NTT Ajtai witness/mask/response segment (`2 * ν_{env} + 1` elements).
    v1_ntt: CrtNttVec,
    /// Precomputed NTT conjugated Ajtai segment `σ_{-1}(v_1)` (`2 * ν_{env} + 1` elements).
    v1_conj_ntt: CrtNttVec,
    /// Precomputed NTT range-projection BDLOP segment (`N_{proj} / 256` elements).
    v_ye_ntt: CrtNttVec,
    /// Precomputed NTT bimodal-sign BDLOP element (`1` element).
    v_b_ntt: CrtNttPair,
    /// Trace-garbage BDLOP segment (`λ / 2` elements).
    v_g: Vec<AbdlopRingElement>,
}

impl PopEvalVector {
    pub(super) fn from_unconjugated<R: ILatticeRingCapability>(
        ring_cap: &R,
        modulus_ring: &AbdlopModulusRing,
        v1: &[AbdlopRingElement],
        v_ye: &[AbdlopRingElement],
        v_b: &AbdlopRingElement,
        v_g: Vec<AbdlopRingElement>,
    ) -> Result<Self, MlweEnvelopePopError> {
        let mut v1_conj = Vec::with_capacity(v1.len());
        for el in v1 {
            v1_conj.push(crt_conjugate(ring_cap, modulus_ring, el)?);
        }
        let v1_ntt = crt_slice_to_ntt_vec(ring_cap, modulus_ring, v1)?;
        let v1_conj_ntt = crt_slice_to_ntt_vec(ring_cap, modulus_ring, &v1_conj)?;
        Self::from_precomputed_v1(ring_cap, modulus_ring, v1_ntt, v1_conj_ntt, v_ye, v_b, v_g)
    }

    pub(super) fn from_precomputed_v1<R: ILatticeRingCapability>(
        ring_cap: &R,
        modulus_ring: &AbdlopModulusRing,
        v1_ntt: CrtNttVec,
        v1_conj_ntt: CrtNttVec,
        v_ye: &[AbdlopRingElement],
        v_b: &AbdlopRingElement,
        v_g: Vec<AbdlopRingElement>,
    ) -> Result<Self, MlweEnvelopePopError> {
        let v_ye_ntt = crt_slice_to_ntt_vec(ring_cap, modulus_ring, v_ye)?;
        let v_b_ntt = crt_to_ntt(ring_cap, modulus_ring, v_b)?;
        Ok(Self {
            v1_ntt,
            v1_conj_ntt,
            v_ye_ntt,
            v_b_ntt,
            v_g,
        })
    }
}

/// Precomputed NTT-domain `RO3` batching weights (`λ / 2 + 1` elements).
pub(super) struct Ro3BatchingWeights {
    weights_ntt: Vec<CrtNttPair>,
    last_weight: AbdlopRingElement,
}

impl Ro3BatchingWeights {
    pub(super) fn from_elements<R: ILatticeRingCapability>(
        ring_cap: &R,
        modulus_ring: &AbdlopModulusRing,
        batching_weights: &[AbdlopRingElement],
    ) -> Result<Self, MlweEnvelopePopError> {
        let mut weights_ntt = Vec::with_capacity(batching_weights.len());
        for beta in batching_weights {
            weights_ntt.push(crt_to_ntt(ring_cap, modulus_ring, beta)?);
        }
        let last_weight = match batching_weights.last() {
            Some(el) => el.clone(),
            None => crt_zero(modulus_ring)?,
        };
        Ok(Self {
            weights_ntt,
            last_weight,
        })
    }
}

struct SingleRo2Row {
    l_proj_ntt: CrtNttVec,
    m_ye_ntt: CrtNttVec,
    m_b_ntt: CrtNttPair,
    gamma_bin: u128,
    gamma_norm: u128,
    const_a: AbdlopRingElement,
}

struct Deg2RowInvariants {
    bin_prod: AbdlopRingElement,
    norm_inner: AbdlopRingElement,
}

struct Deg1RowInvariants {
    bin_times_ones: AbdlopRingElement,
    p_times_x: AbdlopRingElement,
}

/// Precomputed `RO2`-aggregated evaluation system across all `λ` rows of `Γ ∈ Z_{q_{pop}}^{λ × (N_{proj} + 257)}`.
pub(super) struct Ro2AggregatedSystem {
    modulus_ring: AbdlopModulusRing,
    nu_env: usize,
    conj_p_pop_ntt: CrtNttPair,
    ones_d_ntt: CrtNttPair,
    rows: Vec<SingleRo2Row>,
}

#[inline]
fn add_mod_u64(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    let sum = lhs.wrapping_add(rhs);
    sum.checked_sub(modulus).unwrap_or(sum)
}

#[inline]
fn sub_mod_u64(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    lhs.checked_sub(rhs)
        .unwrap_or_else(|| lhs.wrapping_add(modulus).wrapping_sub(rhs))
}

#[inline]
fn signed_mod_u64(val: i64, modulus: u64) -> u64 {
    let m_i128 = i128::from(modulus);
    let rem = i128::from(val).rem_euclid(m_i128);
    u64::try_from(rem).unwrap_or(0)
}

#[inline]
fn rem_u64(val: u128, modulus: u128) -> u64 {
    u64::try_from(val.checked_rem(modulus).unwrap_or(0)).unwrap_or(0)
}

#[inline]
fn mul_mod_u64(lhs: u64, rhs: u64, modulus: u128) -> u64 {
    rem_u64(u128::from(lhs).wrapping_mul(u128::from(rhs)), modulus)
}

fn pack_crt_trace_pair<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &AbdlopModulusRing,
    first: &AbdlopRingElement,
    second: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let tr_a = crt_trace(ring_cap, ring, first)?;
    let tr_b = crt_trace(ring_cap, ring, second)?;
    let sh_tr_b = crt_shift_x128(ring, &tr_b)?;
    crt_add(ring_cap, ring, &tr_a, &sh_tr_b)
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
        let conj_p_pop_ntt = crt_to_ntt(ring_cap, &modulus_ring, &conj_p_pop)?;
        let ones_d = crt_from_u64_slices(
            &modulus_ring,
            vec![1_u64; RING_DEGREE_PRIMARY],
            vec![1_u64; RING_DEGREE_PRIMARY],
        )?;
        let ones_d_ntt = crt_to_ntt(ring_cap, &modulus_ring, &ones_d)?;
        let b_sq_p = rem_u64(parameters.pop_bound_squared(), p128);
        let b_sq_q2 = rem_u64(parameters.pop_bound_squared(), q2_128);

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
                let gp = rem_u64(g_val, p128);
                let gq = rem_u64(g_val, q2_128);

                let row_base = row_idx.saturating_mul(projected_cols);
                let row_end = row_base.saturating_add(projected_cols);
                if let Some(row_entries) = entries.get(row_base..row_end) {
                    for u in 0..m1 {
                        let u_start = u.saturating_mul(RING_DEGREE_PRIMARY);
                        let u_end = u_start.saturating_add(RING_DEGREE_PRIMARY);
                        if let Some(u_entries) = row_entries.get(u_start..u_end) {
                            let lp_u = &mut l_proj_p[u];
                            let lq_u = &mut l_proj_q2[u];
                            // Index 0 of q_{row, u} = σ_{-1}(r_{row, u}) is +R^{(e)}[row, u*256 + 0]:
                            let e0 = u_entries[0];
                            if e0 == 1 {
                                lp_u[0] = add_mod_u64(lp_u[0], gp, p);
                                lq_u[0] = add_mod_u64(lq_u[0], gq, q2);
                            } else if e0 == -1 {
                                lp_u[0] = sub_mod_u64(lp_u[0], gp, p);
                                lq_u[0] = sub_mod_u64(lq_u[0], gq, q2);
                            }
                            // Index k in 1..256 of q_{row, u} is -R^{(e)}[row, u*256 + (256 - k)]:
                            for (offset, &ei) in u_entries[1..].iter().enumerate() {
                                if ei == 0 {
                                    continue;
                                }
                                let target_k =
                                    RING_DEGREE_PRIMARY.saturating_sub(offset.saturating_add(1));
                                if ei == 1 {
                                    lp_u[target_k] = sub_mod_u64(lp_u[target_k], gp, p);
                                    lq_u[target_k] = sub_mod_u64(lq_u[target_k], gq, q2);
                                } else if ei == -1 {
                                    lp_u[target_k] = add_mod_u64(lp_u[target_k], gp, p);
                                    lq_u[target_k] = add_mod_u64(lq_u[target_k], gq, q2);
                                }
                            }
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
                let prod_p = mul_mod_u64(gp, signed_mod_u64(ze_val, p), p128);
                let prod_q = mul_mod_u64(gq, signed_mod_u64(ze_val, q2), q2_128);
                const_p_acc = sub_mod_u64(const_p_acc, prod_p, p);
                const_q2_acc = sub_mod_u64(const_q2_acc, prod_q, q2);
            }

            let mut mb_p = vec![0_u64; RING_DEGREE_PRIMARY];
            let mut mb_q2 = vec![0_u64; RING_DEGREE_PRIMARY];
            for k in 1..RING_DEGREE_PRIMARY {
                let rel_idx = proj_rows.saturating_add(k.saturating_sub(1));
                let g_val = gamma_row.get(rel_idx).copied().unwrap_or(0);
                let target_k = RING_DEGREE_PRIMARY.saturating_sub(k);
                mb_p[target_k] = sub_mod_u64(0, rem_u64(g_val, p128), p);
                mb_q2[target_k] = sub_mod_u64(0, rem_u64(g_val, q2_128), q2);
            }

            let gamma_bin = gamma_row
                .get(proj_rows.saturating_add(255))
                .copied()
                .unwrap_or(0);
            let gamma_norm = gamma_row
                .get(proj_rows.saturating_add(256))
                .copied()
                .unwrap_or(0);
            let norm_const_p = mul_mod_u64(rem_u64(gamma_norm, p128), b_sq_p, p128);
            let norm_const_q = mul_mod_u64(rem_u64(gamma_norm, q2_128), b_sq_q2, q2_128);
            const_p_acc = sub_mod_u64(const_p_acc, norm_const_p, p);
            const_q2_acc = sub_mod_u64(const_q2_acc, norm_const_q, q2);

            let mut l_proj_weights = Vec::with_capacity(m1);
            for (lp, lq) in l_proj_p.into_iter().zip(l_proj_q2) {
                l_proj_weights.push(crt_from_u64_slices(&modulus_ring, lp, lq)?);
            }
            let l_proj_ntt = crt_slice_to_ntt_vec(ring_cap, &modulus_ring, &l_proj_weights)?;
            let mut m_ye_weights = Vec::with_capacity(proj_len);
            for (mp, mq) in m_ye_p.into_iter().zip(m_ye_q2) {
                m_ye_weights.push(crt_from_u64_slices(&modulus_ring, mp, mq)?);
            }
            let m_ye_ntt = crt_slice_to_ntt_vec(ring_cap, &modulus_ring, &m_ye_weights)?;
            let m_b_weight = crt_from_u64_slices(&modulus_ring, mb_p, mb_q2)?;
            let m_b_ntt = crt_to_ntt(ring_cap, &modulus_ring, &m_b_weight)?;
            let mut cp_vec = vec![0_u64; RING_DEGREE_PRIMARY];
            let mut cq_vec = vec![0_u64; RING_DEGREE_PRIMARY];
            cp_vec[0] = const_p_acc;
            cq_vec[0] = const_q2_acc;
            let const_a = crt_from_u64_slices(&modulus_ring, cp_vec, cq_vec)?;

            rows.push(SingleRo2Row {
                l_proj_ntt,
                m_ye_ntt,
                m_b_ntt,
                gamma_bin,
                gamma_norm,
                const_a,
            });
        }

        Ok(Self {
            modulus_ring,
            nu_env,
            conj_p_pop_ntt,
            ones_d_ntt,
            rows,
        })
    }

    fn compute_deg2_invariants<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        lhs_u: &PopEvalVector,
        rhs_v: &PopEvalVector,
    ) -> Result<Deg2RowInvariants, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let slack_idx = self.nu_env.saturating_mul(2);
        let bin_prod = crt_ntt_slice_inner_product(
            ring_cap,
            ring,
            std::slice::from_ref(&lhs_u.v1_conj_ntt.primary[slack_idx]),
            std::slice::from_ref(&lhs_u.v1_conj_ntt.auxiliary[slack_idx]),
            std::slice::from_ref(&rhs_v.v1_ntt.primary[slack_idx]),
            std::slice::from_ref(&rhs_v.v1_ntt.auxiliary[slack_idx]),
        )?;
        let norm_inner = crt_ntt_slice_inner_product(
            ring_cap,
            ring,
            &lhs_u.v1_conj_ntt.primary[..slack_idx],
            &lhs_u.v1_conj_ntt.auxiliary[..slack_idx],
            &rhs_v.v1_ntt.primary[..slack_idx],
            &rhs_v.v1_ntt.auxiliary[..slack_idx],
        )?;
        Ok(Deg2RowInvariants {
            bin_prod,
            norm_inner,
        })
    }

    fn eval_row_deg2_with_invariants<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        row: &SingleRo2Row,
        lhs_u: &PopEvalVector,
        rhs_v: &PopEvalVector,
        invariants: &Deg2RowInvariants,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let proj_inner_ntt = crt_ntt_slice_inner_product_ntt(
            ring_cap,
            ring,
            &row.l_proj_ntt.primary,
            &row.l_proj_ntt.auxiliary,
            &rhs_v.v1_ntt.primary,
            &rhs_v.v1_ntt.auxiliary,
        )?;
        let term_proj_ntt = crt_ntt_mul_ntt(ring_cap, ring, &lhs_u.v_b_ntt, &proj_inner_ntt)?;
        let term_proj = crt_from_ntt(ring_cap, ring, &term_proj_ntt)?;
        let term_bin = crt_scale_u128(ring_cap, ring, &invariants.bin_prod, row.gamma_bin)?;
        let term_norm = crt_scale_u128(ring_cap, ring, &invariants.norm_inner, row.gamma_norm)?;

        let sum12 = crt_add(ring_cap, ring, &term_proj, &term_bin)?;
        crt_add(ring_cap, ring, &sum12, &term_norm)
    }

    fn compute_deg1_invariants<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        vec_v: &PopEvalVector,
    ) -> Result<Deg1RowInvariants, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let slack_idx = self.nu_env.saturating_mul(2);
        let bin_times_ones = crt_ntt_slice_inner_product(
            ring_cap,
            ring,
            std::slice::from_ref(&vec_v.v1_conj_ntt.primary[slack_idx]),
            std::slice::from_ref(&vec_v.v1_conj_ntt.auxiliary[slack_idx]),
            std::slice::from_ref(&self.ones_d_ntt.primary),
            std::slice::from_ref(&self.ones_d_ntt.auxiliary),
        )?;
        let p_times_x = crt_ntt_slice_inner_product(
            ring_cap,
            ring,
            std::slice::from_ref(&self.conj_p_pop_ntt.primary),
            std::slice::from_ref(&self.conj_p_pop_ntt.auxiliary),
            std::slice::from_ref(&vec_v.v1_ntt.primary[slack_idx]),
            std::slice::from_ref(&vec_v.v1_ntt.auxiliary[slack_idx]),
        )?;
        Ok(Deg1RowInvariants {
            bin_times_ones,
            p_times_x,
        })
    }

    fn eval_row_deg1_with_invariants<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        row: &SingleRo2Row,
        vec_v: &PopEvalVector,
        invariants: &Deg1RowInvariants,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let term_ye = crt_ntt_slice_inner_product(
            ring_cap,
            ring,
            &row.m_ye_ntt.primary,
            &row.m_ye_ntt.auxiliary,
            &vec_v.v_ye_ntt.primary,
            &vec_v.v_ye_ntt.auxiliary,
        )?;
        let term_b = crt_ntt_mul(ring_cap, ring, &row.m_b_ntt, &vec_v.v_b_ntt)?;
        let bin_scaled = crt_scale_u128(ring_cap, ring, &invariants.bin_times_ones, row.gamma_bin)?;
        let term_bin1 = crt_neg(ring_cap, ring, &bin_scaled)?;
        let term_norm1 = crt_scale_u128(ring_cap, ring, &invariants.p_times_x, row.gamma_norm)?;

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
        let deg2_inv = self.compute_deg2_invariants(ring_cap, witness_s, witness_s)?;
        let deg1_inv = self.compute_deg1_invariants(ring_cap, witness_s)?;
        let mut out = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            let d2 =
                self.eval_row_deg2_with_invariants(ring_cap, row, witness_s, witness_s, &deg2_inv)?;
            let d1 = self.eval_row_deg1_with_invariants(ring_cap, row, witness_s, &deg1_inv)?;
            let sum21 = crt_add(ring_cap, ring, &d2, &d1)?;
            out.push(crt_add(ring_cap, ring, &sum21, &row.const_a)?);
        }
        Ok(out)
    }

    /// Evaluates `F_2(U, V) = U^T R_2 V` weighted by `RO3` `batching_weights` (`λ / 2 + 1` weights).
    pub(super) fn eval_ro3_batched_deg2<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &Ro3BatchingWeights,
        lhs_u: &PopEvalVector,
        rhs_v: &PopEvalVector,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let half_lambda = self.rows.len().checked_div(2).unwrap_or(0);
        let deg2_inv = self.compute_deg2_invariants(ring_cap, lhs_u, rhs_v)?;
        let mut acc = crt_zero(ring)?;

        for (j, beta_j_ntt) in batching_weights
            .weights_ntt
            .iter()
            .enumerate()
            .take(half_lambda)
        {
            let pair_base = j.saturating_mul(2);
            let a_d2 = self.eval_row_deg2_with_invariants(
                ring_cap,
                &self.rows[pair_base],
                lhs_u,
                rhs_v,
                &deg2_inv,
            )?;
            let b_d2 = self.eval_row_deg2_with_invariants(
                ring_cap,
                &self.rows[pair_base.saturating_add(1)],
                lhs_u,
                rhs_v,
                &deg2_inv,
            )?;
            let q_j_d2 = pack_crt_trace_pair(ring_cap, ring, &a_d2, &b_d2)?;
            let weighted = crt_ntt_mul_element(ring_cap, ring, beta_j_ntt, &q_j_d2)?;
            acc = crt_add(ring_cap, ring, &acc, &weighted)?;
        }

        let b_sq_ntt = crt_ntt_mul_ntt(ring_cap, ring, &lhs_u.v_b_ntt, &rhs_v.v_b_ntt)?;
        let weighted_b = crt_ntt_mul(
            ring_cap,
            ring,
            &batching_weights.weights_ntt[half_lambda],
            &b_sq_ntt,
        )?;
        crt_add(ring_cap, ring, &acc, &weighted_b)
    }

    /// Evaluates `F_1(V) = r_1^T V` weighted by `RO3` `batching_weights`.
    pub(super) fn eval_ro3_batched_deg1<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &Ro3BatchingWeights,
        vec_v: &PopEvalVector,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let half_lambda = self.rows.len().checked_div(2).unwrap_or(0);
        let deg1_inv = self.compute_deg1_invariants(ring_cap, vec_v)?;
        let mut acc = crt_zero(ring)?;

        for (j, beta_j_ntt) in batching_weights
            .weights_ntt
            .iter()
            .enumerate()
            .take(half_lambda)
        {
            let pair_base = j.saturating_mul(2);
            let a_d1 = self.eval_row_deg1_with_invariants(
                ring_cap,
                &self.rows[pair_base],
                vec_v,
                &deg1_inv,
            )?;
            let b_d1 = self.eval_row_deg1_with_invariants(
                ring_cap,
                &self.rows[pair_base.saturating_add(1)],
                vec_v,
                &deg1_inv,
            )?;
            let trace_pair = pack_crt_trace_pair(ring_cap, ring, &a_d1, &b_d1)?;
            let q_j_d1 = crt_add(ring_cap, ring, &vec_v.v_g[j], &trace_pair)?;
            let weighted = crt_ntt_mul_element(ring_cap, ring, beta_j_ntt, &q_j_d1)?;
            acc = crt_add(ring_cap, ring, &acc, &weighted)?;
        }
        Ok(acc)
    }

    /// Evaluates degree-0 constant polynomial `r_0` weighted by `RO3` `batching_weights`.
    pub(super) fn eval_ro3_batched_deg0<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        packed_evaluations: &[AbdlopRingElement],
        batching_weights: &Ro3BatchingWeights,
    ) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
        let ring = &self.modulus_ring;
        let half_lambda = self.rows.len().checked_div(2).unwrap_or(0);
        let mut acc = crt_zero(ring)?;

        for (j, (packed_eval, beta_j_ntt)) in packed_evaluations
            .iter()
            .zip(&batching_weights.weights_ntt)
            .enumerate()
            .take(half_lambda)
        {
            let pair_base = j.saturating_mul(2);
            let c_pair = pack_crt_trace_pair(
                ring_cap,
                ring,
                &self.rows[pair_base].const_a,
                &self.rows[pair_base.saturating_add(1)].const_a,
            )?;
            let q_j_d0 = crt_sub(ring_cap, ring, &c_pair, packed_eval)?;
            let weighted = crt_ntt_mul_element(ring_cap, ring, beta_j_ntt, &q_j_d0)?;
            acc = crt_add(ring_cap, ring, &acc, &weighted)?;
        }

        crt_sub(ring_cap, ring, &acc, &batching_weights.last_weight)
    }
}
