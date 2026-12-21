//! Verifier `v_{quad}` reconstruction (`F_2(Z, Z) + c * F_1(Z) + c^2 * F_0 + B_1[ℓ-1]·z_{2,1} - c·t_B[ℓ-1] - c·d_1`)
//! over [`super::quadratic_ops::Lnp22VerifierRo2System`] (`CD-03`, `CR-09`, `X29`).

use crate::abdlop_commitment::{AbdlopPublicMatrix, AbdlopRingElement};
use crate::lnp22_ve_prover::Lnp22VeProofTranscript;
use crate::ntt_ring::{ILatticeRingCapability, RING_DEGREE_PRIMARY};

use super::crt_algebra::{
    PrecomputedCrtNttVec, crt_add, crt_conjugate, crt_embed_signed, crt_from_u64_slices,
    crt_inner_product, crt_inner_product_precomputed_rhs, crt_mul, crt_mul_precomputed_rhs,
    crt_scale_u128, crt_shift_x128, crt_sub, crt_trace, crt_zero, extract_crt_ring,
    precompute_crt_ntt_element, precompute_crt_ntt_vec,
};
use super::interface::Lnp22VeVerifierError;
use super::quadratic_ops::{
    DerivedClaimState, EmbeddedHintOperators, Lnp22VerifierRo2System, PrecomputedDeg2InnerProducts,
    SingleRo2Row, VerifierEvalVector,
};

struct PrecomputedDeg1Terms {
    bin_ones: AbdlopRingElement,
    slack_prods: Vec<AbdlopRingElement>,
}

struct PrecomputedEvalTerms {
    v1_ntt: PrecomputedCrtNttVec,
    v1_conj_ntt: PrecomputedCrtNttVec,
    derived: DerivedClaimState,
    two_l_proj_dots: Vec<AbdlopRingElement>,
}

impl Lnp22VerifierRo2System {
    /// Reconstructs the `RO3`-batched quadratic mask `v_{quad} ∈ R_q` deterministically from public transcript items.
    pub(super) fn reconstruct_v_quad<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        abdlop_matrix: &AbdlopPublicMatrix,
        transcript: &Lnp22VeProofTranscript,
        batching_weights: &[AbdlopRingElement],
    ) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
        let ring = &self.modulus_ring;
        let ab = transcript.parameter_set().abdlop();
        let proj_len = ab
            .projection_rows()
            .checked_div(RING_DEGREE_PRIMARY)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let half_lambda = ab
            .garbage_boost_lambda()
            .checked_div(2)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let head_len = ab.randomness_cols_m2().saturating_sub(ab.ajtai_rows_n());

        let z21_slice = transcript
            .opening_response()
            .z2_response
            .get(..head_len)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let mut z21_el = Vec::with_capacity(z21_slice.len());
        for poly in z21_slice {
            z21_el.push(crt_embed_signed(ring_cap, ring, poly)?);
        }
        let z21_ntt = precompute_crt_ntt_vec(ring_cap, ring, &z21_el)?;

        let c_el = transcript.challenge().ring_element();
        let c_ntt = precompute_crt_ntt_element(ring_cap, ring, c_el)?;

        let mut b1_z21 = Vec::with_capacity(abdlop_matrix.b1_rows().len());
        let mut f_rows = Vec::with_capacity(abdlop_matrix.b1_rows().len());
        for (row, tb_r) in abdlop_matrix
            .b1_rows()
            .iter()
            .zip(transcript.commitment().t_b.iter())
        {
            let b1_dot = if row.is_empty() {
                crt_zero(ring)?
            } else {
                crt_inner_product_precomputed_rhs(ring_cap, ring, row, &z21_ntt)?
            };
            let c_tb = crt_mul_precomputed_rhs(ring_cap, ring, tb_r, &c_ntt)?;
            // f_row = c * t_B[r] - B_1[r] * z_{2,1} = (-B_1[r] * y_{2,1}) + c * m[r]
            let f_r = crt_sub(ring, &c_tb, &b1_dot)?;
            b1_z21.push(b1_dot);
            f_rows.push(f_r);
        }

        let mut z1_el = Vec::with_capacity(transcript.opening_response().z1.len());
        for poly in &transcript.opening_response().z1 {
            z1_el.push(crt_embed_signed(ring_cap, ring, poly)?);
        }
        let z_ye = f_rows
            .get(..proj_len)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?
            .to_vec();
        let z_b = f_rows
            .get(proj_len)
            .cloned()
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let g_start = proj_len.saturating_add(1);
        let z_g = f_rows
            .get(g_start..g_start.saturating_add(half_lambda))
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?
            .to_vec();

        let z_eval = VerifierEvalVector::from_unconjugated(ring, z1_el, z_ye, z_b, z_g)?;
        let z_terms = self.precompute_eval_terms(ring_cap, &z_eval)?;

        let f2_zz = self.eval_ro3_batched_deg2(ring_cap, batching_weights, &z_eval, &z_terms)?;
        let f1_z = self.eval_ro3_batched_deg1(ring_cap, batching_weights, &z_eval, &z_terms)?;
        let f0 = self.eval_ro3_batched_deg0(
            ring_cap,
            batching_weights,
            transcript.trace_garbage_evaluations(),
        )?;

        let c_f1 = crt_mul_precomputed_rhs(ring_cap, ring, &f1_z, &c_ntt)?;
        let c_sq = crt_mul_precomputed_rhs(ring_cap, ring, c_el, &c_ntt)?;
        let c2_f0 = crt_mul(ring_cap, ring, &c_sq, &f0)?;
        let quad_poly = crt_add(ring, &crt_add(ring, &f2_zz, &c_f1)?, &c2_f0)?;

        // Last BDLOP row carries q_{1, mask}: B_1[ℓ-1]·z_{2,1} - c·t_B[ℓ-1] = -f_rows[ℓ-1]
        let last_idx = ab.bdlop_rows_ell().saturating_sub(1);
        let b1_quad_z21 = b1_z21
            .get(last_idx)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let tb_quad = transcript
            .commitment()
            .t_b
            .get(last_idx)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let c_tb_quad = crt_mul_precomputed_rhs(ring_cap, ring, tb_quad, &c_ntt)?;
        let b1_minus_ctb = crt_sub(ring, b1_quad_z21, &c_tb_quad)?;

        let c_d1 = crt_mul_precomputed_rhs(
            ring_cap,
            ring,
            transcript.quadratic_mask_difference(),
            &c_ntt,
        )?;
        let sum_with_b1 = crt_add(ring, &quad_poly, &b1_minus_ctb)?;
        crt_sub(ring, &sum_with_b1, &c_d1)
    }

    fn precompute_eval_terms<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        vec_v: &VerifierEvalVector,
    ) -> Result<PrecomputedEvalTerms, Lnp22VeVerifierError> {
        let v1_ntt = precompute_crt_ntt_vec(ring_cap, &self.modulus_ring, &vec_v.v1)?;
        let v1_conj_ntt = precompute_crt_ntt_vec(ring_cap, &self.modulus_ring, &vec_v.v1_conj)?;
        let derived = self.precompute_derived_claim_state(ring_cap, vec_v)?;
        let mut two_l_proj_dots = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            two_l_proj_dots.push(crt_inner_product_precomputed_rhs(
                ring_cap,
                &self.modulus_ring,
                &row.two_l_proj_weights,
                &v1_ntt,
            )?);
        }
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
        vec_v: &VerifierEvalVector,
    ) -> Result<DerivedClaimState, Lnp22VeVerifierError> {
        let ring = &self.modulus_ring;
        let mu = self.module_rank.saturating_add(self.e_rest_len);
        let full_e = vec_v
            .v1
            .get(..mu)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let full_e_conj = vec_v
            .v1_conj
            .get(..mu)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;

        match &self.hint_ops {
            EmbeddedHintOperators::ErasedRz { z_top_nz, m2 } => {
                let mu0 = mu.saturating_sub(2);
                let b1 = full_e
                    .get(mu0)
                    .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
                let b2 = full_e
                    .get(mu0.saturating_add(1))
                    .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
                let b1_ntt = precompute_crt_ntt_element(ring_cap, ring, b1)?;

                let mut phi1_nz = Vec::with_capacity(z_top_nz.len());
                let mut phi1_nz_conj = Vec::with_capacity(z_top_nz.len());
                let mut a_nz = Vec::with_capacity(z_top_nz.len());
                let mut a_nz_conj = Vec::with_capacity(z_top_nz.len());
                for (j, z_j) in z_top_nz {
                    let a_j = full_e
                        .get(*j)
                        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
                    let a_j_conj = full_e_conj
                        .get(*j)
                        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
                    let two_a = crt_add(ring, a_j, a_j)?;
                    let z_b1 = crt_mul_precomputed_rhs(ring_cap, ring, z_j, &b1_ntt)?;
                    let p_el = crt_sub(ring, &two_a, &z_b1)?;
                    phi1_nz_conj.push(crt_conjugate(ring, &p_el)?);
                    phi1_nz.push(p_el);
                    a_nz.push(a_j.clone());
                    a_nz_conj.push(a_j_conj.clone());
                }
                let m2_b1 = crt_mul_precomputed_rhs(ring_cap, ring, m2, &b1_ntt)?;
                let two_b2 = crt_add(ring, b2, b2)?;
                let phi2 = crt_sub(ring, &m2_b1, &two_b2)?;
                let phi2_conj = crt_conjugate(ring, &phi2)?;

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
                        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
                    nz_d_conj.push(d_cj.clone());
                    nz_e.push(e_j.clone());
                }
                let ip_de = if nz_d_conj.is_empty() {
                    crt_zero(ring)?
                } else {
                    crt_inner_product(ring_cap, ring, &nz_d_conj, &nz_e)?
                };
                let ip_de_conj = crt_conjugate(ring, &ip_de)?;
                Ok(DerivedClaimState::PlantedBezout { ip_de, ip_de_conj })
            }
        }
    }

    fn eval_ro3_batched_deg2<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        z_eval: &VerifierEvalVector,
        z_terms: &PrecomputedEvalTerms,
    ) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
        let ring = &self.modulus_ring;
        let ips = self.precompute_deg2_inner_products(
            ring_cap,
            &z_terms.v1_conj_ntt,
            &z_terms.v1_ntt,
            &z_terms.derived,
        )?;
        let half_lambda = self
            .rows
            .len()
            .checked_div(2)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let mut acc = crt_zero(ring)?;

        for (j, beta_j) in batching_weights.iter().enumerate().take(half_lambda) {
            let pair_base = j.saturating_mul(2);
            let pair_next = pair_base.saturating_add(1);
            let row_a = self
                .rows
                .get(pair_base)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let row_b = self
                .rows
                .get(pair_next)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let dot_a = z_terms
                .two_l_proj_dots
                .get(pair_base)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let dot_b = z_terms
                .two_l_proj_dots
                .get(pair_next)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let a_d2 = self.eval_row_deg2(ring_cap, row_a, z_eval, dot_a, &ips)?;
            let b_d2 = self.eval_row_deg2(ring_cap, row_b, z_eval, dot_b, &ips)?;
            let tr_a = crt_trace(ring, &a_d2)?;
            let tr_b = crt_trace(ring, &b_d2)?;
            let sh_tr_b = crt_shift_x128(ring, &tr_b)?;
            let q_j_d2 = crt_add(ring, &tr_a, &sh_tr_b)?;
            let weighted = crt_mul(ring_cap, ring, beta_j, &q_j_d2)?;
            acc = crt_add(ring, &acc, &weighted)?;
        }

        let mu_bimodal = batching_weights
            .get(half_lambda)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let b_sq = crt_mul(ring_cap, ring, &z_eval.v_b, &z_eval.v_b)?;
        let weighted_b = crt_mul(ring_cap, ring, mu_bimodal, &b_sq)?;
        crt_add(ring, &acc, &weighted_b)
    }

    fn eval_ro3_batched_deg1<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        vec_v: &VerifierEvalVector,
        v_terms: &PrecomputedEvalTerms,
    ) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
        let ring = &self.modulus_ring;
        let half_lambda = self
            .rows
            .len()
            .checked_div(2)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let deg1_terms = self.precompute_deg1_terms(ring_cap, vec_v)?;
        let mut acc = crt_zero(ring)?;

        for (j, beta_j) in batching_weights.iter().enumerate().take(half_lambda) {
            let pair_base = j.saturating_mul(2);
            let pair_next = pair_base.saturating_add(1);
            let row_a = self
                .rows
                .get(pair_base)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let row_b = self
                .rows
                .get(pair_next)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let dot_a = v_terms
                .two_l_proj_dots
                .get(pair_base)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let dot_b = v_terms
                .two_l_proj_dots
                .get(pair_next)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let vg_j = vec_v
                .v_g
                .get(j)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let a_d1 = self.eval_row_deg1(ring_cap, row_a, vec_v, dot_a, &deg1_terms)?;
            let b_d1 = self.eval_row_deg1(ring_cap, row_b, vec_v, dot_b, &deg1_terms)?;
            let tr_a = crt_trace(ring, &a_d1)?;
            let tr_b = crt_trace(ring, &b_d1)?;
            let sh_tr_b = crt_shift_x128(ring, &tr_b)?;
            let trace_pair = crt_add(ring, &tr_a, &sh_tr_b)?;
            let q_j_d1 = crt_add(ring, vg_j, &trace_pair)?;
            let weighted = crt_mul(ring_cap, ring, beta_j, &q_j_d1)?;
            acc = crt_add(ring, &acc, &weighted)?;
        }

        let mu_bimodal = batching_weights
            .get(half_lambda)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let neg_b_term = crt_mul(ring_cap, ring, mu_bimodal, &vec_v.v_b)?;
        crt_sub(ring, &acc, &neg_b_term)
    }

    fn eval_ro3_batched_deg0<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        batching_weights: &[AbdlopRingElement],
        trace_garbage_evaluations: &[AbdlopRingElement],
    ) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
        let ring = &self.modulus_ring;
        let half_lambda = self
            .rows
            .len()
            .checked_div(2)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let mut acc = crt_zero(ring)?;

        for (j, beta_j) in batching_weights.iter().enumerate().take(half_lambda) {
            let pair_base = j.saturating_mul(2);
            let pair_next = pair_base.saturating_add(1);
            let row_a = self
                .rows
                .get(pair_base)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let row_b = self
                .rows
                .get(pair_next)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let h_j = trace_garbage_evaluations
                .get(j)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            let tr_a = crt_trace(ring, &row_a.const_a)?;
            let tr_b = crt_trace(ring, &row_b.const_a)?;
            let sh_tr_b = crt_shift_x128(ring, &tr_b)?;
            let trace_sum = crt_add(ring, &tr_a, &sh_tr_b)?;
            let q_j_d0 = crt_sub(ring, &trace_sum, h_j)?;
            let weighted = crt_mul(ring_cap, ring, beta_j, &q_j_d0)?;
            acc = crt_add(ring, &acc, &weighted)?;
        }

        Ok(acc)
    }

    fn eval_row_deg2<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        row: &SingleRo2Row,
        lhs_u: &VerifierEvalVector,
        rhs_two_l_dot: &AbdlopRingElement,
        ips: &PrecomputedDeg2InnerProducts,
    ) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
        let ring = &self.modulus_ring;
        let mut acc = crt_mul(ring_cap, ring, &lhs_u.v_b, rhs_two_l_dot)?;
        let term_bin = crt_scale_u128(ring, &ips.bin_ip, row.gamma_bin)?;
        acc = crt_add(ring, &acc, &term_bin)?;
        for (claim_ip, &g_claim) in ips.claim_ips.iter().zip(row.gamma_claims.iter()) {
            let scaled = crt_scale_u128(ring, claim_ip, g_claim)?;
            acc = crt_add(ring, &acc, &scaled)?;
        }
        Ok(acc)
    }

    fn precompute_deg1_terms<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        vec_v: &VerifierEvalVector,
    ) -> Result<PrecomputedDeg1Terms, Lnp22VeVerifierError> {
        let ring = &self.modulus_ring;
        let eph_end = self
            .binary_start_idx
            .saturating_add(self.nu_env.saturating_mul(2));
        let mut sum_bin_conj = crt_zero(ring)?;
        if let Some(eph) = vec_v.v1_conj.get(self.binary_start_idx..eph_end) {
            for b_el in eph {
                sum_bin_conj = crt_add(ring, &sum_bin_conj, b_el)?;
            }
        }
        if let Some(slacks) = vec_v.v1_conj.get(self.slack_start_idx..) {
            for b_el in slacks {
                sum_bin_conj = crt_add(ring, &sum_bin_conj, b_el)?;
            }
        }
        let bin_ones = crt_mul(ring_cap, ring, &sum_bin_conj, &self.ones_d)?;
        let slacks = vec_v
            .v1
            .get(self.slack_start_idx..)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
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
    ) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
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
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let mut out_p = Vec::with_capacity(RING_DEGREE_PRIMARY);
        for &c in two_l_dot.primary_coefficients() {
            let v = u128::from(c)
                .wrapping_mul(neg_inv2_p)
                .checked_rem(p128)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            out_p.push(u64::try_from(v).map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?);
        }
        let mut out_q = Vec::with_capacity(RING_DEGREE_PRIMARY);
        for &c in aux {
            let v = u128::from(c)
                .wrapping_mul(neg_inv2_q2)
                .checked_rem(q2_128)
                .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
            out_q.push(u64::try_from(v).map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?);
        }
        crt_from_u64_slices(ring, out_p, out_q)
    }

    fn eval_row_deg1<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        row: &SingleRo2Row,
        vec_v: &VerifierEvalVector,
        two_l_dot: &AbdlopRingElement,
        deg1_terms: &PrecomputedDeg1Terms,
    ) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
        let ring = &self.modulus_ring;
        let neg_proj_v1 = self.neg_half_crt(two_l_dot)?;
        let term_ye = crt_inner_product(ring_cap, ring, &row.m_ye_weights, &vec_v.v_ye)?;
        let term_b = crt_mul(ring_cap, ring, &row.m_b_weight, &vec_v.v_b)?;
        let mut acc = crt_add(ring, &neg_proj_v1, &term_ye)?;
        acc = crt_add(ring, &acc, &term_b)?;
        let bin_scaled = crt_scale_u128(ring, &deg1_terms.bin_ones, row.gamma_bin)?;
        acc = crt_sub(ring, &acc, &bin_scaled)?;
        for (px, &g_claim) in deg1_terms.slack_prods.iter().zip(row.gamma_claims.iter()) {
            let scaled = crt_scale_u128(ring, px, g_claim)?;
            acc = crt_add(ring, &acc, &scaled)?;
        }
        Ok(acc)
    }
}
