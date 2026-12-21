//! `RO2` constant-coefficient evaluation aggregation and `RO3`-batched full-ring `R_q` quadratic polynomial
//! evaluators (`F_2(U, V)`, `F_1(V)`, `r_0`) over all `7` (`ErasedRzLinear`) or `5` (`PlantedBezoutOrthogonal`)
//! exact (`c_bar = 1, α_slack = 1`) integer-lifted norm claims for [`super`].

use crate::abdlop_commitment::{AbdlopModulusRing, AbdlopProjectionMatrix, AbdlopRingElement};
use crate::ntt_ring::{ILatticeRingCapability, RING_DEGREE_PRIMARY, SignedPolynomial};

use super::crt_algebra::{
    PrecomputedCrtNttVec, add_mod_u64, crt_add, crt_embed_signed, crt_from_u64_slices,
    crt_inner_product, crt_inner_product_precomputed_range, crt_mul, crt_scale_u128, crt_sub,
    crt_zero, extract_crt_ring, is_crt_zero, mul_mod_u64, neg_mod_u64, sub_mod_u64,
};
use super::interface::Lnp22VeProverError;
use super::interface_containers::{Lnp22VePublicHintRelation, Lnp22VePublicParameters};
use super::norm_bounds::compute_power_weights_element;
use super::quadratic_eval_ops::crt_conjugate;

/// Evaluation vector `(v_1, v_1^*, v_{y^{(e)}}, v_b, v_g)` over `R_q` with `v_1^* = σ_{-1}(v_1)`.
pub(super) struct Lnp22EvalVector {
    /// Ajtai witness/mask/response vector (`m_1` elements).
    pub(super) v1: Vec<AbdlopRingElement>,
    /// Conjugated Ajtai vector `σ_{-1}(v_1)` (`m_1` elements).
    pub(super) v1_conj: Vec<AbdlopRingElement>,
    /// Range-projection BDLOP vector (`N_{proj} / 256` elements).
    pub(super) v_ye: Vec<AbdlopRingElement>,
    /// Bimodal bit BDLOP element `b^{(e)} ∈ {0, 1}` (`1` element).
    pub(super) v_b: AbdlopRingElement,
    /// `2`-for-`1` trace-garbage BDLOP vector (`λ / 2` elements).
    pub(super) v_g: Vec<AbdlopRingElement>,
}

impl Lnp22EvalVector {
    /// Builds an [`Lnp22EvalVector`] by computing `v1_conj = σ_{-1}(v1)` over `modulus_ring`.
    pub(super) fn from_unconjugated<R: ILatticeRingCapability>(
        ring_cap: &R,
        modulus_ring: &AbdlopModulusRing,
        v1: Vec<AbdlopRingElement>,
        v_ye: Vec<AbdlopRingElement>,
        v_b: AbdlopRingElement,
        v_g: Vec<AbdlopRingElement>,
    ) -> Result<Self, Lnp22VeProverError> {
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

/// Precomputed CRT-embedded public hint operators for `R_q`-linear claim inner-product identities.
pub(super) enum EmbeddedHintOperators {
    ErasedRz {
        /// Public `(j, z_top[j])` entries where `z_top[j] != 0` (`phi_1[j] = 2*a_j - z_j * b_1`; all other `j` have `phi_1[j] = 2*a_j`).
        z_top_nz: Vec<(usize, AbdlopRingElement)>,
        m2: AbdlopRingElement,
    },
    PlantedBezout {
        /// Public `(j, σ_{-1}(d_pub[j]))` entries where `d_pub[j] != 0`.
        d_pub_conj_nz: Vec<(usize, AbdlopRingElement)>,
        /// Precomputed `σ_{-1}(g_d) * g_d mod q`.
        gd_norm_sq: AbdlopRingElement,
        /// Precomputed `⟨d_{pub}^*, d_{pub}⟩ - σ_{-1}(g_d) - g_d mod q`.
        ip_de_coeff: AbdlopRingElement,
    },
}

/// Compact precomputed derived-claim state for one [`Lnp22EvalVector`] (avoiding full-vector `phi_1`/`w_perp` NTTs).
pub(super) enum DerivedClaimState {
    ErasedRz {
        /// `phi_1[j]` and `σ_{-1}(phi_1[j])` only at public indices `j` where `z_top[j] != 0`.
        phi1_nz: Vec<AbdlopRingElement>,
        phi1_nz_conj: Vec<AbdlopRingElement>,
        /// `a_j` and `σ_{-1}(a_j)` at the same public indices `j` where `z_top[j] != 0`.
        a_nz: Vec<AbdlopRingElement>,
        a_nz_conj: Vec<AbdlopRingElement>,
        phi2: AbdlopRingElement,
        phi2_conj: AbdlopRingElement,
    },
    PlantedBezout {
        /// Scalar `ip_de = ⟨d_{pub}^*, e(v)⟩ ∈ R_q` and its conjugate `σ_{-1}(ip_de)`.
        ip_de: AbdlopRingElement,
        ip_de_conj: AbdlopRingElement,
    },
}

/// Single `RO2` aggregated row of `Γ ∈ Z_q^{λ × (N_{proj} + 256 + K)}`.
pub(super) struct SingleRo2Row {
    pub(super) two_l_proj_weights: Vec<AbdlopRingElement>,
    pub(super) m_ye_weights: Vec<AbdlopRingElement>,
    pub(super) m_b_weight: AbdlopRingElement,
    pub(super) gamma_bin: u128,
    pub(super) gamma_claims: Vec<u128>,
    pub(super) const_a: AbdlopRingElement,
}

/// Row-invariant degree-2 inner products `(bin_ip, claim_ips)` for one `(lhs, rhs)` evaluation pair.
pub(super) struct PrecomputedDeg2InnerProducts {
    pub(super) bin_ip: AbdlopRingElement,
    pub(super) claim_ips: Vec<AbdlopRingElement>,
}

/// Precomputed `RO2`-aggregated evaluation system across all `λ` rows and active exact norm claims.
pub(super) struct Lnp22Ro2AggregatedSystem {
    pub(super) modulus_ring: AbdlopModulusRing,
    pub(super) module_rank: usize,
    pub(super) e_rest_len: usize,
    pub(super) nu_env: usize,
    pub(super) binary_start_idx: usize,
    pub(super) slack_start_idx: usize,
    m1_cols: usize,
    pub(super) hint_ops: EmbeddedHintOperators,
    pub(super) conj_power_weights: Vec<AbdlopRingElement>,
    pub(super) ones_d: AbdlopRingElement,
    pub(super) rows: Vec<SingleRo2Row>,
}

#[inline]
fn signed_mod_u64(val: i64, modulus: u64) -> u64 {
    let rem = i128::from(val).rem_euclid(i128::from(modulus));
    u64::try_from(rem).unwrap_or(0)
}

impl Lnp22Ro2AggregatedSystem {
    /// Precomputes `RO2` linear/quadratic weights across all `λ` rows of `Γ`.
    pub(super) fn build<R: ILatticeRingCapability>(
        ring_cap: &R,
        public_parameters: &Lnp22VePublicParameters,
        projection_matrix: &AbdlopProjectionMatrix,
        projected_response: &[SignedPolynomial],
        aggregation_scalars: &[Vec<u128>],
    ) -> Result<Self, Lnp22VeProverError> {
        let ps = public_parameters.parameter_set();
        let ab = ps.abdlop();
        let modulus_ring = ab.modulus_ring().clone();
        let crt = extract_crt_ring(&modulus_ring)?;
        let p = crt.primary_ring().modulus();
        let q2 = crt.auxiliary_ring().modulus();
        let p128 = u128::from(p);
        let q2_128 = u128::from(q2);

        let module_rank = ps.module_rank();
        let e_rest_len = ps.e_rest_len();
        let nu_env = ps.nu_env();
        let m1 = ab.ajtai_cols_m1();
        let claim_kinds = ps.hint_invariant_kind().claim_kinds();
        let claim_count = claim_kinds.len();
        let binary_start_idx = module_rank.saturating_add(e_rest_len);
        let slack_start_idx = m1.saturating_sub(claim_count);

        let hint_ops = match public_parameters.public_hint_relation() {
            Lnp22VePublicHintRelation::ErasedRzLinear { z_top, m2_hint } => {
                let mut z_top_nz = Vec::new();
                for (j, z_j) in z_top.iter().enumerate() {
                    let el = crt_embed_signed(ring_cap, &modulus_ring, z_j)?;
                    if !is_crt_zero(&el) {
                        z_top_nz.push((j, el));
                    }
                }
                let m2 = crt_embed_signed(ring_cap, &modulus_ring, m2_hint)?;
                EmbeddedHintOperators::ErasedRz { z_top_nz, m2 }
            }
            Lnp22VePublicHintRelation::PlantedBezoutOrthogonal {
                d_pub,
                self_adjoint_gd,
            } => {
                let mut d_nz = Vec::new();
                let mut d_conj_nz = Vec::new();
                let mut d_pub_conj_nz = Vec::new();
                for (j, d_j) in d_pub.iter().enumerate() {
                    let el = crt_embed_signed(ring_cap, &modulus_ring, d_j)?;
                    if !is_crt_zero(&el) {
                        let cj = crt_conjugate(ring_cap, &modulus_ring, &el)?;
                        d_nz.push(el);
                        d_conj_nz.push(cj.clone());
                        d_pub_conj_nz.push((j, cj));
                    }
                }
                let d_norm_sq = if d_nz.is_empty() {
                    crt_zero(&modulus_ring)?
                } else {
                    crt_inner_product(ring_cap, &modulus_ring, &d_conj_nz, &d_nz)?
                };
                let gd = crt_embed_signed(ring_cap, &modulus_ring, self_adjoint_gd)?;
                let gd_conj = crt_conjugate(ring_cap, &modulus_ring, &gd)?;
                let gd_norm_sq = crt_mul(ring_cap, &modulus_ring, &gd_conj, &gd)?;
                let gd_sum = crt_add(ring_cap, &modulus_ring, &gd_conj, &gd)?;
                let ip_de_coeff = crt_sub(ring_cap, &modulus_ring, &d_norm_sq, &gd_sum)?;
                EmbeddedHintOperators::PlantedBezout {
                    d_pub_conj_nz,
                    gd_norm_sq,
                    ip_de_coeff,
                }
            }
        };

        let mut claim_bounds_sq = Vec::with_capacity(claim_count);
        let mut conj_power_weights = Vec::with_capacity(claim_count);
        for &ck in claim_kinds {
            let b_sq = ps
                .claim_bound_l2_squared(ck)
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
            let p_el = compute_power_weights_element(&modulus_ring, b_sq)?;
            conj_power_weights.push(crt_conjugate(ring_cap, &modulus_ring, &p_el)?);
            claim_bounds_sq.push(b_sq);
        }

        let ones_d = crt_from_u64_slices(
            &modulus_ring,
            vec![1_u64; RING_DEGREE_PRIMARY],
            vec![1_u64; RING_DEGREE_PRIMARY],
        )?;

        let proj_rows = ab.projection_rows();
        let proj_len = proj_rows.checked_div(RING_DEGREE_PRIMARY).unwrap_or(1);
        let projected_cols = m1.saturating_mul(RING_DEGREE_PRIMARY);
        let entries = projection_matrix.entries();
        let mut flat_ze = Vec::with_capacity(proj_rows);
        for poly in projected_response {
            flat_ze.extend_from_slice(poly.coefficients());
        }

        let p_i128 = i128::from(p);
        let q2_i128 = i128::from(q2);
        let mut rows = Vec::with_capacity(aggregation_scalars.len());
        for gamma_row in aggregation_scalars {
            let mut l_proj_p = vec![0_i128; projected_cols];
            let mut l_proj_q2 = vec![0_i128; projected_cols];
            let mut m_ye_p = vec![vec![0_u64; RING_DEGREE_PRIMARY]; proj_len];
            let mut m_ye_q2 = vec![vec![0_u64; RING_DEGREE_PRIMARY]; proj_len];
            let mut const_p_acc: u64 = 0;
            let mut const_q2_acc: u64 = 0;

            for row_idx in 0..proj_rows {
                let g_val = gamma_row.get(row_idx).copied().unwrap_or(0);
                let gp = u64::try_from(g_val.checked_rem(p128).unwrap_or(0)).unwrap_or(0);
                let gq = u64::try_from(g_val.checked_rem(q2_128).unwrap_or(0)).unwrap_or(0);
                let gp_i = i128::from(gp);
                let gq_i = i128::from(gq);

                let row_base = row_idx.saturating_mul(projected_cols);
                if let Some(row_slice) =
                    entries.get(row_base..row_base.saturating_add(projected_cols))
                {
                    let mut idx: usize = 0;
                    while idx < projected_cols {
                        let ei = row_slice[idx];
                        if ei == 1 {
                            l_proj_p[idx] = l_proj_p[idx].wrapping_add(gp_i);
                            l_proj_q2[idx] = l_proj_q2[idx].wrapping_add(gq_i);
                        } else if ei == -1 {
                            l_proj_p[idx] = l_proj_p[idx].wrapping_sub(gp_i);
                            l_proj_q2[idx] = l_proj_q2[idx].wrapping_sub(gq_i);
                        }
                        idx = idx.wrapping_add(1);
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
                let prod_p = mul_mod_u64(gp, ze_p, p);
                let prod_q = mul_mod_u64(gq, ze_q, q2);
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
                mb_p[target_k] = neg_mod_u64(gp, p);
                mb_q2[target_k] = neg_mod_u64(gq, q2);
            }

            let gamma_bin = gamma_row
                .get(proj_rows.saturating_add(255))
                .copied()
                .unwrap_or(0);
            let claims_rel_base = proj_rows.saturating_add(256);
            let mut gamma_claims = Vec::with_capacity(claim_count);
            for (c_idx, &b_sq) in claim_bounds_sq.iter().enumerate() {
                let g_claim = gamma_row
                    .get(claims_rel_base.saturating_add(c_idx))
                    .copied()
                    .unwrap_or(0);
                gamma_claims.push(g_claim);
                let gc_p = u64::try_from(g_claim.checked_rem(p128).unwrap_or(0)).unwrap_or(0);
                let gc_q = u64::try_from(g_claim.checked_rem(q2_128).unwrap_or(0)).unwrap_or(0);
                let b_p = u64::try_from(b_sq.checked_rem(p128).unwrap_or(0)).unwrap_or(0);
                let b_q = u64::try_from(b_sq.checked_rem(q2_128).unwrap_or(0)).unwrap_or(0);
                let cp = mul_mod_u64(gc_p, b_p, p);
                let cq = mul_mod_u64(gc_q, b_q, q2);
                const_p_acc = sub_mod_u64(const_p_acc, cp, p);
                const_q2_acc = sub_mod_u64(const_q2_acc, cq, q2);
            }

            let mut two_l_proj_weights = Vec::with_capacity(m1);
            for u in 0..m1 {
                let base = u.saturating_mul(RING_DEGREE_PRIMARY);
                let raw_p = &l_proj_p[base..base.saturating_add(RING_DEGREE_PRIMARY)];
                let raw_q = &l_proj_q2[base..base.saturating_add(RING_DEGREE_PRIMARY)];
                let mut two_lp = vec![0_u64; RING_DEGREE_PRIMARY];
                let mut two_lq = vec![0_u64; RING_DEGREE_PRIMARY];
                let v0p = u64::try_from(raw_p[0].rem_euclid(p_i128)).unwrap_or(0);
                let v0q = u64::try_from(raw_q[0].rem_euclid(q2_i128)).unwrap_or(0);
                two_lp[0] = add_mod_u64(v0p, v0p, p);
                two_lq[0] = add_mod_u64(v0q, v0q, q2);
                for k in 1..RING_DEGREE_PRIMARY {
                    let src = RING_DEGREE_PRIMARY.saturating_sub(k);
                    let vp =
                        u64::try_from(raw_p[src].wrapping_neg().rem_euclid(p_i128)).unwrap_or(0);
                    let vq =
                        u64::try_from(raw_q[src].wrapping_neg().rem_euclid(q2_i128)).unwrap_or(0);
                    two_lp[k] = add_mod_u64(vp, vp, p);
                    two_lq[k] = add_mod_u64(vq, vq, q2);
                }
                two_l_proj_weights.push(crt_from_u64_slices(&modulus_ring, two_lp, two_lq)?);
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
                two_l_proj_weights,
                m_ye_weights,
                m_b_weight,
                gamma_bin,
                gamma_claims,
                const_a,
            });
        }

        Ok(Self {
            modulus_ring,
            module_rank,
            e_rest_len,
            nu_env,
            binary_start_idx,
            slack_start_idx,
            m1_cols: m1,
            hint_ops,
            conj_power_weights,
            ones_d,
            rows,
        })
    }

    /// Precomputes row-invariant `(bin_ip, claim_ips)` directly from precomputed NTT slices and exact algebraic
    /// identities for `phi_1` and `w_⊥`.
    pub(super) fn precompute_deg2_inner_products<R: ILatticeRingCapability>(
        &self,
        ring_cap: &R,
        lhs_v1_conj_ntt: &PrecomputedCrtNttVec,
        rhs_v1_ntt: &PrecomputedCrtNttVec,
        lhs_derived: &DerivedClaimState,
        rhs_derived: &DerivedClaimState,
    ) -> Result<PrecomputedDeg2InnerProducts, Lnp22VeProverError> {
        let ring = &self.modulus_ring;
        let eph_end = self
            .binary_start_idx
            .saturating_add(self.nu_env.saturating_mul(2));
        let bin_eph = crt_inner_product_precomputed_range(
            ring_cap,
            ring,
            lhs_v1_conj_ntt,
            rhs_v1_ntt,
            self.binary_start_idx..eph_end,
        )?;
        let bin_slacks = crt_inner_product_precomputed_range(
            ring_cap,
            ring,
            lhs_v1_conj_ntt,
            rhs_v1_ntt,
            self.slack_start_idx..self.m1_cols,
        )?;
        let bin_ip = crt_add(ring_cap, ring, &bin_eph, &bin_slacks)?;

        let mu = self.module_rank.saturating_add(self.e_rest_len);
        let mu0 = mu.saturating_sub(2);
        let kem_start = mu.saturating_add(self.nu_env.saturating_mul(2));
        let kem_len = self.nu_env.saturating_mul(2).saturating_add(1);
        let estr_start = kem_start.saturating_add(kem_len);

        let ip_ahead = crt_inner_product_precomputed_range(
            ring_cap,
            ring,
            lhs_v1_conj_ntt,
            rhs_v1_ntt,
            0..self.module_rank,
        )?;
        let ip_erest_body = crt_inner_product_precomputed_range(
            ring_cap,
            ring,
            lhs_v1_conj_ntt,
            rhs_v1_ntt,
            self.module_rank..mu0,
        )?;
        let ip_a = crt_add(ring_cap, ring, &ip_ahead, &ip_erest_body)?;
        let ip_b1 = crt_inner_product_precomputed_range(
            ring_cap,
            ring,
            lhs_v1_conj_ntt,
            rhs_v1_ntt,
            mu0..mu0.saturating_add(1),
        )?;
        let ip_b2 = crt_inner_product_precomputed_range(
            ring_cap,
            ring,
            lhs_v1_conj_ntt,
            rhs_v1_ntt,
            mu0.saturating_add(1)..mu,
        )?;
        let ip_ab1 = crt_add(ring_cap, ring, &ip_a, &ip_b1)?;
        let ip_full_e = crt_add(ring_cap, ring, &ip_ab1, &ip_b2)?;

        let mut claim_ips = Vec::with_capacity(self.conj_power_weights.len());
        claim_ips.push(ip_ahead);
        claim_ips.push(ip_full_e.clone());

        match (&self.hint_ops, lhs_derived, rhs_derived) {
            (
                EmbeddedHintOperators::ErasedRz { .. },
                DerivedClaimState::ErasedRz {
                    phi1_nz_conj,
                    a_nz_conj,
                    phi2_conj,
                    ..
                },
                DerivedClaimState::ErasedRz {
                    phi1_nz,
                    a_nz,
                    phi2,
                    ..
                },
            ) => {
                // ⟨phi_1^*(u^*), phi_1(v)⟩ = 4 * ⟨a^*(u^*), a(v)⟩ + ∑_{j ∈ z_top_nz} (phi_1[j](u)^* * phi_1[j](v) - 4 * a_j(u)^* * a_j(v))
                let four_ip_a = crt_scale_u128(ring_cap, ring, &ip_a, 4)?;
                let ip_phi1 = if phi1_nz.is_empty() {
                    four_ip_a
                } else {
                    let nz_phi_ip = crt_inner_product(ring_cap, ring, phi1_nz_conj, phi1_nz)?;
                    let nz_a_ip = crt_inner_product(ring_cap, ring, a_nz_conj, a_nz)?;
                    let four_nz_a = crt_scale_u128(ring_cap, ring, &nz_a_ip, 4)?;
                    let corr = crt_sub(ring_cap, ring, &nz_phi_ip, &four_nz_a)?;
                    crt_add(ring_cap, ring, &four_ip_a, &corr)?
                };
                let ip_phi2 = crt_mul(ring_cap, ring, phi2_conj, phi2)?;
                claim_ips.push(ip_b1);
                claim_ips.push(ip_phi1);
                claim_ips.push(ip_phi2);
            }
            (
                EmbeddedHintOperators::PlantedBezout {
                    gd_norm_sq,
                    ip_de_coeff,
                    ..
                },
                DerivedClaimState::PlantedBezout { ip_de_conj, .. },
                DerivedClaimState::PlantedBezout { ip_de, .. },
            ) => {
                // ⟨w_⊥^*(u^*), w_⊥(v)⟩ = (gd^* * gd) * ⟨e^*(u^*), e(v)⟩ + (⟨d^*, d⟩ - gd^* - gd) * ip_de(u)^* * ip_de(v)
                let t1 = crt_mul(ring_cap, ring, gd_norm_sq, &ip_full_e)?;
                let ip_prod = crt_mul(ring_cap, ring, ip_de_conj, ip_de)?;
                let t2 = crt_mul(ring_cap, ring, ip_de_coeff, &ip_prod)?;
                let ip_wperp = crt_add(ring_cap, ring, &t1, &t2)?;
                claim_ips.push(ip_wperp);
            }
            (
                EmbeddedHintOperators::ErasedRz { .. }
                | EmbeddedHintOperators::PlantedBezout { .. },
                _,
                _,
            ) => {
                return Err(Lnp22VeProverError::ParameterSetMismatch);
            }
        }

        claim_ips.push(crt_inner_product_precomputed_range(
            ring_cap,
            ring,
            lhs_v1_conj_ntt,
            rhs_v1_ntt,
            kem_start..estr_start,
        )?);
        claim_ips.push(crt_inner_product_precomputed_range(
            ring_cap,
            ring,
            lhs_v1_conj_ntt,
            rhs_v1_ntt,
            estr_start..self.slack_start_idx,
        )?);

        Ok(PrecomputedDeg2InnerProducts { bin_ip, claim_ips })
    }
}
