//! Incomplete negacyclic NTT/INTT (`7`-layer `Primary256` and `6`-layer `Subring128`), quadratic-slot addition and
//! multiplication, module inner products, and `multiply_polynomials`.

use subtle::{Choice, ConditionallySelectable};

use super::descriptors::{ct_add_mod, ct_neg_mod, ct_sub_mod};
use super::interface::{
    LatticeRingError, MAX_MODULE_DIMENSION, ModulusSplittingKind, NttEvaluationBacking,
    NttPolynomial, PrimeRingDescriptor, QuadraticSlot, RingPolynomial,
    RingPolynomialConstructorParams, SignedPolynomial,
};
use super::interface_ops::{
    CenterLiftParams, CenterLiftPayload, LatticeRingEngine, NttAddParams, NttAddPayload,
    NttAddReturn, NttAddSuccessReturn, NttForwardParams, NttForwardPayload, NttForwardReturn,
    NttForwardSuccessReturn, NttInnerProductParams, NttInnerProductPayload, NttInnerProductReturn,
    NttInnerProductSuccessReturn, NttInverseParams, NttInversePayload, NttInverseReturn,
    NttInverseSuccessReturn, NttPointwiseMulParams, NttPointwiseMulPayload, NttPointwiseMulReturn,
    NttPointwiseMulSuccessReturn, RingMultiplyParams, RingMultiplyPayload, RingMultiplyReturn,
    RingMultiplySuccessReturn,
};
pub(super) use super::ntt_crt_tables::crt_ntt_tables;
use super::ntt_crt_tables::{
    crt_limb_rings, garner_reconstruct_four_primes_mod_p, precompute_q_factors_mod_p, u256_add,
    u256_from_u64, u256_le, u256_mul, u256_mul_u64,
};
use super::ring_ops::check_ring_match;

/// Executes `L` (`7` or `6`) Cooley–Tukey incomplete negacyclic butterfly layers in `Z_p`.
fn ct_forward_slots(ring: &PrimeRingDescriptor, coeffs: &[u64]) -> Vec<QuadraticSlot> {
    let n = ring.degree().quadratic_slots();
    let modulus = ring.modulus();
    let mut slots = Vec::with_capacity(n);
    let mut i: usize = 0;
    while i < n {
        let two_i = i.saturating_mul(2);
        let c0 = coeffs.get(two_i).copied().unwrap_or(0);
        let c1 = coeffs.get(two_i.saturating_add(1)).copied().unwrap_or(0);
        slots.push(QuadraticSlot { c0, c1 });
        i = i.saturating_add(1);
    }

    let mut m: usize = 1;
    let mut len: usize = n.wrapping_shr(1);
    while len >= 1 {
        let mut j: usize = 0;
        while j < m {
            let zeta = ring
                .forward_twiddles
                .get(m.saturating_add(j))
                .copied()
                .unwrap_or(1);
            let start = j.saturating_mul(len.saturating_mul(2));
            let mut offset: usize = 0;
            while offset < len {
                let lo_idx = start.saturating_add(offset);
                let hi_idx = lo_idx.saturating_add(len);
                let lo = slots
                    .get(lo_idx)
                    .copied()
                    .unwrap_or(QuadraticSlot { c0: 0, c1: 0 });
                let hi = slots
                    .get(hi_idx)
                    .copied()
                    .unwrap_or(QuadraticSlot { c0: 0, c1: 0 });
                let t0 = ring.mul_mod_ct(zeta, hi.c0);
                let t1 = ring.mul_mod_ct(zeta, hi.c1);
                if let Some(hi_slot) = slots.get_mut(hi_idx) {
                    *hi_slot = QuadraticSlot {
                        c0: ct_sub_mod(lo.c0, t0, modulus),
                        c1: ct_sub_mod(lo.c1, t1, modulus),
                    };
                }
                if let Some(lo_slot) = slots.get_mut(lo_idx) {
                    *lo_slot = QuadraticSlot {
                        c0: ct_add_mod(lo.c0, t0, modulus),
                        c1: ct_add_mod(lo.c1, t1, modulus),
                    };
                }
                offset = offset.saturating_add(1);
            }
            j = j.saturating_add(1);
        }
        m = m.saturating_mul(2);
        len = len.wrapping_shr(1);
    }
    slots
}

/// Executes `L` (`7` or `6`) Gentleman–Sande incomplete negacyclic inverse butterfly layers and scales by `(d / 2)^{-1} mod p`.
fn gs_inverse_slots(ring: &PrimeRingDescriptor, input_slots: &[QuadraticSlot]) -> Vec<u64> {
    let n = ring.degree().quadratic_slots();
    let modulus = ring.modulus();
    let mut slots = input_slots.to_vec();

    let mut len: usize = 1;
    let mut m: usize = n.wrapping_shr(1);
    while m >= 1 {
        let mut j: usize = 0;
        while j < m {
            let zeta_inv = ring
                .inverse_twiddles
                .get(m.saturating_add(j))
                .copied()
                .unwrap_or(1);
            let start = j.saturating_mul(len.saturating_mul(2));
            let mut offset: usize = 0;
            while offset < len {
                let lo_idx = start.saturating_add(offset);
                let hi_idx = lo_idx.saturating_add(len);
                let lo = slots
                    .get(lo_idx)
                    .copied()
                    .unwrap_or(QuadraticSlot { c0: 0, c1: 0 });
                let hi = slots
                    .get(hi_idx)
                    .copied()
                    .unwrap_or(QuadraticSlot { c0: 0, c1: 0 });
                let sum0 = ct_add_mod(lo.c0, hi.c0, modulus);
                let sum1 = ct_add_mod(lo.c1, hi.c1, modulus);
                let diff0 = ct_sub_mod(lo.c0, hi.c0, modulus);
                let diff1 = ct_sub_mod(lo.c1, hi.c1, modulus);
                if let Some(lo_slot) = slots.get_mut(lo_idx) {
                    *lo_slot = QuadraticSlot { c0: sum0, c1: sum1 };
                }
                if let Some(hi_slot) = slots.get_mut(hi_idx) {
                    *hi_slot = QuadraticSlot {
                        c0: ring.mul_mod_ct(diff0, zeta_inv),
                        c1: ring.mul_mod_ct(diff1, zeta_inv),
                    };
                }
                offset = offset.saturating_add(1);
            }
            j = j.saturating_add(1);
        }
        len = len.saturating_mul(2);
        m = m.wrapping_shr(1);
    }

    let inv_n = ring.half_degree_inv;
    let mut coeffs = Vec::with_capacity(ring.degree().degree());
    for slot in &slots {
        coeffs.push(ring.mul_mod_ct(slot.c0, inv_n));
        coeffs.push(ring.mul_mod_ct(slot.c1, inv_n));
    }
    coeffs
}

fn add_slots_mod(
    ring: &PrimeRingDescriptor,
    lhs: &[QuadraticSlot],
    rhs: &[QuadraticSlot],
) -> Vec<QuadraticSlot> {
    let modulus = ring.modulus();
    lhs.iter()
        .zip(rhs.iter())
        .map(|(a, b)| QuadraticSlot {
            c0: ct_add_mod(a.c0, b.c0, modulus),
            c1: ct_add_mod(a.c1, b.c1, modulus),
        })
        .collect()
}

fn mul_slots_mod(
    ring: &PrimeRingDescriptor,
    lhs: &[QuadraticSlot],
    rhs: &[QuadraticSlot],
) -> Vec<QuadraticSlot> {
    let modulus = ring.modulus();
    lhs.iter()
        .zip(rhs.iter())
        .enumerate()
        .map(|(idx, (a, b))| {
            let zeta = ring.slot_roots.get(idx).copied().unwrap_or(0);
            let a0b0 = ring.mul_mod_ct(a.c0, b.c0);
            let a1b1 = ring.mul_mod_ct(a.c1, b.c1);
            let a1b1_zeta = ring.mul_mod_ct(a1b1, zeta);
            let a0b1 = ring.mul_mod_ct(a.c0, b.c1);
            let a1b0 = ring.mul_mod_ct(a.c1, b.c0);
            QuadraticSlot {
                c0: ct_add_mod(a0b0, a1b1_zeta, modulus),
                c1: ct_add_mod(a0b1, a1b0, modulus),
            }
        })
        .collect()
}

fn forward_signed_into_crt_limb(
    crt_ring: &PrimeRingDescriptor,
    centered: &SignedPolynomial,
) -> Vec<QuadraticSlot> {
    let q = crt_ring.modulus();
    let residues: Vec<u64> = centered
        .coefficients()
        .iter()
        .map(|&c| {
            let sign_bit = u64::from_ne_bytes(c.to_ne_bytes()).wrapping_shr(63);
            let is_neg = Choice::from(u8::try_from(sign_bit).unwrap_or(0));
            let rem = crt_ring.reduce_u64_ct(c.unsigned_abs());
            let neg_rem = ct_neg_mod(rem, q);
            u64::conditional_select(&rem, &neg_rem, is_neg)
        })
        .collect();
    ct_forward_slots(crt_ring, &residues)
}

impl LatticeRingEngine {
    fn recenter_ntt_polynomial(
        ring: &PrimeRingDescriptor,
        ntt_poly: &NttPolynomial,
    ) -> Result<NttPolynomial, LatticeRingError> {
        let inverted = Self::ntt_inverse_impl(
            NttInverseParams { ring: ring.clone() },
            NttInversePayload {
                ntt_polynomial: ntt_poly,
            },
        )?
        .polynomial;
        Ok(Self::ntt_forward_impl(
            NttForwardParams { ring: ring.clone() },
            NttForwardPayload {
                polynomial: &inverted,
            },
        )?
        .ntt_polynomial)
    }

    pub(super) fn ntt_forward_impl(
        params: NttForwardParams,
        payload: NttForwardPayload<'_>,
    ) -> NttForwardReturn {
        check_ring_match(&params.ring, payload.polynomial.ring())?;
        let backing = match params.ring.splitting_kind() {
            ModulusSplittingKind::IncompleteNttNative => {
                let slots = ct_forward_slots(&params.ring, payload.polynomial.coefficients());
                NttEvaluationBacking::Native { slots }
            }
            ModulusSplittingKind::FiveModEight => {
                let centered = Self::center_lift_impl(
                    CenterLiftParams {
                        ring: params.ring.clone(),
                    },
                    CenterLiftPayload {
                        polynomial: payload.polynomial,
                    },
                )?
                .centered;
                let tables = crt_ntt_tables();
                let [r0, r1, r2, r3] = crt_limb_rings(tables, params.ring.degree());
                let limb_slots = [
                    forward_signed_into_crt_limb(r0, &centered),
                    forward_signed_into_crt_limb(r1, &centered),
                    forward_signed_into_crt_limb(r2, &centered),
                    forward_signed_into_crt_limb(r3, &centered),
                ];
                let half_p = params.ring.modulus().wrapping_shr(1);
                NttEvaluationBacking::CrtFiveModEight {
                    limb_slots,
                    magnitude_bound: u256_from_u64(half_p),
                }
            }
        };
        Ok(NttForwardSuccessReturn {
            ntt_polynomial: NttPolynomial {
                ring: params.ring,
                backing,
            },
        })
    }

    pub(super) fn ntt_inverse_impl(
        params: NttInverseParams,
        payload: NttInversePayload<'_>,
    ) -> NttInverseReturn {
        check_ring_match(&params.ring, payload.ntt_polynomial.ring())?;
        let coefficients = match &payload.ntt_polynomial.backing {
            NttEvaluationBacking::Native { slots } => gs_inverse_slots(&params.ring, slots),
            NttEvaluationBacking::CrtFiveModEight { limb_slots, .. } => {
                let tables = crt_ntt_tables();
                let [r0, r1, r2, r3] = crt_limb_rings(tables, params.ring.degree());
                let [s0, s1, s2, s3] = limb_slots;
                let c0 = gs_inverse_slots(r0, s0);
                let c1 = gs_inverse_slots(r1, s1);
                let c2 = gs_inverse_slots(r2, s2);
                let c3 = gs_inverse_slots(r3, s3);
                let q_factors = precompute_q_factors_mod_p(tables, &params.ring);
                let d = params.ring.degree().degree();
                let mut out = Vec::with_capacity(d);
                let mut idx: usize = 0;
                while idx < d {
                    let residues = [
                        c0.get(idx).copied().unwrap_or(0),
                        c1.get(idx).copied().unwrap_or(0),
                        c2.get(idx).copied().unwrap_or(0),
                        c3.get(idx).copied().unwrap_or(0),
                    ];
                    out.push(garner_reconstruct_four_primes_mod_p(
                        tables,
                        &params.ring,
                        residues,
                        q_factors,
                    ));
                    idx = idx.saturating_add(1);
                }
                out
            }
        };
        let polynomial = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: params.ring,
            coefficients,
        })?;
        Ok(NttInverseSuccessReturn { polynomial })
    }

    pub(super) fn ntt_add_impl(params: NttAddParams, payload: NttAddPayload<'_>) -> NttAddReturn {
        check_ring_match(&params.ring, payload.lhs.ring())?;
        check_ring_match(&params.ring, payload.rhs.ring())?;
        let backing = match (&payload.lhs.backing, &payload.rhs.backing) {
            (
                NttEvaluationBacking::Native { slots: lhs_s },
                NttEvaluationBacking::Native { slots: rhs_s },
            ) => NttEvaluationBacking::Native {
                slots: add_slots_mod(&params.ring, lhs_s, rhs_s),
            },
            (
                NttEvaluationBacking::CrtFiveModEight {
                    limb_slots: lhs_l,
                    magnitude_bound: lhs_b,
                },
                NttEvaluationBacking::CrtFiveModEight {
                    limb_slots: rhs_l,
                    magnitude_bound: rhs_b,
                },
            ) => {
                let tables = crt_ntt_tables();
                let fits = match u256_add(*lhs_b, *rhs_b) {
                    Some(sum_b) if u256_le(sum_b, tables.half_modulus_u256) => Some(sum_b),
                    Some(_) | None => None,
                };
                if let Some(magnitude_bound) = fits {
                    let [r0, r1, r2, r3] = crt_limb_rings(tables, params.ring.degree());
                    let [l0, l1, l2, l3] = lhs_l;
                    let [m0, m1, m2, m3] = rhs_l;
                    NttEvaluationBacking::CrtFiveModEight {
                        limb_slots: [
                            add_slots_mod(r0, l0, m0),
                            add_slots_mod(r1, l1, m1),
                            add_slots_mod(r2, l2, m2),
                            add_slots_mod(r3, l3, m3),
                        ],
                        magnitude_bound,
                    }
                } else {
                    let fresh_lhs = Self::recenter_ntt_polynomial(&params.ring, payload.lhs)?;
                    let fresh_rhs = Self::recenter_ntt_polynomial(&params.ring, payload.rhs)?;
                    return Self::ntt_add_impl(
                        params,
                        NttAddPayload {
                            lhs: &fresh_lhs,
                            rhs: &fresh_rhs,
                        },
                    );
                }
            }
            (NttEvaluationBacking::Native { .. }, NttEvaluationBacking::CrtFiveModEight { .. })
            | (NttEvaluationBacking::CrtFiveModEight { .. }, NttEvaluationBacking::Native { .. }) =>
            {
                return Err(LatticeRingError::RingDescriptorMismatch {
                    expected_degree: params.ring.degree(),
                    expected_modulus: params.ring.modulus(),
                    actual_degree: payload.rhs.degree(),
                    actual_modulus: payload.rhs.ring().modulus(),
                });
            }
        };
        Ok(NttAddSuccessReturn {
            sum: NttPolynomial {
                ring: params.ring,
                backing,
            },
        })
    }

    pub(super) fn ntt_pointwise_mul_impl(
        params: NttPointwiseMulParams,
        payload: NttPointwiseMulPayload<'_>,
    ) -> NttPointwiseMulReturn {
        check_ring_match(&params.ring, payload.lhs.ring())?;
        check_ring_match(&params.ring, payload.rhs.ring())?;
        let backing = match (&payload.lhs.backing, &payload.rhs.backing) {
            (
                NttEvaluationBacking::Native { slots: lhs_s },
                NttEvaluationBacking::Native { slots: rhs_s },
            ) => NttEvaluationBacking::Native {
                slots: mul_slots_mod(&params.ring, lhs_s, rhs_s),
            },
            (
                NttEvaluationBacking::CrtFiveModEight {
                    limb_slots: lhs_l,
                    magnitude_bound: lhs_b,
                },
                NttEvaluationBacking::CrtFiveModEight {
                    limb_slots: rhs_l,
                    magnitude_bound: rhs_b,
                },
            ) => {
                let tables = crt_ntt_tables();
                let d_u64 = u64::try_from(params.ring.degree().degree()).unwrap_or(256);
                let fits = u256_mul(*lhs_b, *rhs_b)
                    .and_then(|ab| u256_mul_u64(ab, d_u64))
                    .filter(|prod_b| u256_le(*prod_b, tables.half_modulus_u256));
                if let Some(magnitude_bound) = fits {
                    let [r0, r1, r2, r3] = crt_limb_rings(tables, params.ring.degree());
                    let [l0, l1, l2, l3] = lhs_l;
                    let [m0, m1, m2, m3] = rhs_l;
                    NttEvaluationBacking::CrtFiveModEight {
                        limb_slots: [
                            mul_slots_mod(r0, l0, m0),
                            mul_slots_mod(r1, l1, m1),
                            mul_slots_mod(r2, l2, m2),
                            mul_slots_mod(r3, l3, m3),
                        ],
                        magnitude_bound,
                    }
                } else {
                    let fresh_lhs = Self::recenter_ntt_polynomial(&params.ring, payload.lhs)?;
                    let fresh_rhs = Self::recenter_ntt_polynomial(&params.ring, payload.rhs)?;
                    return Self::ntt_pointwise_mul_impl(
                        params,
                        NttPointwiseMulPayload {
                            lhs: &fresh_lhs,
                            rhs: &fresh_rhs,
                        },
                    );
                }
            }
            (NttEvaluationBacking::Native { .. }, NttEvaluationBacking::CrtFiveModEight { .. })
            | (NttEvaluationBacking::CrtFiveModEight { .. }, NttEvaluationBacking::Native { .. }) =>
            {
                return Err(LatticeRingError::RingDescriptorMismatch {
                    expected_degree: params.ring.degree(),
                    expected_modulus: params.ring.modulus(),
                    actual_degree: payload.rhs.degree(),
                    actual_modulus: payload.rhs.ring().modulus(),
                });
            }
        };
        Ok(NttPointwiseMulSuccessReturn {
            product: NttPolynomial {
                ring: params.ring,
                backing,
            },
        })
    }

    pub(super) fn ntt_inner_product_impl(
        params: NttInnerProductParams,
        payload: NttInnerProductPayload<'_>,
    ) -> NttInnerProductReturn {
        let lhs_len = payload.lhs.len();
        if lhs_len == 0 || lhs_len > MAX_MODULE_DIMENSION {
            return Err(LatticeRingError::ModuleDimensionOutOfBounds {
                min_dimension: 1,
                max_dimension: MAX_MODULE_DIMENSION,
                actual_dimension: lhs_len,
            });
        }
        let rhs_len = payload.rhs.len();
        if lhs_len != rhs_len {
            return Err(LatticeRingError::VectorLengthMismatch { lhs_len, rhs_len });
        }
        for (lhs_item, rhs_item) in payload.lhs.iter().zip(payload.rhs.iter()) {
            check_ring_match(&params.ring, lhs_item.ring())?;
            check_ring_match(&params.ring, rhs_item.ring())?;
        }

        let mut iter = payload.lhs.iter().zip(payload.rhs.iter());
        let Some((first_l, first_r)) = iter.next() else {
            return Err(LatticeRingError::ModuleDimensionOutOfBounds {
                min_dimension: 1,
                max_dimension: MAX_MODULE_DIMENSION,
                actual_dimension: 0,
            });
        };
        let mut acc = Self::ntt_pointwise_mul_impl(
            NttPointwiseMulParams {
                ring: params.ring.clone(),
            },
            NttPointwiseMulPayload {
                lhs: first_l,
                rhs: first_r,
            },
        )?
        .product;

        for (lhs_item, rhs_item) in iter {
            let term = Self::ntt_pointwise_mul_impl(
                NttPointwiseMulParams {
                    ring: params.ring.clone(),
                },
                NttPointwiseMulPayload {
                    lhs: lhs_item,
                    rhs: rhs_item,
                },
            )?
            .product;
            acc = Self::ntt_add_impl(
                NttAddParams {
                    ring: params.ring.clone(),
                },
                NttAddPayload {
                    lhs: &acc,
                    rhs: &term,
                },
            )?
            .sum;
        }
        Ok(NttInnerProductSuccessReturn { inner_product: acc })
    }

    pub(super) fn multiply_polynomials_impl(
        params: RingMultiplyParams,
        payload: RingMultiplyPayload<'_>,
    ) -> RingMultiplyReturn {
        check_ring_match(&params.ring, payload.lhs.ring())?;
        check_ring_match(&params.ring, payload.rhs.ring())?;
        let lhs_ntt = Self::ntt_forward_impl(
            NttForwardParams {
                ring: params.ring.clone(),
            },
            NttForwardPayload {
                polynomial: payload.lhs,
            },
        )?
        .ntt_polynomial;
        let rhs_ntt = Self::ntt_forward_impl(
            NttForwardParams {
                ring: params.ring.clone(),
            },
            NttForwardPayload {
                polynomial: payload.rhs,
            },
        )?
        .ntt_polynomial;
        let prod_ntt = Self::ntt_pointwise_mul_impl(
            NttPointwiseMulParams {
                ring: params.ring.clone(),
            },
            NttPointwiseMulPayload {
                lhs: &lhs_ntt,
                rhs: &rhs_ntt,
            },
        )?
        .product;
        let product = Self::ntt_inverse_impl(
            NttInverseParams { ring: params.ring },
            NttInversePayload {
                ntt_polynomial: &prod_ntt,
            },
        )?
        .polynomial;
        Ok(RingMultiplySuccessReturn { product })
    }
}
