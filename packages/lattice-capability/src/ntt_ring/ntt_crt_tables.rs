//! Fixed `4`-prime `60`-bit `Q_k ≡ 1 (mod 512)` CRT-NTT tables, `256`-bit magnitude-bound arithmetic, and
//! constant-time symmetric Garner mixed-radix reconstruction for [`super`].

use std::sync::OnceLock;

use subtle::{Choice, ConditionallySelectable};

use super::descriptors::{ct_add_mod, ct_sub_mod, is_prime_u64, low_u64, mod_pow_public};
use super::interface::{
    CyclotomicDegree, ModulusSplittingKind, PrimeRingDescriptor,
    PrimeRingDescriptorConstructorParams,
};

pub(super) struct CrtNttTables {
    /// Four distinct `60`-bit primes `Q_k ≡ 1 (mod 512)` (`∏ Q_k > 2^{239}`).
    pub(super) primes: [u64; 4],
    /// Precomputed `Primary256` `IncompleteNttNative` descriptors over `primes`.
    pub(super) rings_d256: [PrimeRingDescriptor; 4],
    /// Precomputed `Subring128` `IncompleteNttNative` descriptors over `primes`.
    pub(super) rings_d128: [PrimeRingDescriptor; 4],
    /// Garner inverse `Q_0^{-1} mod Q_1`.
    inv_q0_mod_q1: u64,
    /// Garner inverse `(Q_0 * Q_1)^{-1} mod Q_2`.
    inv_q01_mod_q2: u64,
    /// Garner inverse `(Q_0 * Q_1 * Q_2)^{-1} mod Q_3`.
    inv_q012_mod_q3: u64,
    /// `Q_0 mod Q_2`.
    q0_mod_q2: u64,
    /// `Q_0 mod Q_3`.
    q0_mod_q3: u64,
    /// `(Q_0 * Q_1) mod Q_3`.
    q01_mod_q3: u64,
    /// Mixed-radix half-modulus digits `h_k = (Q_k - 1) / 2` representing `(∏ Q_k - 1) / 2`.
    half_digits: [u64; 4],
    /// Exact `256`-bit little-endian unsigned half-modulus `(∏ Q_k - 1) / 2`.
    pub(super) half_modulus_u256: [u64; 4],
}

static CRT_NTT_TABLES: OnceLock<CrtNttTables> = OnceLock::new();

pub(super) const fn u256_from_u64(v: u64) -> [u64; 4] {
    [v, 0, 0, 0]
}

pub(super) fn u256_add(a: [u64; 4], b: [u64; 4]) -> Option<[u64; 4]> {
    let mut out = [0_u64; 4];
    let mut carry: u128 = 0;
    let mut idx: usize = 0;
    while idx < 4 {
        let av = u128::from(a.get(idx).copied().unwrap_or(0));
        let bv = u128::from(b.get(idx).copied().unwrap_or(0));
        let sum = av.wrapping_add(bv).wrapping_add(carry);
        if let Some(slot) = out.get_mut(idx) {
            *slot = low_u64(sum);
        }
        carry = sum.wrapping_shr(64);
        idx = idx.saturating_add(1);
    }
    if carry == 0 { Some(out) } else { None }
}

pub(super) fn u256_mul_u64(a: [u64; 4], factor: u64) -> Option<[u64; 4]> {
    let mut out = [0_u64; 4];
    let mut carry: u128 = 0;
    let f128 = u128::from(factor);
    let mut idx: usize = 0;
    while idx < 4 {
        let av = u128::from(a.get(idx).copied().unwrap_or(0));
        let prod = av.wrapping_mul(f128).wrapping_add(carry);
        if let Some(slot) = out.get_mut(idx) {
            *slot = low_u64(prod);
        }
        carry = prod.wrapping_shr(64);
        idx = idx.saturating_add(1);
    }
    if carry == 0 { Some(out) } else { None }
}

pub(super) fn u256_mul(a: [u64; 4], b: [u64; 4]) -> Option<[u64; 4]> {
    let mut acc = [0_u64; 4];
    let mut i: usize = 0;
    while i < 4 {
        let ai = a.get(i).copied().unwrap_or(0);
        if ai != 0 {
            let mut carry: u128 = 0;
            let mut j: usize = 0;
            while j < 4 {
                let bj = b.get(j).copied().unwrap_or(0);
                let pos = i.saturating_add(j);
                if pos >= 4 {
                    if bj != 0 || carry != 0 {
                        return None;
                    }
                } else {
                    let cur = u128::from(acc.get(pos).copied().unwrap_or(0));
                    let sum = cur
                        .wrapping_add(u128::from(ai).wrapping_mul(u128::from(bj)))
                        .wrapping_add(carry);
                    if let Some(slot) = acc.get_mut(pos) {
                        *slot = low_u64(sum);
                    }
                    carry = sum.wrapping_shr(64);
                }
                j = j.saturating_add(1);
            }
            if carry != 0 {
                return None;
            }
        }
        i = i.saturating_add(1);
    }
    Some(acc)
}

pub(super) fn u256_le(a: [u64; 4], b: [u64; 4]) -> bool {
    let mut idx: usize = 4;
    while idx > 0 {
        idx = idx.saturating_sub(1);
        let av = a.get(idx).copied().unwrap_or(0);
        let bv = b.get(idx).copied().unwrap_or(0);
        if av < bv {
            return true;
        }
        if av > bv {
            return false;
        }
    }
    true
}

const fn u256_shr1(a: [u64; 4]) -> [u64; 4] {
    let [w0, w1, w2, w3] = a;
    [
        (w0.wrapping_shr(1)) | (w1.wrapping_shl(63)),
        (w1.wrapping_shr(1)) | (w2.wrapping_shl(63)),
        (w2.wrapping_shr(1)) | (w3.wrapping_shl(63)),
        w3.wrapping_shr(1),
    ]
}

fn select_four_60bit_ntt_primes() -> [u64; 4] {
    let mut found = [0_u64; 4];
    let mut count: usize = 0;
    let mut candidate: u64 = (1_u64 << 60).saturating_sub(511);
    while count < 4 && candidate > (1_u64 << 59) {
        if is_prime_u64(candidate) {
            if let Some(slot) = found.get_mut(count) {
                *slot = candidate;
            }
            count = count.saturating_add(1);
        }
        candidate = candidate.saturating_sub(512);
    }
    found
}

fn make_crt_ring(degree: CyclotomicDegree, modulus: u64) -> PrimeRingDescriptor {
    match PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams { degree, modulus }) {
        Ok(desc) => desc,
        Err(_) => unreachable_crt_descriptor_fallback(degree, modulus),
    }
}

fn unreachable_crt_descriptor_fallback(
    degree: CyclotomicDegree,
    modulus: u64,
) -> PrimeRingDescriptor {
    let tables = super::descriptors::build_incomplete_ntt_tables(modulus, degree);
    let modulus_bits = u64::BITS.saturating_sub(modulus.leading_zeros());
    let two_pow_2k = 1_u128.wrapping_shl(modulus_bits.saturating_mul(2));
    PrimeRingDescriptor {
        degree,
        modulus,
        splitting_kind: ModulusSplittingKind::IncompleteNttNative,
        modulus_bits,
        canonical_root: tables.psi_d,
        forward_twiddles: tables.forward_twiddles,
        inverse_twiddles: tables.inverse_twiddles,
        slot_roots: tables.slot_roots,
        half_degree_inv: tables.half_degree_inv,
        barrett_product_mu: low_u64(two_pow_2k.checked_div(u128::from(modulus)).unwrap_or(0)),
        barrett_u64_mu: low_u64((1_u128 << 64).checked_div(u128::from(modulus)).unwrap_or(0)),
    }
}

pub(super) fn crt_ntt_tables() -> &'static CrtNttTables {
    CRT_NTT_TABLES.get_or_init(|| {
        let primes = select_four_60bit_ntt_primes();
        let [q0, q1, q2, q3] = primes;
        let rings_d256 = [
            make_crt_ring(CyclotomicDegree::Primary256, q0),
            make_crt_ring(CyclotomicDegree::Primary256, q1),
            make_crt_ring(CyclotomicDegree::Primary256, q2),
            make_crt_ring(CyclotomicDegree::Primary256, q3),
        ];
        let rings_d128 = [
            make_crt_ring(CyclotomicDegree::Subring128, q0),
            make_crt_ring(CyclotomicDegree::Subring128, q1),
            make_crt_ring(CyclotomicDegree::Subring128, q2),
            make_crt_ring(CyclotomicDegree::Subring128, q3),
        ];
        let [_, _, r2, r3] = &rings_d256;

        let inv_q0_mod_q1 = mod_pow_public(q0, q1.saturating_sub(2), q1);
        let q0_mod_q2 = q0.checked_rem(q2).unwrap_or(0);
        let q1_mod_q2 = q1.checked_rem(q2).unwrap_or(0);
        let q01_mod_q2 = r2.mul_mod_ct(q0_mod_q2, q1_mod_q2);
        let inv_q01_mod_q2 = mod_pow_public(q01_mod_q2, q2.saturating_sub(2), q2);

        let q0_mod_q3 = q0.checked_rem(q3).unwrap_or(0);
        let q1_mod_q3 = q1.checked_rem(q3).unwrap_or(0);
        let q2_mod_q3 = q2.checked_rem(q3).unwrap_or(0);
        let q01_mod_q3 = r3.mul_mod_ct(q0_mod_q3, q1_mod_q3);
        let q012_mod_q3 = r3.mul_mod_ct(q01_mod_q3, q2_mod_q3);
        let inv_q012_mod_q3 = mod_pow_public(q012_mod_q3, q3.saturating_sub(2), q3);

        let half_digits = [
            q0.wrapping_shr(1),
            q1.wrapping_shr(1),
            q2.wrapping_shr(1),
            q3.wrapping_shr(1),
        ];
        let prod_01 = u256_mul_u64(u256_from_u64(q0), q1).unwrap_or([0; 4]);
        let prod_012 = u256_mul_u64(prod_01, q2).unwrap_or([0; 4]);
        let prod_0123 = u256_mul_u64(prod_012, q3).unwrap_or([0; 4]);
        let half_modulus_u256 = u256_shr1(prod_0123);

        CrtNttTables {
            primes,
            rings_d256,
            rings_d128,
            inv_q0_mod_q1,
            inv_q01_mod_q2,
            inv_q012_mod_q3,
            q0_mod_q2,
            q0_mod_q3,
            q01_mod_q3,
            half_digits,
            half_modulus_u256,
        }
    })
}

pub(super) fn crt_limb_rings(
    tables: &'static CrtNttTables,
    degree: CyclotomicDegree,
) -> &'static [PrimeRingDescriptor; 4] {
    match degree {
        CyclotomicDegree::Primary256 => &tables.rings_d256,
        CyclotomicDegree::Subring128 => &tables.rings_d128,
    }
}

pub(super) fn precompute_q_factors_mod_p(
    tables: &CrtNttTables,
    target_ring: &PrimeRingDescriptor,
) -> [u64; 4] {
    let [q0, q1, q2, q3] = tables.primes;
    let q0_p = target_ring.reduce_u64_ct(q0);
    let q1_p = target_ring.reduce_u64_ct(q1);
    let q2_p = target_ring.reduce_u64_ct(q2);
    let q3_p = target_ring.reduce_u64_ct(q3);
    let q01_p = target_ring.mul_mod_ct(q0_p, q1_p);
    let q012_p = target_ring.mul_mod_ct(q01_p, q2_p);
    let q0123_p = target_ring.mul_mod_ct(q012_p, q3_p);
    [q0_p, q01_p, q012_p, q0123_p]
}

/// Reconstructs one coefficient modulo `target_ring` from 4 CRT residues `(r_0, r_1, r_2, r_3)` via symmetric Garner CRT.
pub(super) fn garner_reconstruct_four_primes_mod_p(
    tables: &CrtNttTables,
    target_ring: &PrimeRingDescriptor,
    residues: [u64; 4],
    q_factors_mod_p: [u64; 4],
) -> u64 {
    let [r0, r1, r2, r3] = residues;
    let [_, q1, q2, q3] = tables.primes;
    let [_, r_ring1, r_ring2, r_ring3] = &tables.rings_d256;

    let v0 = r0;
    let v0_mod_q1 = r_ring1.reduce_u64_ct(v0);
    let v1 = r_ring1.mul_mod_ct(ct_sub_mod(r1, v0_mod_q1, q1), tables.inv_q0_mod_q1);

    let v0_mod_q2 = r_ring2.reduce_u64_ct(v0);
    let v1_mod_q2 = r_ring2.reduce_u64_ct(v1);
    let t2 = ct_add_mod(
        v0_mod_q2,
        r_ring2.mul_mod_ct(v1_mod_q2, tables.q0_mod_q2),
        q2,
    );
    let v2 = r_ring2.mul_mod_ct(ct_sub_mod(r2, t2, q2), tables.inv_q01_mod_q2);

    let v0_mod_q3 = r_ring3.reduce_u64_ct(v0);
    let v1_mod_q3 = r_ring3.reduce_u64_ct(v1);
    let v2_mod_q3 = r_ring3.reduce_u64_ct(v2);
    let t3_a = ct_add_mod(
        v0_mod_q3,
        r_ring3.mul_mod_ct(v1_mod_q3, tables.q0_mod_q3),
        q3,
    );
    let t3 = ct_add_mod(t3_a, r_ring3.mul_mod_ct(v2_mod_q3, tables.q01_mod_q3), q3);
    let v3 = r_ring3.mul_mod_ct(ct_sub_mod(r3, t3, q3), tables.inv_q012_mod_q3);

    let digits = [v0, v1, v2, v3];
    let mut is_negative = Choice::from(0_u8);
    for (&vk, &hk) in digits.iter().zip(tables.half_digits.iter()) {
        let (_, b_gt) = hk.overflowing_sub(vk);
        let (_, b_lt) = vk.overflowing_sub(hk);
        let v_gt_h = Choice::from(u8::from(b_gt));
        let v_lt_h = Choice::from(u8::from(b_lt));
        is_negative = v_gt_h | ((!v_lt_h) & is_negative);
    }

    let p = target_ring.modulus();
    let [q0_p, q01_p, q012_p, q0123_p] = q_factors_mod_p;
    let v0_p = target_ring.reduce_u64_ct(v0);
    let v1_p = target_ring.reduce_u64_ct(v1);
    let v2_p = target_ring.reduce_u64_ct(v2);
    let v3_p = target_ring.reduce_u64_ct(v3);
    let mut x_mod_p = v0_p;
    x_mod_p = ct_add_mod(x_mod_p, target_ring.mul_mod_ct(v1_p, q0_p), p);
    x_mod_p = ct_add_mod(x_mod_p, target_ring.mul_mod_ct(v2_p, q01_p), p);
    x_mod_p = ct_add_mod(x_mod_p, target_ring.mul_mod_ct(v3_p, q012_p), p);
    let neg_adjusted = ct_sub_mod(x_mod_p, q0123_p, p);
    u64::conditional_select(&x_mod_p, &neg_adjusted, is_negative)
}
