//! Constant-time single-limb modular helpers, deterministic `12`-base `u64` Miller–Rabin primality, and canonical
//! primitive root and bit-reversed incomplete negacyclic butterfly twiddle precomputation for [`super`].

use subtle::{Choice, ConditionallySelectable};

use super::interface::CyclotomicDegree;

const MILLER_RABIN_BASES_U64: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

/// Extracts the low `64` bits of a `u128` without casts or panics.
#[inline]
pub(super) const fn low_u64(value: u128) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = value.to_le_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

/// Constant-time single conditional subtraction: returns `val - modulus` if `val >= modulus`, else `val`.
#[inline]
pub(super) fn ct_reduce_once(val: u64, modulus: u64) -> u64 {
    let (diff, borrow) = val.overflowing_sub(modulus);
    let ge = Choice::from(u8::from(!borrow));
    u64::conditional_select(&val, &diff, ge)
}

/// Constant-time `(lhs + rhs) mod modulus` for `lhs, rhs < modulus <= MAX_PRIME_MODULUS`.
#[inline]
pub(super) fn ct_add_mod(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    ct_reduce_once(lhs.wrapping_add(rhs), modulus)
}

/// Constant-time `(lhs + modulus - rhs) mod modulus` for `lhs, rhs < modulus <= MAX_PRIME_MODULUS`.
#[inline]
pub(super) fn ct_sub_mod(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    let (diff, borrow) = lhs.overflowing_sub(rhs);
    let wrapped = diff.wrapping_add(modulus);
    u64::conditional_select(&diff, &wrapped, Choice::from(u8::from(borrow)))
}

/// Constant-time `(-value) mod modulus` for `value < modulus <= MAX_PRIME_MODULUS`.
#[inline]
pub(super) fn ct_neg_mod(value: u64, modulus: u64) -> u64 {
    ct_sub_mod(0, value, modulus)
}

/// Exact `(lhs * rhs) mod modulus` via `u128` for public descriptor precomputation (`modulus <= MAX_PRIME_MODULUS`).
#[inline]
pub(super) fn mul_mod_public(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    let m128 = u128::from(modulus);
    let prod = u128::from(lhs).wrapping_mul(u128::from(rhs));
    let rem = prod.checked_rem(m128).unwrap_or(0);
    low_u64(rem)
}

/// Exact `base^exp mod modulus` via binary exponentiation for public descriptor precomputation.
pub(super) fn mod_pow_public(mut base: u64, mut exp: u64, modulus: u64) -> u64 {
    let mut acc: u64 = 1_u64.checked_rem(modulus).unwrap_or(0);
    base = base.checked_rem(modulus).unwrap_or(0);
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = mul_mod_public(acc, base, modulus);
        }
        base = mul_mod_public(base, base, modulus);
        exp = exp.wrapping_shr(1);
    }
    acc
}

/// Deterministic `u64` Miller–Rabin primality check across `{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}`.
pub(super) fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n == 2 || n == 3 {
        return true;
    }
    if (n & 1) == 0 {
        return false;
    }
    let Some(n_minus_one) = n.checked_sub(1) else {
        return false;
    };
    let s = n_minus_one.trailing_zeros();
    let d_odd = n_minus_one.wrapping_shr(s);

    'witness: for a in MILLER_RABIN_BASES_U64 {
        if n == a {
            return true;
        }
        if n.checked_rem(a) == Some(0) {
            return false;
        }
        let mut x = mod_pow_public(a, d_odd, n);
        if x == 1 || x == n_minus_one {
            continue 'witness;
        }
        let mut round: u32 = 1;
        while round < s {
            x = mul_mod_public(x, x, n);
            if x == n_minus_one {
                continue 'witness;
            }
            if x == 1 {
                return false;
            }
            round = round.saturating_add(1);
        }
        return false;
    }
    true
}

/// Reverses the lowest `bit_count` bits of `index`.
pub(super) fn bit_reverse(mut index: usize, bit_count: usize) -> usize {
    let mut rev: usize = 0;
    let mut step: usize = 0;
    while step < bit_count {
        rev = rev.wrapping_shl(1) | (index & 1);
        index = index.wrapping_shr(1);
        step = step.saturating_add(1);
    }
    rev
}

/// Finds the smallest quadratic non-residue `g >= 2` modulo odd prime `modulus`.
fn find_quadratic_non_residue(modulus: u64) -> u64 {
    let half = modulus.wrapping_shr(1);
    let target = modulus.saturating_sub(1);
    let mut candidate: u64 = 2;
    while candidate < modulus {
        if mod_pow_public(candidate, half, modulus) == target {
            return candidate;
        }
        candidate = candidate.saturating_add(1);
    }
    2
}

/// Computes the smallest positive primitive `4`th root `ζ_4` (`ζ_4^2 ≡ p - 1 mod p`) for prime `p ≡ 5 (mod 8)`.
pub(super) fn smallest_primitive_fourth_root(modulus: u64) -> u64 {
    let g = find_quadratic_non_residue(modulus);
    let exp = modulus.saturating_sub(1).wrapping_shr(2);
    let r = mod_pow_public(g, exp, modulus);
    let neg_r = modulus.saturating_sub(r);
    r.min(neg_r)
}

/// Computes the smallest positive primitive `d`-th root `ψ_d` (`ψ_d^{d/2} ≡ p - 1 mod p`) for prime `p` with `d | (p - 1)`.
pub(super) fn smallest_primitive_dth_root(modulus: u64, degree_len: usize) -> u64 {
    let g = find_quadratic_non_residue(modulus);
    let d_u64 = u64::try_from(degree_len).unwrap_or(256);
    let exp = modulus.saturating_sub(1).checked_div(d_u64).unwrap_or(1);
    let omega = mod_pow_public(g, exp, modulus);
    let omega_sq = mul_mod_public(omega, omega, modulus);
    let half_d = degree_len.wrapping_shr(1);
    let mut current = omega;
    let mut best = omega;
    let mut step: usize = 0;
    while step < half_d {
        if current < best {
            best = current;
        }
        current = mul_mod_public(current, omega_sq, modulus);
        step = step.saturating_add(1);
    }
    best
}

pub(super) struct PrecomputedNttTables {
    pub(super) psi_d: u64,
    pub(super) forward_twiddles: Vec<u64>,
    pub(super) inverse_twiddles: Vec<u64>,
    pub(super) slot_roots: Vec<u64>,
    pub(super) half_degree_inv: u64,
}

/// Precomputes canonical `ψ_d`, bit-reversed forward/inverse butterfly twiddles, quadratic-slot roots `ζ_i`, and `(d / 2)^{-1} mod p`.
pub(super) fn build_incomplete_ntt_tables(
    modulus: u64,
    degree: CyclotomicDegree,
) -> PrecomputedNttTables {
    let d = degree.degree();
    let slots = degree.quadratic_slots();
    let layers = degree.ntt_layers();
    let psi_d = smallest_primitive_dth_root(modulus, d);

    let mut powers = Vec::with_capacity(d);
    let mut cur: u64 = 1;
    let mut idx: usize = 0;
    while idx < d {
        powers.push(cur);
        cur = mul_mod_public(cur, psi_d, modulus);
        idx = idx.saturating_add(1);
    }

    let mut forward_twiddles = Vec::with_capacity(slots);
    let mut inverse_twiddles = Vec::with_capacity(slots);
    let mut k: usize = 0;
    while k < slots {
        let br = bit_reverse(k, layers);
        let w = powers.get(br).copied().unwrap_or(1);
        let w_inv = mod_pow_public(w, modulus.saturating_sub(2), modulus);
        forward_twiddles.push(w);
        inverse_twiddles.push(w_inv);
        k = k.saturating_add(1);
    }

    let half_slots = slots.wrapping_shr(1);
    let mut slot_roots = Vec::with_capacity(slots);
    let mut r: usize = 0;
    while r < half_slots {
        let w = forward_twiddles
            .get(half_slots.saturating_add(r))
            .copied()
            .unwrap_or(1);
        slot_roots.push(w);
        slot_roots.push(ct_neg_mod(w, modulus));
        r = r.saturating_add(1);
    }

    let slots_u64 = u64::try_from(slots).unwrap_or(128);
    let half_degree_inv = mod_pow_public(slots_u64, modulus.saturating_sub(2), modulus);

    PrecomputedNttTables {
        psi_d,
        forward_twiddles,
        inverse_twiddles,
        slot_roots,
        half_degree_inv,
    }
}
