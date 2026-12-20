//! Pure-integer constant-time multi-limb `U384` arithmetic, `128`-step bitwise Euclidean coset reduction,
//! `128`-bit fixed-point Horner `exp(-Δ)` evaluation, exact precomputed-reciprocal rational division,
//! and `256`-bit Lemire CDF target multiplication.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use super::interface::{CosetDivision, RationalDeltaQ127};

/// Fixed-point representation of `1.0` in `Q1.127` (`2^{127}`).
pub(super) const ONE_Q127: u128 = 1_u128 << 127;

const MASK_LO64: u128 = 0xFFFF_FFFF_FFFF_FFFF_u128;
const MASK_LO63: u128 = 0x7FFF_FFFF_FFFF_FFFF_u128;
const ROUND_BIT_Q127: u128 = 1_u128 << 62;

#[inline]
pub(super) const fn u64_to_u128(val: u64) -> u128 {
    let a = val.to_le_bytes();
    u128::from_le_bytes([
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], 0, 0, 0, 0, 0, 0, 0, 0,
    ])
}

/// Fixed `6`-limb (`384`-bit) little-endian unsigned integer for overflow-free constant-time rational exponents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Zeroize)]
pub(super) struct U384 {
    pub(super) limbs: [u64; 6],
}

impl U384 {
    #[inline]
    pub(super) fn mul_u384_u64(&self, rhs: u64) -> Self {
        let mut out = [0_u64; 6];
        let mut carry: u128 = 0;
        let rhs_128 = u128::from(rhs);
        let mut i: usize = 0;
        while i < 6 {
            let prod = u128::from(self.limbs[i])
                .wrapping_mul(rhs_128)
                .wrapping_add(carry);
            out[i] = u64::try_from(prod & MASK_LO64).unwrap_or(0);
            carry = prod.wrapping_shr(64);
            i = i.wrapping_add(1);
        }
        Self { limbs: out }
    }
}

/// Exact `256`-bit little-endian product of two `u128` values.
#[inline]
pub(super) fn mul_u128_u128(lhs: u128, rhs: u128) -> [u64; 4] {
    let (a0, a1) = (lhs & MASK_LO64, lhs.wrapping_shr(64));
    let (b0, b1) = (rhs & MASK_LO64, rhs.wrapping_shr(64));
    let (p00, p01, p10, p11) = (
        a0.wrapping_mul(b0),
        a0.wrapping_mul(b1),
        a1.wrapping_mul(b0),
        a1.wrapping_mul(b1),
    );
    let mid = p00
        .wrapping_shr(64)
        .wrapping_add(p01 & MASK_LO64)
        .wrapping_add(p10 & MASK_LO64);
    let hi = p11
        .wrapping_add(p01.wrapping_shr(64))
        .wrapping_add(p10.wrapping_shr(64))
        .wrapping_add(mid.wrapping_shr(64));
    [
        u64::try_from(p00 & MASK_LO64).unwrap_or(0),
        u64::try_from(mid & MASK_LO64).unwrap_or(0),
        u64::try_from(hi & MASK_LO64).unwrap_or(0),
        u64::try_from(hi.wrapping_shr(64)).unwrap_or(0),
    ]
}

/// Exact `256`-bit subtraction `lhs - rhs` returning `(difference, borrowed)`.
#[inline]
fn sub_u256_borrow(lhs: &[u64; 4], rhs: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0_u64; 4];
    let mut borrow = false;
    let mut i: usize = 0;
    while i < 4 {
        let (da, ba) = lhs[i].overflowing_sub(rhs[i]);
        let (db, bb) = da.overflowing_sub(u64::from(borrow));
        out[i] = db;
        borrow = ba | bb;
        i = i.wrapping_add(1);
    }
    (out, borrow)
}

/// Exact `256`-bit subtraction `lhs - rhs` assuming `lhs >= rhs`.
#[inline]
pub(super) fn sub_u256(lhs: &[u64; 4], rhs: &[u64; 4]) -> [u64; 4] {
    sub_u256_borrow(lhs, rhs).0
}

/// Exact `384`-bit product of a `256`-bit integer and a `64`-bit integer (`w_den^2 < 2^{60}`).
#[inline]
pub(super) fn mul_u256_u64(lhs: &[u64; 4], rhs: u64) -> U384 {
    U384 {
        limbs: [lhs[0], lhs[1], lhs[2], lhs[3], 0, 0],
    }
    .mul_u384_u64(rhs)
}

/// Exact `384`-bit product of a `128`-bit integer and a `64`-bit integer (`w_den^2 < 2^{60}`).
#[inline]
pub(super) fn mul_u128_u64_to_u384(lhs: u128, rhs: u64) -> U384 {
    U384 {
        limbs: [
            u64::try_from(lhs & MASK_LO64).unwrap_or(0),
            u64::try_from(lhs.wrapping_shr(64)).unwrap_or(0),
            0,
            0,
            0,
            0,
        ],
    }
    .mul_u384_u64(rhs)
}

#[inline]
fn mul_limbs_u128(lhs: &[u128], rhs: &[u128], out: &mut [u128]) {
    let mut i: usize = 0;
    while i < lhs.len() {
        let a = lhs[i];
        let mut carry: u128 = 0;
        let mut j: usize = 0;
        while j < rhs.len() {
            let slot = i.wrapping_add(j);
            let acc = out[slot]
                .wrapping_add(a.wrapping_mul(rhs[j]))
                .wrapping_add(carry);
            out[slot] = acc & MASK_LO64;
            carry = acc.wrapping_shr(64);
            j = j.wrapping_add(1);
        }
        out[i.wrapping_add(rhs.len())] = carry;
        i = i.wrapping_add(1);
    }
}

#[inline]
fn extract_q_and_plus_one(p: &[u128], w: usize, bs: u32) -> ([u128; 3], [u128; 3]) {
    let q = if bs == 0 {
        [p[w], p[w.wrapping_add(1)], p[w.wrapping_add(2)]]
    } else {
        let inv = 64_u32.saturating_sub(bs);
        [
            (p[w].wrapping_shr(bs) | p[w.wrapping_add(1)].wrapping_shl(inv)) & MASK_LO64,
            (p[w.wrapping_add(1)].wrapping_shr(bs) | p[w.wrapping_add(2)].wrapping_shl(inv))
                & MASK_LO64,
            (p[w.wrapping_add(2)].wrapping_shr(bs) | p[w.wrapping_add(3)].wrapping_shl(inv))
                & MASK_LO64,
        ]
    };
    let s0 = q[0].wrapping_add(1);
    let s1 = q[1].wrapping_add(s0.wrapping_shr(64));
    let qp = [
        s0 & MASK_LO64,
        s1 & MASK_LO64,
        q[2].wrapping_add(s1.wrapping_shr(64)),
    ];
    (q, qp)
}

#[inline]
fn finalize_delta_q127(q: [u128; 3], qp: [u128; 3], ge_mask: u128) -> RationalDeltaQ127 {
    let qe0 = q[0] ^ ((q[0] ^ qp[0]) & ge_mask);
    let qe1 = q[1] ^ ((q[1] ^ qp[1]) & ge_mask);
    let qe2 = q[2] ^ ((q[2] ^ qp[2]) & ge_mask);
    RationalDeltaQ127 {
        int_part: u64::try_from(qe1.wrapping_shr(63) | qe2.wrapping_shl(1)).unwrap_or(96),
        frac_q127: qe0 | (qe1 & MASK_LO63).wrapping_shl(64),
    }
}

/// Precomputed exact Barrett reciprocal for a public denominator `den ∈ [1, 2^{253})`,
/// evaluating `⌊min(num, 96·den)·2^{127} / den⌋` bit-for-bit identically to `134`-step division in constant time.
#[derive(Clone, Copy, Zeroize)]
pub(super) struct PrecomputedSigmaDenom {
    den: [u128; 4],
    max_num: [u64; 5],
    recip: [u128; 3],
    word_shift: usize,
    bit_shift: u32,
    fits_u128: bool,
    max_num_u128: u128,
}

impl PrecomputedSigmaDenom {
    pub(super) fn from_sigma_denom(w_num: u64, c_den: u64) -> Self {
        let wc = u128::from(w_num).wrapping_mul(u128::from(c_den));
        let wc_sq = mul_u128_u128(wc, wc);
        let den_u384 = mul_u256_u64(&wc_sq, 2);
        Self::from_u384(&den_u384)
    }

    pub(super) fn from_u384(den_u384: &U384) -> Self {
        let dl = den_u384.limbs;
        let den_u64 = [dl[0], dl[1], dl[2], dl[3]];
        let ml = den_u384.mul_u384_u64(96).limbs;
        let max_num = [ml[0], ml[1], ml[2], ml[3], ml[4]];

        let mut bit_len: u32 = 1;
        let mut limb_idx: usize = 4;
        while limb_idx > 0 {
            limb_idx = limb_idx.wrapping_sub(1);
            if den_u64[limb_idx] != 0 {
                let limb_bits = 64_u32.saturating_sub(den_u64[limb_idx].leading_zeros());
                bit_len = u32::try_from(limb_idx)
                    .unwrap_or(0)
                    .wrapping_mul(64)
                    .wrapping_add(limb_bits);
                break;
            }
        }

        // Precompute M = floor(2^{L + 136} / den) in 138 public shift-subtract steps over [u64; 4].
        let mut r = [0_u64; 4];
        let top_pos = bit_len.saturating_sub(1);
        r[usize::try_from(top_pos.wrapping_shr(6)).unwrap_or(0)] = 1_u64.wrapping_shl(top_pos & 63);
        let mut recip = [0_u128; 3];
        let mut step: u32 = 0;
        while step < 138 {
            if step > 0 {
                r = [
                    r[0].wrapping_shl(1),
                    r[1].wrapping_shl(1) | r[0].wrapping_shr(63),
                    r[2].wrapping_shl(1) | r[1].wrapping_shr(63),
                    r[3].wrapping_shl(1) | r[2].wrapping_shr(63),
                ];
            }
            let (diff, borrow) = sub_u256_borrow(&r, &den_u64);
            if !borrow {
                r = diff;
                let q_bit = 137_u32.saturating_sub(step);
                recip[usize::try_from(q_bit.wrapping_shr(6)).unwrap_or(0)] |=
                    1_u128.wrapping_shl(q_bit & 63);
            }
            step = step.wrapping_add(1);
        }

        let shift = bit_len.wrapping_add(9);
        let fits_u128 = den_u64[2] == 0 && den_u64[3] == 0 && den_u64[1] < (1_u64 << 56);
        let max_num_u128 = if fits_u128 {
            u128::from(max_num[0]) | u128::from(max_num[1]).wrapping_shl(64)
        } else {
            0
        };

        Self {
            den: den_u64.map(u128::from),
            max_num,
            recip,
            word_shift: usize::try_from(shift.wrapping_shr(6)).unwrap_or(0),
            bit_shift: shift & 63,
            fits_u128,
            max_num_u128,
        }
    }

    #[inline]
    pub(super) const fn fits_u128(&self) -> bool {
        self.fits_u128
    }

    /// Constant-time exact `RationalDeltaQ127` when public `den < 2^{120}` and `num` fits in `u128`.
    #[inline]
    pub(super) fn delta_q127_from_u128(&self, num: u128) -> RationalDeltaQ127 {
        let max_num = self.max_num_u128;
        let lt_bit =
            ((!num & max_num) | ((!num | max_num) & num.wrapping_sub(max_num))).wrapping_shr(127);
        let rem = max_num ^ ((max_num ^ num) & 0_u128.wrapping_sub(lt_bit));
        let (mut p, mut c) = ([0_u128; 6], [0_u128; 5]);
        mul_limbs_u128(
            &[rem & MASK_LO64, rem.wrapping_shr(64)],
            &self.recip,
            &mut p,
        );
        let (q, qp) = extract_q_and_plus_one(&p, self.word_shift, self.bit_shift);
        mul_limbs_u128(&qp, &self.den[..2], &mut c);
        let (_, b_lo) = rem
            .wrapping_shl(127)
            .overflowing_sub(c[0] | c[1].wrapping_shl(64));
        let (d_hi_a, b_hi_a) = rem
            .wrapping_shr(1)
            .overflowing_sub(c[2] | c[3].wrapping_shl(64));
        let (_, b_hi_b) = d_hi_a.overflowing_sub(u128::from(b_lo));
        finalize_delta_q127(q, qp, u128::from(b_hi_a | b_hi_b).wrapping_sub(1))
    }

    /// Constant-time exact `RationalDeltaQ127` for any `num: &U384` and precomputed public `den < 2^{253}`.
    pub(super) fn delta_q127_from_u384(&self, num: &U384) -> RationalDeltaQ127 {
        if self.fits_u128 {
            let high_or = num.limbs[2] | num.limbs[3] | num.limbs[4] | num.limbs[5];
            let high_nz = (high_or | high_or.wrapping_neg()).wrapping_shr(63);
            let low_u128 = u128::from(num.limbs[0]) | u128::from(num.limbs[1]).wrapping_shl(64);
            let clamped = low_u128
                ^ ((low_u128 ^ self.max_num_u128) & 0_u128.wrapping_sub(u128::from(high_nz)));
            return self.delta_q127_from_u128(clamped);
        }

        let mut borrow: u128 = 0;
        let mut idx: usize = 0;
        while idx < 5 {
            borrow = u128::from(num.limbs[idx])
                .wrapping_sub(u128::from(self.max_num[idx]))
                .wrapping_sub(borrow)
                .wrapping_shr(127);
            idx = idx.wrapping_add(1);
        }
        borrow = u128::from(num.limbs[5])
            .wrapping_sub(borrow)
            .wrapping_shr(127);
        let take_max = borrow.wrapping_sub(1);

        let mut r = [0_u128; 5];
        idx = 0;
        while idx < 5 {
            let (n_i, m_i) = (u128::from(num.limbs[idx]), u128::from(self.max_num[idx]));
            r[idx] = n_i ^ ((n_i ^ m_i) & take_max);
            idx = idx.wrapping_add(1);
        }

        let (mut p, mut c) = ([0_u128; 8], [0_u128; 7]);
        mul_limbs_u128(&r, &self.recip, &mut p);
        let (q, qp) = extract_q_and_plus_one(&p, self.word_shift, self.bit_shift);
        mul_limbs_u128(&qp, &self.den, &mut c);
        let l = [
            0_u128,
            r[0].wrapping_shl(63) & MASK_LO64,
            (r[0].wrapping_shr(1) | r[1].wrapping_shl(63)) & MASK_LO64,
            (r[1].wrapping_shr(1) | r[2].wrapping_shl(63)) & MASK_LO64,
            (r[2].wrapping_shr(1) | r[3].wrapping_shl(63)) & MASK_LO64,
            (r[3].wrapping_shr(1) | r[4].wrapping_shl(63)) & MASK_LO64,
            r[4].wrapping_shr(1),
        ];

        let mut cmp_borrow: u128 = 0;
        idx = 0;
        while idx < 7 {
            cmp_borrow = l[idx]
                .wrapping_sub(c[idx])
                .wrapping_sub(cmp_borrow)
                .wrapping_shr(127);
            idx = idx.wrapping_add(1);
        }
        finalize_delta_q127(q, qp, cmp_borrow.wrapping_sub(1))
    }
}

/// `128`-step constant-time bitwise shift-subtract Euclidean reduction `numerator = floor_center * denominator + frac_num`
/// for `numerator ∈ (-i128::MAX)..=i128::MAX` and `denominator ∈ 1..=MAX_COSET_CENTER_DENOMINATOR`.
pub(super) fn ct_euclidean_div_i128(numerator: i128, denominator: u64) -> CosetDivision {
    let neg_mask = numerator.wrapping_shr(127);
    let is_neg = Choice::from(u8::try_from(neg_mask & 1).unwrap_or(0));
    let abs_i128 = (numerator ^ neg_mask).wrapping_sub(neg_mask);
    let mut abs_num = u128::try_from(abs_i128).unwrap_or(0);

    let den = u128::from(denominator);
    let mut quot: u128 = 0;
    let mut rem: u128 = 0;
    let mut step: u32 = 0;
    while step < 128 {
        let bit = 127_u32.saturating_sub(step);
        rem = rem.wrapping_shl(1) | (abs_num.wrapping_shr(bit) & 1);
        let diff = rem.wrapping_sub(den);
        let ge_mask = diff.wrapping_shr(127).wrapping_sub(1);
        rem ^= (rem ^ diff) & ge_mask;
        quot |= 1_u128.wrapping_shl(bit) & ge_mask;
        step = step.wrapping_add(1);
    }

    let rem_nonzero = !rem.ct_eq(&0_u128);
    let (q_i128, d_minus_rem) = (
        i128::from_le_bytes(quot.to_le_bytes()),
        den.wrapping_sub(rem),
    );
    let neg_q = q_i128.wrapping_neg();
    let neg_floor = i128::conditional_select(&neg_q, &neg_q.wrapping_sub(1), rem_nonzero);
    let floor_center = i128::conditional_select(&q_i128, &neg_floor, is_neg);
    let frac_num = u64::try_from(u128::conditional_select(
        &rem,
        &d_minus_rem,
        is_neg & rem_nonzero,
    ))
    .unwrap_or(0);

    abs_num.zeroize();
    quot.zeroize();
    rem.zeroize();
    CosetDivision {
        floor_center,
        frac_num,
    }
}

/// Exact `round(2^{127} * ln(2))` (`2 * sum_{k=0}^{89} 1 / ((2k + 1) * 3^{2k + 1})` rounded to `Q1.127`).
const LN2_Q127: u128 = 0x58B9_0BFB_E8E7_BCD5_E4F1_D9CC_01F9_7B58_u128;

const fn ln2_shl(b: u32) -> (u128, u64, u32) {
    let hi = if b == 0 {
        0
    } else {
        let s = LN2_Q127
            .wrapping_shr(128_u32.saturating_sub(b))
            .to_le_bytes();
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    };
    (LN2_Q127.wrapping_shl(b), hi, b)
}

const LN2_SHL_REV_LO_HI: [(u128, u64, u32); 8] = [
    ln2_shl(7),
    ln2_shl(6),
    ln2_shl(5),
    ln2_shl(4),
    ln2_shl(3),
    ln2_shl(2),
    ln2_shl(1),
    ln2_shl(0),
];

const fn compute_inv_j_rev_lo_hi() -> [(u128, u128); 36] {
    let mut table = [(0_u128, 0_u128); 36];
    let mut step: usize = 0;
    let mut j: u128 = 36;
    while step < 36 {
        let val = if j == 1 {
            ONE_Q127
        } else {
            match ONE_Q127.wrapping_add(j.wrapping_shr(1)).checked_div(j) {
                Some(v) => v,
                None => 0,
            }
        };
        table[step] = (val & MASK_LO64, val.wrapping_shr(64));
        step = step.wrapping_add(1);
        j = j.wrapping_sub(1);
    }
    table
}

const INV_J_REV_LO_HI: [(u128, u128); 36] = compute_inv_j_rev_lo_hi();

macro_rules! mul_q127_expr {
    ($a:expr, $b_lo:expr, $b_hi:expr) => {{
        let a_val: u128 = $a;
        let a_lo = a_val & MASK_LO64;
        let a_hi = a_val.wrapping_shr(64);
        let p00 = a_lo.wrapping_mul($b_lo);
        let p01 = a_lo.wrapping_mul($b_hi);
        let p10 = a_hi.wrapping_mul($b_lo);
        let p11 = a_hi.wrapping_mul($b_hi);
        let mid = p00
            .wrapping_shr(64)
            .wrapping_add(p01 & MASK_LO64)
            .wrapping_add(p10 & MASK_LO64);
        let hi_part = p11
            .wrapping_add(p01.wrapping_shr(64))
            .wrapping_add(p10.wrapping_shr(64));
        hi_part
            .wrapping_shl(1)
            .wrapping_add(mid.wrapping_add(ROUND_BIT_Q127).wrapping_shr(63))
    }};
}

/// Evaluates `round(2^{127} * exp(-(int_part + frac_q127 * 2^{-127})))` in constant time via base-`2` range reduction,
/// a `36`-degree `u128` Horner polynomial, and constant-time barrel bit shifts (`0 <= int_part <= 96`).
pub(super) fn ct_exp_neg_q127(int_part: u64, frac_q127: u128) -> u128 {
    let mut rem_lo = frac_q127 | u128::from(int_part & 1).wrapping_shl(127);
    let mut rem_hi = int_part.wrapping_shr(1);
    let (mut m, mut step) = (0_u32, 0_usize);
    while step < 8 {
        let (s_lo, s_hi, b) = LN2_SHL_REV_LO_HI[step];
        let (d_lo, b_lo) = rem_lo.overflowing_sub(s_lo);
        let (d_hi_a, b_hi_a) = rem_hi.overflowing_sub(s_hi);
        let (d_hi, b_hi_b) = d_hi_a.overflowing_sub(u64::from(b_lo));
        let borrow = b_hi_a | b_hi_b;
        rem_lo ^= (rem_lo ^ d_lo) & u128::from(borrow).wrapping_sub(1);
        rem_hi ^= (rem_hi ^ d_hi) & u64::from(borrow).wrapping_sub(1);
        m |= 1_u32.wrapping_sub(u32::from(borrow)).wrapping_shl(b);
        step = step.wrapping_add(1);
    }
    let (z_lo, z_hi) = (rem_lo & MASK_LO64, rem_lo.wrapping_shr(64));

    let mut acc = ONE_Q127.wrapping_sub(mul_q127_expr!(
        rem_lo,
        INV_J_REV_LO_HI[0].0,
        INV_J_REV_LO_HI[0].1
    ));

    step = 1;
    while step < 36 {
        let az = mul_q127_expr!(acc, z_lo, z_hi);
        let term = match step {
            // j = 32, 16, 8, 4, 2, 1 have exact power-of-two INV_J_Q127[j] = 2^{127 - k}.
            4 => az.wrapping_add(16).wrapping_shr(5),
            20 => az.wrapping_add(8).wrapping_shr(4),
            28 => az.wrapping_add(4).wrapping_shr(3),
            32 => az.wrapping_add(2).wrapping_shr(2),
            34 => az.wrapping_add(1).wrapping_shr(1),
            35 => az,
            _ => mul_q127_expr!(az, INV_J_REV_LO_HI[step].0, INV_J_REV_LO_HI[step].1),
        };
        acc = ONE_Q127.wrapping_sub(term);
        step = step.wrapping_add(1);
    }

    let mut val = acc;
    let mut bit: u32 = 0;
    while bit < 7 {
        let shift = 1_u32.wrapping_shl(bit);
        let mask = 0_u128.wrapping_sub(u128::from(m.wrapping_shr(bit) & 1));
        val ^= (val ^ val.wrapping_shr(shift)) & mask;
        bit = bit.wrapping_add(1);
    }
    let result = val & u128::from(m.wrapping_shr(7) & 1).wrapping_sub(1);

    rem_lo.zeroize();
    rem_hi.zeroize();
    m.zeroize();
    acc.zeroize();
    val.zeroize();
    result
}

/// Evaluates `round(2^{118} * exp(-Δ))` so up to `322` dynamic CDF weights sum without `u128` overflow.
#[inline]
pub(super) fn ct_exp_neg_q118(int_part: u64, frac_q127: u128) -> u128 {
    let q127 = ct_exp_neg_q127(int_part, frac_q127);
    q127.wrapping_add(256).wrapping_shr(9)
}

/// Constant-time full-range `128`-bit `<` comparison.
#[inline]
pub(super) fn ct_lt_u128(lhs: u128, rhs: u128) -> Choice {
    let lt_bit = ((!lhs & rhs) | ((!lhs | rhs) & lhs.wrapping_sub(rhs))).wrapping_shr(127);
    Choice::from(u8::try_from(lt_bit).unwrap_or(0))
}

#[inline]
fn read_u64_le_at(bytes: &[u8], off: usize) -> u64 {
    let s = &bytes[off..off.wrapping_add(8)];
    u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

#[inline]
pub(super) fn parse_u256_le(bytes: &[u8; 32]) -> [u64; 4] {
    [
        read_u64_le_at(bytes, 0),
        read_u64_le_at(bytes, 8),
        read_u64_le_at(bytes, 16),
        read_u64_le_at(bytes, 24),
    ]
}

/// Computes `⌊(U * total_weight) / 2^{256}⌋ ∈ 0..total_weight` in constant time from `32` XOF bytes.
#[inline]
pub(super) fn ct_lemire_cdf_target_split(bytes: &[u8], tw_lo: u128, tw_hi: u128) -> u128 {
    let u = [0, 8, 16, 24].map(|off| u128::from(read_u64_le_at(bytes, off)));
    let mut carry = u[0].wrapping_mul(tw_lo).wrapping_shr(64);
    let mut i: usize = 0;
    while i < 3 {
        let (p_hi, p_lo) = (
            u[i].wrapping_mul(tw_hi),
            u[i.wrapping_add(1)].wrapping_mul(tw_lo),
        );
        let s = (carry & MASK_LO64)
            .wrapping_add(p_hi & MASK_LO64)
            .wrapping_add(p_lo & MASK_LO64);
        carry = carry
            .wrapping_shr(64)
            .wrapping_add(p_hi.wrapping_shr(64))
            .wrapping_add(p_lo.wrapping_shr(64))
            .wrapping_add(s.wrapping_shr(64));
        i = i.wrapping_add(1);
    }
    u[3].wrapping_mul(tw_hi).wrapping_add(carry)
}

/// Computes `⌊(U * total_weight) / 2^{256}⌋ ∈ 0..total_weight` in constant time from a `32`-byte XOF draw.
#[inline]
pub(super) fn ct_lemire_cdf_target(u256_bytes: &[u8; 32], total_weight: u128) -> u128 {
    ct_lemire_cdf_target_split(
        u256_bytes,
        total_weight & MASK_LO64,
        total_weight.wrapping_shr(64),
    )
}
