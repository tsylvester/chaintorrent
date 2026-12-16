//! Pure-integer constant-time multi-limb `U384` arithmetic, `128`-step bitwise Euclidean coset reduction,
//! `128`-bit fixed-point Horner `exp(-Δ)` evaluation, and `256`-bit Lemire CDF target multiplication.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use super::interface::{CosetDivision, RationalDeltaQ127, U192SubBorrow, U384SubBorrow};

/// Fixed-point representation of `1.0` in `Q1.127` (`2^{127}`).
pub(super) const ONE_Q127: u128 = 1_u128 << 127;

#[inline]
pub(super) const fn low_u64(val: u128) -> u64 {
    let b = val.to_le_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
pub(super) const fn high_u64(val: u128) -> u64 {
    let b = val.to_le_bytes();
    u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]])
}

#[inline]
pub(super) const fn pack_u128(lo: u64, hi: u64) -> u128 {
    let a = lo.to_le_bytes();
    let b = hi.to_le_bytes();
    u128::from_le_bytes([
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6],
        b[7],
    ])
}

#[inline]
pub(super) const fn u64_to_u128(val: u64) -> u128 {
    pack_u128(val, 0)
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
            out[i] = low_u64(prod);
            carry = prod.wrapping_shr(64);
            i = i.wrapping_add(1);
        }
        Self { limbs: out }
    }

    #[inline]
    pub(super) fn shl_small(&self, shift: u32) -> Self {
        if shift == 0 {
            return *self;
        }
        let inv_shift = 64_u32.saturating_sub(shift);
        Self {
            limbs: [
                self.limbs[0].wrapping_shl(shift),
                self.limbs[1].wrapping_shl(shift) | self.limbs[0].wrapping_shr(inv_shift),
                self.limbs[2].wrapping_shl(shift) | self.limbs[1].wrapping_shr(inv_shift),
                self.limbs[3].wrapping_shl(shift) | self.limbs[2].wrapping_shr(inv_shift),
                self.limbs[4].wrapping_shl(shift) | self.limbs[3].wrapping_shr(inv_shift),
                self.limbs[5].wrapping_shl(shift) | self.limbs[4].wrapping_shr(inv_shift),
            ],
        }
    }

    #[inline]
    pub(super) fn shl_1(&self) -> Self {
        Self {
            limbs: [
                self.limbs[0].wrapping_shl(1),
                self.limbs[1].wrapping_shl(1) | self.limbs[0].wrapping_shr(63),
                self.limbs[2].wrapping_shl(1) | self.limbs[1].wrapping_shr(63),
                self.limbs[3].wrapping_shl(1) | self.limbs[2].wrapping_shr(63),
                self.limbs[4].wrapping_shl(1) | self.limbs[3].wrapping_shr(63),
                self.limbs[5].wrapping_shl(1) | self.limbs[4].wrapping_shr(63),
            ],
        }
    }

    #[inline]
    pub(super) fn wrapping_sub_with_borrow(&self, rhs: &Self) -> U384SubBorrow {
        let a = &self.limbs;
        let b = &rhs.limbs;

        let d0 = u128::from(a[0]).wrapping_sub(u128::from(b[0]));
        let b0 = d0.wrapping_shr(127) & 1;
        let d1 = u128::from(a[1])
            .wrapping_sub(u128::from(b[1]))
            .wrapping_sub(b0);
        let b1 = d1.wrapping_shr(127) & 1;
        let d2 = u128::from(a[2])
            .wrapping_sub(u128::from(b[2]))
            .wrapping_sub(b1);
        let b2 = d2.wrapping_shr(127) & 1;
        let d3 = u128::from(a[3])
            .wrapping_sub(u128::from(b[3]))
            .wrapping_sub(b2);
        let b3 = d3.wrapping_shr(127) & 1;
        let d4 = u128::from(a[4])
            .wrapping_sub(u128::from(b[4]))
            .wrapping_sub(b3);
        let b4 = d4.wrapping_shr(127) & 1;
        let d5 = u128::from(a[5])
            .wrapping_sub(u128::from(b[5]))
            .wrapping_sub(b4);
        let b5 = d5.wrapping_shr(127) & 1;

        let out = [
            low_u64(d0),
            low_u64(d1),
            low_u64(d2),
            low_u64(d3),
            low_u64(d4),
            low_u64(d5),
        ];
        let ge_bit = 1_u8.wrapping_sub(u8::try_from(b5).unwrap_or(1));
        U384SubBorrow {
            difference: Self { limbs: out },
            is_ge: Choice::from(ge_bit),
        }
    }

    #[inline]
    pub(super) fn ct_select(lhs: &Self, rhs: &Self, choice: Choice) -> Self {
        let mask = 0_u64.wrapping_sub(u64::from(choice.unwrap_u8()));
        let a = &lhs.limbs;
        let b = &rhs.limbs;
        Self {
            limbs: [
                a[0] ^ ((a[0] ^ b[0]) & mask),
                a[1] ^ ((a[1] ^ b[1]) & mask),
                a[2] ^ ((a[2] ^ b[2]) & mask),
                a[3] ^ ((a[3] ^ b[3]) & mask),
                a[4] ^ ((a[4] ^ b[4]) & mask),
                a[5] ^ ((a[5] ^ b[5]) & mask),
            ],
        }
    }
}

/// Exact `256`-bit little-endian product of two `u128` values.
#[inline]
pub(super) const fn mul_u128_u128(lhs: u128, rhs: u128) -> [u64; 4] {
    let a = [low_u64(lhs), high_u64(lhs)];
    let b = [low_u64(rhs), high_u64(rhs)];
    let mut out = [0_u64; 4];

    let mut i: usize = 0;
    while i < 2 {
        let mut carry: u128 = 0;
        let mut j: usize = 0;
        while j < 2 {
            let idx = i.wrapping_add(j);
            let acc = u64_to_u128(out[idx])
                .wrapping_add(u64_to_u128(a[i]).wrapping_mul(u64_to_u128(b[j])))
                .wrapping_add(carry);
            out[idx] = low_u64(acc);
            carry = acc.wrapping_shr(64);
            j = j.wrapping_add(1);
        }
        out[i.wrapping_add(2)] = low_u64(carry);
        i = i.wrapping_add(1);
    }
    out
}

/// Exact `256`-bit subtraction `lhs - rhs` assuming `lhs >= rhs`.
#[inline]
pub(super) fn sub_u256(lhs: &[u64; 4], rhs: &[u64; 4]) -> [u64; 4] {
    let mut out = [0_u64; 4];
    let mut borrow: u128 = 0;
    for ((slot, &a), &b) in out.iter_mut().zip(lhs.iter()).zip(rhs.iter()) {
        let diff = u128::from(a)
            .wrapping_sub(u128::from(b))
            .wrapping_sub(borrow);
        *slot = low_u64(diff);
        borrow = diff.wrapping_shr(127) & 1;
    }
    out
}

/// Exact `384`-bit product of a `256`-bit integer and a `128`-bit integer.
#[inline]
pub(super) fn mul_u256_u128(lhs: &[u64; 4], rhs: u128) -> U384 {
    let b = [low_u64(rhs), high_u64(rhs)];
    let mut out = [0_u64; 6];
    for (i, &a_limb) in lhs.iter().enumerate() {
        let mut carry: u128 = 0;
        for (j, &b_limb) in b.iter().enumerate() {
            let idx = i.wrapping_add(j);
            let acc = u128::from(out[idx])
                .wrapping_add(u128::from(a_limb).wrapping_mul(u128::from(b_limb)))
                .wrapping_add(carry);
            out[idx] = low_u64(acc);
            carry = acc.wrapping_shr(64);
        }
        let top_idx = i.wrapping_add(2);
        let top_acc = u128::from(out[top_idx]).wrapping_add(carry);
        out[top_idx] = low_u64(top_acc);
    }
    U384 { limbs: out }
}

/// `128`-step constant-time bitwise shift-subtract Euclidean reduction `numerator = floor_center * denominator + frac_num`
/// for `numerator ∈ (-i128::MAX)..=i128::MAX` and `denominator ∈ 1..=MAX_COSET_CENTER_DENOMINATOR`.
pub(super) fn ct_euclidean_div_i128(numerator: i128, denominator: u64) -> CosetDivision {
    let num_bytes = numerator.to_le_bytes();
    let is_neg = Choice::from(num_bytes[15].wrapping_shr(7) & 1);
    let neg_num = numerator.wrapping_neg();
    let abs_i128 = i128::conditional_select(&numerator, &neg_num, is_neg);
    let mut abs_num = u128::from_le_bytes(abs_i128.to_le_bytes());

    let den = u128::from(denominator);
    let mut quot: u128 = 0;
    let mut rem: u128 = 0;
    for step in 0..128_u32 {
        let bit = 127_u32.saturating_sub(step);
        rem = rem.wrapping_shl(1) | (abs_num.wrapping_shr(bit) & 1);
        let diff = rem.wrapping_sub(den);
        let borrow_bit = u8::try_from(diff.wrapping_shr(127) & 1).unwrap_or(1);
        let ge = Choice::from(1_u8.wrapping_sub(borrow_bit));
        rem = u128::conditional_select(&rem, &diff, ge);
        let q_set = quot | 1_u128.wrapping_shl(bit);
        quot = u128::conditional_select(&quot, &q_set, ge);
    }

    let rem_nonzero = !rem.ct_eq(&0_u128);
    let neg_and_rem = is_neg & rem_nonzero;
    let q_i128 = i128::from_le_bytes(quot.to_le_bytes());
    let neg_q = q_i128.wrapping_neg();
    let neg_q_minus_one = neg_q.wrapping_sub(1);
    let neg_floor = i128::conditional_select(&neg_q, &neg_q_minus_one, rem_nonzero);
    let floor_center = i128::conditional_select(&q_i128, &neg_floor, is_neg);

    let d_minus_rem = den.wrapping_sub(rem);
    let frac_u128 = u128::conditional_select(&rem, &d_minus_rem, neg_and_rem);
    let frac_num = u64::try_from(frac_u128).unwrap_or(0);

    abs_num.zeroize();
    quot.zeroize();
    rem.zeroize();
    CosetDivision {
        floor_center,
        frac_num,
    }
}

/// Constant-time `134`-step shift-subtract division computing `(int_part, frac_q127)` of `min(num / den, 96)`.
pub(super) fn ct_rational_delta_q127(num: &U384, den: &U384) -> RationalDeltaQ127 {
    let max_num = den.mul_u384_u64(96);
    let max_sub = num.wrapping_sub_with_borrow(&max_num);
    let mut rem = U384::ct_select(num, &max_num, max_sub.is_ge);

    let mut int_part: u64 = 0;
    for step in 0..7_u32 {
        let k = 6_u32.saturating_sub(step);
        let shifted_den = den.shl_small(k);
        let sub = rem.wrapping_sub_with_borrow(&shifted_den);
        rem = U384::ct_select(&rem, &sub.difference, sub.is_ge);
        let with_bit = int_part | 1_u64.wrapping_shl(k);
        int_part = u64::conditional_select(&int_part, &with_bit, sub.is_ge);
    }

    let mut frac_q127: u128 = 0;
    for step in 0..127_u32 {
        let bit = 126_u32.saturating_sub(step);
        rem = rem.shl_1();
        let sub = rem.wrapping_sub_with_borrow(den);
        rem = U384::ct_select(&rem, &sub.difference, sub.is_ge);
        let with_bit = frac_q127 | 1_u128.wrapping_shl(bit);
        frac_q127 = u128::conditional_select(&frac_q127, &with_bit, sub.is_ge);
    }

    rem.zeroize();
    RationalDeltaQ127 {
        int_part,
        frac_q127,
    }
}

const fn add_u192(lhs: [u64; 3], rhs: [u64; 3]) -> [u64; 3] {
    let mut out = [0_u64; 3];
    let mut carry: u128 = 0;
    let mut i: usize = 0;
    while i < 3 {
        let sum = u64_to_u128(lhs[i])
            .wrapping_add(u64_to_u128(rhs[i]))
            .wrapping_add(carry);
        out[i] = low_u64(sum);
        carry = sum.wrapping_shr(64);
        i = i.wrapping_add(1);
    }
    out
}

const fn div_u192_by_u64(num: [u64; 3], den: u64) -> [u64; 3] {
    let d = u64_to_u128(den);
    let mut out = [0_u64; 3];
    let mut rem: u128 = 0;
    let mut step: usize = 0;
    while step < 3 {
        let idx = 2_usize.saturating_sub(step);
        let cur = rem.wrapping_shl(64) | u64_to_u128(num[idx]);
        let q = match cur.checked_div(d) {
            Some(v) => v,
            None => 0,
        };
        rem = match cur.checked_rem(d) {
            Some(v) => v,
            None => 0,
        };
        out[idx] = low_u64(q);
        step = step.wrapping_add(1);
    }
    out
}

const fn compute_ln2_q127() -> u128 {
    // ln(2) = 2 * sum_{k=0}^{89} 1 / ((2k + 1) * 3^{2k + 1}), accumulated at 2^{135} (8 guard bits).
    let two_pow_136: [u64; 3] = [0, 0, 1_u64 << 8];
    let mut pow_term = div_u192_by_u64(two_pow_136, 3);
    let mut sum = [0_u64; 3];
    let mut k: u64 = 0;
    while k < 90 {
        let odd_denom = k.wrapping_mul(2).wrapping_add(1);
        let term = div_u192_by_u64(pow_term, odd_denom);
        sum = add_u192(sum, term);
        pow_term = div_u192_by_u64(pow_term, 9);
        k = k.wrapping_add(1);
    }
    let rounded = add_u192(sum, [128, 0, 0]);
    let lo = rounded[0].wrapping_shr(8) | rounded[1].wrapping_shl(56);
    let hi = rounded[1].wrapping_shr(8) | rounded[2].wrapping_shl(56);
    pack_u128(lo, hi)
}

const fn compute_inv_j_q127() -> [u128; 37] {
    let mut table = [0_u128; 37];
    table[1] = ONE_Q127;
    let mut j: usize = 2;
    let mut j_u128: u128 = 2;
    while j <= 36 {
        let half = match j_u128.checked_div(2) {
            Some(h) => h,
            None => 0,
        };
        table[j] = match ONE_Q127.wrapping_add(half).checked_div(j_u128) {
            Some(v) => v,
            None => 0,
        };
        j = j.wrapping_add(1);
        j_u128 = j_u128.wrapping_add(1);
    }
    table
}

const LN2_Q127: u128 = compute_ln2_q127();
const INV_J_Q127: [u128; 37] = compute_inv_j_q127();

fn shl_u192(val: [u64; 3], shift: u32) -> [u64; 3] {
    if shift == 0 {
        return val;
    }
    let inv = 64_u32.saturating_sub(shift);
    [
        val[0].wrapping_shl(shift),
        val[1].wrapping_shl(shift) | val[0].wrapping_shr(inv),
        val[2].wrapping_shl(shift) | val[1].wrapping_shr(inv),
    ]
}

fn sub_u192_with_borrow(lhs: [u64; 3], rhs: [u64; 3]) -> U192SubBorrow {
    let mut out = [0_u64; 3];
    let mut borrow: u128 = 0;
    for ((slot, &a), &b) in out.iter_mut().zip(lhs.iter()).zip(rhs.iter()) {
        let diff = u128::from(a)
            .wrapping_sub(u128::from(b))
            .wrapping_sub(borrow);
        *slot = low_u64(diff);
        borrow = diff.wrapping_shr(127) & 1;
    }
    let ge_bit = 1_u8.wrapping_sub(u8::try_from(borrow).unwrap_or(1));
    U192SubBorrow {
        difference: out,
        is_ge: Choice::from(ge_bit),
    }
}

fn select_u192(lhs: [u64; 3], rhs: [u64; 3], choice: Choice) -> [u64; 3] {
    [
        u64::conditional_select(&lhs[0], &rhs[0], choice),
        u64::conditional_select(&lhs[1], &rhs[1], choice),
        u64::conditional_select(&lhs[2], &rhs[2], choice),
    ]
}

/// Constant-time `Q1.127` fixed-point rounded product `round((lhs * rhs) / 2^{127})` for `lhs, rhs ∈ [0, 2^{127}]`.
#[inline]
pub(super) fn mul_q127(lhs: u128, rhs: u128) -> u128 {
    let p = mul_u128_u128(lhs, rhs);
    let round_bit = (p[1].wrapping_shr(62)) & 1;
    let shifted = u128::from(p[1].wrapping_shr(63))
        | u128::from(p[2]).wrapping_shl(1)
        | u128::from(p[3]).wrapping_shl(65);
    shifted.wrapping_add(u128::from(round_bit))
}

/// Constant-time barrel right shift `val >> shift` for `shift ∈ 0..=255`.
#[inline]
fn ct_shr_u128(mut val: u128, shift: u32) -> u128 {
    let ge_128 = Choice::from(u8::try_from(shift.wrapping_shr(7) & 1).unwrap_or(0));
    for bit in 0..7_u32 {
        let step_shift = 1_u32.wrapping_shl(bit);
        let do_shift = Choice::from(u8::try_from(shift.wrapping_shr(bit) & 1).unwrap_or(0));
        let next_val = val.wrapping_shr(step_shift);
        val = u128::conditional_select(&val, &next_val, do_shift);
    }
    u128::conditional_select(&val, &0_u128, ge_128)
}

/// Evaluates `round(2^{127} * exp(-(int_part + frac_q127 * 2^{-127})))` in constant time via base-`2` range reduction,
/// a `36`-degree `u128` Horner polynomial, and constant-time barrel bit shifts (`0 <= int_part <= 96`).
pub(super) fn ct_exp_neg_q127(int_part: u64, frac_q127: u128) -> u128 {
    let int_u192 = [
        0_u64,
        (int_part & 1).wrapping_shl(63),
        int_part.wrapping_shr(1),
    ];
    let frac_u192 = [low_u64(frac_q127), high_u64(frac_q127), 0_u64];
    let mut rem = add_u192(int_u192, frac_u192);
    let ln2_u192 = [low_u64(LN2_Q127), high_u64(LN2_Q127), 0_u64];

    let mut m: u32 = 0;
    for step in 0..8_u32 {
        let b = 7_u32.saturating_sub(step);
        let scaled = shl_u192(ln2_u192, b);
        let sub = sub_u192_with_borrow(rem, scaled);
        rem = select_u192(rem, sub.difference, sub.is_ge);
        let m_set = m | 1_u32.wrapping_shl(b);
        m = u32::conditional_select(&m, &m_set, sub.is_ge);
    }

    let mut z_q127 = pack_u128(rem[0], rem[1]);
    let mut acc = ONE_Q127;
    for step in 0..36_usize {
        let j = 36_usize.saturating_sub(step);
        let az = mul_q127(acc, z_q127);
        let inv_j = INV_J_Q127.get(j).copied().unwrap_or(0);
        let term = mul_q127(az, inv_j);
        acc = ONE_Q127.wrapping_sub(term);
    }

    let result = ct_shr_u128(acc, m);
    rem.zeroize();
    z_q127.zeroize();
    m.zeroize();
    acc.zeroize();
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
    let diff_lo = u128::from(low_u64(lhs)).wrapping_sub(u128::from(low_u64(rhs)));
    let borrow_lo = diff_lo.wrapping_shr(127) & 1;
    let diff_hi = u128::from(high_u64(lhs))
        .wrapping_sub(u128::from(high_u64(rhs)))
        .wrapping_sub(borrow_lo);
    let borrow_hi = diff_hi.wrapping_shr(127) & 1;
    Choice::from(u8::try_from(borrow_hi).unwrap_or(0))
}

/// Constant-time full-range `128`-bit `>=` comparison.
#[inline]
pub(super) fn ct_ge_u128(lhs: u128, rhs: u128) -> Choice {
    !ct_lt_u128(lhs, rhs)
}

/// Parses `32` little-endian bytes into `4` `u64` limbs.
#[inline]
pub(super) fn parse_u256_le(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0_u64; 4];
    for (idx, slot) in limbs.iter_mut().enumerate() {
        let base = idx.wrapping_mul(8);
        let word = [
            bytes[base],
            bytes[base.wrapping_add(1)],
            bytes[base.wrapping_add(2)],
            bytes[base.wrapping_add(3)],
            bytes[base.wrapping_add(4)],
            bytes[base.wrapping_add(5)],
            bytes[base.wrapping_add(6)],
            bytes[base.wrapping_add(7)],
        ];
        *slot = u64::from_le_bytes(word);
    }
    limbs
}

/// Computes `⌊(U * total_weight) / 2^{256}⌋ ∈ 0..total_weight` in constant time from a `32`-byte XOF draw.
#[inline]
pub(super) fn ct_lemire_cdf_target(u256_bytes: &[u8; 32], total_weight: u128) -> u128 {
    let mut u_limbs = parse_u256_le(u256_bytes);
    let mut prod = mul_u256_u128(&u_limbs, total_weight);
    let target = pack_u128(prod.limbs[4], prod.limbs[5]);
    u_limbs.zeroize();
    prod.zeroize();
    target
}
