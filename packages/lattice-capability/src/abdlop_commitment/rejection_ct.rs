//! Pure-integer constant-time `Q1.127` Horner `exp(-Δ)` and `256`-bit cross-multiplied `Rej1` / `Rej2` / `Rej0`
//! (`cosh`) rejection-sampling threshold evaluation for [`super`].

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use crate::ntt_ring::SignedPolynomial;

use super::big_uint_ct::{high_u64, low_u64, pack_u128, u64_to_u128};
use super::interface::RejectionSamplingMode;

/// Fixed-point representation of `1.0` in `Q1.127` (`2^{127}`).
const ONE_Q127: u128 = 1_u128 << 127;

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

/// Exact `256`-bit little-endian product of two `u128` values.
#[inline]
const fn mul_u128_u128(lhs: u128, rhs: u128) -> [u64; 4] {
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

#[inline]
fn mul_q127(lhs: u128, rhs: u128) -> u128 {
    let p = mul_u128_u128(lhs, rhs);
    let round_bit = p[1].wrapping_shr(62) & 1;
    let shifted = u128::from(p[1].wrapping_shr(63))
        | u128::from(p[2]).wrapping_shl(1)
        | u128::from(p[3]).wrapping_shl(65);
    shifted.wrapping_add(u128::from(round_bit))
}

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

#[inline]
fn ct_lt_u128(lhs: u128, rhs: u128) -> Choice {
    let diff_lo = u128::from(low_u64(lhs)).wrapping_sub(u128::from(low_u64(rhs)));
    let borrow_lo = diff_lo.wrapping_shr(127) & 1;
    let diff_hi = u128::from(high_u64(lhs))
        .wrapping_sub(u128::from(high_u64(rhs)))
        .wrapping_sub(borrow_lo);
    let borrow_hi = diff_hi.wrapping_shr(127) & 1;
    Choice::from(u8::try_from(borrow_hi).unwrap_or(0))
}

#[inline]
fn ct_lt_u256(lhs: &[u64; 4], rhs: &[u64; 4]) -> Choice {
    let mut borrow: u128 = 0;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        let diff = u128::from(a)
            .wrapping_sub(u128::from(b))
            .wrapping_sub(borrow);
        borrow = diff.wrapping_shr(127) & 1;
    }
    Choice::from(u8::try_from(borrow).unwrap_or(0))
}

#[inline]
fn add_u256_wrapping(lhs: &[u64; 4], rhs: &[u64; 4]) -> [u64; 4] {
    let mut out = [0_u64; 4];
    let mut carry: u128 = 0;
    for ((slot, &a), &b) in out.iter_mut().zip(lhs.iter()).zip(rhs.iter()) {
        let sum = u128::from(a)
            .wrapping_add(u128::from(b))
            .wrapping_add(carry);
        *slot = low_u64(sum);
        carry = sum.wrapping_shr(64);
    }
    out
}

/// Constant-time `134`-step shift-subtract evaluation of `round(2^{127} * exp(-min(num / den, 96)))` for `den > 0`.
fn ct_exp_neg_ratio_q127(num: u128, den: u128) -> u128 {
    let max_num = den.saturating_mul(96);
    let over_max = ct_lt_u128(max_num, num);
    let mut rem = u128::conditional_select(&num, &max_num, over_max);

    let mut int_part: u64 = 0;
    for step in 0..7_u32 {
        let k = 6_u32.saturating_sub(step);
        let shifted_den = den.checked_shl(k).unwrap_or(u128::MAX);
        let is_lt = ct_lt_u128(rem, shifted_den);
        let is_ge = !is_lt;
        let diff = rem.wrapping_sub(shifted_den);
        rem = u128::conditional_select(&rem, &diff, is_ge);
        let with_bit = int_part | 1_u64.wrapping_shl(k);
        int_part = u64::conditional_select(&int_part, &with_bit, is_ge);
    }

    let mut frac_q127: u128 = 0;
    let mut rem_256 = [low_u64(rem), high_u64(rem), 0_u64, 0_u64];
    let den_256 = [low_u64(den), high_u64(den), 0_u64, 0_u64];
    for step in 0..127_u32 {
        let bit = 126_u32.saturating_sub(step);
        rem_256 = [
            rem_256[0].wrapping_shl(1),
            rem_256[1].wrapping_shl(1) | rem_256[0].wrapping_shr(63),
            rem_256[2].wrapping_shl(1) | rem_256[1].wrapping_shr(63),
            rem_256[3].wrapping_shl(1) | rem_256[2].wrapping_shr(63),
        ];
        let is_ge = !ct_lt_u256(&rem_256, &den_256);
        let mut diff = [0_u64; 4];
        let mut borrow: u128 = 0;
        for ((slot, &a), &b) in diff.iter_mut().zip(rem_256.iter()).zip(den_256.iter()) {
            let d = u128::from(a)
                .wrapping_sub(u128::from(b))
                .wrapping_sub(borrow);
            *slot = low_u64(d);
            borrow = d.wrapping_shr(127) & 1;
        }
        for (slot, &d_limb) in rem_256.iter_mut().zip(diff.iter()) {
            *slot = u64::conditional_select(slot, &d_limb, is_ge);
        }
        let with_bit = frac_q127 | 1_u128.wrapping_shl(bit);
        frac_q127 = u128::conditional_select(&frac_q127, &with_bit, is_ge);
    }

    let int_u192 = [
        0_u64,
        (int_part & 1).wrapping_shl(63),
        int_part.wrapping_shr(1),
    ];
    let frac_u192 = [low_u64(frac_q127), high_u64(frac_q127), 0_u64];
    let mut r192 = add_u192(int_u192, frac_u192);
    let ln2_u192 = [low_u64(LN2_Q127), high_u64(LN2_Q127), 0_u64];

    let mut m: u32 = 0;
    for step in 0..8_u32 {
        let b = 7_u32.saturating_sub(step);
        let inv = 64_u32.saturating_sub(b);
        let scaled = if b == 0 {
            ln2_u192
        } else {
            [
                ln2_u192[0].wrapping_shl(b),
                ln2_u192[1].wrapping_shl(b) | ln2_u192[0].wrapping_shr(inv),
                ln2_u192[2].wrapping_shl(b) | ln2_u192[1].wrapping_shr(inv),
            ]
        };
        let mut diff = [0_u64; 3];
        let mut borrow: u128 = 0;
        for ((slot, &a), &s) in diff.iter_mut().zip(r192.iter()).zip(scaled.iter()) {
            let d = u128::from(a)
                .wrapping_sub(u128::from(s))
                .wrapping_sub(borrow);
            *slot = low_u64(d);
            borrow = d.wrapping_shr(127) & 1;
        }
        let ge = Choice::from(1_u8.wrapping_sub(u8::try_from(borrow).unwrap_or(1)));
        r192 = [
            u64::conditional_select(&r192[0], &diff[0], ge),
            u64::conditional_select(&r192[1], &diff[1], ge),
            u64::conditional_select(&r192[2], &diff[2], ge),
        ];
        let m_set = m | 1_u32.wrapping_shl(b);
        m = u32::conditional_select(&m, &m_set, ge);
    }

    let mut z_q127 = pack_u128(r192[0], r192[1]);
    let mut acc = ONE_Q127;
    for step in 0..36_usize {
        let j = 36_usize.saturating_sub(step);
        let az = mul_q127(acc, z_q127);
        let inv_j = INV_J_Q127.get(j).copied().unwrap_or(0);
        let term = mul_q127(az, inv_j);
        acc = ONE_Q127.wrapping_sub(term);
    }

    let out = ct_shr_u128(acc, m);
    rem.zeroize();
    rem_256.zeroize();
    int_part.zeroize();
    frac_q127.zeroize();
    r192.zeroize();
    z_q127.zeroize();
    m.zeroize();
    acc.zeroize();
    out
}

/// Evaluates pure-integer constant-time rejection sampling (`StandardRej1`, `OneTimeSignRej2`, or `BimodalRej0`)
/// over `(response_z, shifted_secret_v)` against a `128`-bit `SHAKE256` draw `u_draw`.
pub(super) fn ct_evaluate_rejection_decision(
    mode: RejectionSamplingMode,
    width_num: u64,
    width_den: u64,
    response_z: &[SignedPolynomial],
    shifted_secret_v: &[SignedPolynomial],
    mut u_draw: u128,
) -> bool {
    let mut inner_zv: i128 = 0;
    let mut norm_v_sq: u128 = 0;
    for (z_poly, v_poly) in response_z.iter().zip(shifted_secret_v.iter()) {
        for (&zc, &vc) in z_poly
            .coefficients()
            .iter()
            .zip(v_poly.coefficients().iter())
        {
            let prod = i128::from(zc).wrapping_mul(i128::from(vc));
            inner_zv = inner_zv.saturating_add(prod);
            let v_abs = u128::from(vc.unsigned_abs());
            norm_v_sq = norm_v_sq.saturating_add(v_abs.saturating_mul(v_abs));
        }
    }

    let zv_bytes = inner_zv.to_le_bytes();
    let zv_is_neg = Choice::from(zv_bytes[15].wrapping_shr(7) & 1);
    let neg_inner_zv = inner_zv.wrapping_neg();
    let abs_zv_i128 = i128::conditional_select(&inner_zv, &neg_inner_zv, zv_is_neg);
    let mut abs_zv = u128::from_le_bytes(abs_zv_i128.to_le_bytes());

    let w_num_sq = u128::from(width_num).saturating_mul(u128::from(width_num));
    let w_den_sq = u128::from(width_den).saturating_mul(u128::from(width_den));
    let two_sigma_num = w_num_sq.saturating_mul(2).max(1);

    let mut scaled_two_abs_zv = abs_zv.saturating_mul(2).saturating_mul(w_den_sq);
    let mut scaled_v_sq = norm_v_sq.saturating_mul(w_den_sq);

    let accepted = match mode {
        RejectionSamplingMode::StandardRej1 => {
            let pos_base = two_sigma_num.saturating_add(scaled_two_abs_zv);
            let neg_base = two_sigma_num.saturating_sub(scaled_two_abs_zv);
            let base = u128::conditional_select(&pos_base, &neg_base, zv_is_neg);
            let mut delta_num = base.saturating_sub(scaled_v_sq);
            let mut thresh_q127 = ct_exp_neg_ratio_q127(delta_num, two_sigma_num);
            let is_one = thresh_q127.ct_eq(&ONE_Q127);
            let lt = ct_lt_u128(u_draw, thresh_q127.wrapping_shl(1));
            delta_num.zeroize();
            thresh_q127.zeroize();
            is_one | lt
        }
        RejectionSamplingMode::OneTimeSignRej2 => {
            let base = w_num_sq.saturating_add(scaled_two_abs_zv);
            let mut delta_num = base.saturating_sub(scaled_v_sq);
            let mut thresh_q127 = ct_exp_neg_ratio_q127(delta_num, two_sigma_num);
            let is_one = thresh_q127.ct_eq(&ONE_Q127);
            let lt = ct_lt_u128(u_draw, thresh_q127.wrapping_shl(1));
            delta_num.zeroize();
            thresh_q127.zeroize();
            (!zv_is_neg) & (is_one | lt)
        }
        RejectionSamplingMode::BimodalRej0 => {
            let mut delta_a_num = w_num_sq.saturating_sub(scaled_v_sq);
            let mut f_a = ct_exp_neg_ratio_q127(delta_a_num, two_sigma_num);
            let mut e1 = ct_exp_neg_ratio_q127(scaled_two_abs_zv, two_sigma_num);
            let mut e2 = ct_exp_neg_ratio_q127(scaled_two_abs_zv.saturating_mul(2), two_sigma_num);

            let u_times_one = mul_u128_u128(u_draw, ONE_Q127);
            let u_times_e2 = mul_u128_u128(u_draw, e2);
            let mut lhs_256 = add_u256_wrapping(&u_times_one, &u_times_e2);

            let fa_e1 = mul_u128_u128(f_a, e1);
            let top_zero = u8::try_from(fa_e1[3].wrapping_shr(62) & 3)
                .unwrap_or(0)
                .ct_eq(&0_u8);
            let is_full_prob = !top_zero;
            let mut rhs_256 = [
                fa_e1[0].wrapping_shl(2),
                fa_e1[1].wrapping_shl(2) | fa_e1[0].wrapping_shr(62),
                fa_e1[2].wrapping_shl(2) | fa_e1[1].wrapping_shr(62),
                fa_e1[3].wrapping_shl(2) | fa_e1[2].wrapping_shr(62),
            ];
            let lt = ct_lt_u256(&lhs_256, &rhs_256);

            delta_a_num.zeroize();
            f_a.zeroize();
            e1.zeroize();
            e2.zeroize();
            lhs_256.zeroize();
            rhs_256.zeroize();
            is_full_prob | lt
        }
    };

    inner_zv.zeroize();
    norm_v_sq.zeroize();
    abs_zv.zeroize();
    scaled_two_abs_zv.zeroize();
    scaled_v_sq.zeroize();
    u_draw.zeroize();
    bool::from(accepted)
}
