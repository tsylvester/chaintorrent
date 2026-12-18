//! Compile-time `Q30` integer cosine table and radix-`2` negacyclic `Q30` cyclotomic slot projection
//! `-⟨d_pub, e⟩_R(ζ_k) / g_d(ζ_k)` into `256` [`crate::discrete_gaussian::RationalCosetCenter`]s for `E94`
//! Planted-Bézout 1D-module coset `reissue`.

use zeroize::Zeroize;

use crate::discrete_gaussian::{RationalCosetCenter, RationalCosetCenterConstructorParams};
use crate::ntt_ring::{RING_DEGREE_PRIMARY, SignedPolynomial};

use super::interface::{
    BEZOUT_REISSUE_Q30_SHIFT, C12MpKemError, ComplexQ30, InternalCosetCentersReturn,
};

const Q30_ONE: i128 = 1_i128.wrapping_shl(BEZOUT_REISSUE_Q30_SHIFT);
const Q30_HALF: i128 = 1_i128.wrapping_shl(29);
const Q60_ONE: i128 = 1_i128.wrapping_shl(60);
const Q60_HALF: i128 = 1_i128.wrapping_shl(59);
const PI_Q64: i128 = 0x3_243F_6A88_85A3_08D3_i128;

const fn build_cos_pi_over_256_q30_table() -> [i64; 129] {
    let mut table = [0_i64; 129];
    table[0] = 1_073_741_824_i64;
    table[128] = 0_i64;
    let mut m: usize = 1;
    let mut m_i128: i128 = 1;
    while m < 128 {
        let prod = match PI_Q64.checked_mul(m_i128) {
            Some(v) => v,
            None => 0,
        };
        let x_q60 = match prod.checked_add(1_i128.wrapping_shl(11)) {
            Some(v) => v.wrapping_shr(12),
            None => 0,
        };
        let x_sq_full = match x_q60.checked_mul(x_q60) {
            Some(v) => v,
            None => 0,
        };
        let x_sq_q60 = match x_sq_full.checked_add(Q60_HALF) {
            Some(v) => v.wrapping_shr(60),
            None => 0,
        };

        let mut acc_q60: i128 = Q60_ONE;
        let mut term_q60: i128 = Q60_ONE;
        let mut k: i128 = 1;
        while k <= 10 {
            let two_k = match k.checked_mul(2) {
                Some(v) => v,
                None => 2,
            };
            let two_k_minus_one = match two_k.checked_sub(1) {
                Some(v) => v,
                None => 1,
            };
            let denom = match two_k_minus_one.checked_mul(two_k) {
                Some(v) => v,
                None => 1,
            };
            let next_mag = match term_q60.checked_mul(x_sq_q60) {
                Some(v) => match v.checked_div(denom) {
                    Some(q) => q.wrapping_shr(60),
                    None => 0,
                },
                None => 0,
            };
            term_q60 = match next_mag.checked_neg() {
                Some(v) => v,
                None => 0,
            };
            acc_q60 = match acc_q60.checked_add(term_q60) {
                Some(v) => v,
                None => acc_q60,
            };
            k = match k.checked_add(1) {
                Some(v) => v,
                None => 11,
            };
        }

        let rounded_q30 = match acc_q60.checked_add(Q30_HALF) {
            Some(v) => v.wrapping_shr(30),
            None => 0,
        };
        let low_bytes = rounded_q30.to_le_bytes();
        table[m] = i64::from_le_bytes([
            low_bytes[0],
            low_bytes[1],
            low_bytes[2],
            low_bytes[3],
            low_bytes[4],
            low_bytes[5],
            low_bytes[6],
            low_bytes[7],
        ]);
        m = match m.checked_add(1) {
            Some(v) => v,
            None => 128,
        };
        m_i128 = match m_i128.checked_add(1) {
            Some(v) => v,
            None => 128,
        };
    }
    table
}

const COS_PI_OVER_256_Q30: [i64; 129] = build_cos_pi_over_256_q30_table();

fn cos_pi_over_256_q30(angle_idx: usize) -> i128 {
    let idx = angle_idx & 511;
    if idx <= 128 {
        i128::from(*COS_PI_OVER_256_Q30.get(idx).unwrap_or(&0))
    } else if idx <= 256 {
        let mirror = 256_usize.saturating_sub(idx);
        i128::from(*COS_PI_OVER_256_Q30.get(mirror).unwrap_or(&0)).saturating_neg()
    } else if idx <= 384 {
        let mirror = idx.saturating_sub(256);
        i128::from(*COS_PI_OVER_256_Q30.get(mirror).unwrap_or(&0)).saturating_neg()
    } else {
        let mirror = 512_usize.saturating_sub(idx);
        i128::from(*COS_PI_OVER_256_Q30.get(mirror).unwrap_or(&0))
    }
}

fn unit_cis_pi_over_256_q30(angle_idx: usize, negate_im: bool) -> ComplexQ30 {
    let idx = angle_idx & 511;
    let sin_idx = idx.saturating_add(384) & 511;
    let re = cos_pi_over_256_q30(idx);
    let sin_pos = cos_pi_over_256_q30(sin_idx);
    let im = if negate_im {
        sin_pos.saturating_neg()
    } else {
        sin_pos
    };
    ComplexQ30 { re, im }
}

fn round_shift_right_bits(value: i128, shift: u32) -> i128 {
    if shift == 0 {
        return value;
    }
    let half = 1_i128.wrapping_shl(shift.saturating_sub(1));
    if value >= 0 {
        value.saturating_add(half).wrapping_shr(shift)
    } else {
        let mag = value
            .saturating_neg()
            .saturating_add(half)
            .wrapping_shr(shift);
        mag.saturating_neg()
    }
}

impl ComplexQ30 {
    fn conj(self) -> Self {
        Self {
            re: self.re,
            im: self.im.saturating_neg(),
        }
    }

    fn add(self, rhs: Self) -> Self {
        Self {
            re: self.re.saturating_add(rhs.re),
            im: self.im.saturating_add(rhs.im),
        }
    }

    fn sub(self, rhs: Self) -> Self {
        Self {
            re: self.re.saturating_sub(rhs.re),
            im: self.im.saturating_sub(rhs.im),
        }
    }

    fn mul_q30(self, rhs: Self) -> Self {
        let ac = self.re.saturating_mul(rhs.re);
        let bd = self.im.saturating_mul(rhs.im);
        let ad = self.re.saturating_mul(rhs.im);
        let bc = self.im.saturating_mul(rhs.re);
        Self {
            re: round_shift_right_bits(ac.saturating_sub(bd), BEZOUT_REISSUE_Q30_SHIFT),
            im: round_shift_right_bits(ad.saturating_add(bc), BEZOUT_REISSUE_Q30_SHIFT),
        }
    }
}

fn bit_reverse_permute(buf: &mut [ComplexQ30]) {
    let n = buf.len();
    let bits = usize::BITS
        .saturating_sub(n.leading_zeros())
        .saturating_sub(1);
    if bits == 0 {
        return;
    }
    let shift = usize::BITS.saturating_sub(bits);
    for idx in 0..n {
        let rev = idx.reverse_bits().wrapping_shr(shift);
        if idx < rev {
            buf.swap(idx, rev);
        }
    }
}

fn fft_radix2_d256_q30(buf: &mut [ComplexQ30], negate_im: bool) {
    let n = buf.len();
    bit_reverse_permute(buf);
    let mut half_len: usize = 1;
    while half_len < n {
        let len = half_len.saturating_mul(2);
        let step_angle = 512_usize.checked_div(len).unwrap_or(1);
        let mut base: usize = 0;
        while base < n {
            for offset in 0..half_len {
                let w = unit_cis_pi_over_256_q30(offset.saturating_mul(step_angle), negate_im);
                let i0 = base.saturating_add(offset);
                let i1 = i0.saturating_add(half_len);
                let u = buf.get(i0).copied().unwrap_or_default();
                let v_in = buf.get(i1).copied().unwrap_or_default();
                let v = v_in.mul_q30(w);
                if let Some(slot0) = buf.get_mut(i0) {
                    *slot0 = u.add(v);
                }
                if let Some(slot1) = buf.get_mut(i1) {
                    *slot1 = u.sub(v);
                }
            }
            base = base.saturating_add(len);
        }
        half_len = len;
    }
}

/// Projects `-⟨d_pub, e⟩_R(ζ_k) / g_d(ζ_k)` across the `128` conjugate root pairs of `X^{256} + 1 = 0` in `Q30`
/// fixed-point into `256` [`RationalCosetCenter`]s (`denominator = 1 << 30`), scrubbing all intermediate buffers.
pub(super) fn project_bezout_coset_centers_q30(
    inner_product_d_e: &SignedPolynomial,
    gram_polynomial: &SignedPolynomial,
) -> InternalCosetCentersReturn {
    let mut ip_buf = Vec::with_capacity(RING_DEGREE_PRIMARY);
    for (j, &coeff) in inner_product_d_e.coefficients().iter().enumerate() {
        let scaled_q30 = i128::from(coeff).saturating_mul(Q30_ONE);
        let twist = unit_cis_pi_over_256_q30(j, false);
        ip_buf.push(ComplexQ30 {
            re: round_shift_right_bits(
                scaled_q30.saturating_mul(twist.re),
                BEZOUT_REISSUE_Q30_SHIFT,
            ),
            im: round_shift_right_bits(
                scaled_q30.saturating_mul(twist.im),
                BEZOUT_REISSUE_Q30_SHIFT,
            ),
        });
    }
    fft_radix2_d256_q30(&mut ip_buf, false);

    let gram_coeffs = gram_polynomial.coefficients();
    let c0_q30 = i128::from(*gram_coeffs.first().unwrap_or(&0)).saturating_mul(Q30_ONE);
    let half_slots = 128_usize;

    let mut inv_buf = vec![ComplexQ30::default(); RING_DEGREE_PRIMARY];
    for k in 0..half_slots {
        let odd = k.saturating_mul(2).saturating_add(1);
        let mut gd_re_q30 = c0_q30;
        for (n, &c_n) in gram_coeffs.iter().enumerate().take(half_slots).skip(1) {
            let cos_val = cos_pi_over_256_q30(n.saturating_mul(odd));
            let term = i128::from(c_n).saturating_mul(2).saturating_mul(cos_val);
            gd_re_q30 = gd_re_q30.saturating_add(term);
        }
        let denom_q30 = gd_re_q30.max(1);
        let ip_slot = ip_buf.get(k).copied().unwrap_or_default();
        let quot_re = ip_slot
            .re
            .saturating_mul(Q30_ONE)
            .checked_div(denom_q30)
            .unwrap_or(0)
            .saturating_neg();
        let quot_im = ip_slot
            .im
            .saturating_mul(Q30_ONE)
            .checked_div(denom_q30)
            .unwrap_or(0)
            .saturating_neg();
        let slot_val = ComplexQ30 {
            re: quot_re,
            im: quot_im,
        };
        if let Some(lo) = inv_buf.get_mut(k) {
            *lo = slot_val;
        }
        let hi_idx = RING_DEGREE_PRIMARY.saturating_sub(1).saturating_sub(k);
        if let Some(hi) = inv_buf.get_mut(hi_idx) {
            *hi = slot_val.conj();
        }
    }
    for entry in &mut ip_buf {
        entry.zeroize();
    }

    fft_radix2_d256_q30(&mut inv_buf, true);
    let denominator = 1_u64.wrapping_shl(BEZOUT_REISSUE_Q30_SHIFT);
    let mut centers = Vec::with_capacity(RING_DEGREE_PRIMARY);
    for (j, slot) in inv_buf.iter().enumerate() {
        let untwist = unit_cis_pi_over_256_q30(j, true);
        let untwisted = slot.mul_q30(untwist);
        let mut numerator_q30 = round_shift_right_bits(untwisted.re, 8);
        let center_res = RationalCosetCenter::try_new(RationalCosetCenterConstructorParams {
            numerator: numerator_q30,
            denominator,
        });
        numerator_q30.zeroize();
        match center_res {
            Ok(center) => centers.push(center),
            Err(err) => {
                for entry in &mut inv_buf {
                    entry.zeroize();
                }
                centers.clear();
                return Err(C12MpKemError::DiscreteGaussian(err));
            }
        }
    }
    for entry in &mut inv_buf {
        entry.zeroize();
    }

    Ok(centers)
}
