//! Compile-time `Q30` integer cosine table, radix-`2` negacyclic `Q30` cyclotomic evaluation and inverse transform,
//! self-adjoint Gram positivity/ratio evaluation, `T_0` Hermitian spectral norm bounds, and `256`-bit checked integer
//! arithmetic for [`super`].

use zeroize::Zeroize;

use crate::ntt_ring::{CyclotomicDegree, RING_DEGREE_PRIMARY, SignedPolynomial};

use super::interface::{ComplexQ30, GramSpectrumBoundsQ30, PERTURBATION_FINE_GRID_SHIFT};

const Q30_ONE: i128 = 1_i128 << PERTURBATION_FINE_GRID_SHIFT;
const Q30_HALF: i128 = 1_i128 << 29;
const Q60_ONE: i128 = 1_i128 << 60;
const Q60_HALF: i128 = 1_i128 << 59;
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
        let x_q60 = match prod.checked_add(1_i128 << 11) {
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

/// Compile-time `Q30` cosine table `round(2^{30} * cos(π * m / 256))` for `m ∈ 0..=128`.
pub(super) const COS_PI_OVER_256_Q30: [i64; 129] = build_cos_pi_over_256_q30_table();

/// Returns `cos(π * m / 256)` in `Q30` for any `m >= 0` (`512`-periodic).
#[inline]
pub(super) fn cos_pi_over_256_q30(angle_idx: usize) -> i128 {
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

/// Returns `exp(+i * π * m / 256)` or `exp(-i * π * m / 256)` in `Q30`.
#[inline]
pub(super) fn unit_cis_pi_over_256_q30(angle_idx: usize, negate_im: bool) -> ComplexQ30 {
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

impl ComplexQ30 {
    #[inline]
    pub(super) fn conj(self) -> Self {
        Self {
            re: self.re,
            im: self.im.saturating_neg(),
        }
    }

    #[inline]
    pub(super) fn add(self, rhs: Self) -> Self {
        Self {
            re: self.re.saturating_add(rhs.re),
            im: self.im.saturating_add(rhs.im),
        }
    }

    #[inline]
    pub(super) fn sub(self, rhs: Self) -> Self {
        Self {
            re: self.re.saturating_sub(rhs.re),
            im: self.im.saturating_sub(rhs.im),
        }
    }

    #[inline]
    pub(super) fn mul_q30(self, rhs: Self) -> Self {
        let ac = self.re.saturating_mul(rhs.re);
        let bd = self.im.saturating_mul(rhs.im);
        let ad = self.re.saturating_mul(rhs.im);
        let bc = self.im.saturating_mul(rhs.re);
        let re_q60 = ac.saturating_sub(bd);
        let im_q60 = ad.saturating_add(bc);
        Self {
            re: round_shift_right_30(re_q60),
            im: round_shift_right_30(im_q60),
        }
    }

    #[inline]
    pub(super) fn scale_q30(self, scalar_q30: i128) -> Self {
        Self {
            re: round_shift_right_30(self.re.saturating_mul(scalar_q30)),
            im: round_shift_right_30(self.im.saturating_mul(scalar_q30)),
        }
    }
}

#[inline]
pub(super) fn round_shift_right_30(value_q60: i128) -> i128 {
    if value_q60 >= 0 {
        value_q60.saturating_add(Q30_HALF).wrapping_shr(30)
    } else {
        let mag = value_q60
            .saturating_neg()
            .saturating_add(Q30_HALF)
            .wrapping_shr(30);
        mag.saturating_neg()
    }
}

#[inline]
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

fn fft_radix2_q30(buf: &mut [ComplexQ30], negate_im: bool) {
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

/// Evaluates an integer `SignedPolynomial` at the `d / 2` upper-half-plane roots of `X^d + 1 = 0` in `Q30`.
pub(super) fn eval_negacyclic_int_to_q30(poly: &SignedPolynomial) -> Vec<ComplexQ30> {
    let d = poly.degree().degree();
    let stride = RING_DEGREE_PRIMARY.checked_div(d).unwrap_or(1);
    let mut buf = Vec::with_capacity(d);
    for (j, &coeff) in poly.coefficients().iter().enumerate() {
        let scaled_q30 = i128::from(coeff).saturating_mul(Q30_ONE);
        let twist = unit_cis_pi_over_256_q30(j.saturating_mul(stride), false);
        buf.push(ComplexQ30 {
            re: round_shift_right_30(scaled_q30.saturating_mul(twist.re)),
            im: round_shift_right_30(scaled_q30.saturating_mul(twist.im)),
        });
    }
    fft_radix2_q30(&mut buf, false);
    let slots = poly.degree().quadratic_slots();
    buf.truncate(slots);
    buf
}

/// Evaluates a `Q30`-scaled real coefficient slice (`len == d`) at the `d / 2` upper-half-plane roots of `X^d + 1 = 0`.
pub(super) fn eval_negacyclic_q30_to_q30(
    degree: CyclotomicDegree,
    coeffs_q30: &[i128],
) -> Vec<ComplexQ30> {
    let d = degree.degree();
    let stride = RING_DEGREE_PRIMARY.checked_div(d).unwrap_or(1);
    let mut buf = Vec::with_capacity(d);
    for (j, &c_q30) in coeffs_q30.iter().take(d).enumerate() {
        let twist = unit_cis_pi_over_256_q30(j.saturating_mul(stride), false);
        buf.push(ComplexQ30 {
            re: round_shift_right_30(c_q30.saturating_mul(twist.re)),
            im: round_shift_right_30(c_q30.saturating_mul(twist.im)),
        });
    }
    fft_radix2_q30(&mut buf, false);
    let slots = degree.quadratic_slots();
    buf.truncate(slots);
    buf
}

/// Inverts `d / 2` upper-half-plane `Q30` slot evaluations back to `d` real `Q30` coefficients.
pub(super) fn invert_negacyclic_q30_to_real_q30(
    degree: CyclotomicDegree,
    slots_q30: &[ComplexQ30],
) -> Vec<i128> {
    let d = degree.degree();
    let half = degree.quadratic_slots();
    let stride = RING_DEGREE_PRIMARY.checked_div(d).unwrap_or(1);
    let log2_d = match degree {
        CyclotomicDegree::Primary256 => 8_u32,
        CyclotomicDegree::Subring128 => 7_u32,
    };

    let mut buf = vec![ComplexQ30::default(); d];
    for k in 0..half {
        let val = slots_q30.get(k).copied().unwrap_or_default();
        if let Some(dst_lo) = buf.get_mut(k) {
            *dst_lo = val;
        }
        let hi_idx = d.saturating_sub(1).saturating_sub(k);
        if let Some(dst_hi) = buf.get_mut(hi_idx) {
            *dst_hi = val.conj();
        }
    }
    fft_radix2_q30(&mut buf, true);

    let mut out = Vec::with_capacity(d);
    for (j, slot) in buf.iter().enumerate() {
        let untwist = unit_cis_pi_over_256_q30(j.saturating_mul(stride), true);
        let untwisted = slot.mul_q30(untwist);
        out.push(round_shift_right_bits(untwisted.re, log2_d));
    }
    for entry in &mut buf {
        entry.zeroize();
    }
    out
}

/// Evaluates a self-adjoint Gram polynomial `g_d = ∑_j σ_{-1}(d_j) * d_j` across all `d / 2` cyclotomic roots in `Q30`.
pub(super) fn eval_self_adjoint_gram_bounds_q30(gram: &SignedPolynomial) -> GramSpectrumBoundsQ30 {
    let d = gram.degree().degree();
    let half = gram.degree().quadratic_slots();
    let stride = RING_DEGREE_PRIMARY.checked_div(d).unwrap_or(1);
    let coeffs = gram.coefficients();
    let c0_q30 = i128::from(*coeffs.first().unwrap_or(&0)).saturating_mul(Q30_ONE);

    let mut min_q30 = i128::MAX;
    let mut max_q30 = i128::MIN;
    for k in 0..half {
        let odd = k.saturating_mul(2).saturating_add(1).saturating_mul(stride);
        let mut acc = c0_q30;
        for (n, &c_n) in coeffs.iter().enumerate().take(half).skip(1) {
            let cos_val = cos_pi_over_256_q30(n.saturating_mul(odd));
            let term = i128::from(c_n).saturating_mul(2).saturating_mul(cos_val);
            acc = acc.saturating_add(term);
        }
        if acc < min_q30 {
            min_q30 = acc;
        }
        if acc > max_q30 {
            max_q30 = acc;
        }
    }
    GramSpectrumBoundsQ30 { min_q30, max_q30 }
}

fn ceil_hypot_u128(a: u128, b: u128) -> u128 {
    let max_ab = a.max(b);
    if max_ab == 0 {
        return 0;
    }
    let bits = u128::BITS.saturating_sub(max_ab.leading_zeros());
    let shift = bits.saturating_sub(62);
    let a_s = if shift == 0 {
        a
    } else {
        let add = 1_u128.wrapping_shl(shift).saturating_sub(1);
        a.saturating_add(add).wrapping_shr(shift)
    };
    let b_s = if shift == 0 {
        b
    } else {
        let add = 1_u128.wrapping_shl(shift).saturating_sub(1);
        b.saturating_add(add).wrapping_shr(shift)
    };
    let sum_sq = a_s
        .saturating_mul(a_s)
        .saturating_add(b_s.saturating_mul(b_s));
    let root = sum_sq.isqrt();
    let ceil_root = if root.saturating_mul(root) < sum_sq {
        root.saturating_add(1)
    } else {
        root
    };
    if shift == 0 {
        ceil_root
    } else {
        ceil_root.wrapping_shl(shift)
    }
}

/// Computes the `Q30` canonical-embedding slot-wise Hermitian spectral norm bound `>= max_k λ_max(R_0(ζ_k) R_0(ζ_k)^*) * 2^{30}`.
pub(super) fn compute_max_slot_s1_squared_q30(
    degree: CyclotomicDegree,
    r0_rows: &[Vec<SignedPolynomial>],
) -> u128 {
    let two_nu = r0_rows.len();
    if two_nu == 0 {
        return 0;
    }
    let w = r0_rows.first().map_or(0, Vec::len);
    let slots = degree.quadratic_slots();

    let mut r0_evals: Vec<Vec<Vec<ComplexQ30>>> = Vec::with_capacity(two_nu);
    for row in r0_rows {
        let mut eval_row = Vec::with_capacity(w);
        for poly in row {
            eval_row.push(eval_negacyclic_int_to_q30(poly));
        }
        r0_evals.push(eval_row);
    }

    let mut max_bound_q30: u128 = 0;
    for slot in 0..slots {
        let mut trace_q30: u128 = 0;
        let mut gershgorin_max_q30: u128 = 0;
        for r in 0..two_nu {
            let mut row_sum_q30: u128 = 0;
            for c in 0..two_nu {
                let mut re_q60: i128 = 0;
                let mut im_q60: i128 = 0;
                for col in 0..w {
                    let a = r0_evals
                        .get(r)
                        .and_then(|rv| rv.get(col))
                        .and_then(|sv| sv.get(slot))
                        .copied()
                        .unwrap_or_default();
                    let b = r0_evals
                        .get(c)
                        .and_then(|rv| rv.get(col))
                        .and_then(|sv| sv.get(slot))
                        .copied()
                        .unwrap_or_default();
                    // a * conj(b)
                    let prod_re =
                        a.re.saturating_mul(b.re)
                            .saturating_add(a.im.saturating_mul(b.im));
                    let prod_im =
                        a.im.saturating_mul(b.re)
                            .saturating_sub(a.re.saturating_mul(b.im));
                    re_q60 = re_q60.saturating_add(prod_re);
                    im_q60 = im_q60.saturating_add(prod_im);
                }
                let m_re_q30 = round_shift_right_30(re_q60);
                let m_im_q30 = round_shift_right_30(im_q60);
                if r == c {
                    let diag = u128::try_from(m_re_q30.max(0)).unwrap_or(0);
                    trace_q30 = trace_q30.saturating_add(diag);
                    row_sum_q30 = row_sum_q30.saturating_add(diag);
                } else {
                    let mag = ceil_hypot_u128(m_re_q30.unsigned_abs(), m_im_q30.unsigned_abs());
                    row_sum_q30 = row_sum_q30.saturating_add(mag);
                }
            }
            if row_sum_q30 > gershgorin_max_q30 {
                gershgorin_max_q30 = row_sum_q30;
            }
        }
        let slot_bound = trace_q30.min(gershgorin_max_q30);
        if slot_bound > max_bound_q30 {
            max_bound_q30 = slot_bound;
        }
    }

    for row in &mut r0_evals {
        for poly_slots in row {
            for s in poly_slots {
                s.zeroize();
            }
        }
    }
    max_bound_q30
}
