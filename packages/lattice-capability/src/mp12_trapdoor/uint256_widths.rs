//! Smoothing-width inequality checks and `256`-bit checked unsigned/signed integer (`U256`, `I256`) arithmetic for
//! [`super`].

use crate::discrete_gaussian::GaussianWidth;

use super::interface::{
    I256, Mp12TrapdoorError, PERTURBATION_ROUNDING_STD_DENOMINATOR,
    PERTURBATION_ROUNDING_STD_NUMERATOR, U256,
};

/// Checks `σ_G^2 >= b^2 + 1` in exact `u128` cross-multiplied integer arithmetic.
pub(super) fn check_gadget_width_smoothing(
    gadget_base: u64,
    gadget_width: GaussianWidth,
) -> Result<(), Mp12TrapdoorError> {
    let num = u128::from(gadget_width.numerator());
    let den = u128::from(gadget_width.denominator());
    let b = u128::from(gadget_base);
    let lhs = num.saturating_mul(num);
    let b_sq_plus_one = b.saturating_mul(b).saturating_add(1);
    let rhs = b_sq_plus_one.saturating_mul(den.saturating_mul(den));
    if lhs < rhs {
        return Err(Mp12TrapdoorError::GadgetWidthBelowSmoothingBound {
            gadget_base,
            width_numerator: gadget_width.numerator(),
            width_denominator: gadget_width.denominator(),
        });
    }
    Ok(())
}

/// Checks `s^2 > σ_G^2 + r^2` (`r = 4`) in exact `256`-bit unsigned integer arithmetic.
pub(super) fn check_target_width_above_rounding(
    gadget_width: GaussianWidth,
    target_width: GaussianWidth,
) -> Result<(), Mp12TrapdoorError> {
    let ns = u128::from(target_width.numerator());
    let ds = u128::from(target_width.denominator());
    let ng = u128::from(gadget_width.numerator());
    let dg = u128::from(gadget_width.denominator());
    let r_num = u128::from(PERTURBATION_ROUNDING_STD_NUMERATOR);
    let r_den = u128::from(PERTURBATION_ROUNDING_STD_DENOMINATOR);

    let lhs_root = ns.saturating_mul(dg).saturating_mul(r_den);
    let lhs = U256::mul_u128_u128(lhs_root, lhs_root);

    let ng_rden = ng.saturating_mul(r_den);
    let rnum_dg = r_num.saturating_mul(dg);
    let term_g = U256::mul_u128_u128(ng_rden, ng_rden).mul_u128(ds.saturating_mul(ds));
    let term_r = U256::mul_u128_u128(rnum_dg, rnum_dg).mul_u128(ds.saturating_mul(ds));
    let rhs = term_g.saturating_add(term_r);

    if lhs <= rhs {
        return Err(Mp12TrapdoorError::TargetWidthBelowSmoothingBound {
            target_numerator: target_width.numerator(),
            target_denominator: target_width.denominator(),
            gadget_numerator: gadget_width.numerator(),
            gadget_denominator: gadget_width.denominator(),
            slot_index: None,
            pivot_row: None,
        });
    }
    Ok(())
}

fn low_high_u128(val: u128) -> [u64; 2] {
    let b = val.to_le_bytes();
    let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let hi = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    [lo, hi]
}

impl U256 {
    pub(super) const ZERO: Self = Self { limbs: [0; 4] };

    pub(super) fn from_u128(val: u128) -> Self {
        let [lo, hi] = low_high_u128(val);
        Self {
            limbs: [lo, hi, 0, 0],
        }
    }

    pub(super) fn is_zero(self) -> bool {
        self.limbs == [0, 0, 0, 0]
    }

    pub(super) fn bit_length(self) -> u32 {
        for idx in (0..4_usize).rev() {
            let limb = self.limbs.get(idx).copied().unwrap_or(0);
            if limb != 0 {
                let idx_u32 = u32::try_from(idx).unwrap_or(0);
                let top_bits = u64::BITS.saturating_sub(limb.leading_zeros());
                return idx_u32.saturating_mul(64).saturating_add(top_bits);
            }
        }
        0
    }

    pub(super) fn shr_bits(self, shift: u32) -> Self {
        if shift == 0 {
            return self;
        }
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = usize::try_from(shift.checked_div(64).unwrap_or(0)).unwrap_or(0);
        let bit_shift = shift.checked_rem(64).unwrap_or(0);
        let mut out = [0_u64; 4];
        for i in 0..4_usize {
            let src = i.saturating_add(word_shift);
            if src < 4 {
                let lo = self
                    .limbs
                    .get(src)
                    .copied()
                    .unwrap_or(0)
                    .wrapping_shr(bit_shift);
                let hi = if bit_shift > 0 && src.saturating_add(1) < 4 {
                    self.limbs
                        .get(src.saturating_add(1))
                        .copied()
                        .unwrap_or(0)
                        .wrapping_shl(64_u32.saturating_sub(bit_shift))
                } else {
                    0
                };
                if let Some(dst) = out.get_mut(i) {
                    *dst = lo | hi;
                }
            }
        }
        Self { limbs: out }
    }

    pub(super) fn to_u128_saturating(self) -> u128 {
        if self.limbs[2] != 0 || self.limbs[3] != 0 {
            return u128::MAX;
        }
        u128::from(self.limbs[0]) | u128::from(self.limbs[1]).wrapping_shl(64)
    }

    pub(super) fn saturating_add(self, rhs: Self) -> Self {
        let mut out = [0_u64; 4];
        let mut carry: u128 = 0;
        for (i, out_limb) in out.iter_mut().enumerate() {
            let sum = u128::from(self.limbs[i])
                .saturating_add(u128::from(rhs.limbs[i]))
                .saturating_add(carry);
            let [lo, hi] = low_high_u128(sum);
            *out_limb = lo;
            carry = u128::from(hi);
        }
        if carry != 0 {
            Self {
                limbs: [u64::MAX; 4],
            }
        } else {
            Self { limbs: out }
        }
    }

    pub(super) fn sub_assuming_ge(self, rhs: Self) -> Self {
        let mut out = [0_u64; 4];
        let mut borrow: u64 = 0;
        for (i, out_limb) in out.iter_mut().enumerate() {
            let (d1, b1) = self.limbs[i].overflowing_sub(rhs.limbs[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            *out_limb = d2;
            borrow = u64::from(b1) | u64::from(b2);
        }
        Self { limbs: out }
    }

    pub(super) fn cmp_val(self, rhs: Self) -> std::cmp::Ordering {
        for i in (0..4_usize).rev() {
            match self.limbs[i].cmp(&rhs.limbs[i]) {
                std::cmp::Ordering::Equal => {}
                ord @ (std::cmp::Ordering::Less | std::cmp::Ordering::Greater) => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    pub(super) fn mul_u128_u128(lhs: u128, rhs: u128) -> Self {
        let [a0, a1] = low_high_u128(lhs);
        let [b0, b1] = low_high_u128(rhs);
        let a = [a0, a1];
        let b = [b0, b1];
        let mut acc = [0_u64; 4];
        for (i, &ai) in a.iter().enumerate() {
            let mut carry: u128 = 0;
            for (j, &bj) in b.iter().enumerate() {
                let idx = i.saturating_add(j);
                let prod = u128::from(ai)
                    .saturating_mul(u128::from(bj))
                    .saturating_add(u128::from(acc[idx]))
                    .saturating_add(carry);
                let [lo, hi] = low_high_u128(prod);
                acc[idx] = lo;
                carry = u128::from(hi);
            }
            let top_idx = i.saturating_add(2);
            let [c_lo, _] = low_high_u128(carry);
            acc[top_idx] = acc[top_idx].saturating_add(c_lo);
        }
        Self { limbs: acc }
    }

    pub(super) fn mul_u128(self, rhs: u128) -> Self {
        let [b0, b1] = low_high_u128(rhs);
        let b = [b0, b1];
        let mut acc = [0_u64; 4];
        let mut overflow = false;
        for i in 0..4_usize {
            let ai = self.limbs[i];
            if ai == 0 {
                continue;
            }
            let mut carry: u128 = 0;
            for (j, &bj) in b.iter().enumerate() {
                let idx = i.saturating_add(j);
                let prod = u128::from(ai)
                    .saturating_mul(u128::from(bj))
                    .saturating_add(carry);
                if let Some(dst) = acc.get_mut(idx) {
                    let sum = prod.saturating_add(u128::from(*dst));
                    let [lo, hi] = low_high_u128(sum);
                    *dst = lo;
                    carry = u128::from(hi);
                } else {
                    if prod != 0 {
                        overflow = true;
                    }
                    carry = 0;
                }
            }
            let next_idx = i.saturating_add(2);
            if carry != 0 {
                if let Some(dst) = acc.get_mut(next_idx) {
                    let sum = u128::from(*dst).saturating_add(carry);
                    let [lo, hi] = low_high_u128(sum);
                    *dst = lo;
                    if hi != 0 {
                        let next2 = next_idx.saturating_add(1);
                        if let Some(dst2) = acc.get_mut(next2) {
                            let (v2, ov2) = dst2.overflowing_add(hi);
                            *dst2 = v2;
                            if ov2 {
                                overflow = true;
                            }
                        } else {
                            overflow = true;
                        }
                    }
                } else {
                    overflow = true;
                }
            }
        }
        if overflow {
            Self {
                limbs: [u64::MAX; 4],
            }
        } else {
            Self { limbs: acc }
        }
    }

    /// Bitwise `256`-bit integer division `floor(self / divisor)` for nonzero `divisor: u128`.
    pub(super) fn div_u128(self, divisor: u128) -> Self {
        if divisor == 0 {
            return Self::ZERO;
        }
        let div_256 = Self::from_u128(divisor);
        let mut quotient = [0_u64; 4];
        let mut rem = Self::ZERO;
        let total_bits = self.bit_length();
        let mut bit_pos = total_bits;
        while bit_pos > 0 {
            bit_pos = bit_pos.saturating_sub(1);
            let word_idx = usize::try_from(bit_pos.checked_div(64).unwrap_or(0)).unwrap_or(0);
            let bit_idx = bit_pos.checked_rem(64).unwrap_or(0);
            let bit_val = (self.limbs[word_idx].wrapping_shr(bit_idx)) & 1_u64;
            let c0 = rem.limbs[0].wrapping_shr(63);
            let c1 = rem.limbs[1].wrapping_shr(63);
            let c2 = rem.limbs[2].wrapping_shr(63);
            rem.limbs[3] = rem.limbs[3].wrapping_shl(1) | c2;
            rem.limbs[2] = rem.limbs[2].wrapping_shl(1) | c1;
            rem.limbs[1] = rem.limbs[1].wrapping_shl(1) | c0;
            rem.limbs[0] = rem.limbs[0].wrapping_shl(1) | bit_val;
            if rem.cmp_val(div_256) != std::cmp::Ordering::Less {
                rem = rem.sub_assuming_ge(div_256);
                quotient[word_idx] |= 1_u64.wrapping_shl(bit_idx);
            }
        }
        Self { limbs: quotient }
    }
}

impl I256 {
    pub(super) fn mul_u128_i128(u: u128, s: i128) -> Self {
        let mag = U256::mul_u128_u128(u, s.unsigned_abs());
        let negative = s < 0 && !mag.is_zero();
        Self {
            magnitude: mag,
            negative,
        }
    }

    pub(super) fn sub(self, rhs: Self) -> Self {
        let neg_rhs = Self {
            magnitude: rhs.magnitude,
            negative: !rhs.negative && !rhs.magnitude.is_zero(),
        };
        self.add(neg_rhs)
    }

    pub(super) fn add(self, rhs: Self) -> Self {
        if self.magnitude.is_zero() {
            return rhs;
        }
        if rhs.magnitude.is_zero() {
            return self;
        }
        if self.negative == rhs.negative {
            Self {
                magnitude: self.magnitude.saturating_add(rhs.magnitude),
                negative: self.negative,
            }
        } else {
            match self.magnitude.cmp_val(rhs.magnitude) {
                std::cmp::Ordering::Greater => Self {
                    magnitude: self.magnitude.sub_assuming_ge(rhs.magnitude),
                    negative: self.negative,
                },
                std::cmp::Ordering::Less => Self {
                    magnitude: rhs.magnitude.sub_assuming_ge(self.magnitude),
                    negative: rhs.negative,
                },
                std::cmp::Ordering::Equal => Self {
                    magnitude: U256::ZERO,
                    negative: false,
                },
            }
        }
    }
}
