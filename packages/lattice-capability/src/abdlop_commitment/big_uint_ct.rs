//! Pure-integer multi-limb big-integer arithmetic (`S38` statistical binding and `E77` Lemma 2.15 `c^{32}` operator
//! norm).

use std::cmp::Ordering;

use super::interface::CHALLENGE_NORM_EXPONENT;

/// Extracts the low `64` bits of a `u128` without numeric `as` casts.
#[inline]
pub(super) const fn low_u64(val: u128) -> u64 {
    let b = val.to_le_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Extracts the high `64` bits of a `u128` without numeric `as` casts.
#[inline]
pub(super) const fn high_u64(val: u128) -> u64 {
    let b = val.to_le_bytes();
    u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]])
}

/// Packs low and high `u64` words into a `u128` without numeric `as` casts.
#[inline]
pub(super) const fn pack_u128(lo: u64, hi: u64) -> u128 {
    let a = lo.to_le_bytes();
    let b = hi.to_le_bytes();
    u128::from_le_bytes([
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6],
        b[7],
    ])
}

/// Converts a `u64` to `u128` in `const fn` context.
#[inline]
pub(super) const fn u64_to_u128(val: u64) -> u128 {
    pack_u128(val, 0)
}

/// Canonical trimmed little-endian base-`2^{64}` non-negative big integer for exact `S38` and Lemma 2.15 inequalities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BigUintLe {
    /// Trimmed little-endian `u64` limbs (empty represents `0`, highest limb is non-zero).
    limbs: Vec<u64>,
}

impl BigUintLe {
    /// Constructs `0`.
    pub(super) const fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    /// Constructs a `BigUintLe` from a `u64`.
    pub(super) fn from_u64(val: u64) -> Self {
        if val == 0 {
            Self::zero()
        } else {
            Self { limbs: vec![val] }
        }
    }

    /// Constructs a `BigUintLe` from a `u128`.
    pub(super) fn from_u128(val: u128) -> Self {
        let lo = low_u64(val);
        let hi = high_u64(val);
        if hi != 0 {
            Self {
                limbs: vec![lo, hi],
            }
        } else if lo != 0 {
            Self { limbs: vec![lo] }
        } else {
            Self::zero()
        }
    }

    /// Trims trailing zero high limbs in place.
    fn trim(&mut self) {
        while self.limbs.last().copied() == Some(0) {
            let _ = self.limbs.pop();
        }
    }

    /// Returns `true` when `self == 0`.
    pub(super) fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// Exact total comparison of two canonical `BigUintLe` values.
    pub(super) fn cmp_uint(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Less => Ordering::Less,
            Ordering::Greater => Ordering::Greater,
            Ordering::Equal => {
                for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                    match a.cmp(&b) {
                        Ordering::Equal => {}
                        Ordering::Less => return Ordering::Less,
                        Ordering::Greater => return Ordering::Greater,
                    }
                }
                Ordering::Equal
            }
        }
    }

    /// Exact unsigned big-integer multiplication `self * other`.
    pub(super) fn mul_uint(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0_u64; self.limbs.len().saturating_add(other.limbs.len())];
        for (i, &a_limb) in self.limbs.iter().enumerate() {
            let mut carry: u128 = 0;
            let a128 = u128::from(a_limb);
            for (j, &b_limb) in other.limbs.iter().enumerate() {
                let idx = i.saturating_add(j);
                let cur = u128::from(out.get(idx).copied().unwrap_or(0));
                let acc = cur
                    .wrapping_add(a128.wrapping_mul(u128::from(b_limb)))
                    .wrapping_add(carry);
                if let Some(slot) = out.get_mut(idx) {
                    *slot = low_u64(acc);
                }
                carry = acc.wrapping_shr(64);
            }
            let top_idx = i.saturating_add(other.limbs.len());
            if let Some(slot) = out.get_mut(top_idx) {
                let top_acc = u128::from(*slot).wrapping_add(carry);
                *slot = low_u64(top_acc);
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    /// Exact binary exponentiation `self^exp`.
    pub(super) fn pow_usize(&self, mut exp: usize) -> Self {
        let mut result = Self::from_u64(1);
        let mut base = self.clone();
        while exp > 0 {
            if (exp & 1) == 1 {
                result = result.mul_uint(&base);
            }
            exp = exp.wrapping_shr(1);
            if exp > 0 {
                base = base.mul_uint(&base);
            }
        }
        result
    }
}

/// Stack-allocated signed `1280`-bit (`20`-limb) integer for zero-heap-allocation exact `c^{32}` negacyclic convolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SignedFixed20 {
    /// Sign flag (`false` for `>= 0`, `true` for `< 0`; always `false` when `len == 0`).
    negative: bool,
    /// Active limb count (`0..=20`, highest active limb non-zero).
    len: usize,
    /// Little-endian `u64` magnitude limbs.
    limbs: [u64; 20],
}

impl SignedFixed20 {
    /// Constructs `0`.
    const fn zero() -> Self {
        Self {
            negative: false,
            len: 0,
            limbs: [0_u64; 20],
        }
    }

    /// Constructs a `SignedFixed20` from an exact `i128`.
    fn from_i128(val: i128) -> Self {
        if val == 0 {
            return Self::zero();
        }
        let mag = val.unsigned_abs();
        let lo = low_u64(mag);
        let hi = high_u64(mag);
        let mut limbs = [0_u64; 20];
        limbs[0] = lo;
        let len = if hi != 0 {
            limbs[1] = hi;
            2
        } else {
            1
        };
        Self {
            negative: val < 0,
            len,
            limbs,
        }
    }

    /// Trims trailing zero high limbs in place.
    #[inline]
    fn trim(&mut self) {
        while self.len > 0 && self.limbs[self.len.saturating_sub(1)] == 0 {
            self.len = self.len.saturating_sub(1);
        }
        if self.len == 0 {
            self.negative = false;
        }
    }

    /// Returns `-self`.
    #[inline]
    fn negated(mut self) -> Self {
        if self.len > 0 {
            self.negative = !self.negative;
        }
        self
    }

    /// Compares unsigned magnitudes of `self` and `other`.
    #[inline]
    fn cmp_mag(&self, other: &Self) -> Ordering {
        match self.len.cmp(&other.len) {
            Ordering::Less => Ordering::Less,
            Ordering::Greater => Ordering::Greater,
            Ordering::Equal => {
                let mut k = self.len;
                while k > 0 {
                    k = k.saturating_sub(1);
                    match self.limbs[k].cmp(&other.limbs[k]) {
                        Ordering::Equal => {}
                        Ordering::Less => return Ordering::Less,
                        Ordering::Greater => return Ordering::Greater,
                    }
                }
                Ordering::Equal
            }
        }
    }

    /// Adds `other` into `self` in place (`self += other`).
    #[inline]
    fn add_assign_signed(&mut self, other: &Self) {
        if other.len == 0 {
            return;
        }
        if self.len == 0 {
            *self = *other;
            return;
        }
        if self.negative == other.negative {
            let max_len = self.len.max(other.len);
            let mut carry: u128 = 0;
            for idx in 0..max_len {
                let sum = u128::from(self.limbs[idx])
                    .wrapping_add(u128::from(other.limbs[idx]))
                    .wrapping_add(carry);
                self.limbs[idx] = low_u64(sum);
                carry = sum.wrapping_shr(64);
            }
            if carry != 0 && max_len < 20 {
                self.limbs[max_len] = low_u64(carry);
                self.len = max_len.saturating_add(1);
            } else {
                self.len = max_len;
            }
            self.trim();
        } else {
            match self.cmp_mag(other) {
                Ordering::Equal => {
                    *self = Self::zero();
                }
                Ordering::Greater => {
                    let mut borrow: u128 = 0;
                    for idx in 0..self.len {
                        let diff = u128::from(self.limbs[idx])
                            .wrapping_sub(u128::from(other.limbs[idx]))
                            .wrapping_sub(borrow);
                        self.limbs[idx] = low_u64(diff);
                        borrow = diff.wrapping_shr(127) & 1;
                    }
                    self.trim();
                }
                Ordering::Less => {
                    let mut out = [0_u64; 20];
                    let mut borrow: u128 = 0;
                    for (idx, slot) in out.iter_mut().take(other.len).enumerate() {
                        let diff = u128::from(other.limbs[idx])
                            .wrapping_sub(u128::from(self.limbs[idx]))
                            .wrapping_sub(borrow);
                        *slot = low_u64(diff);
                        borrow = diff.wrapping_shr(127) & 1;
                    }
                    self.limbs = out;
                    self.len = other.len;
                    self.negative = other.negative;
                    self.trim();
                }
            }
        }
    }

    /// Multiplies `self * other` on the stack (`len_self + len_other <= 20`).
    #[inline]
    fn mul_signed(&self, other: &Self) -> Self {
        if self.len == 0 || other.len == 0 {
            return Self::zero();
        }
        let mut out = [0_u64; 20];
        for i in 0..self.len {
            let mut carry: u128 = 0;
            let a128 = u128::from(self.limbs[i]);
            for j in 0..other.len {
                let idx = i.saturating_add(j);
                let acc = u128::from(out[idx])
                    .wrapping_add(a128.wrapping_mul(u128::from(other.limbs[j])))
                    .wrapping_add(carry);
                out[idx] = low_u64(acc);
                carry = acc.wrapping_shr(64);
            }
            let top = i.saturating_add(other.len);
            if top < 20 {
                let top_acc = u128::from(out[top]).wrapping_add(carry);
                out[top] = low_u64(top_acc);
            }
        }
        let mut res = Self {
            negative: self.negative ^ other.negative,
            len: self.len.saturating_add(other.len).min(20),
            limbs: out,
        };
        res.trim();
        res
    }
}

/// Exact `i128` negacyclic squaring `poly * poly mod (X^d + 1)` for `‖poly‖_∞ <= 2^{28}` (`c -> c^2 -> c^4`).
fn negacyclic_square_i128(poly: &[i128]) -> Vec<i128> {
    let d = poly.len();
    let mut out = vec![0_i128; d];
    for (i, &a) in poly.iter().enumerate() {
        if a == 0 {
            continue;
        }
        for (j, &b) in poly.iter().enumerate() {
            if b == 0 {
                continue;
            }
            let prod = a.wrapping_mul(b);
            let sum_idx = i.saturating_add(j);
            if sum_idx < d {
                out[sum_idx] = out[sum_idx].wrapping_add(prod);
            } else {
                let wrap_idx = sum_idx.saturating_sub(d);
                out[wrap_idx] = out[wrap_idx].wrapping_sub(prod);
            }
        }
    }
    out
}

/// Negacyclic polynomial multiplication in `Z[X]/(X^d + 1)` over stack `SignedFixed20` coefficients.
fn negacyclic_mul_fixed20(lhs: &[SignedFixed20], rhs: &[SignedFixed20]) -> Vec<SignedFixed20> {
    let d = lhs.len();
    let mut out = vec![SignedFixed20::zero(); d];
    for (i, a) in lhs.iter().enumerate() {
        if a.len == 0 {
            continue;
        }
        for (j, b) in rhs.iter().enumerate() {
            if b.len == 0 {
                continue;
            }
            let prod = a.mul_signed(b);
            let sum_idx = i.saturating_add(j);
            if sum_idx < d {
                out[sum_idx].add_assign_signed(&prod);
            } else {
                let wrap_idx = sum_idx.saturating_sub(d);
                let neg_prod = prod.negated();
                out[wrap_idx].add_assign_signed(&neg_prod);
            }
        }
    }
    out
}

/// Conjugation automorphism `σ_{-1}(X) = -X^{d-1}` over stack `SignedFixed20` polynomial coefficients.
fn conjugate_fixed20(poly: &[SignedFixed20]) -> Vec<SignedFixed20> {
    let d = poly.len();
    let mut out = Vec::with_capacity(d);
    if let Some(&c0) = poly.first() {
        out.push(c0);
    }
    for i in 1..d {
        let src_idx = d.saturating_sub(i);
        let term = poly
            .get(src_idx)
            .copied()
            .map_or_else(SignedFixed20::zero, SignedFixed20::negated);
        out.push(term);
    }
    out
}

/// Evaluates `S38` `X_0 = ∅` statistical-binding inequalities `(2 * B_bar + 1)^2 < modulus` and
/// `modulus^n >= 4 * (2 * B_bar + 1)^{2 * (m_1 + m_2)}` in exact multi-limb integer arithmetic.
pub(super) fn satisfies_s38_statistical_binding(
    b_bar: u64,
    ajtai_rows_n: usize,
    ajtai_cols_m1: usize,
    randomness_cols_m2: usize,
    modulus: u128,
) -> bool {
    let Some(two_b_plus_one) = u128::from(b_bar)
        .checked_mul(2)
        .and_then(|v| v.checked_add(1))
    else {
        return false;
    };
    let Some(sq) = two_b_plus_one.checked_mul(two_b_plus_one) else {
        return false;
    };
    if sq >= modulus {
        return false;
    }
    let Some(m_sum) = ajtai_cols_m1.checked_add(randomness_cols_m2) else {
        return false;
    };
    let Some(exp_rhs) = m_sum.checked_mul(2) else {
        return false;
    };

    let lhs = BigUintLe::from_u128(modulus).pow_usize(ajtai_rows_n);
    let base_rhs = BigUintLe::from_u128(two_b_plus_one).pow_usize(exp_rhs);
    let rhs = base_rhs.mul_uint(&BigUintLe::from_u64(4));
    lhs.cmp_uint(&rhs) != Ordering::Less
}

/// Verifies `E77` Lemma 2.15's operator-norm bound as the exact multi-limb integer inequality
/// `‖σ_{-1}(c^{32}) * c^{32}‖_1 <= challenge_eta^{64}` with zero floating-point operations.
pub(super) fn satisfies_challenge_operator_norm_eta64(coeffs: &[i64], challenge_eta: u64) -> bool {
    let c1: Vec<i128> = coeffs.iter().map(|&c| i128::from(c)).collect();
    let c2 = negacyclic_square_i128(&c1);
    let c4 = negacyclic_square_i128(&c2);
    let mut power: Vec<SignedFixed20> = c4.into_iter().map(SignedFixed20::from_i128).collect();
    // 3 remaining squarings: c^4 -> c^8 -> c^16 -> c^32 (CHALLENGE_NORM_POWER_K == 32).
    for _ in 0..3_usize {
        power = negacyclic_mul_fixed20(&power, &power);
    }
    let conj_power = conjugate_fixed20(&power);
    let product = negacyclic_mul_fixed20(&conj_power, &power);

    let mut l1_norm = SignedFixed20::zero();
    for entry in &product {
        let abs_entry = SignedFixed20 {
            negative: false,
            len: entry.len,
            limbs: entry.limbs,
        };
        l1_norm.add_assign_signed(&abs_entry);
    }
    let l1_big = BigUintLe {
        limbs: l1_norm.limbs[..l1_norm.len].to_vec(),
    };
    let eta_64 = BigUintLe::from_u64(challenge_eta).pow_usize(CHALLENGE_NORM_EXPONENT);
    l1_big.cmp_uint(&eta_64) != Ordering::Greater
}
