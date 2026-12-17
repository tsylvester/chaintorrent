//! `E77` Fig. 17–18 `Power2Round_q`, `Decompose_q`, and bijective half-open `(-m/2, m/2]` `MakeGHint_q` / `UseGHint_q`
//! pure-integer residue decomposition helpers.

use zeroize::Zeroize;

/// Named `(r_1, r_0)` split returned by [`power2_round_q`] (`r = 2^D * r_1 + r_0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Zeroize)]
pub(super) struct Power2RoundSplit {
    /// High-bits quotient `r_1 ∈ [0, q)`.
    pub(super) high_r1: u128,
    /// Low-bits signed remainder `r_0 ∈ (-2^{D-1}, 2^{D-1}]`.
    pub(super) low_r0: i64,
}

/// Evaluates `Power2Round_q(r, d_cut_bits)` (`E77` Fig. 17: `r = 2^D * r_1 + r_0` with `r_0 ∈ (-2^{D-1}, 2^{D-1}]`).
pub(super) fn power2_round_q(r: u128, d_cut_bits: u32) -> Power2RoundSplit {
    if d_cut_bits == 0 {
        return Power2RoundSplit {
            high_r1: r,
            low_r0: 0,
        };
    }
    let two_pow_d = 1_u128.wrapping_shl(d_cut_bits);
    let half = 1_u128.wrapping_shl(d_cut_bits.saturating_sub(1));
    let rem = r.checked_rem(two_pow_d).unwrap_or(0);
    if rem <= half {
        let low_r0 = i64::try_from(rem).unwrap_or(0);
        let high_r1 = r.saturating_sub(rem).wrapping_shr(d_cut_bits);
        Power2RoundSplit { high_r1, low_r0 }
    } else {
        let neg_mag = two_pow_d.saturating_sub(rem);
        let low_r0 = i64::try_from(neg_mag).unwrap_or(0).saturating_neg();
        let high_r1 = r
            .saturating_sub(rem)
            .wrapping_shr(d_cut_bits)
            .saturating_add(1);
        Power2RoundSplit { high_r1, low_r0 }
    }
}

/// Named `(r_1, r_0)` split returned by [`decompose_q`] (`r ≡ γ * r_1 + r_0 mod q`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Zeroize)]
pub(super) struct DecomposeSplit {
    /// High-bits bucket index `r_1 ∈ [0, m)` (`m = (q - 1) / γ`).
    pub(super) high_r1: u128,
    /// Low-bits signed remainder `r_0 ∈ [-γ / 2, γ / 2]`.
    pub(super) low_r0: i64,
}

/// Evaluates `Decompose_q(r, gamma_cut)` (`E77` Fig. 17, wrapping `r - r_0 == q - 1` to `(0, r_0 - 1)`).
pub(super) fn decompose_q(r: u128, gamma_cut: u64, modulus: u128) -> DecomposeSplit {
    let gamma_128 = u128::from(gamma_cut);
    let half_gamma = gamma_128.checked_div(2).unwrap_or(1);
    let rem = r.checked_rem(gamma_128).unwrap_or(0);
    let (r0_init, r_minus_r0) = if rem <= half_gamma {
        let r0 = i64::try_from(rem).unwrap_or(0);
        (r0, r.saturating_sub(rem))
    } else {
        let neg_mag = gamma_128.saturating_sub(rem);
        let r0 = i64::try_from(neg_mag).unwrap_or(0).saturating_neg();
        (r0, r.saturating_add(neg_mag))
    };

    let q_minus_one = modulus.saturating_sub(1);
    if r_minus_r0 == q_minus_one {
        DecomposeSplit {
            high_r1: 0,
            low_r0: r0_init.saturating_sub(1),
        }
    } else {
        DecomposeSplit {
            high_r1: r_minus_r0.checked_div(gamma_128).unwrap_or(0),
            low_r0: r0_init,
        }
    }
}

/// Evaluates `MakeGHint_q(z, r, gamma_cut)` (`E77` Fig. 18) returning the unique half-open hint `h ∈ (-m/2, m/2]`
/// (`m = (q - 1) / gamma_cut`) such that `UseGHint_q(h, r, gamma_cut) == HighBits_q((r + z) mod q, gamma_cut)`.
pub(super) fn make_g_hint_q(z_coeff: i64, r_mod_q: u128, gamma_cut: u64, modulus: u128) -> i64 {
    let m = modulus
        .saturating_sub(1)
        .checked_div(u128::from(gamma_cut))
        .unwrap_or(1);
    let r1 = decompose_q(r_mod_q, gamma_cut, modulus).high_r1;
    let z_mod_q = if z_coeff >= 0 {
        u128::try_from(z_coeff)
            .unwrap_or(0)
            .checked_rem(modulus)
            .unwrap_or(0)
    } else {
        let abs_mod = u128::from(z_coeff.unsigned_abs())
            .checked_rem(modulus)
            .unwrap_or(0);
        if abs_mod == 0 {
            0
        } else {
            modulus.saturating_sub(abs_mod)
        }
    };
    let r_plus_z = r_mod_q
        .saturating_add(z_mod_q)
        .checked_rem(modulus)
        .unwrap_or(0);
    let v1 = decompose_q(r_plus_z, gamma_cut, modulus).high_r1;

    let diff = v1
        .saturating_add(m)
        .saturating_sub(r1)
        .checked_rem(m)
        .unwrap_or(0);
    let half_m = m.checked_div(2).unwrap_or(0);
    if diff <= half_m {
        i64::try_from(diff).unwrap_or(0)
    } else {
        let neg_mag = m.saturating_sub(diff);
        i64::try_from(neg_mag).unwrap_or(0).saturating_neg()
    }
}

/// Evaluates `UseGHint_q(h, r, gamma_cut)` (`E77` Fig. 18) over the bijective half-open residue system `(-m/2, m/2]`.
pub(super) fn use_g_hint_q(hint: i64, r_mod_q: u128, gamma_cut: u64, modulus: u128) -> u128 {
    let m = modulus
        .saturating_sub(1)
        .checked_div(u128::from(gamma_cut))
        .unwrap_or(1);
    let r1 = decompose_q(r_mod_q, gamma_cut, modulus).high_r1;
    let hint_mod_m = if hint >= 0 {
        u128::try_from(hint)
            .unwrap_or(0)
            .checked_rem(m)
            .unwrap_or(0)
    } else {
        let abs_mod = u128::from(hint.unsigned_abs()).checked_rem(m).unwrap_or(0);
        if abs_mod == 0 {
            0
        } else {
            m.saturating_sub(abs_mod)
        }
    };
    r1.saturating_add(hint_mod_m).checked_rem(m).unwrap_or(0)
}
