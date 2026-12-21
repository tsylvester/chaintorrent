//! Validated [`super::Lnp22VeExactNormBounds`] constructor, getters, claim-bound lookup, and signed bit-packing
//! wire-width layout helpers for [`super`].

use zeroize::Zeroize;

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopModulusRing, AbdlopParameterSet, AbdlopRingElement,
};
use crate::discrete_gaussian::{GAUSSIAN_TAILCUT_MULTIPLIER, GaussianWidth};
use crate::mlwe_envelope_pop::TERNARY_RADIX_BASE;
use crate::ntt_ring::{
    CyclotomicDegree, MAX_SECRET_PACKED_BOUND, RING_DEGREE_PRIMARY, SignedPolynomial,
    SignedPolynomialConstructorParams,
};

use super::crt_algebra::{crt_from_u64_slices, extract_crt_ring};
use super::interface::{
    Lnp22VeExactNormBounds, Lnp22VeExactNormBoundsConstructorParams,
    Lnp22VeExactNormBoundsTryNewReturn, Lnp22VeExactNormClaimKind, Lnp22VeProverError,
};
use super::parameter_set::{
    COMMITMENT_FIELD_FRAME_OVERHEAD_BYTES, CRT_ELEMENT_U64LE_BYTES, PROOF_TRANSCRIPT_HEADER_BYTES,
};

impl Lnp22VeExactNormBounds {
    /// Validates positive, ordered, wrap-free exact (`c_bar = 1, α_slack = 1`) `L_∞` and squared `L_2` norm bounds (`X29`).
    pub fn try_new(
        params: Lnp22VeExactNormBoundsConstructorParams,
    ) -> Lnp22VeExactNormBoundsTryNewReturn {
        let half_p = params.modulus.checked_sub(1).and_then(|v| v.checked_div(2));
        let cred_ceil = params
            .modulus
            .checked_sub(5)
            .and_then(|v| v.checked_div(16));
        let (Some(max_ahead_allow), Some(max_cred_allow)) = (half_p, cred_ceil) else {
            return Err(Lnp22VeProverError::ExactNormThresholdInvalid);
        };
        if params.max_a_head_linf == 0
            || params.max_a_head_linf > max_ahead_allow
            || params.max_credential_linf < params.max_a_head_linf
            || params.max_credential_linf > max_cred_allow
            || params.max_coset_r_linf == 0
            || params.max_coset_r_linf > MAX_SECRET_PACKED_BOUND
        {
            return Err(Lnp22VeProverError::ExactNormThresholdInvalid);
        }

        let ahead_sq_ceil = u128::from(max_ahead_allow).saturating_mul(u128::from(max_ahead_allow));
        let cred_sq_ceil = u128::from(max_cred_allow).saturating_mul(u128::from(max_cred_allow));
        let all_positive = params.max_a_head_l2_squared > 0
            && params.max_credential_l2_squared > 0
            && params.max_b1_l2_squared > 0
            && params.max_phi1_l2_squared > 0
            && params.max_phi2_l2_squared > 0
            && params.max_w_perp_l2_squared > 0
            && params.max_kem_coins_l2_squared > 0
            && params.max_stream_noise_l2_squared > 0;
        if !all_positive
            || params.max_a_head_l2_squared > ahead_sq_ceil
            || params.max_credential_l2_squared > cred_sq_ceil
        {
            return Err(Lnp22VeProverError::ExactNormThresholdInvalid);
        }

        Ok(Self {
            max_a_head_linf: params.max_a_head_linf,
            max_credential_linf: params.max_credential_linf,
            max_coset_r_linf: params.max_coset_r_linf,
            max_a_head_l2_squared: params.max_a_head_l2_squared,
            max_credential_l2_squared: params.max_credential_l2_squared,
            max_b1_l2_squared: params.max_b1_l2_squared,
            max_phi1_l2_squared: params.max_phi1_l2_squared,
            max_phi2_l2_squared: params.max_phi2_l2_squared,
            max_w_perp_l2_squared: params.max_w_perp_l2_squared,
            max_kem_coins_l2_squared: params.max_kem_coins_l2_squared,
            max_stream_noise_l2_squared: params.max_stream_noise_l2_squared,
        })
    }

    /// Inclusive `‖a_head‖_∞` ceiling.
    #[must_use]
    pub const fn max_a_head_linf(&self) -> u64 {
        self.max_a_head_linf
    }

    /// Inclusive `‖e‖_∞` ceiling across `e = (a_head, e_{rest})`.
    #[must_use]
    pub const fn max_credential_linf(&self) -> u64 {
        self.max_credential_linf
    }

    /// Inclusive `‖r‖_∞` ceiling on transfer coset perturbation `r`.
    #[must_use]
    pub const fn max_coset_r_linf(&self) -> u64 {
        self.max_coset_r_linf
    }

    /// Inclusive exact squared `L2` ceiling on `a_head`.
    #[must_use]
    pub const fn max_a_head_l2_squared(&self) -> u128 {
        self.max_a_head_l2_squared
    }

    /// Inclusive exact squared `L2` ceiling on `e = (a_head, e_{rest})`.
    #[must_use]
    pub const fn max_credential_l2_squared(&self) -> u128 {
        self.max_credential_l2_squared
    }

    /// Inclusive exact squared `L2` ceiling on first hint scalar polynomial `b_1`.
    #[must_use]
    pub const fn max_b1_l2_squared(&self) -> u128 {
        self.max_b1_l2_squared
    }

    /// Inclusive exact squared `L2` ceiling on `Φ_1(e) = 2 * a - z_{top} * b_1`.
    #[must_use]
    pub const fn max_phi1_l2_squared(&self) -> u128 {
        self.max_phi1_l2_squared
    }

    /// Inclusive exact squared `L2` ceiling on `Φ_2(e) = m_2 * b_1 - 2 * b_2`.
    #[must_use]
    pub const fn max_phi2_l2_squared(&self) -> u128 {
        self.max_phi2_l2_squared
    }

    /// Inclusive exact squared `L2` ceiling on `w_⊥(e) = g_d * e - d_{pub} * ⟨d_{pub}, e⟩_R`.
    #[must_use]
    pub const fn max_w_perp_l2_squared(&self) -> u128 {
        self.max_w_perp_l2_squared
    }

    /// Inclusive exact squared `L2` ceiling on `(r_{kem, 0}, e_{kem, 0}, e_{kem, 1})`.
    #[must_use]
    pub const fn max_kem_coins_l2_squared(&self) -> u128 {
        self.max_kem_coins_l2_squared
    }

    /// Inclusive exact squared `L2` ceiling on `E81` payload stream noise `e_{str}`.
    #[must_use]
    pub const fn max_stream_noise_l2_squared(&self) -> u128 {
        self.max_stream_noise_l2_squared
    }
}

/// Maps any [`Lnp22VeExactNormClaimKind`] to its configured squared `L2` ceiling in [`Lnp22VeExactNormBounds`].
pub(super) const fn claim_bound_from_norm_bounds(
    bounds: &Lnp22VeExactNormBounds,
    claim_kind: Lnp22VeExactNormClaimKind,
) -> u128 {
    match claim_kind {
        Lnp22VeExactNormClaimKind::HeadSyndromeAHead => bounds.max_a_head_l2_squared(),
        Lnp22VeExactNormClaimKind::FullCredentialVector => bounds.max_credential_l2_squared(),
        Lnp22VeExactNormClaimKind::ScalarHintB1 => bounds.max_b1_l2_squared(),
        Lnp22VeExactNormClaimKind::LinearInvariantPhi1 => bounds.max_phi1_l2_squared(),
        Lnp22VeExactNormClaimKind::LinearInvariantPhi2 => bounds.max_phi2_l2_squared(),
        Lnp22VeExactNormClaimKind::OrthogonalInvariantWPerp => bounds.max_w_perp_l2_squared(),
        Lnp22VeExactNormClaimKind::EnvelopeKemCoins => bounds.max_kem_coins_l2_squared(),
        Lnp22VeExactNormClaimKind::StreamMaskNoise => bounds.max_stream_noise_l2_squared(),
    }
}

/// Computes the exact bit width required by `ILatticeRingCapability::pack_signed_bit_packed_polynomial` for `bound`.
pub(super) const fn signed_pack_bit_width_u64(bound: u64) -> u32 {
    let two_bound = bound.saturating_mul(2);
    u64::BITS.saturating_sub(two_bound.leading_zeros())
}

/// Computes `ceil(width.numerator / width.denominator)` in checked integer arithmetic.
fn ceil_gaussian_width_u64(width: GaussianWidth) -> Option<u64> {
    let num = u128::from(width.numerator());
    let den = u128::from(width.denominator());
    let adj = num.checked_add(den.saturating_sub(1))?;
    u64::try_from(adj.checked_div(den)?).ok()
}

/// Computes `floor(sqrt(n))` for `u128` via exact binary search with zero floating-point arithmetic.
pub(super) const fn floor_sqrt_u128(n: u128) -> u64 {
    let mut lo: u128 = 0;
    let mut hi: u128 = 1_u128 << 64;
    while lo < hi {
        let diff = hi.saturating_sub(lo);
        let mid = lo.saturating_add(diff.saturating_add(1).wrapping_shr(1));
        if let Some(sq) = mid.checked_mul(mid) {
            if sq <= n {
                lo = mid;
            } else {
                hi = mid.saturating_sub(1);
            }
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    let b = lo.to_le_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Exact signed-packing coefficient bounds across `z_1`, `z_2`, `z^{(e)}`, and `compression_hints`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WireSectionAbsBounds {
    pub(super) z1_abs: u64,
    pub(super) z2_abs: u64,
    pub(super) proj_abs: u64,
    pub(super) hint_abs: u64,
}

/// Precomputed signed bit-packing widths and fixed proof byte length for [`super::Lnp22VeParameterSet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WirePackLayout {
    pub(super) z1_bits: u32,
    pub(super) z2_bits: u32,
    pub(super) proj_bits: u32,
    pub(super) hint_bits: u32,
    pub(super) chal_bits: u32,
    pub(super) total_bytes: usize,
}

/// Computes `WireSectionAbsBounds` and verifies all lie in `1..=MAX_SECRET_PACKED_BOUND` (`hint_abs == 0` when `gamma_cut == 0`).
pub(super) fn compute_pack_abs_bounds(
    abdlop: &AbdlopParameterSet,
    norm_bounds: &Lnp22VeExactNormBounds,
) -> Result<WireSectionAbsBounds, Lnp22VeProverError> {
    let d_u64 = u64::try_from(RING_DEGREE_PRIMARY)
        .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let s1_ceil = ceil_gaussian_width_u64(abdlop.stdev_s1())
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let s2_ceil = ceil_gaussian_width_u64(abdlop.stdev_s2())
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;

    let y1_tail = s1_ceil
        .checked_mul(GAUSSIAN_TAILCUT_MULTIPLIER)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let cs1_tail = d_u64
        .checked_mul(abdlop.challenge_kappa())
        .and_then(|dk| dk.checked_mul(norm_bounds.max_credential_linf()))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let z1_abs = y1_tail
        .checked_add(cs1_tail)
        .filter(|&b| (1..=MAX_SECRET_PACKED_BOUND).contains(&b))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;

    let y2_tail = s2_ceil
        .checked_mul(GAUSSIAN_TAILCUT_MULTIPLIER)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let cs2_tail = d_u64
        .checked_mul(abdlop.challenge_kappa())
        .and_then(|dk| dk.checked_mul(abdlop.randomness_bound_nu()))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let z2_abs = y2_tail
        .checked_add(cs2_tail)
        .filter(|&b| (1..=MAX_SECRET_PACKED_BOUND).contains(&b))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;

    let proj_abs = {
        let root = floor_sqrt_u128(abdlop.max_projection_l2_squared());
        if !(1..=MAX_SECRET_PACKED_BOUND).contains(&root) {
            return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
        }
        root
    };

    let hint_abs = if abdlop.gamma_cut() > 0 {
        let q = abdlop.modulus_ring().modulus();
        let m = q
            .checked_sub(1)
            .and_then(|qm1| qm1.checked_div(u128::from(abdlop.gamma_cut())))
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        u64::try_from(m.wrapping_shr(1))
            .ok()
            .filter(|&b| (1..=MAX_SECRET_PACKED_BOUND).contains(&b))
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?
    } else {
        0
    };

    Ok(WireSectionAbsBounds {
        z1_abs,
        z2_abs,
        proj_abs,
        hint_abs,
    })
}

/// Computes `WirePackLayout` for `(abdlop, norm_bounds)`.
pub(super) fn compute_pack_widths_and_wire_length(
    abdlop: &AbdlopParameterSet,
    norm_bounds: &Lnp22VeExactNormBounds,
) -> Result<WirePackLayout, Lnp22VeProverError> {
    let bounds = compute_pack_abs_bounds(abdlop, norm_bounds)?;
    let z1_bits = signed_pack_bit_width_u64(bounds.z1_abs);
    let z2_bits = signed_pack_bit_width_u64(bounds.z2_abs);
    let proj_bits = signed_pack_bit_width_u64(bounds.proj_abs);
    let hint_bits = if bounds.hint_abs > 0 {
        signed_pack_bit_width_u64(bounds.hint_abs)
    } else {
        0
    };
    let chal_bits = signed_pack_bit_width_u64(abdlop.challenge_kappa());

    let poly_bytes = |bits: u32| -> Option<usize> {
        usize::try_from(bits)
            .ok()
            .and_then(|b| (RING_DEGREE_PRIMARY.wrapping_shr(3)).checked_mul(b))
    };

    let n = abdlop.ajtai_rows_n();
    let ell = abdlop.bdlop_rows_ell();
    let m1 = abdlop.ajtai_cols_m1();
    let m2 = abdlop.randomness_cols_m2();
    let z2_len = if abdlop.gamma_cut() > 0 {
        m2.saturating_sub(n)
    } else {
        m2
    };
    let proj_len = abdlop
        .projection_rows()
        .checked_div(RING_DEGREE_PRIMARY)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let half_lambda = abdlop
        .garbage_boost_lambda()
        .checked_div(2)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;

    let commit_bytes = n
        .checked_add(ell)
        .and_then(|ne| ne.checked_mul(CRT_ELEMENT_U64LE_BYTES))
        .and_then(|b| b.checked_add(COMMITMENT_FIELD_FRAME_OVERHEAD_BYTES))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let proj_bytes = poly_bytes(proj_bits)
        .and_then(|pb| pb.checked_mul(proj_len))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let garbage_bytes = half_lambda
        .checked_mul(CRT_ELEMENT_U64LE_BYTES)
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let quad_diff_bytes = CRT_ELEMENT_U64LE_BYTES;
    let w_high_bytes = match abdlop.regime() {
        AbdlopBindingRegime::CompressingRegimeB => n
            .checked_mul(CRT_ELEMENT_U64LE_BYTES)
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?,
        AbdlopBindingRegime::StatisticallyBindingRegimeA => 0,
    };
    let z1_bytes = poly_bytes(z1_bits)
        .and_then(|pb| pb.checked_mul(m1))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let z2_bytes = poly_bytes(z2_bits)
        .and_then(|pb| pb.checked_mul(z2_len))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    let hint_bytes = if hint_bits > 0 {
        poly_bytes(hint_bits)
            .and_then(|pb| pb.checked_mul(n))
            .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?
    } else {
        0
    };
    let chal_bytes = poly_bytes(chal_bits).ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;

    let total_bytes = PROOF_TRANSCRIPT_HEADER_BYTES
        .checked_add(commit_bytes)
        .and_then(|v| v.checked_add(proj_bytes))
        .and_then(|v| v.checked_add(garbage_bytes))
        .and_then(|v| v.checked_add(quad_diff_bytes))
        .and_then(|v| v.checked_add(w_high_bytes))
        .and_then(|v| v.checked_add(z1_bytes))
        .and_then(|v| v.checked_add(z2_bytes))
        .and_then(|v| v.checked_add(hint_bytes))
        .and_then(|v| v.checked_add(chal_bytes))
        .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?;

    Ok(WirePackLayout {
        z1_bits,
        z2_bits,
        proj_bits,
        hint_bits,
        chal_bits,
        total_bytes,
    })
}

/// Synthesizes `p_i = ∑_{j=0}^{bit_width - 1} 2^j X^j ∈ R_q` matching `decompose_exact_l2_norm_slack`.
pub(super) fn compute_power_weights_element(
    modulus_ring: &AbdlopModulusRing,
    bound_squared: u128,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let p = u128::from(crt.primary_ring().modulus());
    let q2 = u128::from(crt.auxiliary_ring().modulus());
    let bit_width = u128::BITS
        .saturating_sub(bound_squared.leading_zeros())
        .max(1);
    let required_bits = usize::try_from(bit_width)
        .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?
        .min(RING_DEGREE_PRIMARY);

    let mut p_coeffs = vec![0_u64; RING_DEGREE_PRIMARY];
    let mut q_coeffs = vec![0_u64; RING_DEGREE_PRIMARY];
    for j in 0..required_bits {
        let shift = u32::try_from(j).map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let weight = 1_u128.wrapping_shl(shift);
        if let Some(sp) = p_coeffs.get_mut(j) {
            *sp = u64::try_from(
                weight
                    .checked_rem(p)
                    .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?,
            )
            .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        }
        if let Some(sq) = q_coeffs.get_mut(j) {
            *sq = u64::try_from(
                weight
                    .checked_rem(q2)
                    .ok_or(Lnp22VeProverError::AbdlopConfigurationInvalid)?,
            )
            .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        }
    }
    crt_from_u64_slices(modulus_ring, p_coeffs, q_coeffs)
}

/// Packs `digits` into `∑_{j=0}^{ν_{env} - 1} 3^j · digits[j]` in exact checked signed arithmetic.
pub(super) fn pack_base3_signed_polynomials(
    digits: &[SignedPolynomial],
) -> Result<SignedPolynomial, Lnp22VeProverError> {
    let mut coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
    let mut power_3: i64 = 1;
    let radix = i64::try_from(TERNARY_RADIX_BASE)
        .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
    for poly in digits {
        for (slot, &d_val) in coeffs.iter_mut().zip(poly.coefficients().iter()) {
            let Some(term) = d_val.checked_mul(power_3) else {
                coeffs.as_mut_slice().zeroize();
                return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
            };
            let Some(next) = slot.checked_add(term) else {
                coeffs.as_mut_slice().zeroize();
                return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
            };
            *slot = next;
        }
        power_3 = power_3.saturating_mul(radix);
    }
    let res = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: coeffs.clone(),
    })
    .map_err(Lnp22VeProverError::LatticeRing);
    coeffs.as_mut_slice().zeroize();
    res
}
