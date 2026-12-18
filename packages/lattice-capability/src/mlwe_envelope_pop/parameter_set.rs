//! Validated [`super::MlweEnvelopeParameterSet`] construction, verified `E93`/`E94` presets, and accessors.

use protocol_products::credential_forms::{
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
};
use protocol_products::envelope_and_pop_forms::{
    MAX_MLWE_ENVELOPE_CT_KEM_BYTES, MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
    MAX_MLWE_PUBLIC_VECTOR_TB_BYTES, MAX_MLWE_SECRET_KEY_BYTES, MAX_MLWE_WRAP_COINS_BYTES,
    MIN_MLWE_ENVELOPE_CT_KEM_BYTES, MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
    MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MIN_MLWE_SECRET_KEY_BYTES, MIN_MLWE_WRAP_COINS_BYTES,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopModulusRing, AbdlopModulusRingConstructorParams,
    AbdlopModulusRingSource, AbdlopParameterSet, AbdlopParameterSetConstructorParams,
    MAX_EVALUATION_RELATIONS,
};
use crate::discrete_gaussian::{
    CBD2_ABS_BOUND, GaussianWidth, GaussianWidthConstructorParams, TERNARY_ABS_BOUND,
};
use crate::ntt_ring::{
    C12_CAT3_CS_P, C12_CAT3_STAT_P, C12_CAT5_CS_P, C12_CAT5_STAT_P, CompositeCrtRingDescriptor,
    CompositeCrtRingDescriptorConstructorParams, CyclotomicDegree, MAX_MODULE_DIMENSION,
    ModulusSplittingKind, PrimeRingDescriptor, PrimeRingDescriptorConstructorParams,
    RING_DEGREE_PRIMARY,
};

use super::interface::{
    C12_CAT3_CS_E_REST_LEN, C12_CAT3_STAT_E_REST_LEN, C12_CAT5_CS_E_REST_LEN,
    C12_CAT5_STAT_E_REST_LEN, DEFAULT_C12_PAYLOAD_ABS_BOUND, MAX_MLWE_NU_ENV,
    MAX_POP_REJECTION_TRIALS, MIN_MLWE_NU_ENV, MLWE_CAT3_NU_ENV, MLWE_CAT5_NU_ENV,
    MlweEnvelopeParameterSet, MlweEnvelopeParameterSetConstructorParams,
    MlweEnvelopeParameterSetTryNewReturn, MlweEnvelopePopError, MlwePackedComponent,
    MlweParameterPreset, MlweSecurityCategory, POP_BIMODAL_SIGN_EVALUATION_COUNT,
    POP_EXACT_NORM_EVALUATION_COUNT, TERNARY_RADIX_BASE,
};

pub(super) const fn required_signed_bit_width_u64(coefficient_bound: u64) -> u32 {
    let two_bound = coefficient_bound.saturating_mul(2);
    u64::BITS.saturating_sub(two_bound.leading_zeros())
}

pub(super) fn poly_packed_bytes_d256(bit_width: u32) -> Option<usize> {
    let width_usize = usize::try_from(bit_width).ok()?;
    (RING_DEGREE_PRIMARY.wrapping_shr(3)).checked_mul(width_usize)
}

fn check_product_width(
    component: MlwePackedComponent,
    min_bytes: usize,
    max_bytes: usize,
    actual_bytes: usize,
) -> Result<(), MlweEnvelopePopError> {
    if actual_bytes < min_bytes || actual_bytes > max_bytes {
        return Err(MlweEnvelopePopError::PackedWidthOutsideProductBounds {
            component,
            min_bytes,
            max_bytes,
            actual_bytes,
        });
    }
    Ok(())
}

/// Computes `odd_modulus^{-1} mod 1024` via 4 Newton-Hensel lifting iterations (`x_{k+1} = x_k * (2 - a * x_k)`).
const fn inv_mod_1024(odd_modulus: u64) -> u64 {
    let a = odd_modulus & 1_023;
    let mut x: u64 = 1;
    let mut step: usize = 0;
    while step < 4 {
        let ax = a.wrapping_mul(x) & 1_023;
        let factor = 2_u64.wrapping_add(1_024).wrapping_sub(ax) & 1_023;
        x = x.wrapping_mul(factor) & 1_023;
        step = step.wrapping_add(1);
    }
    x
}

fn find_verified_pop_auxiliary_ring(
    primary_modulus: u64,
) -> Result<PrimeRingDescriptor, MlweEnvelopePopError> {
    let target_rem = inv_mod_1024(primary_modulus);
    let base: u64 = 1_u64 << 36;
    let mut k: u64 = 0;
    while k < 4_096 {
        let candidate = base
            .saturating_add(k.saturating_mul(1_024))
            .saturating_add(target_rem);
        if candidate != primary_modulus
            && let Ok(ring) = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
                degree: CyclotomicDegree::Primary256,
                modulus: candidate,
            })
            && ring.splitting_kind() == ModulusSplittingKind::FiveModEight
        {
            return Ok(ring);
        }
        k = k.saturating_add(1);
    }
    Err(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)
}

impl MlweEnvelopeParameterSet {
    /// Validates `Primary256` `FiveModEight` ring structure, rank/tail bounds, zero-error base-`3` KEM and `E81`
    /// wrap-free scales, shared-product byte widths, and `0x09` `T1` PoP `CompositeCrt` `ABDLOP` invariants.
    pub fn try_new(
        params: MlweEnvelopeParameterSetConstructorParams,
    ) -> MlweEnvelopeParameterSetTryNewReturn {
        if params.payload_ring.degree() != CyclotomicDegree::Primary256 {
            return Err(MlweEnvelopePopError::PrimaryDegreeRequired {
                actual_degree: params.payload_ring.degree(),
            });
        }
        if params.payload_ring.splitting_kind() != ModulusSplittingKind::FiveModEight {
            return Err(MlweEnvelopePopError::ModulusSplittingNotFiveModEight {
                modulus: params.payload_ring.modulus(),
                actual_kind: params.payload_ring.splitting_kind(),
            });
        }
        if !(MIN_MLWE_NU_ENV..=MAX_MLWE_NU_ENV).contains(&params.nu_env) {
            return Err(MlweEnvelopePopError::RecipientRankOutOfBounds {
                min_nu_env: MIN_MLWE_NU_ENV,
                max_nu_env: MAX_MLWE_NU_ENV,
                actual_nu_env: params.nu_env,
            });
        }
        if params.e_rest_len == 0 || params.e_rest_len > MAX_MODULE_DIMENSION {
            return Err(MlweEnvelopePopError::PayloadDimensionOutOfBounds {
                min_len: 1,
                max_len: MAX_MODULE_DIMENSION,
                actual_len: params.e_rest_len,
            });
        }

        let p = params.payload_ring.modulus();
        let nu_u32 = u32::try_from(params.nu_env).unwrap_or(0);
        let nu_u64 = u64::try_from(params.nu_env).unwrap_or(0);
        let d_u64 = u64::try_from(RING_DEGREE_PRIMARY).unwrap_or(256);
        let max_kem_noise = nu_u64
            .checked_mul(8)
            .and_then(|v| v.checked_mul(d_u64))
            .and_then(|v| v.checked_add(2))
            .unwrap_or(u64::MAX);
        let required_strict_lower_bound = max_kem_noise.saturating_mul(2);
        let kem_message_scale = TERNARY_RADIX_BASE
            .checked_pow(nu_u32)
            .and_then(|span| p.checked_div(span))
            .unwrap_or(0);
        if required_strict_lower_bound >= kem_message_scale {
            return Err(MlweEnvelopePopError::KemModulusTooSmallForZeroError {
                modulus: p,
                nu_env: params.nu_env,
                kem_message_scale,
                required_strict_lower_bound,
            });
        }

        let max_payload_abs_bound = p
            .checked_sub(5)
            .and_then(|v| v.checked_div(16))
            .unwrap_or(0);
        if params.payload_abs_bound == 0 || params.payload_abs_bound > max_payload_abs_bound {
            return Err(MlweEnvelopePopError::PayloadBoundExceedsWrapFreeLimit {
                modulus: p,
                max_payload_abs_bound,
                actual_payload_abs_bound: params.payload_abs_bound,
            });
        }

        let mod_poly_bytes = poly_packed_bytes_d256(params.payload_ring.modulus_bits())
            .ok_or(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)?;
        let cbd2_poly_bytes = poly_packed_bytes_d256(required_signed_bit_width_u64(CBD2_ABS_BOUND))
            .ok_or(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)?;
        let ternary_poly_bytes =
            poly_packed_bytes_d256(required_signed_bit_width_u64(TERNARY_ABS_BOUND))
                .ok_or(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)?;
        let e_rest_poly_bytes =
            poly_packed_bytes_d256(required_signed_bit_width_u64(params.payload_abs_bound))
                .ok_or(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)?;

        let t_b_packed_bytes = params.nu_env.saturating_mul(mod_poly_bytes);
        let secret_key_packed_bytes = params.nu_env.saturating_mul(cbd2_poly_bytes);
        let ct_kem_packed_bytes = params
            .nu_env
            .saturating_add(1)
            .saturating_mul(mod_poly_bytes);
        let ct_pay_packed_bytes = params.e_rest_len.saturating_mul(mod_poly_bytes);
        let e_rest_packed_bytes = params.e_rest_len.saturating_mul(e_rest_poly_bytes);
        let cbd2_coin_polys = params
            .nu_env
            .saturating_mul(2)
            .saturating_add(1)
            .saturating_add(params.e_rest_len);
        let wrap_coins_packed_bytes = params
            .nu_env
            .saturating_mul(ternary_poly_bytes)
            .saturating_add(cbd2_coin_polys.saturating_mul(cbd2_poly_bytes));

        check_product_width(
            MlwePackedComponent::PublicVectorTb,
            MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
            MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
            t_b_packed_bytes,
        )?;
        check_product_width(
            MlwePackedComponent::SecretKeySb,
            MIN_MLWE_SECRET_KEY_BYTES,
            MAX_MLWE_SECRET_KEY_BYTES,
            secret_key_packed_bytes,
        )?;
        check_product_width(
            MlwePackedComponent::KemCiphertextCtKem,
            MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
            MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
            ct_kem_packed_bytes,
        )?;
        check_product_width(
            MlwePackedComponent::PayloadStreamCtPay,
            MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
            MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
            ct_pay_packed_bytes,
        )?;
        check_product_width(
            MlwePackedComponent::CredentialERest,
            MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            e_rest_packed_bytes,
        )?;
        check_product_width(
            MlwePackedComponent::WrapCoins,
            MIN_MLWE_WRAP_COINS_BYTES,
            MAX_MLWE_WRAP_COINS_BYTES,
            wrap_coins_packed_bytes,
        )?;

        let pop_ring = params.pop_abdlop.modulus_ring();
        let crt_primary_ok = match pop_ring.source() {
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                crt.degree() == CyclotomicDegree::Primary256
                    && crt.primary_ring() == &params.payload_ring
            }
            AbdlopModulusRingSource::SinglePrime(_) => false,
        };
        if !crt_primary_ok {
            return Err(MlweEnvelopePopError::PopAbdlopConfigurationInvalid);
        }

        let expected_m1 = params.nu_env.checked_mul(2).and_then(|v| v.checked_add(1));
        if Some(params.pop_abdlop.ajtai_cols_m1()) != expected_m1 {
            return Err(MlweEnvelopePopError::PopAbdlopConfigurationInvalid);
        }

        let proj_blocks = params
            .pop_abdlop
            .projection_rows()
            .checked_div(RING_DEGREE_PRIMARY);
        let half_lambda = params.pop_abdlop.garbage_boost_lambda().checked_div(2);
        let expected_ell = proj_blocks
            .and_then(|pb| half_lambda.and_then(|hl| pb.checked_add(hl)))
            .and_then(|v| v.checked_add(2));
        if Some(params.pop_abdlop.bdlop_rows_ell()) != expected_ell {
            return Err(MlweEnvelopePopError::PopAbdlopConfigurationInvalid);
        }

        let extra_evals =
            POP_BIMODAL_SIGN_EVALUATION_COUNT.saturating_add(POP_EXACT_NORM_EVALUATION_COUNT);
        let total_evals = params.pop_abdlop.projection_rows().checked_add(extra_evals);
        if total_evals.is_none_or(|te| te > MAX_EVALUATION_RELATIONS) {
            return Err(MlweEnvelopePopError::PopAbdlopConfigurationInvalid);
        }

        let q_pop = pop_ring.modulus();
        let min_cbd2_bound_squared = u128::from(nu_u64)
            .saturating_mul(8)
            .saturating_mul(u128::from(d_u64));
        let wrap_free_lhs = params
            .pop_bound_squared
            .checked_mul(3)
            .and_then(|v| v.checked_add(params.pop_abdlop.max_projection_l2_squared()));
        let p128 = u128::from(p);
        let p_squared = p128.saturating_mul(p128);
        let four_bound_sq = params.pop_bound_squared.checked_mul(4);
        if params.pop_bound_squared < min_cbd2_bound_squared
            || wrap_free_lhs.is_none_or(|lhs| lhs >= q_pop)
            || four_bound_sq.is_none_or(|fb| fb >= p_squared)
        {
            return Err(MlweEnvelopePopError::PopNormBoundInvalid {
                pop_bound_squared: params.pop_bound_squared,
                min_cbd2_bound_squared,
                pop_modulus: q_pop,
            });
        }

        if !(1..=MAX_POP_REJECTION_TRIALS).contains(&params.max_pop_rejection_trials) {
            return Err(MlweEnvelopePopError::PopRejectionBudgetOutOfBounds {
                min_trials: 1,
                max_trials: MAX_POP_REJECTION_TRIALS,
                actual_trials: params.max_pop_rejection_trials,
            });
        }

        Ok(Self {
            security_category: params.security_category,
            payload_ring: params.payload_ring,
            nu_env: params.nu_env,
            e_rest_len: params.e_rest_len,
            payload_abs_bound: params.payload_abs_bound,
            kem_message_scale,
            max_kem_noise,
            pop_abdlop: params.pop_abdlop,
            pop_bound_squared: params.pop_bound_squared,
            max_pop_rejection_trials: params.max_pop_rejection_trials,
            t_b_packed_bytes,
            secret_key_packed_bytes,
            ct_kem_packed_bytes,
            ct_pay_packed_bytes,
            e_rest_packed_bytes,
            wrap_coins_packed_bytes,
        })
    }

    /// Instantiates the verified `E93`/`E94` `PrimeRingDescriptor`, `CompositeCrtRingDescriptor`, and QROM
    /// `CompressingRegimeB` `AbdlopParameterSet` for `preset` and validates via [`MlweEnvelopeParameterSet::try_new`].
    pub fn from_preset(preset: MlweParameterPreset) -> MlweEnvelopeParameterSetTryNewReturn {
        let (security_category, modulus, nu_env, e_rest_len, ajtai_rows_n) = match preset {
            MlweParameterPreset::Cat3SubgaussianFo => (
                MlweSecurityCategory::Cat3,
                C12_CAT3_STAT_P,
                MLWE_CAT3_NU_ENV,
                C12_CAT3_STAT_E_REST_LEN,
                2_usize,
            ),
            MlweParameterPreset::Cat3CauchySchwarzZeroError => (
                MlweSecurityCategory::Cat3,
                C12_CAT3_CS_P,
                MLWE_CAT3_NU_ENV,
                C12_CAT3_CS_E_REST_LEN,
                2_usize,
            ),
            MlweParameterPreset::Cat5SubgaussianFo => (
                MlweSecurityCategory::Cat5,
                C12_CAT5_STAT_P,
                MLWE_CAT5_NU_ENV,
                C12_CAT5_STAT_E_REST_LEN,
                3_usize,
            ),
            MlweParameterPreset::Cat5CauchySchwarzZeroError => (
                MlweSecurityCategory::Cat5,
                C12_CAT5_CS_P,
                MLWE_CAT5_NU_ENV,
                C12_CAT5_CS_E_REST_LEN,
                3_usize,
            ),
        };

        let payload_ring = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
            degree: CyclotomicDegree::Primary256,
            modulus,
        })
        .map_err(MlweEnvelopePopError::LatticeRing)?;
        let auxiliary_ring = find_verified_pop_auxiliary_ring(modulus)?;
        let crt_ring =
            CompositeCrtRingDescriptor::try_new(CompositeCrtRingDescriptorConstructorParams {
                primary_ring: payload_ring.clone(),
                auxiliary_ring,
            })
            .map_err(MlweEnvelopePopError::LatticeRing)?;
        let modulus_ring = AbdlopModulusRing::try_new(AbdlopModulusRingConstructorParams {
            source: AbdlopModulusRingSource::CompositeCrt(crt_ring),
        })
        .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

        let stdev_s1 = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: 32_768,
            denominator: 1,
        })
        .map_err(MlweEnvelopePopError::DiscreteGaussian)?;
        let stdev_s2 = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: 65_536,
            denominator: 1,
        })
        .map_err(MlweEnvelopePopError::DiscreteGaussian)?;
        let stdev_projection = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: 4_096,
            denominator: 1,
        })
        .map_err(MlweEnvelopePopError::DiscreteGaussian)?;

        let ajtai_cols_m1 = nu_env.saturating_mul(2).saturating_add(1);
        let projection_rows = RING_DEGREE_PRIMARY;
        let garbage_boost_lambda: usize = 4;
        let bdlop_rows_ell: usize = 5;
        let randomness_cols_m2 = ajtai_rows_n.saturating_add(1);
        let m1_u128 = u128::try_from(ajtai_cols_m1).unwrap_or(9);
        let m2_u128 = u128::try_from(randomness_cols_m2).unwrap_or(4);
        let s1_sq = 32_768_u128.saturating_mul(32_768);
        let s2_sq = 65_536_u128.saturating_mul(65_536);
        let proj_sq = 4_096_u128.saturating_mul(4_096);

        let pop_abdlop = AbdlopParameterSet::try_new(AbdlopParameterSetConstructorParams {
            regime: AbdlopBindingRegime::CompressingRegimeB,
            modulus_ring,
            ajtai_rows_n,
            ajtai_cols_m1,
            bdlop_rows_ell,
            randomness_cols_m2,
            randomness_bound_nu: 1,
            d_cut_bits: 2,
            gamma_cut: 1_024,
            challenge_kappa: 1,
            challenge_eta: 96,
            projection_rows,
            garbage_boost_lambda,
            stat_binding_b_bar: None,
            stdev_s1,
            stdev_s2,
            stdev_projection,
            max_z1_l2_squared: m1_u128
                .saturating_mul(256)
                .saturating_mul(16)
                .saturating_mul(s1_sq),
            max_z2_l2_squared: m2_u128
                .saturating_mul(256)
                .saturating_mul(16)
                .saturating_mul(s2_sq),
            max_projection_l2_squared: 256_u128.saturating_mul(16).saturating_mul(proj_sq),
        })
        .map_err(MlweEnvelopePopError::AbdlopCommitment)?;

        let pop_bound_squared = u128::try_from(nu_env)
            .unwrap_or(4)
            .saturating_mul(8)
            .saturating_mul(256);

        Self::try_new(MlweEnvelopeParameterSetConstructorParams {
            security_category,
            payload_ring,
            nu_env,
            e_rest_len,
            payload_abs_bound: DEFAULT_C12_PAYLOAD_ABS_BOUND,
            pop_abdlop,
            pop_bound_squared,
            max_pop_rejection_trials: MAX_POP_REJECTION_TRIALS,
        })
    }

    /// Returns the validated [`MlweSecurityCategory`].
    #[must_use]
    pub const fn security_category(&self) -> MlweSecurityCategory {
        self.security_category
    }

    /// Borrows the validated `Primary256` `FiveModEight` payload [`PrimeRingDescriptor`] `R_p`.
    #[must_use]
    pub const fn payload_ring(&self) -> &PrimeRingDescriptor {
        &self.payload_ring
    }

    /// Returns the recipient `Module-LWE` rank `ν_{env}`.
    #[must_use]
    pub const fn nu_env(&self) -> usize {
        self.nu_env
    }

    /// Returns the `I_ν`-omitted `C12-MP` credential tail length `μ - ν`.
    #[must_use]
    pub const fn e_rest_len(&self) -> usize {
        self.e_rest_len
    }

    /// Returns the inclusive credential tail coefficient amplitude bound `<= (p - 5) / 16`.
    #[must_use]
    pub const fn payload_abs_bound(&self) -> u64 {
        self.payload_abs_bound
    }

    /// Returns the balanced base-`3` KEM scaling factor `Δ_{kem} = ⌊p / 3^{ν_{env}}⌋`.
    #[must_use]
    pub const fn kem_message_scale(&self) -> u64 {
        self.kem_message_scale
    }

    /// Returns the inclusive worst-case KEM noise bound `8 * ν_{env} * 256 + 2`.
    #[must_use]
    pub const fn max_kem_noise(&self) -> u64 {
        self.max_kem_noise
    }

    /// Borrows the validated `CompositeCrt(p, q_{2, pop})` [`AbdlopParameterSet`] for `0x09` `T1` PoP.
    #[must_use]
    pub const fn pop_abdlop(&self) -> &AbdlopParameterSet {
        &self.pop_abdlop
    }

    /// Returns the exact squared `L2` bound `B_{pop}^2` on `(s_B, e_B)`.
    #[must_use]
    pub const fn pop_bound_squared(&self) -> u128 {
        self.pop_bound_squared
    }

    /// Returns the deterministic `T1` PoP rejection-sampling trial budget (`1..=256`).
    #[must_use]
    pub const fn max_pop_rejection_trials(&self) -> usize {
        self.max_pop_rejection_trials
    }

    /// Returns the exact bit-packed byte width of public vector `t_B`.
    #[must_use]
    pub const fn t_b_packed_bytes(&self) -> usize {
        self.t_b_packed_bytes
    }

    /// Returns the exact signed bit-packed byte width of short secret key `s_B`.
    #[must_use]
    pub const fn secret_key_packed_bytes(&self) -> usize {
        self.secret_key_packed_bytes
    }

    /// Returns the exact bit-packed byte width of `ct_{kem} = (u_{kem}, v_{kem})`.
    #[must_use]
    pub const fn ct_kem_packed_bytes(&self) -> usize {
        self.ct_kem_packed_bytes
    }

    /// Returns the exact bit-packed byte width of `ct_{pay}`.
    #[must_use]
    pub const fn ct_pay_packed_bytes(&self) -> usize {
        self.ct_pay_packed_bytes
    }

    /// Returns the exact signed bit-packed byte width of `e_{rest}`.
    #[must_use]
    pub const fn e_rest_packed_bytes(&self) -> usize {
        self.e_rest_packed_bytes
    }

    /// Returns the exact signed bit-packed byte width of sampled wrap coins.
    #[must_use]
    pub const fn wrap_coins_packed_bytes(&self) -> usize {
        self.wrap_coins_packed_bytes
    }
}
