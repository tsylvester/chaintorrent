//! Core-SVP BKZ verified `E93` `CompressingRegimeB` and `StatisticallyBindingRegimeA` preset synthesis for
//! [`super::Lnp22VeParameterSet::from_preset`].

use protocol_products::credential_forms::AlgebraicCapabilityChoice;

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopModulusRing, AbdlopModulusRingConstructorParams,
    AbdlopModulusRingSource, AbdlopParameterSet, AbdlopParameterSetConstructorParams,
};
use crate::discrete_gaussian::{GaussianWidth, GaussianWidthConstructorParams};
use crate::mlwe_envelope_pop::{
    C12_CAT3_CS_E_REST_LEN, C12_CAT3_STAT_E_REST_LEN, C12_CAT5_CS_E_REST_LEN,
    C12_CAT5_STAT_E_REST_LEN, DEFAULT_C12_PAYLOAD_ABS_BOUND, MLWE_CAT3_NU_ENV, MLWE_CAT5_NU_ENV,
};
use crate::ntt_ring::{
    C12_CAT3_CS_P, C12_CAT3_STAT_P, C12_CAT5_CS_P, C12_CAT5_STAT_P, CompositeCrtRingDescriptor,
    CompositeCrtRingDescriptorConstructorParams, CyclotomicDegree, MAX_PRIME_MODULUS,
    ModulusSplittingKind, PrimeRingDescriptor, PrimeRingDescriptorConstructorParams,
    RING_DEGREE_PRIMARY,
};

use super::interface::{
    Lnp22VeExactNormBounds, Lnp22VeExactNormBoundsConstructorParams, Lnp22VeHintInvariantKind,
    Lnp22VeParameterPreset, Lnp22VeParameterSet, Lnp22VeParameterSetConstructorParams,
    Lnp22VeParameterSetTryNewReturn, Lnp22VeProverError,
};

/// `CompressingRegimeB` `Decompose_q` / `MakeGHint_q` divisor `2^{37}` (`137_438_953_472`).
const REGIME_B_GAMMA_CUT: u64 = 1_u64 << 37;
/// Bitmask `2^{37} - 1` used in Newton-Hensel modular inversion modulo `REGIME_B_GAMMA_CUT`.
const REGIME_B_GAMMA_MASK: u64 = REGIME_B_GAMMA_CUT - 1;

/// Extracts the low `64` bits of a `u128` without numeric `as` casts.
const fn floor_low_u64(val: u128) -> u64 {
    let b = val.to_le_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Computes `odd_modulus^{-1} mod 2^{37}` via 6 Newton-Hensel lifting iterations.
fn inv_mod_2_pow_37(odd_modulus: u64) -> u64 {
    let a = odd_modulus & REGIME_B_GAMMA_MASK;
    let mut x: u64 = 1;
    let mut step: usize = 0;
    while step < 6 {
        let ax = u128::from(a).wrapping_mul(u128::from(x));
        let ax_masked = floor_low_u64(ax) & REGIME_B_GAMMA_MASK;
        let factor = 2_u64
            .wrapping_add(REGIME_B_GAMMA_CUT)
            .wrapping_sub(ax_masked)
            & REGIME_B_GAMMA_MASK;
        let nx = u128::from(x).wrapping_mul(u128::from(factor));
        x = floor_low_u64(nx) & REGIME_B_GAMMA_MASK;
        step = step.saturating_add(1);
    }
    x
}

/// Finds a deterministic `61`-bit `FiveModEight` prime `q_2` satisfying `p * q_2 ≡ 1 (mod 2^{37})`.
fn find_regime_b_auxiliary_ring(
    primary_modulus: u64,
) -> Result<PrimeRingDescriptor, Lnp22VeProverError> {
    let target_rem = inv_mod_2_pow_37(primary_modulus);
    let base_k: u64 = 1_u64 << 24;
    let mut offset: u64 = 0;
    while offset < 4_096 {
        let k = base_k.saturating_add(offset);
        let candidate = k
            .saturating_mul(REGIME_B_GAMMA_CUT)
            .saturating_add(target_rem);
        if candidate != primary_modulus
            && candidate <= MAX_PRIME_MODULUS
            && let Ok(ring) = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
                degree: CyclotomicDegree::Primary256,
                modulus: candidate,
            })
            && ring.splitting_kind() == ModulusSplittingKind::FiveModEight
        {
            return Ok(ring);
        }
        offset = offset.saturating_add(1);
    }
    Err(Lnp22VeProverError::AbdlopConfigurationInvalid)
}

/// Finds the largest `62`-bit `FiveModEight` prime `q_2 <= MAX_PRIME_MODULUS` distinct from `primary_modulus`.
fn find_regime_a_auxiliary_ring(
    primary_modulus: u64,
) -> Result<PrimeRingDescriptor, Lnp22VeProverError> {
    let mut candidate = MAX_PRIME_MODULUS;
    let mut steps: usize = 0;
    while steps < 8_192 {
        if candidate.checked_rem(8) == Some(5)
            && candidate != primary_modulus
            && let Ok(ring) = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
                degree: CyclotomicDegree::Primary256,
                modulus: candidate,
            })
            && ring.splitting_kind() == ModulusSplittingKind::FiveModEight
        {
            return Ok(ring);
        }
        candidate = candidate.saturating_sub(1);
        steps = steps.saturating_add(1);
    }
    Err(Lnp22VeProverError::AbdlopConfigurationInvalid)
}

/// Internal numeric preset configuration for [`Lnp22VeParameterSet::from_preset`].
struct Lnp22PresetSpec {
    capability_choice: AlgebraicCapabilityChoice,
    modulus: u64,
    module_rank: usize,
    e_rest_len: usize,
    nu_env: usize,
    issuance_s0: u64,
    regime_a_rows_n: usize,
    regime_a_stdev_s1: u64,
    regime_a_stdev_s2: u64,
}

impl Lnp22VeParameterSet {
    /// Instantiates the verified `E93` `PrimeRingDescriptor`, `CompositeCrtRingDescriptor`,
    /// [`Lnp22VeExactNormBounds`], and `CompressingRegimeB` or `StatisticallyBindingRegimeA`
    /// `AbdlopParameterSet` for `preset` and validates via [`Self::try_new`].
    pub fn from_preset(preset: Lnp22VeParameterPreset) -> Lnp22VeParameterSetTryNewReturn {
        let spec = match preset {
            Lnp22VeParameterPreset::SubgaussianCat3RegimeB
            | Lnp22VeParameterPreset::SubgaussianCat3RegimeA => Lnp22PresetSpec {
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat3,
                modulus: C12_CAT3_STAT_P,
                module_rank: 7,
                e_rest_len: C12_CAT3_STAT_E_REST_LEN,
                nu_env: MLWE_CAT3_NU_ENV,
                issuance_s0: 68_000,
                regime_a_rows_n: 131,
                regime_a_stdev_s1: 150_000_000,
                regime_a_stdev_s2: 16_384,
            },
            Lnp22VeParameterPreset::CauchySchwarzCat3RegimeB
            | Lnp22VeParameterPreset::CauchySchwarzCat3RegimeA => Lnp22PresetSpec {
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat3,
                modulus: C12_CAT3_CS_P,
                module_rank: 8,
                e_rest_len: C12_CAT3_CS_E_REST_LEN,
                nu_env: MLWE_CAT3_NU_ENV,
                issuance_s0: 142_000,
                regime_a_rows_n: 134,
                regime_a_stdev_s1: 150_000_000,
                regime_a_stdev_s2: 16_384,
            },
            Lnp22VeParameterPreset::SubgaussianCat5RegimeB
            | Lnp22VeParameterPreset::SubgaussianCat5RegimeA => Lnp22PresetSpec {
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                modulus: C12_CAT5_STAT_P,
                module_rank: 10,
                e_rest_len: C12_CAT5_STAT_E_REST_LEN,
                nu_env: MLWE_CAT5_NU_ENV,
                issuance_s0: 290_000,
                regime_a_rows_n: 154,
                regime_a_stdev_s1: 150_000_000,
                regime_a_stdev_s2: 16_384,
            },
            Lnp22VeParameterPreset::CauchySchwarzCat5RegimeB
            | Lnp22VeParameterPreset::CauchySchwarzCat5RegimeA => Lnp22PresetSpec {
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                modulus: C12_CAT5_CS_P,
                module_rank: 11,
                e_rest_len: C12_CAT5_CS_E_REST_LEN,
                nu_env: MLWE_CAT5_NU_ENV,
                issuance_s0: 160_000,
                regime_a_rows_n: 177,
                regime_a_stdev_s1: 100_000_000,
                regime_a_stdev_s2: 6_400,
            },
        };

        let payload_ring = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
            degree: CyclotomicDegree::Primary256,
            modulus: spec.modulus,
        })
        .map_err(Lnp22VeProverError::LatticeRing)?;
        let regime = preset.binding_regime();
        let auxiliary_ring = match regime {
            AbdlopBindingRegime::CompressingRegimeB => find_regime_b_auxiliary_ring(spec.modulus)?,
            AbdlopBindingRegime::StatisticallyBindingRegimeA => {
                find_regime_a_auxiliary_ring(spec.modulus)?
            }
        };
        let crt_ring =
            CompositeCrtRingDescriptor::try_new(CompositeCrtRingDescriptorConstructorParams {
                primary_ring: payload_ring.clone(),
                auxiliary_ring,
            })
            .map_err(Lnp22VeProverError::LatticeRing)?;
        let modulus_ring = AbdlopModulusRing::try_new(AbdlopModulusRingConstructorParams {
            source: AbdlopModulusRingSource::CompositeCrt(crt_ring),
        })
        .map_err(Lnp22VeProverError::AbdlopCommitment)?;

        let s0_sq = u128::from(spec.issuance_s0).saturating_mul(u128::from(spec.issuance_s0));
        let rank_128 = u128::try_from(spec.module_rank)
            .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let erest_128 = u128::try_from(spec.e_rest_len)
            .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let nu_env_128 = u128::try_from(spec.nu_env)
            .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
        let max_a_head_l2_squared = rank_128.saturating_mul(2_048).saturating_mul(s0_sq);
        let max_credential_l2_squared = rank_128
            .saturating_add(erest_128)
            .saturating_mul(2_048)
            .saturating_mul(s0_sq);
        let norm_bounds =
            Lnp22VeExactNormBounds::try_new(Lnp22VeExactNormBoundsConstructorParams {
                modulus: spec.modulus,
                max_a_head_linf: DEFAULT_C12_PAYLOAD_ABS_BOUND,
                max_credential_linf: DEFAULT_C12_PAYLOAD_ABS_BOUND,
                max_coset_r_linf: 512,
                max_a_head_l2_squared,
                max_credential_l2_squared,
                max_b1_l2_squared: 16_777_216,
                max_phi1_l2_squared: max_credential_l2_squared.saturating_mul(16),
                max_phi2_l2_squared: 1_073_741_824,
                max_w_perp_l2_squared: 1_u128 << 84,
                max_kem_coins_l2_squared: nu_env_128
                    .saturating_mul(2)
                    .saturating_add(1)
                    .saturating_mul(1_024),
                max_stream_noise_l2_squared: erest_128.saturating_mul(1_024),
            })?;

        let hint_kind = Lnp22VeHintInvariantKind::ErasedRzLinear;
        let m1 = spec
            .module_rank
            .saturating_add(spec.e_rest_len.saturating_mul(2))
            .saturating_add(spec.nu_env.saturating_mul(4))
            .saturating_add(1)
            .saturating_add(hint_kind.exact_norm_claim_count());
        let projection_rows = RING_DEGREE_PRIMARY;
        let stdev_proj_num: u64 = 300_000_000;
        let stdev_projection = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: stdev_proj_num,
            denominator: 1,
        })
        .map_err(Lnp22VeProverError::DiscreteGaussian)?;
        let max_projection_l2_squared = 256_u128
            .saturating_mul(32)
            .saturating_mul(u128::from(stdev_proj_num))
            .saturating_mul(u128::from(stdev_proj_num));

        let abdlop = match regime {
            AbdlopBindingRegime::CompressingRegimeB => {
                let ajtai_rows_n: usize = if spec.nu_env == MLWE_CAT3_NU_ENV {
                    2
                } else {
                    3
                };
                let randomness_cols_m2 = ajtai_rows_n.saturating_add(2);
                let stdev_s1_num: u64 = 200_000_000;
                let stdev_s2_num: u64 = 65_536;
                let stdev_s1 = GaussianWidth::try_new(GaussianWidthConstructorParams {
                    numerator: stdev_s1_num,
                    denominator: 1,
                })
                .map_err(Lnp22VeProverError::DiscreteGaussian)?;
                let stdev_s2 = GaussianWidth::try_new(GaussianWidthConstructorParams {
                    numerator: stdev_s2_num,
                    denominator: 1,
                })
                .map_err(Lnp22VeProverError::DiscreteGaussian)?;
                let z1_coeff_cap = u128::from(stdev_s1_num)
                    .saturating_mul(20)
                    .saturating_add(u128::from(DEFAULT_C12_PAYLOAD_ABS_BOUND).saturating_mul(256));
                let m1_128 = u128::try_from(m1)
                    .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
                let m2_128 = u128::try_from(randomness_cols_m2)
                    .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
                let max_z1_l2_squared = m1_128
                    .saturating_mul(256)
                    .saturating_mul(z1_coeff_cap)
                    .saturating_mul(z1_coeff_cap);
                let w0_tail_cap = u128::from(REGIME_B_GAMMA_CUT);
                let max_z2_l2_squared = m2_128
                    .saturating_mul(256)
                    .saturating_mul(w0_tail_cap)
                    .saturating_mul(w0_tail_cap);
                AbdlopParameterSet::try_new(AbdlopParameterSetConstructorParams {
                    regime,
                    modulus_ring,
                    ajtai_rows_n,
                    ajtai_cols_m1: m1,
                    bdlop_rows_ell: 5,
                    randomness_cols_m2,
                    randomness_bound_nu: 1,
                    d_cut_bits: 2,
                    gamma_cut: REGIME_B_GAMMA_CUT,
                    challenge_kappa: 1,
                    challenge_eta: 96,
                    projection_rows,
                    garbage_boost_lambda: 4,
                    stat_binding_b_bar: None,
                    stdev_s1,
                    stdev_s2,
                    stdev_projection,
                    max_z1_l2_squared,
                    max_z2_l2_squared,
                    max_projection_l2_squared,
                })
                .map_err(Lnp22VeProverError::AbdlopCommitment)?
            }
            AbdlopBindingRegime::StatisticallyBindingRegimeA => {
                let ajtai_rows_n = spec.regime_a_rows_n;
                let randomness_cols_m2 = ajtai_rows_n.saturating_add(1);
                let stdev_s1 = GaussianWidth::try_new(GaussianWidthConstructorParams {
                    numerator: spec.regime_a_stdev_s1,
                    denominator: 1,
                })
                .map_err(Lnp22VeProverError::DiscreteGaussian)?;
                let stdev_s2 = GaussianWidth::try_new(GaussianWidthConstructorParams {
                    numerator: spec.regime_a_stdev_s2,
                    denominator: 1,
                })
                .map_err(Lnp22VeProverError::DiscreteGaussian)?;
                let z1_coeff_cap = u128::from(spec.regime_a_stdev_s1)
                    .saturating_mul(20)
                    .saturating_add(u128::from(DEFAULT_C12_PAYLOAD_ABS_BOUND).saturating_mul(256));
                let z2_coeff_cap = u128::from(spec.regime_a_stdev_s2)
                    .saturating_mul(20)
                    .saturating_add(256);
                let m1_128 = u128::try_from(m1)
                    .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
                let m2_128 = u128::try_from(randomness_cols_m2)
                    .map_err(|_| Lnp22VeProverError::AbdlopConfigurationInvalid)?;
                let max_z1_l2_squared = m1_128
                    .saturating_mul(256)
                    .saturating_mul(z1_coeff_cap)
                    .saturating_mul(z1_coeff_cap);
                let max_z2_l2_squared = m2_128
                    .saturating_mul(256)
                    .saturating_mul(z2_coeff_cap)
                    .saturating_mul(z2_coeff_cap);
                AbdlopParameterSet::try_new(AbdlopParameterSetConstructorParams {
                    regime,
                    modulus_ring,
                    ajtai_rows_n,
                    ajtai_cols_m1: m1,
                    bdlop_rows_ell: 4,
                    randomness_cols_m2,
                    randomness_bound_nu: 1,
                    d_cut_bits: 0,
                    gamma_cut: 0,
                    challenge_kappa: 1,
                    challenge_eta: 96,
                    projection_rows,
                    garbage_boost_lambda: 2,
                    stat_binding_b_bar: Some(DEFAULT_C12_PAYLOAD_ABS_BOUND),
                    stdev_s1,
                    stdev_s2,
                    stdev_projection,
                    max_z1_l2_squared,
                    max_z2_l2_squared,
                    max_projection_l2_squared,
                })
                .map_err(Lnp22VeProverError::AbdlopCommitment)?
            }
        };

        Self::try_new(Lnp22VeParameterSetConstructorParams {
            capability_choice: spec.capability_choice,
            primary_verifier_form: preset.primary_verifier_form(),
            hint_invariant_kind: hint_kind,
            payload_ring,
            abdlop,
            module_rank: spec.module_rank,
            e_rest_len: spec.e_rest_len,
            nu_env: spec.nu_env,
            norm_bounds,
            max_rejection_trials: 64,
        })
    }
}
