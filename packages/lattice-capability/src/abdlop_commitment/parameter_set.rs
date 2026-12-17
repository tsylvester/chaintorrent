//! Validated [`super::AbdlopParameterSet`] construction (`CompressingRegimeB` compression divisor/hint invariants and
//! `StatisticallyBindingRegimeA` `S38` `X_0 = ∅` multi-limb statistical-binding thresholds) and accessors.

use crate::discrete_gaussian::{CBD2_ABS_BOUND, GaussianWidth};
use crate::ntt_ring::MAX_MODULE_DIMENSION;

use super::big_uint_ct::satisfies_s38_statistical_binding;
use super::interface::{
    AbdlopBindingRegime, AbdlopCommitmentError, AbdlopModulusRing, AbdlopParameterSet,
    AbdlopParameterSetConstructorParams, AbdlopParameterSetTryNewReturn, MAX_CHALLENGE_ETA,
    MAX_CHALLENGE_KAPPA, MAX_GARBAGE_BOOST_LAMBDA, MAX_PROJECTION_ROWS, MIN_GARBAGE_BOOST_LAMBDA,
};

impl AbdlopParameterSet {
    /// Validates module dimensions, challenge bounds, degree-aligned projection rows, even garbage count, positive
    /// `L2` ceilings, and regime-specific `CompressingRegimeB` or `StatisticallyBindingRegimeA` (`S38`) invariants.
    pub fn try_new(params: AbdlopParameterSetConstructorParams) -> AbdlopParameterSetTryNewReturn {
        if params.ajtai_rows_n == 0 || params.ajtai_rows_n > MAX_MODULE_DIMENSION {
            return Err(AbdlopCommitmentError::AjtaiRowCountOutOfBounds {
                min_rows: 1,
                max_rows: MAX_MODULE_DIMENSION,
                actual_rows: params.ajtai_rows_n,
            });
        }
        if params.ajtai_cols_m1 == 0 || params.ajtai_cols_m1 > MAX_MODULE_DIMENSION {
            return Err(AbdlopCommitmentError::AjtaiColCountOutOfBounds {
                min_cols: 1,
                max_cols: MAX_MODULE_DIMENSION,
                actual_cols: params.ajtai_cols_m1,
            });
        }
        if params.bdlop_rows_ell > MAX_MODULE_DIMENSION {
            return Err(AbdlopCommitmentError::BdlopRowCountOutOfBounds {
                max_rows: MAX_MODULE_DIMENSION,
                actual_rows: params.bdlop_rows_ell,
            });
        }
        let min_m2 = params.ajtai_rows_n.saturating_add(1);
        if params.randomness_cols_m2 < min_m2 || params.randomness_cols_m2 > MAX_MODULE_DIMENSION {
            return Err(AbdlopCommitmentError::RandomnessColCountOutOfBounds {
                min_cols: min_m2,
                max_cols: MAX_MODULE_DIMENSION,
                actual_cols: params.randomness_cols_m2,
            });
        }
        if params.randomness_bound_nu == 0 || params.randomness_bound_nu > CBD2_ABS_BOUND {
            return Err(AbdlopCommitmentError::RandomnessBoundOutOfBounds {
                min_bound: 1,
                max_bound: CBD2_ABS_BOUND,
                actual_bound: params.randomness_bound_nu,
            });
        }

        let smallest_prime_factor = params.modulus_ring.smallest_prime_factor();
        let two_kappa = params.challenge_kappa.checked_mul(2);
        if params.challenge_kappa == 0
            || params.challenge_kappa > MAX_CHALLENGE_KAPPA
            || two_kappa.is_none_or(|tk| tk >= smallest_prime_factor)
        {
            return Err(AbdlopCommitmentError::ChallengeKappaOutOfBounds {
                min_kappa: 1,
                max_kappa: MAX_CHALLENGE_KAPPA,
                smallest_prime_factor,
                actual_kappa: params.challenge_kappa,
            });
        }
        if params.challenge_eta == 0 || params.challenge_eta > MAX_CHALLENGE_ETA {
            return Err(AbdlopCommitmentError::ChallengeEtaOutOfBounds {
                min_eta: 1,
                max_eta: MAX_CHALLENGE_ETA,
                actual_eta: params.challenge_eta,
            });
        }

        let degree = params.modulus_ring.degree();
        let d = degree.degree();
        if params.projection_rows < d
            || params.projection_rows > MAX_PROJECTION_ROWS
            || params.projection_rows.checked_rem(d) != Some(0)
        {
            return Err(AbdlopCommitmentError::ProjectionRowsInvalid {
                degree,
                max_rows: MAX_PROJECTION_ROWS,
                actual_rows: params.projection_rows,
            });
        }
        if !(MIN_GARBAGE_BOOST_LAMBDA..=MAX_GARBAGE_BOOST_LAMBDA)
            .contains(&params.garbage_boost_lambda)
            || params.garbage_boost_lambda.checked_rem(2) != Some(0)
        {
            return Err(AbdlopCommitmentError::GarbageBoostLambdaInvalid {
                min_lambda: MIN_GARBAGE_BOOST_LAMBDA,
                max_lambda: MAX_GARBAGE_BOOST_LAMBDA,
                actual_lambda: params.garbage_boost_lambda,
            });
        }
        if params.max_z1_l2_squared == 0
            || params.max_z2_l2_squared == 0
            || params.max_projection_l2_squared == 0
        {
            return Err(AbdlopCommitmentError::NormCeilingZero);
        }

        let modulus = params.modulus_ring.modulus();
        let modulus_bits = params.modulus_ring.modulus_bits();
        match params.regime {
            AbdlopBindingRegime::StatisticallyBindingRegimeA => {
                if params.d_cut_bits != 0 || params.gamma_cut != 0 {
                    return Err(AbdlopCommitmentError::CompressionForbiddenInRegimeA {
                        d_cut_bits: params.d_cut_bits,
                        gamma_cut: params.gamma_cut,
                    });
                }
                let Some(b_bar) = params.stat_binding_b_bar.filter(|&b| b > 0) else {
                    return Err(AbdlopCommitmentError::StatisticalBindingBoundMissing);
                };
                if !satisfies_s38_statistical_binding(
                    b_bar,
                    params.ajtai_rows_n,
                    params.ajtai_cols_m1,
                    params.randomness_cols_m2,
                    modulus,
                ) {
                    return Err(AbdlopCommitmentError::StatisticalBindingThresholdViolated {
                        b_bar,
                        ajtai_rows_n: params.ajtai_rows_n,
                        ajtai_cols_m1: params.ajtai_cols_m1,
                        randomness_cols_m2: params.randomness_cols_m2,
                        modulus,
                    });
                }
            }
            AbdlopBindingRegime::CompressingRegimeB => {
                if params.d_cut_bits >= modulus_bits {
                    return Err(AbdlopCommitmentError::CutBitWidthOutOfBounds {
                        max_bits: modulus_bits.saturating_sub(1),
                        actual_bits: params.d_cut_bits,
                    });
                }
                if params.d_cut_bits > 0 && params.gamma_cut == 0 {
                    return Err(AbdlopCommitmentError::InvalidCompressionDivisor {
                        gamma_cut: params.gamma_cut,
                        modulus,
                    });
                }
                if params.gamma_cut > 0 {
                    let g128 = u128::from(params.gamma_cut);
                    let even_ok = params.gamma_cut.checked_rem(2) == Some(0);
                    let two_g = g128.checked_mul(2);
                    let lt_mod_ok = two_g.is_some_and(|tg| tg < modulus);
                    let div_ok =
                        modulus.checked_sub(1).and_then(|qm1| qm1.checked_rem(g128)) == Some(0);
                    let d128 = u128::try_from(d).ok();
                    let hint_lhs = 1_u128
                        .checked_shl(params.d_cut_bits)
                        .and_then(|p2| p2.checked_mul(u128::from(params.challenge_kappa)))
                        .and_then(|pk| d128.and_then(|du| pk.checked_mul(du)));
                    let hint_ok = match (hint_lhs, two_g) {
                        (Some(lhs), Some(rhs)) => lhs <= rhs,
                        (None, Some(_) | None) | (Some(_), None) => false,
                    };
                    if !even_ok || !lt_mod_ok || !div_ok || !hint_ok {
                        return Err(AbdlopCommitmentError::InvalidCompressionDivisor {
                            gamma_cut: params.gamma_cut,
                            modulus,
                        });
                    }
                }
            }
        }

        Ok(Self {
            regime: params.regime,
            modulus_ring: params.modulus_ring,
            ajtai_rows_n: params.ajtai_rows_n,
            ajtai_cols_m1: params.ajtai_cols_m1,
            bdlop_rows_ell: params.bdlop_rows_ell,
            randomness_cols_m2: params.randomness_cols_m2,
            randomness_bound_nu: params.randomness_bound_nu,
            d_cut_bits: params.d_cut_bits,
            gamma_cut: params.gamma_cut,
            challenge_kappa: params.challenge_kappa,
            challenge_eta: params.challenge_eta,
            projection_rows: params.projection_rows,
            garbage_boost_lambda: params.garbage_boost_lambda,
            stat_binding_b_bar: params.stat_binding_b_bar,
            stdev_s1: params.stdev_s1,
            stdev_s2: params.stdev_s2,
            stdev_projection: params.stdev_projection,
            max_z1_l2_squared: params.max_z1_l2_squared,
            max_z2_l2_squared: params.max_z2_l2_squared,
            max_projection_l2_squared: params.max_projection_l2_squared,
        })
    }

    /// Returns the validated [`AbdlopBindingRegime`].
    #[must_use]
    pub const fn regime(&self) -> AbdlopBindingRegime {
        self.regime
    }

    /// Returns the validated [`AbdlopModulusRing`].
    #[must_use]
    pub const fn modulus_ring(&self) -> &AbdlopModulusRing {
        &self.modulus_ring
    }

    /// Returns the validated Ajtai commitment row count `n`.
    #[must_use]
    pub const fn ajtai_rows_n(&self) -> usize {
        self.ajtai_rows_n
    }

    /// Returns the validated Ajtai witness column count `m_1`.
    #[must_use]
    pub const fn ajtai_cols_m1(&self) -> usize {
        self.ajtai_cols_m1
    }

    /// Returns the validated BDLOP message row count `ℓ`.
    #[must_use]
    pub const fn bdlop_rows_ell(&self) -> usize {
        self.bdlop_rows_ell
    }

    /// Returns the validated randomness column count `m_2`.
    #[must_use]
    pub const fn randomness_cols_m2(&self) -> usize {
        self.randomness_cols_m2
    }

    /// Returns the validated randomness infinity bound `ν ∈ {1, 2}`.
    #[must_use]
    pub const fn randomness_bound_nu(&self) -> u64 {
        self.randomness_bound_nu
    }

    /// Returns the validated `Power2Round_q` bit-cut width `D`.
    #[must_use]
    pub const fn d_cut_bits(&self) -> u32 {
        self.d_cut_bits
    }

    /// Returns the validated `Decompose_q` / `MakeGHint_q` divisor `γ`.
    #[must_use]
    pub const fn gamma_cut(&self) -> u64 {
        self.gamma_cut
    }

    /// Returns the validated symmetric challenge infinity bound `κ_c`.
    #[must_use]
    pub const fn challenge_kappa(&self) -> u64 {
        self.challenge_kappa
    }

    /// Returns the validated Lemma 2.15 challenge operator-norm bound `η`.
    #[must_use]
    pub const fn challenge_eta(&self) -> u64 {
        self.challenge_eta
    }

    /// Returns the validated degree-aligned `Bin_1` projection row count `N_{proj}`.
    #[must_use]
    pub const fn projection_rows(&self) -> usize {
        self.projection_rows
    }

    /// Returns the validated even `σ_{-1}`-trace garbage evaluation count `λ`.
    #[must_use]
    pub const fn garbage_boost_lambda(&self) -> usize {
        self.garbage_boost_lambda
    }

    /// Returns the validated optional `S38` statistical-binding infinity bound `B_bar`.
    #[must_use]
    pub const fn stat_binding_b_bar(&self) -> Option<u64> {
        self.stat_binding_b_bar
    }

    /// Returns the validated Gaussian masking width `σ_{s1}`.
    #[must_use]
    pub const fn stdev_s1(&self) -> GaussianWidth {
        self.stdev_s1
    }

    /// Returns the validated Gaussian masking width `σ_{s2}`.
    #[must_use]
    pub const fn stdev_s2(&self) -> GaussianWidth {
        self.stdev_s2
    }

    /// Returns the validated Gaussian projection masking width `σ_e`.
    #[must_use]
    pub const fn stdev_projection(&self) -> GaussianWidth {
        self.stdev_projection
    }

    /// Returns the validated squared `L2` ceiling on `z_1`.
    #[must_use]
    pub const fn max_z1_l2_squared(&self) -> u128 {
        self.max_z1_l2_squared
    }

    /// Returns the validated squared `L2` ceiling on `z_2`.
    #[must_use]
    pub const fn max_z2_l2_squared(&self) -> u128 {
        self.max_z2_l2_squared
    }

    /// Returns the validated squared `L2` ceiling on `z^{(e)}`.
    #[must_use]
    pub const fn max_projection_l2_squared(&self) -> u128 {
        self.max_projection_l2_squared
    }
}
