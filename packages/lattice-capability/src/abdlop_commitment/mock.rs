//! Reusable `test-support` `Overrides` structs, `build_*` builders for owned value objects and secret containers,
//! and deterministic `SHAKE256`-seeded `ABDLOP` parameter/matrix/witness generators across `CompressingRegimeB`
//! and `StatisticallyBindingRegimeA` (`SinglePrime` and `CompositeCrt`).

#![allow(clippy::expect_used)]

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidth,
    GaussianWidthConstructorParamsOverrides, build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    CrtRingPolynomialConstructorParamsOverrides, CyclotomicDegree, E77_SET1_Q,
    LatticeRingEngineConstructorParamsOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, SignedPolynomial,
    SignedPolynomialConstructorParamsOverrides, build_crt_ring_polynomial,
    build_lattice_ring_engine, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};

use super::interface::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopBindingRegime, AbdlopCommitment, AbdlopCommitmentOpening,
    AbdlopMaskedRound, AbdlopModulusRing, AbdlopModulusRingConstructorParams,
    AbdlopModulusRingSource, AbdlopOpeningResponse, AbdlopParameterSet,
    AbdlopParameterSetConstructorParams, AbdlopPolynomialRepresentation, AbdlopPublicMatrix,
    AbdlopRingElement, AbdlopRingElementConstructorParams, AbdlopSampledMasks,
    MIN_GARBAGE_BOOST_LAMBDA,
};
use super::interface_gadget_fs::IAbdlopCommitmentCapability;
use super::interface_ops::{ExpandPublicMatrixParams, ExpandPublicMatrixPayload};
pub use super::mock_gadget_builders::{
    AbdlopCommitmentEngineConstructorParamsOverrides,
    AbdlopProjectionMatrixConstructorParamsOverrides, AbdlopSymmetricChallengeOverrides,
    ExactNormClaimOverrides, ExactNormSlackGadgetOverrides, QromChainingDigestOverrides,
    SeededAbdlopWitnessParams, SeededAbdlopWitnessParamsOverrides, build_abdlop_commitment_engine,
    build_abdlop_commitment_engine_constructor_params, build_abdlop_projection_matrix,
    build_abdlop_projection_matrix_constructor_params, build_abdlop_symmetric_challenge,
    build_exact_norm_claim, build_exact_norm_slack_gadget, build_qrom_chaining_digest,
    build_seeded_abdlop_witness_params, build_seeded_abdlop_witness_vector,
};

/// Default `32`-byte deterministic seed for `abdlop_commitment` test-support generators and matrix expansion.
pub const DEFAULT_ABDLOP_TEST_SEED: [u8; ABDLOP_MATRIX_SEED_BYTES] = [
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x41, 0x62, 0x64, 0x6C,
    0x6F, 0x70, 0x53, 0x65, 0x65, 0x64, 0x56, 0x31, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
];

/// Default caller `domain_tag` slice used across `abdlop_commitment` test-support fixtures.
pub const DEFAULT_ABDLOP_DOMAIN_TAG: &[u8] =
    b"chaintorrent.lattice_capability.abdlop_commitment.v1";

/// Default public `transcript_context` slice used across `abdlop_commitment` test-support fixtures.
pub const DEFAULT_ABDLOP_TRANSCRIPT_CONTEXT: &[u8] = b"default-abdlop-commitment-transcript-ctx";

/// Optional field overrides for [`build_abdlop_modulus_ring_constructor_params`] and [`build_abdlop_modulus_ring`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopModulusRingConstructorParamsOverrides {
    /// Optional replacement [`AbdlopModulusRingSource`] (`SinglePrime(Primary256, E77_SET1_Q)` by default).
    pub source: Option<AbdlopModulusRingSource>,
}

/// Builds valid [`AbdlopModulusRingConstructorParams`] (`SinglePrime(Primary256, E77_SET1_Q)` by default).
pub fn build_abdlop_modulus_ring_constructor_params(
    overrides: AbdlopModulusRingConstructorParamsOverrides,
) -> AbdlopModulusRingConstructorParams {
    let source = overrides.source.unwrap_or_else(|| {
        AbdlopModulusRingSource::SinglePrime(build_prime_ring_descriptor(
            PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                modulus: Some(E77_SET1_Q),
            },
        ))
    });
    AbdlopModulusRingConstructorParams { source }
}

/// Builds a real validated [`AbdlopModulusRing`] via [`AbdlopModulusRing::try_new`].
pub fn build_abdlop_modulus_ring(
    overrides: AbdlopModulusRingConstructorParamsOverrides,
) -> AbdlopModulusRing {
    AbdlopModulusRing::try_new(build_abdlop_modulus_ring_constructor_params(overrides))
        .expect("built AbdlopModulusRingConstructorParams satisfy FiveModEight splitting")
}

/// Optional field overrides for [`build_abdlop_ring_element_constructor_params`] and [`build_abdlop_ring_element`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopRingElementConstructorParamsOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement [`AbdlopPolynomialRepresentation`].
    pub polynomial: Option<AbdlopPolynomialRepresentation>,
}

/// Builds valid [`AbdlopRingElementConstructorParams`] aligned with `modulus_ring`.
pub fn build_abdlop_ring_element_constructor_params(
    overrides: AbdlopRingElementConstructorParamsOverrides,
) -> AbdlopRingElementConstructorParams {
    let modulus_ring = overrides.modulus_ring.unwrap_or_else(|| {
        build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
    });
    let polynomial = overrides
        .polynomial
        .unwrap_or_else(|| match modulus_ring.source() {
            AbdlopModulusRingSource::SinglePrime(ring) => {
                AbdlopPolynomialRepresentation::SinglePrime(build_ring_polynomial(
                    RingPolynomialConstructorParamsOverrides {
                        ring: Some(ring.clone()),
                        coefficients: None,
                    },
                ))
            }
            AbdlopModulusRingSource::CompositeCrt(crt_ring) => {
                AbdlopPolynomialRepresentation::CompositeCrt(Box::new(build_crt_ring_polynomial(
                    CrtRingPolynomialConstructorParamsOverrides {
                        crt_ring: Some(crt_ring.clone()),
                        primary: None,
                        auxiliary: None,
                    },
                )))
            }
        });
    AbdlopRingElementConstructorParams {
        modulus_ring,
        polynomial,
    }
}

/// Builds a real validated [`AbdlopRingElement`] via [`AbdlopRingElement::try_new`].
pub fn build_abdlop_ring_element(
    overrides: AbdlopRingElementConstructorParamsOverrides,
) -> AbdlopRingElement {
    AbdlopRingElement::try_new(build_abdlop_ring_element_constructor_params(overrides))
        .expect("built AbdlopRingElementConstructorParams match AbdlopModulusRing")
}

fn find_default_gamma_cut(
    modulus: u128,
    degree: CyclotomicDegree,
    d_cut_bits: u32,
    challenge_kappa: u64,
) -> u64 {
    if d_cut_bits == 0 {
        return 0;
    }
    let d_u128 = u128::try_from(degree.degree()).expect("degree fits u128");
    let min_two_gamma = (1_u128 << d_cut_bits)
        .checked_mul(u128::from(challenge_kappa))
        .and_then(|v| v.checked_mul(d_u128))
        .expect("hint bound fits u128");
    let q_minus_one = modulus.saturating_sub(1);

    let mut cand: u64 = 2;
    while cand <= 200_000 {
        let g128 = u128::from(cand);
        let two_g = g128.saturating_mul(2);
        if two_g >= min_two_gamma && two_g < modulus && q_minus_one.checked_rem(g128) == Some(0) {
            return cand;
        }
        cand = cand.saturating_add(2);
    }

    let mut m: u128 = 3;
    while m <= 200_000 {
        if q_minus_one.checked_rem(m) == Some(0) {
            let g128 = q_minus_one.checked_div(m).unwrap_or(0);
            let two_g = g128.saturating_mul(2);
            if g128.checked_rem(2) == Some(0)
                && two_g >= min_two_gamma
                && two_g < modulus
                && let Ok(g64) = u64::try_from(g128)
            {
                return g64;
            }
        }
        m = m.saturating_add(1);
    }

    let half = q_minus_one.checked_div(2).unwrap_or(2);
    u64::try_from(half).expect("fallback even divisor fits u64")
}

/// Optional field overrides for [`build_abdlop_parameter_set_constructor_params`] and [`build_abdlop_parameter_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopParameterSetConstructorParamsOverrides {
    /// Optional replacement [`AbdlopBindingRegime`] (`CompressingRegimeB` by default).
    pub regime: Option<AbdlopBindingRegime>,
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `ajtai_rows_n`.
    pub ajtai_rows_n: Option<usize>,
    /// Optional replacement `ajtai_cols_m1`.
    pub ajtai_cols_m1: Option<usize>,
    /// Optional replacement `bdlop_rows_ell`.
    pub bdlop_rows_ell: Option<usize>,
    /// Optional replacement `randomness_cols_m2`.
    pub randomness_cols_m2: Option<usize>,
    /// Optional replacement `randomness_bound_nu` (`1` by default).
    pub randomness_bound_nu: Option<u64>,
    /// Optional replacement `d_cut_bits`.
    pub d_cut_bits: Option<u32>,
    /// Optional replacement `gamma_cut`.
    pub gamma_cut: Option<u64>,
    /// Optional replacement `challenge_kappa` (`1` by default).
    pub challenge_kappa: Option<u64>,
    /// Optional replacement `challenge_eta` (`96` by default).
    pub challenge_eta: Option<u64>,
    /// Optional replacement `projection_rows` (`degree.degree()` by default).
    pub projection_rows: Option<usize>,
    /// Optional replacement `garbage_boost_lambda` (`MIN_GARBAGE_BOOST_LAMBDA = 2` by default).
    pub garbage_boost_lambda: Option<usize>,
    /// Optional replacement `stat_binding_b_bar` (outer `Some` overrides the default `Option<u64>`).
    pub stat_binding_b_bar: Option<Option<u64>>,
    /// Optional replacement `stdev_s1`.
    pub stdev_s1: Option<GaussianWidth>,
    /// Optional replacement `stdev_s2`.
    pub stdev_s2: Option<GaussianWidth>,
    /// Optional replacement `stdev_projection`.
    pub stdev_projection: Option<GaussianWidth>,
    /// Optional replacement `max_z1_l2_squared`.
    pub max_z1_l2_squared: Option<u128>,
    /// Optional replacement `max_z2_l2_squared`.
    pub max_z2_l2_squared: Option<u128>,
    /// Optional replacement `max_projection_l2_squared`.
    pub max_projection_l2_squared: Option<u128>,
}

/// Builds valid [`AbdlopParameterSetConstructorParams`] adapting defaults cleanly to `CompressingRegimeB` or `StatisticallyBindingRegimeA`.
pub fn build_abdlop_parameter_set_constructor_params(
    overrides: AbdlopParameterSetConstructorParamsOverrides,
) -> AbdlopParameterSetConstructorParams {
    let regime = overrides
        .regime
        .unwrap_or(AbdlopBindingRegime::CompressingRegimeB);
    let modulus_ring = overrides.modulus_ring.unwrap_or_else(|| {
        build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
    });
    let degree = modulus_ring.degree();
    let default_n = match regime {
        AbdlopBindingRegime::CompressingRegimeB => 2,
        AbdlopBindingRegime::StatisticallyBindingRegimeA => 3,
    };
    let default_m1 = match regime {
        AbdlopBindingRegime::CompressingRegimeB => 2,
        AbdlopBindingRegime::StatisticallyBindingRegimeA => 1,
    };
    let ajtai_rows_n = overrides.ajtai_rows_n.unwrap_or(default_n);
    let ajtai_cols_m1 = overrides.ajtai_cols_m1.unwrap_or(default_m1);
    let bdlop_rows_ell = overrides.bdlop_rows_ell.unwrap_or(1);
    let randomness_cols_m2 = overrides
        .randomness_cols_m2
        .unwrap_or_else(|| ajtai_rows_n.saturating_add(1));
    let randomness_bound_nu = overrides.randomness_bound_nu.unwrap_or(1);
    let challenge_kappa = overrides.challenge_kappa.unwrap_or(1);
    let challenge_eta = overrides.challenge_eta.unwrap_or(96);

    let default_d_cut = match regime {
        AbdlopBindingRegime::CompressingRegimeB => 2,
        AbdlopBindingRegime::StatisticallyBindingRegimeA => 0,
    };
    let d_cut_bits = overrides.d_cut_bits.unwrap_or(default_d_cut);
    let gamma_cut = overrides.gamma_cut.unwrap_or_else(|| match regime {
        AbdlopBindingRegime::CompressingRegimeB => {
            find_default_gamma_cut(modulus_ring.modulus(), degree, d_cut_bits, challenge_kappa)
        }
        AbdlopBindingRegime::StatisticallyBindingRegimeA => 0,
    });
    let stat_binding_b_bar = overrides.stat_binding_b_bar.unwrap_or(match regime {
        AbdlopBindingRegime::CompressingRegimeB => None,
        AbdlopBindingRegime::StatisticallyBindingRegimeA => Some(2),
    });

    let projection_rows = overrides.projection_rows.unwrap_or_else(|| degree.degree());
    let garbage_boost_lambda = overrides
        .garbage_boost_lambda
        .unwrap_or(MIN_GARBAGE_BOOST_LAMBDA);
    let stdev_s1 = overrides.stdev_s1.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(4_096),
            denominator: Some(1),
        })
    });
    let stdev_s2 = overrides.stdev_s2.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(8_192),
            denominator: Some(1),
        })
    });
    let stdev_projection = overrides.stdev_projection.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(1_024),
            denominator: Some(1),
        })
    });

    let max_z1_l2_squared = overrides.max_z1_l2_squared.unwrap_or(1_000_000_000_000);
    let default_z2_ceiling = if gamma_cut > 0 {
        let half_g = u128::from(gamma_cut / 2).saturating_add(200_000);
        let per_coeff_sq = half_g.saturating_mul(half_g);
        let coords =
            u128::try_from(randomness_cols_m2.saturating_mul(degree.degree())).unwrap_or(1_024);
        coords.saturating_mul(per_coeff_sq).max(1_000_000_000_000)
    } else {
        1_000_000_000_000
    };
    let max_z2_l2_squared = overrides.max_z2_l2_squared.unwrap_or(default_z2_ceiling);
    let max_projection_l2_squared = overrides
        .max_projection_l2_squared
        .unwrap_or(100_000_000_000);

    AbdlopParameterSetConstructorParams {
        regime,
        modulus_ring,
        ajtai_rows_n,
        ajtai_cols_m1,
        bdlop_rows_ell,
        randomness_cols_m2,
        randomness_bound_nu,
        d_cut_bits,
        gamma_cut,
        challenge_kappa,
        challenge_eta,
        projection_rows,
        garbage_boost_lambda,
        stat_binding_b_bar,
        stdev_s1,
        stdev_s2,
        stdev_projection,
        max_z1_l2_squared,
        max_z2_l2_squared,
        max_projection_l2_squared,
    }
}

/// Builds a real validated [`AbdlopParameterSet`] via [`AbdlopParameterSet::try_new`].
pub fn build_abdlop_parameter_set(
    overrides: AbdlopParameterSetConstructorParamsOverrides,
) -> AbdlopParameterSet {
    AbdlopParameterSet::try_new(build_abdlop_parameter_set_constructor_params(overrides))
        .expect("built AbdlopParameterSetConstructorParams satisfy ABDLOP parameter invariants")
}

/// Optional field overrides for [`build_abdlop_public_matrix`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopPublicMatrixOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
    /// Optional replacement `32`-byte matrix seed (`DEFAULT_ABDLOP_TEST_SEED` by default).
    pub matrix_seed: Option<[u8; ABDLOP_MATRIX_SEED_BYTES]>,
    /// Optional replacement caller `domain_tag` bytes.
    pub domain_tag: Option<Vec<u8>>,
}

/// Builds a real [`AbdlopPublicMatrix`] via [`IAbdlopCommitmentCapability::expand_public_matrix`].
pub fn build_abdlop_public_matrix(overrides: AbdlopPublicMatrixOverrides) -> AbdlopPublicMatrix {
    let abdlop = overrides.abdlop.unwrap_or_else(|| {
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
    });
    let matrix_seed = overrides.matrix_seed.unwrap_or(DEFAULT_ABDLOP_TEST_SEED);
    let domain_tag = overrides
        .domain_tag
        .unwrap_or_else(|| DEFAULT_ABDLOP_DOMAIN_TAG.to_vec());
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    engine
        .expand_public_matrix(
            ExpandPublicMatrixParams {
                abdlop,
                matrix_seed,
            },
            ExpandPublicMatrixPayload {
                domain_tag: &domain_tag,
            },
        )
        .expect("default ABDLOP parameters and domain tag expand public matrix")
        .matrix
}

/// Optional field overrides for [`build_abdlop_commitment`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopCommitmentOverrides {
    /// Optional replacement [`AbdlopParameterSet`] governing default `(n, ℓ)` lengths and modulus ring.
    pub abdlop: Option<AbdlopParameterSet>,
    /// Optional replacement `t_a_high` vector.
    pub t_a_high: Option<Vec<AbdlopRingElement>>,
    /// Optional replacement `t_b` vector.
    pub t_b: Option<Vec<AbdlopRingElement>>,
}

/// Builds a valid [`AbdlopCommitment`] matching `abdlop` (`n` `t_a_high` elements and `ℓ` `t_b` elements).
pub fn build_abdlop_commitment(overrides: AbdlopCommitmentOverrides) -> AbdlopCommitment {
    let abdlop = overrides.abdlop.unwrap_or_else(|| {
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
    });
    let ring = abdlop.modulus_ring().clone();
    let t_a_high = overrides.t_a_high.unwrap_or_else(|| {
        (0..abdlop.ajtai_rows_n())
            .map(|_| {
                build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
                    modulus_ring: Some(ring.clone()),
                    polynomial: None,
                })
            })
            .collect()
    });
    let t_b = overrides.t_b.unwrap_or_else(|| {
        (0..abdlop.bdlop_rows_ell())
            .map(|_| {
                build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
                    modulus_ring: Some(ring.clone()),
                    polynomial: None,
                })
            })
            .collect()
    });
    AbdlopCommitment { t_a_high, t_b }
}

/// Optional field overrides for [`build_abdlop_sampled_masks`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopSampledMasksOverrides {
    /// Optional replacement [`CyclotomicDegree`] (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `s2` short randomness vector.
    pub s2: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `y1` masking vector.
    pub y1: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `y2` masking vector.
    pub y2: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `ye` approximate-range masking vector.
    pub ye: Option<Vec<SignedPolynomial>>,
}

/// Builds a valid zeroize-on-drop [`AbdlopSampledMasks`] instance.
pub fn build_abdlop_sampled_masks(overrides: AbdlopSampledMasksOverrides) -> AbdlopSampledMasks {
    let degree = overrides.degree.unwrap_or(CyclotomicDegree::Primary256);
    let d = degree.degree();
    let ternary_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(vec![1_i64; d]),
    });
    let mask_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(vec![2_i64; d]),
    });
    AbdlopSampledMasks {
        degree,
        s2: overrides.s2.unwrap_or_else(|| vec![ternary_poly; 3]),
        y1: overrides.y1.unwrap_or_else(|| vec![mask_poly.clone(); 2]),
        y2: overrides.y2.unwrap_or_else(|| vec![mask_poly.clone(); 3]),
        ye: overrides.ye.unwrap_or_else(|| vec![mask_poly; 1]),
    }
}

/// Optional field overrides for [`build_abdlop_commitment_opening`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopCommitmentOpeningOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `ajtai_witness_s1`.
    pub ajtai_witness_s1: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `bdlop_message_m`.
    pub bdlop_message_m: Option<Vec<AbdlopRingElement>>,
    /// Optional replacement `randomness_s2`.
    pub randomness_s2: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `t_a_low`.
    pub t_a_low: Option<Vec<SignedPolynomial>>,
}

/// Builds a valid zeroize-on-drop [`AbdlopCommitmentOpening`] instance.
pub fn build_abdlop_commitment_opening(
    overrides: AbdlopCommitmentOpeningOverrides,
) -> AbdlopCommitmentOpening {
    let modulus_ring = overrides.modulus_ring.unwrap_or_else(|| {
        build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
    });
    let degree = modulus_ring.degree();
    let d = degree.degree();
    let short_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(vec![1_i64; d]),
    });
    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(vec![0_i64; d]),
    });
    let msg_el = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(modulus_ring.clone()),
        polynomial: None,
    });
    AbdlopCommitmentOpening {
        modulus_ring,
        ajtai_witness_s1: overrides
            .ajtai_witness_s1
            .unwrap_or_else(|| vec![short_poly.clone(); 2]),
        bdlop_message_m: overrides.bdlop_message_m.unwrap_or_else(|| vec![msg_el]),
        randomness_s2: overrides
            .randomness_s2
            .unwrap_or_else(|| vec![short_poly; 3]),
        t_a_low: overrides.t_a_low.unwrap_or_else(|| vec![zero_poly; 2]),
    }
}

/// Optional field overrides for [`build_abdlop_masked_round`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopMaskedRoundOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `w_high_or_full`.
    pub w_high_or_full: Option<Vec<AbdlopRingElement>>,
    /// Optional replacement `w_low`.
    pub w_low: Option<Vec<SignedPolynomial>>,
}

/// Builds a valid zeroize-on-drop [`AbdlopMaskedRound`] instance.
pub fn build_abdlop_masked_round(overrides: AbdlopMaskedRoundOverrides) -> AbdlopMaskedRound {
    let modulus_ring = overrides.modulus_ring.unwrap_or_else(|| {
        build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
    });
    let degree = modulus_ring.degree();
    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(vec![0_i64; degree.degree()]),
    });
    let w_el = build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
        modulus_ring: Some(modulus_ring.clone()),
        polynomial: None,
    });
    AbdlopMaskedRound {
        modulus_ring,
        w_high_or_full: overrides.w_high_or_full.unwrap_or_else(|| vec![w_el; 2]),
        w_low: overrides.w_low.unwrap_or_else(|| vec![zero_poly; 2]),
    }
}

/// Optional field overrides for [`build_abdlop_opening_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopOpeningResponseOverrides {
    /// Optional replacement [`CyclotomicDegree`] (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `z1`.
    pub z1: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `z2_response`.
    pub z2_response: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `compression_hints` (outer `Some` overrides default `Option`).
    pub compression_hints: Option<Option<Vec<SignedPolynomial>>>,
}

/// Builds a valid [`AbdlopOpeningResponse`] instance.
pub fn build_abdlop_opening_response(
    overrides: AbdlopOpeningResponseOverrides,
) -> AbdlopOpeningResponse {
    let degree = overrides.degree.unwrap_or(CyclotomicDegree::Primary256);
    let poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(vec![0_i64; degree.degree()]),
    });
    AbdlopOpeningResponse {
        z1: overrides.z1.unwrap_or_else(|| vec![poly.clone(); 2]),
        z2_response: overrides
            .z2_response
            .unwrap_or_else(|| vec![poly.clone(); 1]),
        compression_hints: overrides
            .compression_hints
            .unwrap_or_else(|| Some(vec![poly; 2])),
    }
}
