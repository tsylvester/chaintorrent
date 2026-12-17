//! Reusable `test-support` builders for [`super::ExactNormSlackGadget`], [`super::ExactNormClaim`],
//! [`super::AbdlopProjectionMatrix`], [`super::QromChainingDigest`], [`super::AbdlopSymmetricChallenge`],
//! [`super::AbdlopCommitmentEngine`], and deterministic `SHAKE256`-seeded witness/challenge generators.

#![allow(clippy::expect_used)]

use tiny_keccak::{Hasher, Shake, Xof};

use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParamsOverrides,
    IDiscreteGaussianCapability, build_discrete_gaussian_engine,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, LatticeRingEngine,
    LatticeRingEngineConstructorParamsOverrides, SignedPolynomial,
    SignedPolynomialConstructorParamsOverrides, build_lattice_ring_engine, build_signed_polynomial,
};

use super::interface::{
    AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams, AbdlopModulusRing,
    AbdlopModulusRingSource, AbdlopPolynomialRepresentation, AbdlopProjectionMatrix,
    AbdlopProjectionMatrixConstructorParams, AbdlopRingElement, AbdlopSymmetricChallenge,
    CSHAKE256_512_DIGEST_BYTES, ExactNormClaim, ExactNormSlackGadget, FiatShamirStage,
    QromChainingDigest,
};
use super::interface_gadget_fs::{
    DecomposeExactL2NormSlackParams, DecomposeExactL2NormSlackPayload, IAbdlopCommitmentCapability,
    ValidateSymmetricChallengeParams, ValidateSymmetricChallengePayload,
};
use super::mock::{
    AbdlopModulusRingConstructorParamsOverrides, AbdlopRingElementConstructorParamsOverrides,
    DEFAULT_ABDLOP_TEST_SEED, build_abdlop_modulus_ring, build_abdlop_ring_element,
};

/// Optional field overrides for [`build_exact_norm_slack_gadget`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExactNormSlackGadgetOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `bound_squared` (`1_024` by default).
    pub bound_squared: Option<u128>,
    /// Optional replacement `witness_vector`.
    pub witness_vector: Option<Vec<SignedPolynomial>>,
}

/// Builds a real zeroize-on-drop [`ExactNormSlackGadget`] via [`AbdlopCommitmentEngine::decompose_exact_l2_norm_slack`].
pub fn build_exact_norm_slack_gadget(
    overrides: ExactNormSlackGadgetOverrides,
) -> ExactNormSlackGadget {
    let modulus_ring = overrides.modulus_ring.unwrap_or_else(|| {
        build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
    });
    let degree = modulus_ring.degree();
    let witness_vector = overrides.witness_vector.unwrap_or_else(|| {
        let mut coeffs = vec![0_i64; degree.degree()];
        coeffs[0] = 3;
        coeffs[1] = -4;
        vec![build_signed_polynomial(
            SignedPolynomialConstructorParamsOverrides {
                degree: Some(degree),
                coefficients: Some(coeffs),
            },
        )]
    });
    let bound_squared = overrides.bound_squared.unwrap_or(1_024);
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    engine
        .decompose_exact_l2_norm_slack(
            DecomposeExactL2NormSlackParams {
                modulus_ring,
                bound_squared,
                projection_l2_bound_squared: 1_024,
            },
            DecomposeExactL2NormSlackPayload {
                witness_vector: &witness_vector,
            },
        )
        .expect("default witness and bound_squared decompose cleanly")
        .gadget
}

/// Optional field overrides for [`build_exact_norm_claim`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExactNormClaimOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `witness_elements`.
    pub witness_elements: Option<Vec<AbdlopRingElement>>,
    /// Optional replacement `power_weights_element`.
    pub power_weights_element: Option<AbdlopRingElement>,
    /// Optional replacement `slack_bits_element`.
    pub slack_bits_element: Option<AbdlopRingElement>,
    /// Optional replacement `bound_squared` (`100` by default).
    pub bound_squared: Option<u128>,
}

/// Builds a valid [`ExactNormClaim`] whose `[I(w, x)]_0 == 0 mod q` by default.
pub fn build_exact_norm_claim(overrides: ExactNormClaimOverrides) -> ExactNormClaim {
    let modulus_ring = overrides.modulus_ring.unwrap_or_else(|| {
        build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
    });
    let degree = modulus_ring.degree();
    let mut w_coeffs = vec![0_i64; degree.degree()];
    w_coeffs[0] = 3;
    w_coeffs[1] = -4;
    let w_signed = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(degree),
        coefficients: Some(w_coeffs),
    });
    let bound_squared = overrides.bound_squared.unwrap_or(100);
    let gadget = build_exact_norm_slack_gadget(ExactNormSlackGadgetOverrides {
        modulus_ring: Some(modulus_ring.clone()),
        bound_squared: Some(bound_squared),
        witness_vector: Some(vec![w_signed.clone()]),
    });
    let ring_engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let embed_poly = |poly: &SignedPolynomial| -> AbdlopRingElement {
        let repr = match modulus_ring.source() {
            AbdlopModulusRingSource::SinglePrime(r) => AbdlopPolynomialRepresentation::SinglePrime(
                ring_engine
                    .embed_signed(
                        crate::ntt_ring::EmbedSignedParams { ring: r.clone() },
                        crate::ntt_ring::EmbedSignedPayload { polynomial: poly },
                    )
                    .expect("signed polynomial embeds in R_q")
                    .polynomial,
            ),
            AbdlopModulusRingSource::CompositeCrt(crt) => {
                AbdlopPolynomialRepresentation::CompositeCrt(Box::new(
                    ring_engine
                        .crt_embed_signed(
                            crate::ntt_ring::CrtEmbedSignedParams {
                                crt_ring: crt.clone(),
                            },
                            crate::ntt_ring::CrtEmbedSignedPayload { polynomial: poly },
                        )
                        .expect("signed polynomial embeds in CRT R_q")
                        .crt_polynomial,
                ))
            }
        };
        build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
            modulus_ring: Some(modulus_ring.clone()),
            polynomial: Some(repr),
        })
    };
    ExactNormClaim {
        witness_elements: overrides
            .witness_elements
            .unwrap_or_else(|| vec![embed_poly(&w_signed)]),
        power_weights_element: overrides
            .power_weights_element
            .unwrap_or_else(|| gadget.power_weights_element().clone()),
        slack_bits_element: overrides
            .slack_bits_element
            .unwrap_or_else(|| embed_poly(gadget.slack_bits_poly())),
        bound_squared,
    }
}

/// Optional field overrides for [`build_abdlop_projection_matrix_constructor_params`] and [`build_abdlop_projection_matrix`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopProjectionMatrixConstructorParamsOverrides {
    /// Optional replacement [`CyclotomicDegree`] (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `projection_rows` (`degree.degree()` by default).
    pub projection_rows: Option<usize>,
    /// Optional replacement `projected_columns` (`degree.degree()` by default).
    pub projected_columns: Option<usize>,
    /// Optional replacement row-major `{-1, 0, 1}` entries.
    pub entries: Option<Vec<i8>>,
}

/// Builds valid [`AbdlopProjectionMatrixConstructorParams`].
pub fn build_abdlop_projection_matrix_constructor_params(
    overrides: AbdlopProjectionMatrixConstructorParamsOverrides,
) -> AbdlopProjectionMatrixConstructorParams {
    let degree = overrides.degree.unwrap_or(CyclotomicDegree::Primary256);
    let d = degree.degree();
    let projection_rows = overrides.projection_rows.unwrap_or(d);
    let projected_columns = overrides.projected_columns.unwrap_or(d);
    let entries = overrides.entries.unwrap_or_else(|| {
        let total = projection_rows.saturating_mul(projected_columns);
        (0..total)
            .map(|idx| match idx.checked_rem(4).unwrap_or(0) {
                0 => 1_i8,
                2 => -1_i8,
                _ => 0_i8,
            })
            .collect()
    });
    AbdlopProjectionMatrixConstructorParams {
        degree,
        projection_rows,
        projected_columns,
        entries,
    }
}

/// Builds a real validated [`AbdlopProjectionMatrix`] via [`AbdlopProjectionMatrix::try_new`].
pub fn build_abdlop_projection_matrix(
    overrides: AbdlopProjectionMatrixConstructorParamsOverrides,
) -> AbdlopProjectionMatrix {
    AbdlopProjectionMatrix::try_new(build_abdlop_projection_matrix_constructor_params(overrides))
        .expect("built AbdlopProjectionMatrixConstructorParams satisfy Bin_1 bounds")
}

/// Optional field overrides for [`build_qrom_chaining_digest`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QromChainingDigestOverrides {
    /// Optional replacement [`FiatShamirStage`] (`ProjectionStage` by default).
    pub stage: Option<FiatShamirStage>,
    /// Optional replacement `64`-byte `cSHAKE256-512` digest array.
    pub bytes: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
}

/// Builds a valid [`QromChainingDigest`] (`ProjectionStage`, `[0x5C; 64]` by default).
pub fn build_qrom_chaining_digest(overrides: QromChainingDigestOverrides) -> QromChainingDigest {
    QromChainingDigest {
        stage: overrides.stage.unwrap_or(FiatShamirStage::ProjectionStage),
        bytes: overrides
            .bytes
            .unwrap_or([0x5C_u8; CSHAKE256_512_DIGEST_BYTES]),
    }
}

/// Optional field overrides for [`build_abdlop_symmetric_challenge`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopSymmetricChallengeOverrides {
    /// Optional replacement [`AbdlopModulusRing`].
    pub modulus_ring: Option<AbdlopModulusRing>,
    /// Optional replacement `challenge_kappa` (`1` by default).
    pub challenge_kappa: Option<u64>,
    /// Optional replacement `challenge_eta` (`96` by default).
    pub challenge_eta: Option<u64>,
    /// Optional replacement candidate `σ_{-1}`-symmetric [`SignedPolynomial`].
    pub candidate: Option<SignedPolynomial>,
}

/// Builds a real validated [`AbdlopSymmetricChallenge`] via [`AbdlopCommitmentEngine::validate_symmetric_challenge`].
pub fn build_abdlop_symmetric_challenge(
    overrides: AbdlopSymmetricChallengeOverrides,
) -> AbdlopSymmetricChallenge {
    let modulus_ring = overrides.modulus_ring.unwrap_or_else(|| {
        build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides::default())
    });
    let degree = modulus_ring.degree();
    let challenge_kappa = overrides.challenge_kappa.unwrap_or(1);
    let challenge_eta = overrides.challenge_eta.unwrap_or(96);
    let candidate = overrides.candidate.unwrap_or_else(|| {
        let mut coeffs = vec![0_i64; degree.degree()];
        coeffs[0] = 1;
        coeffs[1] = 1;
        coeffs[degree.degree().saturating_sub(1)] = -1;
        build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
            degree: Some(degree),
            coefficients: Some(coeffs),
        })
    });
    let engine = build_abdlop_commitment_engine(
        build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    engine
        .validate_symmetric_challenge(
            ValidateSymmetricChallengeParams {
                modulus_ring,
                challenge_kappa,
                challenge_eta,
            },
            ValidateSymmetricChallengePayload {
                candidate: &candidate,
            },
        )
        .expect("default symmetric challenge satisfies Lemma 2.6 and Lemma 2.15 bounds")
        .challenge
}

/// Optional overrides for [`build_abdlop_commitment_engine_constructor_params`] and [`build_abdlop_commitment_engine`].
pub struct AbdlopCommitmentEngineConstructorParamsOverrides<
    R = LatticeRingEngine,
    G = DiscreteGaussianEngine,
> {
    /// Optional replacement `ring_capability`.
    pub ring_capability: Option<R>,
    /// Optional replacement `gaussian_capability`.
    pub gaussian_capability: Option<G>,
}

impl<R, G> Default for AbdlopCommitmentEngineConstructorParamsOverrides<R, G> {
    fn default() -> Self {
        Self {
            ring_capability: None,
            gaussian_capability: None,
        }
    }
}

/// Builds [`AbdlopCommitmentEngineConstructorParams`], handing `ring_capability` and `gaussian_capability` ahead of `overrides`.
pub fn build_abdlop_commitment_engine_constructor_params<
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
>(
    ring_capability: R,
    gaussian_capability: G,
    overrides: AbdlopCommitmentEngineConstructorParamsOverrides<R, G>,
) -> AbdlopCommitmentEngineConstructorParams<R, G> {
    AbdlopCommitmentEngineConstructorParams {
        ring_capability: overrides.ring_capability.unwrap_or(ring_capability),
        gaussian_capability: overrides.gaussian_capability.unwrap_or(gaussian_capability),
    }
}

/// Builds [`AbdlopCommitmentEngine`], handing `ring_capability` and `gaussian_capability` ahead of `overrides`.
pub fn build_abdlop_commitment_engine<R: ILatticeRingCapability, G: IDiscreteGaussianCapability>(
    ring_capability: R,
    gaussian_capability: G,
    overrides: AbdlopCommitmentEngineConstructorParamsOverrides<R, G>,
) -> AbdlopCommitmentEngine<R, G> {
    AbdlopCommitmentEngine::new(build_abdlop_commitment_engine_constructor_params(
        ring_capability,
        gaussian_capability,
        overrides,
    ))
}

/// Parameters for deterministic `SHAKE256`-seeded [`build_seeded_abdlop_witness_vector`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeededAbdlopWitnessParams {
    /// Target cyclotomic degree `d ∈ {256, 128}`.
    pub degree: CyclotomicDegree,
    /// Number of signed polynomials to generate (`1..=MAX_MODULE_DIMENSION`).
    pub polynomial_count: usize,
    /// Inclusive absolute coefficient bound (`1..=1_000_000`).
    pub max_abs_coeff: u64,
    /// Deterministic `32`-byte `SHAKE256` seed.
    pub seed: [u8; 32],
    /// Monotonic sample index domain-separating multi-sample draws.
    pub sample_index: u64,
}

/// Optional field overrides for [`build_seeded_abdlop_witness_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeededAbdlopWitnessParamsOverrides {
    /// Optional replacement `degree` (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `polynomial_count` (`2` by default).
    pub polynomial_count: Option<usize>,
    /// Optional replacement `max_abs_coeff` (`1` by default).
    pub max_abs_coeff: Option<u64>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `sample_index`.
    pub sample_index: Option<u64>,
}

/// Builds valid [`SeededAbdlopWitnessParams`].
pub fn build_seeded_abdlop_witness_params(
    overrides: SeededAbdlopWitnessParamsOverrides,
) -> SeededAbdlopWitnessParams {
    SeededAbdlopWitnessParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        polynomial_count: overrides.polynomial_count.unwrap_or(2),
        max_abs_coeff: overrides.max_abs_coeff.unwrap_or(1),
        seed: overrides.seed.unwrap_or(DEFAULT_ABDLOP_TEST_SEED),
        sample_index: overrides.sample_index.unwrap_or(0),
    }
}

/// Builds a deterministic vector of bounded [`SignedPolynomial`] elements sampled via `tiny_keccak::Shake::v256`.
pub fn build_seeded_abdlop_witness_vector(
    params: SeededAbdlopWitnessParams,
) -> Vec<SignedPolynomial> {
    let count = params
        .polynomial_count
        .clamp(1, crate::ntt_ring::MAX_MODULE_DIMENSION);
    let d = params.degree.degree();
    let bound = params.max_abs_coeff.min(1_000_000);
    let span = bound.saturating_mul(2).saturating_add(1);
    let bound_i64 = i64::try_from(bound).expect("clamped bound fits i64");

    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.abdlop_commitment.seeded_witness.v1");
    shake.update(&u64::try_from(d).expect("degree fits u64").to_le_bytes());
    shake.update(&u64::try_from(count).expect("count fits u64").to_le_bytes());
    shake.update(&bound.to_le_bytes());
    shake.update(&params.seed);
    shake.update(&params.sample_index.to_le_bytes());

    let mut polys = Vec::with_capacity(count);
    let mut word = [0_u8; 8];
    for _ in 0..count {
        let mut coeffs = Vec::with_capacity(d);
        for _ in 0..d {
            shake.squeeze(&mut word);
            let rem = u64::from_le_bytes(word).checked_rem(span).unwrap_or(0);
            let off = i64::try_from(rem).expect("offset fits i64");
            coeffs.push(off.saturating_sub(bound_i64));
        }
        polys.push(build_signed_polynomial(
            SignedPolynomialConstructorParamsOverrides {
                degree: Some(params.degree),
                coefficients: Some(coeffs),
            },
        ));
    }
    polys
}
