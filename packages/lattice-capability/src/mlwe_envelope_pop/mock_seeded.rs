//! Reusable `test-support` builders for [`super::MlweEnvelopePopError`], [`super::MlweSingleUseMaskError`],
//! [`super::MlweEnvelopePopEngine`], and deterministic `SHAKE256`-seeded Category 3 / Category 5 fixtures.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

#[cfg(doc)]
use crate::abdlop_commitment::AbdlopCommitmentEngine;
use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitmentEngineConstructorParamsOverrides, AbdlopParameterSet,
    IAbdlopCommitmentCapability, RejectionSamplingMode, build_abdlop_commitment_engine,
};
#[cfg(doc)]
use crate::discrete_gaussian::DiscreteGaussianEngine;
use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidth, IDiscreteGaussianCapability,
    MIN_SAMPLER_SEED_BYTE_LENGTH, build_discrete_gaussian_engine,
};
#[cfg(doc)]
use crate::ntt_ring::LatticeRingEngine;
use crate::ntt_ring::{
    C12_CAT3_STAT_P, C12_CAT5_STAT_P, CyclotomicDegree, ILatticeRingCapability,
    LatticeRingEngineConstructorParamsOverrides, PrimeRingDescriptorConstructorParamsOverrides,
    RING_DEGREE_PRIMARY, SignedPolynomial, SignedPolynomialConstructorParamsOverrides,
    build_lattice_ring_engine, build_prime_ring_descriptor, build_signed_polynomial,
};

use super::interface::{
    C12_CAT3_STAT_E_REST_LEN, C12_CAT5_STAT_E_REST_LEN, DEFAULT_C12_PAYLOAD_ABS_BOUND,
    MAX_POP_REJECTION_TRIALS, MLWE_CAT3_NU_ENV, MLWE_CAT5_NU_ENV, MLWE_T1_POP_CONTEXT_TAG,
    MlweEnvelopeCiphertext, MlweEnvelopeParameterSet, MlweEnvelopePopEngine,
    MlweEnvelopePopEngineConstructorParams, MlweEnvelopePopError, MlweParameterPreset,
    MlwePopRegistrationContext, MlweRecipientPublicKey, MlweRecipientPublicMatrix,
    MlweRecipientSecretKey, MlweSampledWrapCoins, MlweSecurityCategory, MlweSingleUseMaskError,
    MlweSingleUseMaskErrorConstructorParams, MlweStreamMatrix,
};
use super::interface_envelope_ops::{
    ExpandStreamMatrixParams, ExpandStreamMatrixPayload, IMlweEnvelopePopCapability,
    MaskCredentialStreamParams, MaskCredentialStreamPayload, PackCredentialERestParams,
    PackCredentialERestPayload, SampleWrapCoinsParams, SampleWrapCoinsPayload,
};
use super::interface_keygen_pop_ops::{
    GenerateRecipientKeypairParams, GenerateRecipientKeypairPayload,
};
use super::mock::{
    DEFAULT_MLWE_PARAMETER_SET_DIGEST, DEFAULT_MLWE_TEST_SEED,
    MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlwePopRegistrationContextConstructorParamsOverrides, build_matching_pop_abdlop,
    build_mlwe_envelope_parameter_set, build_mlwe_pop_registration_context,
};

/// Optional field overrides for [`build_mlwe_envelope_pop_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweEnvelopePopErrorOverrides {
    /// Optional replacement [`MlweEnvelopePopError`] (`ZeroMatrixSeed` by default).
    pub error: Option<MlweEnvelopePopError>,
}

/// Builds a valid [`MlweEnvelopePopError`] (`ZeroMatrixSeed` by default).
pub fn build_mlwe_envelope_pop_error(
    overrides: MlweEnvelopePopErrorOverrides,
) -> MlweEnvelopePopError {
    overrides
        .error
        .unwrap_or(MlweEnvelopePopError::ZeroMatrixSeed)
}

/// Optional field overrides for [`build_mlwe_single_use_mask_error_constructor_params`] and [`build_mlwe_single_use_mask_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweSingleUseMaskErrorConstructorParamsOverrides {
    /// Optional replacement [`MlweEnvelopePopError`] refusal reason (`ZeroParameterSetDigest` by default).
    pub reason: Option<MlweEnvelopePopError>,
}

/// Builds valid [`MlweSingleUseMaskErrorConstructorParams`], handing move-only `unconsumed` ahead of `overrides`.
pub fn build_mlwe_single_use_mask_error_constructor_params(
    unconsumed: SingleUseWrapper,
    overrides: MlweSingleUseMaskErrorConstructorParamsOverrides,
) -> MlweSingleUseMaskErrorConstructorParams {
    MlweSingleUseMaskErrorConstructorParams {
        reason: overrides
            .reason
            .unwrap_or(MlweEnvelopePopError::ZeroParameterSetDigest),
        unconsumed,
    }
}

/// Builds a real move-only [`MlweSingleUseMaskError`] via [`MlweSingleUseMaskError::new`], handing `unconsumed` ahead of `overrides`.
pub fn build_mlwe_single_use_mask_error(
    unconsumed: SingleUseWrapper,
    overrides: MlweSingleUseMaskErrorConstructorParamsOverrides,
) -> MlweSingleUseMaskError {
    MlweSingleUseMaskError::new(build_mlwe_single_use_mask_error_constructor_params(
        unconsumed, overrides,
    ))
}

/// Optional overrides for [`build_mlwe_envelope_pop_engine_constructor_params`] and [`build_mlwe_envelope_pop_engine`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlweEnvelopePopEngineConstructorParamsOverrides {}

/// Builds [`MlweEnvelopePopEngineConstructorParams`], handing `lattice_ring`, `discrete_gaussian`, and `abdlop_commitment` in field order ahead of `overrides`.
pub fn build_mlwe_envelope_pop_engine_constructor_params<
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
>(
    lattice_ring: R,
    discrete_gaussian: G,
    abdlop_commitment: A,
    _overrides: MlweEnvelopePopEngineConstructorParamsOverrides,
) -> MlweEnvelopePopEngineConstructorParams<R, G, A> {
    MlweEnvelopePopEngineConstructorParams {
        lattice_ring,
        discrete_gaussian,
        abdlop_commitment,
    }
}

/// Builds [`MlweEnvelopePopEngine`], handing `lattice_ring`, `discrete_gaussian`, and `abdlop_commitment` in field order ahead of `overrides`.
pub fn build_mlwe_envelope_pop_engine<
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    A: IAbdlopCommitmentCapability,
>(
    lattice_ring: R,
    discrete_gaussian: G,
    abdlop_commitment: A,
    overrides: MlweEnvelopePopEngineConstructorParamsOverrides,
) -> MlweEnvelopePopEngine<R, G, A> {
    MlweEnvelopePopEngine::new(build_mlwe_envelope_pop_engine_constructor_params(
        lattice_ring,
        discrete_gaussian,
        abdlop_commitment,
        overrides,
    ))
}

/// Builds the default stateless production [`MlweEnvelopePopEngine`] wired over [`LatticeRingEngine`], [`DiscreteGaussianEngine`], and [`AbdlopCommitmentEngine`].
pub fn build_default_mlwe_envelope_pop_engine() -> MlweEnvelopePopEngine {
    let ring = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gauss = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let abdlop = build_abdlop_commitment_engine(
        ring,
        gauss,
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    build_mlwe_envelope_pop_engine(
        ring,
        gauss,
        abdlop,
        MlweEnvelopePopEngineConstructorParamsOverrides {},
    )
}

fn rejection_trial0_draw(
    mode: RejectionSamplingMode,
    width: GaussianWidth,
    stream_counter: u64,
    cand_seed: &[u8; MIN_SAMPLER_SEED_BYTE_LENGTH],
) -> u128 {
    let mut shake = Shake::v256();
    shake.update(b"CT-ABDLOP-REJ-SAMPLE-V1");
    shake.update(&[mode.tag()]);
    let d_u32 = u32::try_from(RING_DEGREE_PRIMARY).unwrap_or(256);
    shake.update(&d_u32.to_be_bytes());
    shake.update(&width.numerator().to_be_bytes());
    shake.update(&width.denominator().to_be_bytes());
    shake.update(&stream_counter.to_be_bytes());
    let tag_len = u32::try_from(MLWE_T1_POP_CONTEXT_TAG.len()).unwrap_or(0);
    shake.update(&tag_len.to_be_bytes());
    shake.update(MLWE_T1_POP_CONTEXT_TAG);
    let seed_len_u32 = u32::try_from(cand_seed.len()).unwrap_or(0);
    shake.update(&seed_len_u32.to_be_bytes());
    shake.update(cand_seed);
    let mut draw_bytes = [0_u8; 16];
    shake.squeeze(&mut draw_bytes);
    let u_draw = u128::from_le_bytes(draw_bytes);
    draw_bytes.zeroize();
    u_draw
}

/// Derives a deterministic `32`-byte proving seed whose `trial_idx == 0` rejection draws fall well inside the acceptance regions.
pub(super) fn derive_trial0_pop_seed(
    pop_abdlop: &AbdlopParameterSet,
    base_seed: [u8; 32],
    domain_nonce: u64,
) -> SecretWrapper {
    let bim_cap = 1_u128.wrapping_shl(125);
    let std_cap = 1_u128.wrapping_shl(126);
    let mut chosen_seed = base_seed;
    let mut cand_seed = [0_u8; MIN_SAMPLER_SEED_BYTE_LENGTH];
    for counter in 0..16_384_u64 {
        let mut shake = Shake::v256();
        shake.update(b"chaintorrent.mlwe_envelope_pop.trial0_seed.v1");
        shake.update(&base_seed);
        shake.update(&domain_nonce.to_le_bytes());
        shake.update(&counter.to_le_bytes());
        shake.squeeze(&mut cand_seed);

        let u0 = rejection_trial0_draw(
            RejectionSamplingMode::BimodalRej0,
            pop_abdlop.stdev_projection(),
            0,
            &cand_seed,
        );
        if u0 >= bim_cap {
            continue;
        }
        let u1 = rejection_trial0_draw(
            RejectionSamplingMode::StandardRej1,
            pop_abdlop.stdev_s1(),
            0,
            &cand_seed,
        );
        if u1 >= std_cap {
            continue;
        }
        let u2 = rejection_trial0_draw(
            RejectionSamplingMode::StandardRej1,
            pop_abdlop.stdev_s2(),
            1,
            &cand_seed,
        );
        if u2 < std_cap {
            chosen_seed = cand_seed;
            break;
        }
    }
    cand_seed.zeroize();
    let wrapped = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(chosen_seed.to_vec()),
    });
    chosen_seed.zeroize();
    wrapped
}

/// Parameters for [`build_seeded_mlwe_parameter_set`] across `Cat3`/`Cat5` and `CompressingRegimeB`/`StatisticallyBindingRegimeA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeededMlweParameterSetParams {
    /// Target `Module-LWE` security category (`Cat3` or `Cat5`).
    pub security_category: MlweSecurityCategory,
    /// Target `T1` PoP `ABDLOP` binding regime (`CompressingRegimeB` or `StatisticallyBindingRegimeA`).
    pub pop_regime: AbdlopBindingRegime,
}

/// Optional field overrides for [`build_seeded_mlwe_parameter_set_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeededMlweParameterSetParamsOverrides {
    /// Optional replacement `security_category` (`Cat3` by default).
    pub security_category: Option<MlweSecurityCategory>,
    /// Optional replacement `pop_regime` (`CompressingRegimeB` by default).
    pub pop_regime: Option<AbdlopBindingRegime>,
}

/// Builds valid [`SeededMlweParameterSetParams`].
pub fn build_seeded_mlwe_parameter_set_params(
    overrides: SeededMlweParameterSetParamsOverrides,
) -> SeededMlweParameterSetParams {
    SeededMlweParameterSetParams {
        security_category: overrides
            .security_category
            .unwrap_or(MlweSecurityCategory::Cat3),
        pop_regime: overrides
            .pop_regime
            .unwrap_or(AbdlopBindingRegime::CompressingRegimeB),
    }
}

/// Builds a validated Category 3 or Category 5 [`MlweEnvelopeParameterSet`] for either `CompressingRegimeB` or `StatisticallyBindingRegimeA`.
pub fn build_seeded_mlwe_parameter_set(
    params: SeededMlweParameterSetParams,
) -> MlweEnvelopeParameterSet {
    match (params.security_category, params.pop_regime) {
        (MlweSecurityCategory::Cat3, AbdlopBindingRegime::CompressingRegimeB) => {
            MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
                .expect("Cat3SubgaussianFo preset builds cleanly")
        }
        (MlweSecurityCategory::Cat5, AbdlopBindingRegime::CompressingRegimeB) => {
            MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat5SubgaussianFo)
                .expect("Cat5SubgaussianFo preset builds cleanly")
        }
        (category, AbdlopBindingRegime::StatisticallyBindingRegimeA) => {
            let (modulus, nu_env, e_rest_len) = match category {
                MlweSecurityCategory::Cat3 => {
                    (C12_CAT3_STAT_P, MLWE_CAT3_NU_ENV, C12_CAT3_STAT_E_REST_LEN)
                }
                MlweSecurityCategory::Cat5 => {
                    (C12_CAT5_STAT_P, MLWE_CAT5_NU_ENV, C12_CAT5_STAT_E_REST_LEN)
                }
            };
            let payload_ring =
                build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                    degree: Some(CyclotomicDegree::Primary256),
                    modulus: Some(modulus),
                });
            let pop_abdlop = build_matching_pop_abdlop(
                &payload_ring,
                nu_env,
                AbdlopBindingRegime::StatisticallyBindingRegimeA,
            );
            build_mlwe_envelope_parameter_set(MlweEnvelopeParameterSetConstructorParamsOverrides {
                security_category: Some(category),
                payload_ring: Some(payload_ring),
                nu_env: Some(nu_env),
                e_rest_len: Some(e_rest_len),
                payload_abs_bound: Some(DEFAULT_C12_PAYLOAD_ABS_BOUND),
                pop_abdlop: Some(pop_abdlop),
                pop_bound_squared: None,
                max_pop_rejection_trials: Some(MAX_POP_REJECTION_TRIALS),
            })
        }
    }
}

/// Deterministically samples `e_rest_len` non-zero `Primary256` polynomials within `[-payload_abs_bound, payload_abs_bound]`.
pub fn build_seeded_e_rest_vector(
    parameters: &MlweEnvelopeParameterSet,
    seed: [u8; 32],
    sample_index: u64,
) -> Vec<SignedPolynomial> {
    let bound = parameters.payload_abs_bound().max(1);
    let span = bound.saturating_mul(2).saturating_add(1);
    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.mlwe_envelope_pop.seeded_e_rest.v1");
    shake.update(&[parameters.security_category().tag()]);
    shake.update(&bound.to_le_bytes());
    shake.update(&seed);
    shake.update(&sample_index.to_le_bytes());

    let mut out = Vec::with_capacity(parameters.e_rest_len());
    let mut word = [0_u8; 8];
    for poly_idx in 0..parameters.e_rest_len() {
        let mut coeffs = Vec::with_capacity(256);
        for coeff_idx in 0..256_usize {
            shake.squeeze(&mut word);
            let rem = u64::from_le_bytes(word).checked_rem(span).unwrap_or(0);
            let signed_val = i128::from(rem).wrapping_sub(i128::from(bound));
            let mut val = i64::try_from(signed_val).expect("[-bound, bound] fits i64");
            if poly_idx == 0 && coeff_idx == 0 && val == 0 {
                val = 1_007;
            }
            coeffs.push(val);
        }
        out.push(build_signed_polynomial(
            SignedPolynomialConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                coefficients: Some(coeffs),
            },
        ));
    }
    out
}

/// Parameters for [`build_seeded_mlwe_envelope_fixture`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeededMlweEnvelopeFixtureParams {
    /// Target `Module-LWE` security category (`Cat3` or `Cat5`).
    pub security_category: MlweSecurityCategory,
    /// Target `T1` PoP binding regime (`CompressingRegimeB` or `StatisticallyBindingRegimeA`).
    pub pop_regime: AbdlopBindingRegime,
    /// Deterministic `32`-byte `SHAKE256` seed.
    pub seed: [u8; 32],
    /// Monotonic sample index domain-separating multi-sample fixtures.
    pub sample_index: u64,
}

/// Optional field overrides for [`build_seeded_mlwe_envelope_fixture_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeededMlweEnvelopeFixtureParamsOverrides {
    /// Optional replacement `security_category`.
    pub security_category: Option<MlweSecurityCategory>,
    /// Optional replacement `pop_regime`.
    pub pop_regime: Option<AbdlopBindingRegime>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `sample_index`.
    pub sample_index: Option<u64>,
}

/// Builds valid [`SeededMlweEnvelopeFixtureParams`].
pub fn build_seeded_mlwe_envelope_fixture_params(
    overrides: SeededMlweEnvelopeFixtureParamsOverrides,
) -> SeededMlweEnvelopeFixtureParams {
    SeededMlweEnvelopeFixtureParams {
        security_category: overrides
            .security_category
            .unwrap_or(MlweSecurityCategory::Cat3),
        pop_regime: overrides
            .pop_regime
            .unwrap_or(AbdlopBindingRegime::CompressingRegimeB),
        seed: overrides.seed.unwrap_or(DEFAULT_MLWE_TEST_SEED),
        sample_index: overrides.sample_index.unwrap_or(0),
    }
}

/// Complete deterministic `SHAKE256`-seeded `Module-LWE` parameter, keypair, credential, and envelope fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeededMlweEnvelopeFixture {
    /// Validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Matching `T1` PoP registration context.
    pub registration_context: MlwePopRegistrationContext,
    /// Expanded recipient public matrix `B_0`.
    pub public_matrix: MlweRecipientPublicMatrix,
    /// Generated recipient public key `(matrix_seed_b, t_B)`.
    pub public_key: MlweRecipientPublicKey,
    /// Generated recipient secret key `s_B`.
    pub secret_key: MlweRecipientSecretKey,
    /// Expanded stream matrix `A_{str}`.
    pub stream_matrix: MlweStreamMatrix,
    /// Sampled wrap coins.
    pub wrap_coins: MlweSampledWrapCoins,
    /// Seeded `e_rest` polynomials.
    pub e_rest_polynomials: Vec<SignedPolynomial>,
    /// Packed `SecretWrapper` `credential_e_rest`.
    pub credential_e_rest: SecretWrapper,
    /// Masked `E81` stream-envelope ciphertext.
    pub ciphertext: MlweEnvelopeCiphertext,
}

/// Builds a complete deterministic [`SeededMlweEnvelopeFixture`] for Category 3 or Category 5 (`CompressingRegimeB` or `StatisticallyBindingRegimeA`).
pub fn build_seeded_mlwe_envelope_fixture(
    params: SeededMlweEnvelopeFixtureParams,
) -> SeededMlweEnvelopeFixture {
    let parameters = build_seeded_mlwe_parameter_set(SeededMlweParameterSetParams {
        security_category: params.security_category,
        pop_regime: params.pop_regime,
    });
    let envelope_algebra = match params.security_category {
        MlweSecurityCategory::Cat3 => EnvelopeAlgebraIdentifier::ModuleLweCat3,
        MlweSecurityCategory::Cat5 => EnvelopeAlgebraIdentifier::ModuleLweCat5,
    };
    let registration_context =
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            envelope_algebra: Some(envelope_algebra),
            ..Default::default()
        });
    let seed_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(params.seed.to_vec()),
    });
    let ctx_bytes = params.sample_index.to_le_bytes();
    let engine = build_default_mlwe_envelope_pop_engine();
    let kp = engine
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: parameters.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: &seed_wrapper,
                transcript_context: &ctx_bytes,
            },
        )
        .expect("seeded keypair generates cleanly");
    let stream_matrix = engine
        .expand_stream_matrix(
            ExpandStreamMatrixParams {
                parameters: parameters.clone(),
            },
            ExpandStreamMatrixPayload {
                parameter_set_digest: DEFAULT_MLWE_PARAMETER_SET_DIGEST,
                matrix_seed_b: *kp.public_key.matrix_seed_b(),
            },
        )
        .expect("seeded stream matrix expands cleanly")
        .stream_matrix;
    let wrap_coins = engine
        .sample_wrap_coins(
            SampleWrapCoinsParams {
                parameters: parameters.clone(),
            },
            SampleWrapCoinsPayload {
                wrap_seed: &seed_wrapper,
                transcript_context: &ctx_bytes,
            },
        )
        .expect("seeded wrap coins sample cleanly")
        .wrap_coins;
    let e_rest_polynomials =
        build_seeded_e_rest_vector(&parameters, params.seed, params.sample_index);
    let credential_e_rest = engine
        .pack_credential_e_rest(
            PackCredentialERestParams {
                parameters: parameters.clone(),
            },
            PackCredentialERestPayload {
                e_rest_polynomials: &e_rest_polynomials,
            },
        )
        .expect("seeded e_rest packs cleanly")
        .credential_e_rest;
    let ciphertext = engine
        .mask_credential_stream(
            MaskCredentialStreamParams {
                parameters: parameters.clone(),
            },
            MaskCredentialStreamPayload {
                public_key: &kp.public_key,
                public_matrix: &kp.public_matrix,
                stream_matrix: &stream_matrix,
                wrap_coins: &wrap_coins,
                e_rest_polynomials: &e_rest_polynomials,
            },
        )
        .expect("seeded stream masking succeeds")
        .ciphertext;
    SeededMlweEnvelopeFixture {
        parameters,
        registration_context,
        public_matrix: kp.public_matrix,
        public_key: kp.public_key,
        secret_key: kp.secret_key,
        stream_matrix,
        wrap_coins,
        e_rest_polynomials,
        credential_e_rest,
        ciphertext,
    }
}
