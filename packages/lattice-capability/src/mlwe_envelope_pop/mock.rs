//! Reusable `test-support` `Overrides` structs and `build_*` builders for [`super::interface`] owned value objects,
//! re-exporting container, error, engine, and deterministic `SHAKE256`-seeded fixture builders.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, MLWE_MATRIX_SEED_B_BYTES,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopModulusRingConstructorParamsOverrides, AbdlopModulusRingSource,
    AbdlopParameterSet, AbdlopParameterSetConstructorParamsOverrides, build_abdlop_modulus_ring,
    build_abdlop_parameter_set,
};
use crate::discrete_gaussian::{
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH, build_gaussian_width,
};
use crate::ntt_ring::{
    C12_CAT5_STAT_P, CompositeCrtRingDescriptorConstructorParamsOverrides, CyclotomicDegree,
    E77_SET1_Q, ModulusSplittingKind, PrimeRingDescriptor,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomial,
    build_composite_crt_ring_descriptor, build_prime_ring_descriptor,
};

use super::interface::{
    DEFAULT_C12_PAYLOAD_ABS_BOUND, EVM_PRINCIPAL_BYTES, MAX_POP_REJECTION_TRIALS,
    MlweEnvelopeParameterSet, MlweEnvelopeParameterSetConstructorParams, MlweParameterPreset,
    MlwePopRegistrationContext, MlwePopRegistrationContextConstructorParams,
    MlweRecipientPublicKey, MlweRecipientPublicKeyConstructorParams, MlweRecipientPublicMatrix,
    MlweSecurityCategory, MlweStreamMatrix, POP_BINDING_DIGEST_BYTES,
};
use super::interface_envelope_ops::{
    ExpandStreamMatrixParams, ExpandStreamMatrixPayload, IMlweEnvelopePopCapability,
};
use super::interface_keygen_pop_ops::{
    ExpandRecipientMatrixParams, ExpandRecipientMatrixPayload, GenerateRecipientKeypairParams,
    GenerateRecipientKeypairPayload,
};
pub use super::mock_containers::{
    MlweEnvelopeCiphertextConstructorParamsOverrides,
    MlweRecipientSecretKeyConstructorParamsOverrides,
    MlweSampledWrapCoinsConstructorParamsOverrides, MlweT1PopProofConstructorParamsOverrides,
    MlweUnmaskedCredentialConstructorParamsOverrides, build_mlwe_envelope_ciphertext,
    build_mlwe_envelope_ciphertext_constructor_params, build_mlwe_recipient_secret_key,
    build_mlwe_recipient_secret_key_constructor_params, build_mlwe_sampled_wrap_coins,
    build_mlwe_sampled_wrap_coins_constructor_params, build_mlwe_t1_pop_proof,
    build_mlwe_t1_pop_proof_constructor_params, build_mlwe_unmasked_credential,
    build_mlwe_unmasked_credential_constructor_params,
};
pub use super::mock_seeded::{
    MlweEnvelopePopEngineConstructorParamsOverrides, MlweEnvelopePopErrorOverrides,
    MlweSingleUseMaskErrorConstructorParamsOverrides, SeededMlweEnvelopeFixture,
    SeededMlweEnvelopeFixtureParams, SeededMlweEnvelopeFixtureParamsOverrides,
    SeededMlweParameterSetParams, SeededMlweParameterSetParamsOverrides,
    build_default_mlwe_envelope_pop_engine, build_mlwe_envelope_pop_engine,
    build_mlwe_envelope_pop_engine_constructor_params, build_mlwe_envelope_pop_error,
    build_mlwe_single_use_mask_error, build_mlwe_single_use_mask_error_constructor_params,
    build_seeded_e_rest_vector, build_seeded_mlwe_envelope_fixture,
    build_seeded_mlwe_envelope_fixture_params, build_seeded_mlwe_parameter_set,
    build_seeded_mlwe_parameter_set_params,
};

/// Default `32`-byte deterministic `SHAKE256` seed and `matrix_seed_b` for `mlwe_envelope_pop` test-support fixtures.
pub const DEFAULT_MLWE_TEST_SEED: [u8; MLWE_MATRIX_SEED_B_BYTES] = [
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x4D, 0x6C, 0x77, 0x65,
    0x45, 0x6E, 0x76, 0x50, 0x6F, 0x70, 0x56, 0x31, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];

/// Default `64`-byte non-zero deployment `parameter_set_digest` for `mlwe_envelope_pop` test-support fixtures.
pub const DEFAULT_MLWE_PARAMETER_SET_DIGEST: [u8; POP_BINDING_DIGEST_BYTES] = [0x9A_u8; 64];

/// Default public `transcript_context` slice for `mlwe_envelope_pop` test-support fixtures.
pub const DEFAULT_MLWE_TRANSCRIPT_CONTEXT: &[u8] = b"default-mlwe-envelope-pop-transcript-ctx";

/// Optional field overrides for [`build_mlwe_envelope_parameter_set_constructor_params`] and [`build_mlwe_envelope_parameter_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweEnvelopeParameterSetConstructorParamsOverrides {
    /// Optional replacement [`MlweSecurityCategory`] (`Cat3` by default).
    pub security_category: Option<MlweSecurityCategory>,
    /// Optional replacement [`PrimeRingDescriptor`] (`Primary256`, `C12_CAT3_STAT_P` by default).
    pub payload_ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `nu_env` (`4` for `Cat3`, `6` for `Cat5` by default).
    pub nu_env: Option<usize>,
    /// Optional replacement `e_rest_len` (`44` for `Cat3`, `52` for `Cat5` by default).
    pub e_rest_len: Option<usize>,
    /// Optional replacement `payload_abs_bound` (`DEFAULT_C12_PAYLOAD_ABS_BOUND` by default).
    pub payload_abs_bound: Option<u64>,
    /// Optional replacement `pop_abdlop`.
    pub pop_abdlop: Option<AbdlopParameterSet>,
    /// Optional replacement `pop_bound_squared` (`8 * nu_env * 256` by default).
    pub pop_bound_squared: Option<u128>,
    /// Optional replacement `max_pop_rejection_trials` (`MAX_POP_REJECTION_TRIALS` by default).
    pub max_pop_rejection_trials: Option<usize>,
}

/// Builds valid [`MlweEnvelopeParameterSetConstructorParams`] (`Cat3SubgaussianFo` defaults).
pub fn build_mlwe_envelope_parameter_set_constructor_params(
    overrides: MlweEnvelopeParameterSetConstructorParamsOverrides,
) -> MlweEnvelopeParameterSetConstructorParams {
    let security_category = overrides
        .security_category
        .unwrap_or(MlweSecurityCategory::Cat3);
    let default_preset = match security_category {
        MlweSecurityCategory::Cat3 => MlweParameterPreset::Cat3SubgaussianFo,
        MlweSecurityCategory::Cat5 => MlweParameterPreset::Cat5SubgaussianFo,
    };
    let preset_base = MlweEnvelopeParameterSet::from_preset(default_preset)
        .expect("verified MlweParameterPreset builds valid MlweEnvelopeParameterSet");

    let payload_ring = overrides
        .payload_ring
        .unwrap_or_else(|| preset_base.payload_ring().clone());
    let nu_env = overrides.nu_env.unwrap_or_else(|| preset_base.nu_env());
    let e_rest_len = overrides
        .e_rest_len
        .unwrap_or_else(|| preset_base.e_rest_len());
    let payload_abs_bound = overrides
        .payload_abs_bound
        .unwrap_or(DEFAULT_C12_PAYLOAD_ABS_BOUND);
    let pop_bound_squared = overrides.pop_bound_squared.unwrap_or_else(|| {
        u128::try_from(nu_env)
            .expect("nu_env fits u128")
            .saturating_mul(8)
            .saturating_mul(256)
    });
    let pop_abdlop = overrides.pop_abdlop.unwrap_or_else(|| {
        if (&payload_ring == preset_base.payload_ring() && nu_env == preset_base.nu_env())
            || payload_ring.degree() != CyclotomicDegree::Primary256
            || payload_ring.splitting_kind() != ModulusSplittingKind::FiveModEight
        {
            preset_base.pop_abdlop().clone()
        } else {
            build_matching_pop_abdlop(
                &payload_ring,
                nu_env,
                AbdlopBindingRegime::CompressingRegimeB,
            )
        }
    });
    let max_pop_rejection_trials = overrides
        .max_pop_rejection_trials
        .unwrap_or(MAX_POP_REJECTION_TRIALS);

    MlweEnvelopeParameterSetConstructorParams {
        security_category,
        payload_ring,
        nu_env,
        e_rest_len,
        payload_abs_bound,
        pop_abdlop,
        pop_bound_squared,
        max_pop_rejection_trials,
    }
}

/// Builds a real validated [`MlweEnvelopeParameterSet`] via [`MlweEnvelopeParameterSet::try_new`].
pub fn build_mlwe_envelope_parameter_set(
    overrides: MlweEnvelopeParameterSetConstructorParamsOverrides,
) -> MlweEnvelopeParameterSet {
    MlweEnvelopeParameterSet::try_new(build_mlwe_envelope_parameter_set_constructor_params(
        overrides,
    ))
    .expect("built MlweEnvelopeParameterSetConstructorParams satisfy all MLWE and T1 PoP bounds")
}

pub(super) fn build_matching_pop_abdlop(
    payload_ring: &PrimeRingDescriptor,
    nu_env: usize,
    regime: AbdlopBindingRegime,
) -> AbdlopParameterSet {
    let aux_modulus = if payload_ring.modulus() == E77_SET1_Q {
        C12_CAT5_STAT_P
    } else {
        E77_SET1_Q
    };
    let aux_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(aux_modulus),
    });
    let crt =
        build_composite_crt_ring_descriptor(CompositeCrtRingDescriptorConstructorParamsOverrides {
            primary_ring: Some(payload_ring.clone()),
            auxiliary_ring: Some(aux_ring),
        });
    let modulus_ring = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(crt)),
    });
    let ajtai_rows_n: usize = 2;
    let ajtai_cols_m1 = nu_env.saturating_mul(2).saturating_add(1);
    let projection_rows = 256;
    let garbage_boost_lambda = 4;
    let bdlop_rows_ell = 1_usize.saturating_add(2).saturating_add(2);
    let randomness_cols_m2 = ajtai_rows_n.saturating_add(1);
    let (d_cut_bits, gamma_cut, stat_binding_b_bar) = match regime {
        AbdlopBindingRegime::CompressingRegimeB => (0, 0, Some(None)),
        AbdlopBindingRegime::StatisticallyBindingRegimeA => (0, 0, Some(Some(2))),
    };
    let stdev_s1 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(32_768),
        denominator: Some(1),
    });
    let stdev_s2 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(65_536),
        denominator: Some(1),
    });
    let stdev_projection = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(4_096),
        denominator: Some(1),
    });
    let m1_u128 = u128::try_from(ajtai_cols_m1).expect("m1 fits u128");
    let m2_u128 = u128::try_from(randomness_cols_m2).expect("m2 fits u128");
    build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(regime),
        modulus_ring: Some(modulus_ring),
        ajtai_rows_n: Some(ajtai_rows_n),
        ajtai_cols_m1: Some(ajtai_cols_m1),
        bdlop_rows_ell: Some(bdlop_rows_ell),
        randomness_cols_m2: Some(randomness_cols_m2),
        randomness_bound_nu: Some(1),
        d_cut_bits: Some(d_cut_bits),
        gamma_cut: Some(gamma_cut),
        challenge_kappa: Some(1),
        challenge_eta: Some(96),
        projection_rows: Some(projection_rows),
        garbage_boost_lambda: Some(garbage_boost_lambda),
        stat_binding_b_bar,
        stdev_s1: Some(stdev_s1),
        stdev_s2: Some(stdev_s2),
        stdev_projection: Some(stdev_projection),
        max_z1_l2_squared: Some(
            m1_u128
                .saturating_mul(256)
                .saturating_mul(16)
                .saturating_mul(32_768_u128.pow(2)),
        ),
        max_z2_l2_squared: Some(
            m2_u128
                .saturating_mul(256)
                .saturating_mul(16)
                .saturating_mul(65_536_u128.pow(2)),
        ),
        max_projection_l2_squared: Some(
            256_u128
                .saturating_mul(16)
                .saturating_mul(4_096_u128.pow(2)),
        ),
    })
}

/// Optional field overrides for [`build_mlwe_recipient_public_matrix`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweRecipientPublicMatrixOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement non-zero `matrix_seed_b`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
}

/// Builds a real [`MlweRecipientPublicMatrix`] via [`IMlweEnvelopePopCapability::expand_recipient_public_matrix`].
pub fn build_mlwe_recipient_public_matrix(
    overrides: MlweRecipientPublicMatrixOverrides,
) -> MlweRecipientPublicMatrix {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        )
    });
    let matrix_seed_b = overrides.matrix_seed_b.unwrap_or(DEFAULT_MLWE_TEST_SEED);
    let engine = build_default_mlwe_envelope_pop_engine();
    engine
        .expand_recipient_public_matrix(
            ExpandRecipientMatrixParams { parameters },
            ExpandRecipientMatrixPayload { matrix_seed_b },
        )
        .expect("non-zero matrix_seed_b expands valid MlweRecipientPublicMatrix")
        .matrix
}

/// Optional field overrides for [`build_mlwe_stream_matrix`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweStreamMatrixOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement non-zero `parameter_set_digest`.
    pub parameter_set_digest: Option<[u8; POP_BINDING_DIGEST_BYTES]>,
    /// Optional replacement non-zero `matrix_seed_b`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
}

/// Builds a real [`MlweStreamMatrix`] via [`IMlweEnvelopePopCapability::expand_stream_matrix`].
pub fn build_mlwe_stream_matrix(overrides: MlweStreamMatrixOverrides) -> MlweStreamMatrix {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        )
    });
    let parameter_set_digest = overrides
        .parameter_set_digest
        .unwrap_or(DEFAULT_MLWE_PARAMETER_SET_DIGEST);
    let matrix_seed_b = overrides.matrix_seed_b.unwrap_or(DEFAULT_MLWE_TEST_SEED);
    let engine = build_default_mlwe_envelope_pop_engine();
    engine
        .expand_stream_matrix(
            ExpandStreamMatrixParams { parameters },
            ExpandStreamMatrixPayload {
                parameter_set_digest,
                matrix_seed_b,
            },
        )
        .expect("non-zero digest and seed expand valid MlweStreamMatrix")
        .stream_matrix
}

/// Optional field overrides for [`build_mlwe_recipient_public_key_constructor_params`] and [`build_mlwe_recipient_public_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweRecipientPublicKeyConstructorParamsOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement `matrix_seed_b`.
    pub matrix_seed_b: Option<[u8; MLWE_MATRIX_SEED_B_BYTES]>,
    /// Optional replacement `t_b_polynomials`.
    pub t_b_polynomials: Option<Vec<RingPolynomial>>,
    /// Optional replacement `public_vector_t_b`.
    pub public_vector_t_b: Option<Vec<u8>>,
}

/// Builds valid [`MlweRecipientPublicKeyConstructorParams`].
pub fn build_mlwe_recipient_public_key_constructor_params(
    overrides: MlweRecipientPublicKeyConstructorParamsOverrides,
) -> MlweRecipientPublicKeyConstructorParams {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        build_mlwe_envelope_parameter_set(
            MlweEnvelopeParameterSetConstructorParamsOverrides::default(),
        )
    });
    let keygen_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
    });
    let engine = build_default_mlwe_envelope_pop_engine();
    let generated = engine
        .generate_recipient_keypair(
            GenerateRecipientKeypairParams {
                parameters: parameters.clone(),
            },
            GenerateRecipientKeypairPayload {
                keygen_seed: &keygen_seed,
                transcript_context: DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("default seed generates valid recipient keypair")
        .public_key;
    MlweRecipientPublicKeyConstructorParams {
        parameters,
        matrix_seed_b: overrides
            .matrix_seed_b
            .unwrap_or(*generated.matrix_seed_b()),
        t_b_polynomials: overrides
            .t_b_polynomials
            .unwrap_or_else(|| generated.t_b_polynomials().to_vec()),
        public_vector_t_b: overrides
            .public_vector_t_b
            .unwrap_or_else(|| generated.public_vector_t_b().to_vec()),
    }
}

/// Builds a real validated [`MlweRecipientPublicKey`] via [`MlweRecipientPublicKey::try_new`].
pub fn build_mlwe_recipient_public_key(
    overrides: MlweRecipientPublicKeyConstructorParamsOverrides,
) -> MlweRecipientPublicKey {
    MlweRecipientPublicKey::try_new(build_mlwe_recipient_public_key_constructor_params(
        overrides,
    ))
    .expect("built MlweRecipientPublicKeyConstructorParams satisfy non-zero and width bounds")
}

/// Optional field overrides for [`build_mlwe_pop_registration_context_constructor_params`] and [`build_mlwe_pop_registration_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlwePopRegistrationContextConstructorParamsOverrides {
    /// Optional replacement `envelope_algebra` (`ModuleLweCat3` by default).
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `suite_id_bytes`.
    pub suite_id_bytes: Option<[u8; POP_BINDING_DIGEST_BYTES]>,
    /// Optional replacement `principal_wire_code` (`1` by default).
    pub principal_wire_code: Option<u8>,
    /// Optional replacement `principal_bytes` (`20`-byte EVM principal by default).
    pub principal_bytes: Option<Vec<u8>>,
    /// Optional replacement `signer_commitment_wire_code` (`1` by default).
    pub signer_commitment_wire_code: Option<u8>,
    /// Optional replacement `signer_scheme_id` (`1` by default).
    pub signer_scheme_id: Option<u16>,
    /// Optional replacement `signer_key_commitment_bytes`.
    pub signer_key_commitment_bytes: Option<[u8; POP_BINDING_DIGEST_BYTES]>,
    /// Optional replacement `public_key_digest`.
    pub public_key_digest: Option<[u8; POP_BINDING_DIGEST_BYTES]>,
}

/// Builds valid [`MlwePopRegistrationContextConstructorParams`].
pub fn build_mlwe_pop_registration_context_constructor_params(
    overrides: MlwePopRegistrationContextConstructorParamsOverrides,
) -> MlwePopRegistrationContextConstructorParams {
    MlwePopRegistrationContextConstructorParams {
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat3),
        suite_id_bytes: overrides
            .suite_id_bytes
            .unwrap_or([0x11_u8; POP_BINDING_DIGEST_BYTES]),
        principal_wire_code: overrides.principal_wire_code.unwrap_or(1),
        principal_bytes: overrides
            .principal_bytes
            .unwrap_or_else(|| vec![0x22_u8; EVM_PRINCIPAL_BYTES]),
        signer_commitment_wire_code: overrides.signer_commitment_wire_code.unwrap_or(1),
        signer_scheme_id: overrides.signer_scheme_id.unwrap_or(1),
        signer_key_commitment_bytes: overrides
            .signer_key_commitment_bytes
            .unwrap_or([0x33_u8; POP_BINDING_DIGEST_BYTES]),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([0x44_u8; POP_BINDING_DIGEST_BYTES]),
    }
}

/// Builds a real validated [`MlwePopRegistrationContext`] via [`MlwePopRegistrationContext::try_new`].
pub fn build_mlwe_pop_registration_context(
    overrides: MlwePopRegistrationContextConstructorParamsOverrides,
) -> MlwePopRegistrationContext {
    MlwePopRegistrationContext::try_new(build_mlwe_pop_registration_context_constructor_params(
        overrides,
    ))
    .expect("built MlwePopRegistrationContextConstructorParams satisfy registration hygiene")
}
